// SPDX-License-Identifier: CC0-1.0
// Public-domain example code (CC0) - see LICENSE.
//
// log_file.cpp - see log_file.h for what this does and why.

#include "log_file.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

#include <atomic>
#include <chrono>
#include <exception>
#include <filesystem>
#include <system_error>
#include <thread>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>  // SetUnhandledExceptionFilter
#include <fcntl.h>
#include <io.h>
#include <share.h>  // _SH_DENYWR
#define LOG_DUP _dup
#define LOG_DUP2 _dup2
#define LOG_READ _read
#define LOG_WRITE _write
#define LOG_CLOSE _close
#else
#include <fcntl.h>     // open
#include <sys/file.h>  // flock
#include <unistd.h>
#define LOG_DUP dup
#define LOG_DUP2 dup2
#define LOG_READ read
#define LOG_WRITE write
#define LOG_CLOSE close
#endif

namespace LogFile {
namespace {

FILE* g_file = nullptr;
int g_pipeRead = -1;
int g_pipeWrite = -1;
int g_consoleOut = -1;  // the original stdout: everything is still shown on the console
int g_consoleErr = -1;  // the original stderr, put back by Stop()
std::thread g_thread;
std::atomic<bool> g_running(false);
std::atomic<bool> g_copyDone(false);      // the copy thread has copied everything and finished
std::atomic<bool> g_crashHandled(false);  // RestoreConsoleAfterCrash() ran

// Copies the pipe to the console and the log file until every write end of
// the pipe is closed (Stop(), or RestoreConsoleAfterCrash()).
void CopyLoop() {
    char buffer[4096];
    for (;;) {
        const int n = LOG_READ(g_pipeRead, buffer, (unsigned)sizeof(buffer));
        if (n <= 0) {
            break;
        }
        if (LOG_WRITE(g_consoleOut, buffer, (unsigned)n) < 0) {
            // No console any more (it was closed): still copy to the file.
        }
        fwrite(buffer, 1, (size_t)n, g_file);
        fflush(g_file);  // a crash or a kill still leaves everything so far in the file
    }
    g_copyDone = true;
}

// The process is about to die abnormally (std::terminate, abort(), a fatal
// signal or exception): atexit(Stop) won't run, and the copy thread dies with
// the process - with the last lines, the ones that say what went wrong, still
// in the pipe. So: put the console back on stdout and stderr (anything
// written from here on goes straight to it), close the pipe's last write end,
// and give the copy thread a moment to copy what is left to the console and
// the file. Only calls that are safe while crashing: dup2, close, sleep.
void RestoreConsoleAfterCrash() {
    if (!g_running || g_crashHandled.exchange(true)) {
        return;
    }
    LOG_DUP2(g_consoleOut, 1);
    if (g_consoleErr >= 0) {
        LOG_DUP2(g_consoleErr, 2);
    }
    LOG_CLOSE(g_pipeWrite);
    // At most 2 seconds: the crash may be on the copy thread itself.
    for (int i = 0; i < 200 && !g_copyDone; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

// abort(), a crash (SIGSEGV, ...), Ctrl+C or kill: save the output, then let
// the signal do what it would have done.
void OnFatalSignal(int signalNumber) {
    RestoreConsoleAfterCrash();
    signal(signalNumber, SIG_DFL);
    raise(signalNumber);
}

// An uncaught exception: say what it was (the runtime doesn't always), then
// abort() - which OnFatalSignal() turns into the output reaching the console
// and the file.
void OnTerminate() {
    const std::exception_ptr exception = std::current_exception();
    if (exception) {
        try {
            std::rethrow_exception(exception);
        } catch (const std::exception& e) {
            fprintf(stderr, "Fatal error: uncaught exception: %s\n", e.what());
        } catch (...) {
            fprintf(stderr, "Fatal error: uncaught exception\n");
        }
    } else {
        fprintf(stderr, "Fatal error: std::terminate was called\n");
    }
    fflush(stdout);
    fflush(stderr);
    abort();
}

#if defined(_WIN32)
LPTOP_LEVEL_EXCEPTION_FILTER g_previousExceptionFilter = NULL;

// A Windows crash (an access violation, ...) on any thread. The C++ runtime's
// own filter goes first: for an uncaught C++ exception it calls
// std::terminate (OnTerminate), which says what the exception was.
LONG WINAPI OnUnhandledException(EXCEPTION_POINTERS* exception) {
    if (g_previousExceptionFilter != NULL) {
        const LONG result = g_previousExceptionFilter(exception);
        if (result != EXCEPTION_CONTINUE_SEARCH) {
            return result;
        }
    }
    RestoreConsoleAfterCrash();
    return EXCEPTION_CONTINUE_SEARCH;  // then Windows ends the process as usual
}
#endif

// Makes sure the output that explains a crash still reaches the console and
// the file - see RestoreConsoleAfterCrash().
void InstallCrashHandlers() {
    std::set_terminate(OnTerminate);
    for (const int signalNumber : {SIGABRT, SIGSEGV, SIGFPE, SIGILL, SIGINT, SIGTERM}) {
        signal(signalNumber, OnFatalSignal);
    }
#if defined(_WIN32)
    g_previousExceptionFilter = SetUnhandledExceptionFilter(OnUnhandledException);
#else
    signal(SIGBUS, OnFatalSignal);
#endif
}

// Opens the log file for writing, emptied. Fails (nullptr) if another copy of
// the example running in the same folder has it open, so that copy's log is
// never emptied: on Windows others may read the file but not write it, and
// on POSIX an advisory lock (flock) is taken BEFORE emptying it.
FILE* OpenLogFile(const std::string& path) {
#if defined(_WIN32)
    return _fsopen(path.c_str(), "wb", _SH_DENYWR);
#else
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);  // not O_TRUNC: lock first
    if (fd < 0) {
        return nullptr;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0 || ftruncate(fd, 0) != 0) {
        close(fd);
        return nullptr;
    }
    FILE* file = fdopen(fd, "wb");  // keeps the lock until the process ends
    if (file == nullptr) {
        close(fd);
    }
    return file;
#endif
}

}  // namespace

bool Start(const std::string& folder, const std::string& fileName, std::string* fullPath) {
    if (g_running) {
        return true;
    }
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::create_directories(folder, ec);
    const fs::path path = fs::absolute(fs::path(folder) / fileName, ec);
    *fullPath = path.string();

    // Each start-up begins a new log - unless another copy of the example is
    // running in this folder and writing it; this copy then logs to its
    // console only.
    g_file = OpenLogFile(*fullPath);
    if (g_file == nullptr) {
        fprintf(stderr,
                "Error: could not create the log file \"%s\" (is another copy of the example running in this "
                "folder?); logging to the console only.\n",
                fullPath->c_str());
        return false;
    }

    int fds[2];
#if defined(_WIN32)
    const int pipeResult = _pipe(fds, 64 * 1024, _O_BINARY);
#else
    const int pipeResult = pipe(fds);
#endif
    if (pipeResult != 0) {
        fprintf(stderr, "Error: could not set up the log file; logging to the console only.\n");
        fclose(g_file);
        g_file = nullptr;
        return false;
    }
    g_pipeRead = fds[0];
    g_pipeWrite = fds[1];

    // Keep the console, then point stdout and stderr at the pipe. Both go to
    // the one pipe, so the file keeps their order; the copy thread shows
    // everything on the console's stdout.
    fflush(stdout);
    fflush(stderr);
    g_consoleOut = LOG_DUP(1);
    g_consoleErr = LOG_DUP(2);
    if (g_consoleOut < 0 || LOG_DUP2(g_pipeWrite, 1) < 0 || LOG_DUP2(g_pipeWrite, 2) < 0) {
        fprintf(stderr, "Error: could not capture the console for the log file; logging to the console only.\n");
        if (g_consoleOut >= 0) {
            LOG_DUP2(g_consoleOut, 1);
            LOG_CLOSE(g_consoleOut);
        }
        if (g_consoleErr >= 0) {
            LOG_DUP2(g_consoleErr, 2);
            LOG_CLOSE(g_consoleErr);
        }
        g_consoleOut = g_consoleErr = -1;
        LOG_CLOSE(g_pipeRead);
        LOG_CLOSE(g_pipeWrite);
        g_pipeRead = g_pipeWrite = -1;
        fclose(g_file);
        g_file = nullptr;
        return false;
    }

    g_copyDone = false;
    g_running = true;
    g_thread = std::thread(CopyLoop);
    // Every normal way out of the process - an early "return 1", exit(), the
    // end of main() - must stop the copy thread first: a std::thread still
    // running when static destructors run calls std::terminate. The abnormal
    // ways (a crash, abort(), an uncaught exception, Ctrl+C) have their own
    // handlers, so their last lines aren't lost in the pipe.
    static bool registered = false;
    if (!registered) {
        registered = true;
        atexit(Stop);
        InstallCrashHandlers();
    }
    return true;
}

void Stop() {
    if (!g_running || g_crashHandled) {
        return;
    }
    g_running = false;
    fflush(stdout);
    fflush(stderr);
    // Put the console back on 1 and 2 and close the last write end of the
    // pipe, so the copy thread reads end-of-file and finishes.
    LOG_DUP2(g_consoleOut, 1);
    if (g_consoleErr >= 0) {
        LOG_DUP2(g_consoleErr, 2);
    }
    LOG_CLOSE(g_pipeWrite);
    g_pipeWrite = -1;
    if (g_thread.joinable()) {
        g_thread.join();
    }
    LOG_CLOSE(g_pipeRead);
    g_pipeRead = -1;
    LOG_CLOSE(g_consoleOut);
    if (g_consoleErr >= 0) {
        LOG_CLOSE(g_consoleErr);
    }
    g_consoleOut = g_consoleErr = -1;
    fclose(g_file);
    g_file = nullptr;
}

}  // namespace LogFile
