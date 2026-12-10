// SPDX-License-Identifier: CC0-1.0
// Public-domain example code (CC0) - see LICENSE.
#ifndef BSCHUB_EXAMPLE_LOG_FILE_H
#define BSCHUB_EXAMPLE_LOG_FILE_H

// log_file.h
// =============================================================================
// The log file: a copy of everything the example writes to the console, in
// logs/B-SCHUB.log under the folder it runs in, so a user can send it to
// support. The file is emptied at every start-up - one run, one file - and
// is never rotated.
//
// How: Start() points the process's stdout and stderr (file descriptors 1 and
// 2) at a pipe, and a background thread copies everything that arrives to the
// original console AND to the file. That catches every line, whoever writes
// it - CASExampleHelper::Log, plain printf, libwebsockets and the CAS BACnet
// Stack itself - without changing any of those call sites, and without
// touching the shared common/ helper (see AGENTS.md).
//
// Two things a pipe needs care with:
//   - A crash. If the process dies abnormally (an uncaught exception, abort(),
//     a fatal signal, Ctrl+C), the last lines - the ones saying what went
//     wrong - may still be in the pipe. Start() installs handlers that put the
//     console back and let the copy thread finish first.
//   - A second copy of the example started in the same folder never empties
//     the first one's log: it logs to its console only (Windows: share mode;
//     POSIX: an advisory lock, flock, taken before the file is emptied).
// =============================================================================

#include <string>

namespace LogFile {

// The log file, relative to the folder the example runs in.
static const char* const LOG_FOLDER = "logs";
static const char* const LOG_FILE_NAME = "B-SCHUB.log";

// Creates `folder` if needed, empties (or creates) `folder`/`fileName`, and
// starts copying stdout and stderr to it. Returns false (with a message on
// stderr) if that fails, or if another copy of the example has the file open -
// the example then logs to the console only.
// *fullPath is the file's absolute path, for the start-up message.
bool Start(const std::string& folder, const std::string& fileName, std::string* fullPath);

// Flushes, stops the copy thread and puts the console back. Called
// automatically at exit (atexit); safe to call when Start() never ran.
void Stop();

}  // namespace LogFile

#endif  // BSCHUB_EXAMPLE_LOG_FILE_H
