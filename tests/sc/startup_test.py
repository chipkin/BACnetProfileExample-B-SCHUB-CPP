#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
# Public-domain example code (CC0) - see ../../LICENSE.
"""Start-up: --help, the log file, and the BACnet/IP port that is off by default.

Starts the executable itself, in a temporary folder, on the demo certificates,
and checks:

  1. --help links to the repository on GitHub, says the certificate request
     (hub-cari-request.zip) is created at start-up if it doesn't already exist,
     names logs/B-SCHUB.log, lists --port as the opt-in BACnet/IP port (and not
     --generate-csr), lists --dcc-password and the series' option names
     (--deviceName, --sc-hub, --sc-failover-hub, not the old ones), and
     doesn't advertise the product (only the start-up and the limit messages
     do).
  2. The log file: logs/B-SCHUB.log in the folder the hub runs in (made if
     missing), with everything the console showed - the example's own lines,
     libwebsockets' and the stack's - and its full path printed at start-up.
     A restart empties it first; --import-cari, --version and a bad option
     don't, and nor does a second copy started in the same folder (it logs
     to its console only).
  3. BACnet/IP is off unless asked for: the start-up says nothing about
     BACnet/IP; with --port <n> it says the hub listens on that UDP port
     (and the log file has the line too). Never touches UDP port 47808.
  4. A crash (the test-only BSCHUB_TEST_CRASH makes the hub throw an
     exception nothing catches): the reason still reaches the console and
     the log file.

    python tests/sc/startup_test.py --exe build/BACnetExampleBSCHUB

Exit code 0 = every check passed.
"""
import argparse
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RESULTS = []
REPOSITORY = "https://github.com/chipkin/BACnetProfileExample-B-SCHUB-CPP"
CERTS = Path(__file__).resolve().parents[2] / "certs"


def record(name, ok, detail=""):
    ok = bool(ok)
    RESULTS.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" - {detail}" if detail else ""))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def udp_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def names_file(line, path):
    """True if the log line quotes a path to `path` (compared as files, so a Windows
    8.3 short name such as RUNNER~1 matches the long one)."""
    quoted = line.split('"')[1::2]
    return any(os.path.exists(q) and os.path.samefile(q, path) for q in quoted)


def normalize(text):
    return text.replace("\r\n", "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--exe", required=True, help="path to BACnetExampleBSCHUB")
    args = parser.parse_args()
    exe = Path(args.exe).resolve()
    env = dict(os.environ, BSCHUB_TEST_RUN_LIMIT_SECONDS="4")  # each run stops by itself (run_limit_test.py)

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        # 1. --help
        proc = subprocess.run([str(exe), "--help"], capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL, cwd=tmp)
        text = proc.stdout + proc.stderr
        record("--help exits 0", proc.returncode == 0)
        record("--help links to the repository", REPOSITORY in text)
        record("--help says the certificate request is created at start-up if it doesn't exist",
               "hub-cari-request.zip" in text and "Created at start-up if it doesn't already exist" in text)
        record("--help names the log file", "logs/B-SCHUB.log" in text)
        record("--help lists --port as an opt-in BACnet/IP port, and not --generate-csr",
               "--port <n>" in text and "Off by default" in text and "--generate-csr" not in text)
        record("--help lists --dcc-password", "--dcc-password <string>" in text)
        record("--help lists the series' option names, not the old ones",
               all(name in text for name in ("--deviceName", "--sc-hub ", "--sc-failover-hub")) and
               not any(old in text for old in ("--device-name", "--sc-hub-uri", "--sc-failover-uri")))
        record("--help doesn't advertise the product", "sales@chipkin.com" not in text)
        record("--help doesn't make a log file", not (tmp / "logs").exists())

        # 2 and 3. A run: the log file, and no BACnet/IP.
        log_file = tmp / "logs" / "B-SCHUB.log"
        hub = subprocess.Popen([str(exe), "--sc-cert-dir", str(CERTS), "--sc-port", str(free_port())], env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                               cwd=tmp, text=True)
        console = hub.communicate(timeout=60)[0]
        record("BACnet/IP is off by default: the start-up says nothing about BACnet/IP or UDP",
               "BACnet/IP on UDP" not in console and "UDP port" not in console)
        record("the hub runs and stops by itself", hub.returncode == 0, f"exit {hub.returncode}")
        record("logs/B-SCHUB.log is made in the folder the hub runs in", log_file.is_file())
        logged = normalize(log_file.read_text(errors="replace")) if log_file.is_file() else ""
        line = next((x for x in console.splitlines() if "log file:" in x), "")
        record("the start-up prints the log file's full path",
               names_file(line, log_file) and Path(line.split('"')[1]).is_absolute(), line)
        record("the log file has everything the console showed", logged == normalize(console),
               f"{len(logged)} vs {len(console)} characters")
        record("... including libwebsockets' lines", "lws:" in logged)
        record("... and the stop message", "the time is up - stopping" in logged)

        # A restart empties the log first.
        with open(log_file, "a") as f:
            f.write("OLD RUN MARKER\n")
        proc = subprocess.run([str(exe), "--sc-cert-dir", str(CERTS), "--sc-port", str(free_port())], env=env,
                              capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, cwd=tmp)
        logged = normalize(log_file.read_text(errors="replace"))
        record("a restart empties the log file first", "OLD RUN MARKER" not in logged and
               logged.startswith("BACnet B-SCHUB (BACnet/SC Hub) Example"), logged.splitlines()[0] if logged else "")
        record("... and it again has the whole run", logged == normalize(proc.stdout + proc.stderr))

        # --port <n> opens the BACnet/IP port.
        udp = udp_free_port()
        proc = subprocess.run([str(exe), "--sc-cert-dir", str(CERTS), "--sc-port", str(free_port()), "--port", str(udp)],
                              env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, cwd=tmp)
        logged = normalize(log_file.read_text(errors="replace"))
        said = f"Listening for BACnet/IP on UDP port {udp} (Network Port 1)"
        record("--port <n>: the start-up says the hub listens on that UDP port", said in proc.stdout, said)
        record("... and the log file has it too", said in logged)

        # The one-shot modes and a mistyped option never empty the log (of a
        # hub that may be running in this folder): the log starts after them.
        with open(log_file, "a") as f:
            f.write("OLD RUN MARKER\n")
        for option in (["--import-cari", str(tmp / "missing-response.zip")], ["--sc-port", "abc"], ["--version"]):
            proc = subprocess.run([str(exe), "--sc-cert-dir", str(CERTS), *option], env=env, capture_output=True,
                                  text=True, timeout=60, stdin=subprocess.DEVNULL, cwd=tmp)
            record(f"{option[0]} leaves the log file alone",
                   "OLD RUN MARKER" in log_file.read_text(errors="replace"), f"exit {proc.returncode}")

        # A second copy started in the same folder never empties the running
        # copy's log: it logs to its console only.
        first = subprocess.Popen([str(exe), "--sc-cert-dir", str(CERTS), "--sc-port", str(free_port())],
                                 env=dict(os.environ, BSCHUB_TEST_RUN_LIMIT_SECONDS="8"), stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=tmp, text=True)
        try:
            deadline = time.time() + 20
            while time.time() < deadline and "certificate request:" not in log_file.read_text(errors="replace"):
                time.sleep(0.2)
            second = subprocess.run([str(exe), "--sc-cert-dir", str(CERTS), "--sc-port", str(free_port())], env=env,
                                    capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, cwd=tmp)
            first_console = first.communicate(timeout=60)[0]
        finally:
            if first.poll() is None:
                first.kill()
        logged = normalize(log_file.read_text(errors="replace"))
        record("a second copy in the same folder says it logs to the console only",
               "logging to the console only" in second.stdout + second.stderr)
        record("... and the first copy's log file still has its whole run", logged == normalize(first_console),
               f"{len(logged)} vs {len(first_console)} characters")

        # 4. A crash: the reason still reaches the console and the log file
        # (BSCHUB_TEST_CRASH makes the hub throw an exception nothing catches).
        proc = subprocess.run([str(exe), "--sc-cert-dir", str(CERTS), "--sc-port", str(free_port())],
                              env=dict(env, BSCHUB_TEST_CRASH="1"), capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL, cwd=tmp)
        console = proc.stdout + proc.stderr
        logged = log_file.read_text(errors="replace")
        record("BSCHUB_TEST_CRASH: the hub fails (non-zero exit code)", proc.returncode != 0, f"exit {proc.returncode}")
        for said in ("failing on purpose now", "uncaught exception: BSCHUB_TEST_CRASH is set"):
            record(f"... the console shows \"{said}\"", said in console)
            record("... and so does the log file", said in logged)

    print(f"\n{sum(RESULTS)}/{len(RESULTS)} checks passed")
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
