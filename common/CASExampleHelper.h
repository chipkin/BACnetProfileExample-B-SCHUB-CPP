// SPDX-License-Identifier: CC0-1.0
// Public-domain example code (CC0) - see ../LICENSE.
#ifndef CAS_EXAMPLE_HELPER_H
#define CAS_EXAMPLE_HELPER_H

// CASExampleHelper.h
// =============================================================================
// Shared boilerplate for every CAS BACnet Stack example project.
//
// The goal of these examples is that each profile's main.cpp reads like a
// tutorial: device setup, the objects it exposes, and the property callbacks -
// nothing else. All the "plumbing" that is identical for every example lives
// here:
//
//   * The UDP socket on the BACnet/IP port and the three transport/time
//     callbacks the stack always needs (receive, send, get-system-time).
//   * Printing version information (the example's version + the stack's).
//   * Parsing the common command-line options (e.g. --port).
//   * Reading the common keyboard commands (h / q / arrow up / arrow down).
//   * Sending an unsolicited I-Am on start-up.
//
// This folder is generic and is copied verbatim into each example repository.
// It carries its own version (COMMON_VERSION below) and its own changelog
// (common/CHANGELOG.md) so an example can tell whether its copy is stale.
// To change it: edit it, bump COMMON_VERSION, record the change in
// common/CHANGELOG.md, then re-copy common/ into EVERY example in the series.
//
// The CAS BACnet Stack is linked via the C++ adapter (CASBACnetStackAdapter.h) -
// BACnetStack_* is called directly, the same call whether the stack is compiled from
// source, linked as a static lib, or loaded from a DLL/.so. The example's main() must
// call LoadBACnetFunctions() once, before any BACnetStack_* call, in every mode.
// =============================================================================

#include <stdint.h>
#include <stddef.h>
#include <time.h>

namespace CASExampleHelper {

// --- Version / help --------------------------------------------------------
// The version of the vendored common/ helper itself (NOT the example's
// version). Bump it whenever anything in common/ changes, and record the
// change in common/CHANGELOG.md - every example in the series must then be
// re-synced to the same common/ version.
static const char* COMMON_VERSION = "3.7.0";

// Print the example's name + version, the linked CAS BACnet Stack version,
// and the common/ helper version.
void PrintVersion(const char* appName, const char* appVersion);

// Print the version information plus the list of interactive key commands.
// (This is what the 'h' key shows.)
void PrintHelp(const char* appName, const char* appVersion);

// --- Command line ----------------------------------------------------------
// Handle the two options that exit instead of running: --help and --version.
// Call this FIRST in main(), before binding a socket or touching the stack:
//
//     if (CASExampleHelper::HandleHelpAndVersionArgs(argc, argv, APP_NAME, APP_VERSION)) {
//         return 0;
//     }
//
// Returns true if it printed something and the caller should exit(0); false to
// carry on starting up. Every example in the series supports --help/--version,
// so this lives here rather than in each main.cpp.
//
// showDccPasswordCliOption (default true): every example in the series reads
// --dcc-password with ParseDccPasswordArg() below. Pass false only for a
// program that executes neither DeviceCommunicationControl nor
// ReinitializeDevice.
//
// showDeviceNameCliOption (default false): pass true when the example reads
// --deviceName with ParseDeviceNameArg() below, and the help lists it.
//
// To list the example's own options too, call SetExampleOptionsHelp() first.
bool HandleHelpAndVersionArgs(int argc, char** argv, const char* appName, const char* appVersion,
                              bool showDccPasswordCliOption = true, bool showDeviceNameCliOption = false);

// Register a function that prints the example's OWN command-line options
// (the ones beyond --port, --deviceID, --deviceName, --dcc-password and --xml).
// HandleHelpAndVersionArgs calls it after the shared options, so --help lists
// every option the example reads. Call it before HandleHelpAndVersionArgs:
//
//     CASExampleHelper::SetExampleOptionsHelp(PrintExampleOptions);
//
// Added common/ 3.7.0. Not calling it keeps the shared list only.
typedef void (*ExampleOptionsHelpPrinter)();
void SetExampleOptionsHelp(ExampleOptionsHelpPrinter printExampleOptions);

// Return the UDP port to use: the value after "--port" if present, else
// defaultPort. Common to every example.
uint16_t ParsePortArg(int argc, char** argv, uint16_t defaultPort);

// Return the device instance to use: the value after "--deviceID" if present,
// else defaultDeviceId. BACnet requires a device's instance to be configurable.
// Common to every example.
uint32_t ParseDeviceIdArg(int argc, char** argv, uint32_t defaultDeviceId);

// Return the Device object's Object_Name to use: the value after "--deviceName"
// if present and valid, else defaultDeviceName. Object_Name must be unique
// across the BACnet internetwork (cl. 12.1.1.4 / 12.11), so two units that
// share a compile-time name are non-conformant the moment both are installed;
// this makes it per-unit configurable at start-up, the same way --deviceID
// makes the instance configurable. Valid = 1..MAX_DEVICE_NAME_LENGTH bytes and
// no control characters (a name must be printable); anything else prints a
// warning and keeps the default. Returns a pointer into argv or
// defaultDeviceName itself - the caller does not own it (same contract as
// ParseDccPasswordArg). Added common/ 3.5.0.
static const size_t MAX_DEVICE_NAME_LENGTH = 255;
const char* ParseDeviceNameArg(int argc, char** argv, const char* defaultDeviceName);

// Return the DeviceCommunicationControl (and ReinitializeDevice) password to
// require: the value after "--dcc-password" if present, else defaultPassword.
// Returns a pointer into argv (the "--dcc-password" case) or defaultPassword
// itself (the not-given case) - same "caller does not own the returned
// storage" contract an example already relies on for its own DCC_PASSWORD
// constant; NOT a callback-owned buffer, so do not free() or modify it.
// defaultPassword is conventionally "" (no password required, today's
// behaviour for every example that does not opt in) - see main.cpp's
// DeviceCommunicationControl callback for how the result is used.
const char* ParseDccPasswordArg(int argc, char** argv, const char* defaultPassword);

// The password check DeviceCommunicationControl and ReinitializeDevice share.
// requiredPassword is the configured password (from ParseDccPasswordArg); ""
// or NULL means no password is required, and every request is accepted. The
// stack hands over the received password with its length: compare the length
// first, then the bytes. Never strcmp a BACnet CharacterString, which may
// legitimately contain a NUL. The byte loop does not stop at the first wrong
// byte, but do not read it as a security measure: the password crosses the
// wire in PLAINTEXT, so it guards against accidents, not attackers. If you
// need real protection, use BACnet/SC. Added common/ 3.7.0.
bool PasswordMatches(const char* receivedPassword, uint32_t receivedLength, const char* requiredPassword);

// --- The device clock --------------------------------------------------------
// The clock common/ hands the stack (its GetSystemTime callback): the host's
// clock plus an offset, 0 until something sets it. An example that executes
// TimeSynchronization sets the offset in its SetSystemTime callback, and serves
// Local_Date / Local_Time from GetDeviceTime(), so the two agree. The stack then
// moves everything it times by this clock with the sync: Trend Log records and
// their time-change record, event time stamps, COV subscription lifetimes.
// (Schedules and Calendars follow Local_Date / Local_Time.) A real device would
// set its real-time clock instead of keeping an offset. Added common/ 3.7.0.
void SetClockOffsetSeconds(int64_t offsetSeconds);
int64_t GetClockOffsetSeconds();
time_t GetDeviceTime();

// --- Networking ------------------------------------------------------------
// Bind the UDP socket used by the CURRENT Network Port instance (the one last
// named by SetNetworkPortInstance(), or instance 1 if that was never called -
// the series convention for a single-port example). This is the entry point
// every single-port example has always used; its behaviour is unchanged by
// the multi-port support below: it binds exactly one socket, keyed to exactly
// one Network Port instance, exactly as before 2.3.0.
bool SetupUDP(uint16_t port);

// Bind an ADDITIONAL UDP socket for a SPECIFIC Network Port object instance -
// added in common/ 2.3.0 for examples that own more than one BACnet/IP link
// (e.g. a router example with a Network Port per side). Call once per port,
// each with a different networkPortInstance. Internally this is the same
// per-instance binding SetupUDP(port) uses for the "current" instance; the
// two overloads share one small table (CASExampleHelper.cpp), so mixing them
// is safe - SetupUDP(port) is exactly SetupUDP(port, <current instance>).
//
// The receive callback polls every bound socket in round-robin order each
// tick (so one busy port cannot starve another) and reports the instance the
// datagram arrived on; the send callback looks up the socket whose instance
// matches the one the stack names. A single-port example has exactly one
// entry in that table, so both callbacks collapse back to "the one socket" -
// see the "WHY THIS IS SAFE FOR SINGLE-PORT EXAMPLES" comment in
// CASExampleHelper.cpp.
bool SetupUDP(uint16_t port, uint32_t networkPortInstance);

// Close every UDP socket bound by SetupUDP() (all instances).
void ShutdownUDP();

// Tell the helper which Network Port object instance is "current" - the one
// the single-argument SetupUDP(port) and SendIAm(deviceInstance) overloads
// act on.
//
// The stack identifies a link by the INSTANCE of its Network Port object, not
// by a transport network type: the receive callback reports the instance a
// datagram arrived on, the send callback is told the instance to send from,
// and SendIAm is told which port to announce on.
//
// Call this once, after BACnetStack_AddNetworkPortObject() and before
// RegisterCommonCallbacks(). It defaults to 1 - the series convention - so an
// example that uses instance 1 need not call it, but calling it explicitly
// keeps main.cpp's Network Port instance the single source of truth. A
// multi-port example (SetupUDP(port, instance) for two or more instances)
// still calls this once, for whichever instance should be "current" for the
// single-argument SetupUDP()/SendIAm() overloads - typically its first port.
void SetNetworkPortInstance(uint32_t networkPortInstance);

// Register the transport + system-time callbacks (backed by the UDP socket
// created in SetupUDP, so call SetupUDP first).
void RegisterCommonCallbacks();

// Broadcast an unsolicited I-Am for the given device on the CURRENT Network
// Port instance (see SetNetworkPortInstance). ANSI/ASHRAE 135 requires a
// device to announce itself with I-Am on start-up. Unchanged since before
// 2.3.0 for a single-port example.
void SendIAm(uint32_t deviceInstance);

// Broadcast an unsolicited I-Am for the given device on a SPECIFIC Network
// Port instance - added in common/ 2.3.0 for a multi-port example that must
// announce itself once per port/network it serves. SendIAm(deviceInstance) is
// exactly SendIAm(deviceInstance, <current instance>).
void SendIAm(uint32_t deviceInstance, uint32_t networkPortInstance);

// Get the primary IPv4 interface's address and subnet mask (each as 4 octets).
// These are the values a BACnet/IP Network Port object reports (IP_Address,
// IP_Subnet_Mask), and the broadcast (ip | ~mask) is the I-Am target. Returns
// true on success; on failure the buffers are left untouched.
bool GetLocalIPv4(uint8_t ipAddress[4], uint8_t subnetMask[4]);

// Get the primary network interface's negotiated link speed in bits per
// second - the value a Network Port object's Link_Speed property reports
// (REAL; 0.0 means "indeterminable" per Clause 12.56.15, so a caller that
// gets false back should report 0.0, not fabricate a number). Windows reads
// it via GetIfEntry(); POSIX reads /sys/class/net/<iface>/speed. Returns
// true on success; on failure *bitsPerSecond is left untouched.
bool GetLocalLinkSpeedBitsPerSecond(double* bitsPerSecond);

// --- Deferred device restart (DM-RD-B) -------------------------------------
// Only for examples whose profile includes DM-RD-B (i.e. that register a
// ReinitializeDevice callback). Most profiles in this series do not.
//
// WHY THIS EXISTS. A ReinitializeDevice callback must NOT restart the device
// inside the callback. Returning true only tells the stack the request was
// accepted - the SimpleACK is encoded now but does not reach the wire until a
// later BACnetStack_Tick(). Restart (or exit, or reset) before that tick and
// the ACK is never transmitted: the client sees a timeout and reports the
// device as unresponsive, even though it did exactly what it was told. That is
// the classic DM-RD-B interop bug, and it fails BTL.
//
// The fix is to defer: the callback records "a restart is due at time T" and
// returns immediately; the main loop performs the restart once T has passed, by
// which point the ACK has been sent. The delay also gives the client's own
// request timer a chance to complete cleanly.
//
// Usage - in the ReinitializeDevice callback, after it decides to accept:
//
//     CASExampleHelper::RequestRestart(CASExampleHelper::RestartKind::Cold,
//                                      CASExampleHelper::RESTART_DELAY_MS);
//     return true;   // let the stack ACK first
//
// ...and once per tick in the main loop, after BACnetStack_Tick():
//
//     CASExampleHelper::RestartKind kind;
//     if (CASExampleHelper::RestartDue(&kind)) {
//         // a real device reboots here; see main.cpp for what this example does
//     }

enum class RestartKind {
    Cold,   // REINITIALIZE_STATE_COLDSTART - full power-on restart
    Warm    // REINITIALIZE_STATE_WARMSTART - re-initialize, keep what survives
};

// A restart delay that is comfortably longer than one tick of the main loop,
// so the SimpleACK is on the wire before anything is torn down. One second is
// the conventional choice: long enough to be safe on a busy or slow link,
// short enough that the operator sees the device go down promptly.
static const uint32_t RESTART_DELAY_MS = 1000;

// Record that a restart of the given kind is due delayMilliseconds from now.
// Safe to call more than once: the EARLIEST pending deadline wins, so a second
// ReinitializeDevice arriving during the delay window cannot postpone a restart
// that was already promised to the first client. A Cold request also upgrades a
// pending Warm one (cold is the stronger reset); the reverse does not downgrade.
void RequestRestart(RestartKind kind, uint32_t delayMilliseconds);

// Call once per tick of the main loop. Returns true EXACTLY ONCE - on the first
// call after the deadline has passed - and writes the requested kind to
// *outKind. Returns false when no restart is pending or the delay has not yet
// elapsed. Clearing the request before returning true means a caller that
// handles the restart in-process (rather than actually rebooting) does not get
// a second one on the next tick.
bool RestartDue(RestartKind* outKind);

// --- Diagnostics -------------------------------------------------------------
// Everything here is wired up automatically by the transport callbacks in
// CASExampleHelper.cpp - no example's main.cpp ever needs to call any of
// these directly. They exist in the header only so ParseXmlLogArg can be
// called once from main() at startup (the same pattern as ParsePortArg /
// ParseDeviceIdArg), and so SummarizeBacnetFrame is available if an example
// ever wants the one-line summary for something other than the RX/TX log.

// Detects "--xml" / "--xmlLog" on the command line and turns on XML frame
// logging (see LogBacnetFrame) for the life of the process. Off by default -
// call this once in main(), alongside ParsePortArg/ParseDeviceIdArg:
//
//     CASExampleHelper::ParseXmlLogArg(argc, argv);
void ParseXmlLogArg(int argc, char** argv);
bool IsXmlFrameLoggingEnabled();

// Decode just enough of a raw BACnet/IP datagram (the exact bytes handed to the
// transport callbacks - BVLC header + NPDU + APDU, as sent on the wire) to
// produce a short human-readable summary, e.g. "Unconfirmed: Who-Is",
// "ConfirmedRequest: ReadProperty Device 389001.Object_Name", "Reject:
// unrecognized-service". Falls back to "service=<N>" / "property=<N>"
// (matching the stack's own log wording) for anything not in the lookup
// tables, and to a short structural label ("Network-Layer-Message: ...",
// "BVLC function=0x..") for non-APDU frames. A trailing " DNET=<n>
// [DADR=<hex>]" is appended whenever the NPDU carries a destination
// specifier (i.e. this is a routed frame). Never reads past frameLength or
// writes past outSummaryLength - a truncated or malformed frame degrades to
// "?" rather than being mis-parsed.
void SummarizeBacnetFrame(const uint8_t* frame, uint16_t frameLength,
                           char* outSummary, size_t outSummaryLength);

// Prints the trailing part of an RX/TX log line for 'frame' (frameLength
// bytes), ending in a newline: either " - <SummarizeBacnetFrame() text>", or,
// when XML frame logging is enabled, a full indented XML block instead (see
// ParseXmlLogArg). Called automatically by the transport callbacks after
// they print the leading "RX/TX <n> bytes ... (Network Port N)" text (no
// trailing newline on that part) - this is what makes the XML option "off by
// default, and invisible to every example's main.cpp" at the same time.
void LogBacnetFrame(const uint8_t* frame, uint16_t frameLength);

// --- Keyboard input (common to every example) ------------------------------
enum class KeyCommand {
    None,        // nothing pressed
    Help,        // 'h' - show version + commands
    Quit,        // 'q' - exit
    ArrowUp,     // up arrow
    ArrowDown,   // down arrow
    DemoAdvance,   // 's' - advance a demo (e.g. a Schedule) to its next step now,
                   //       bypassing whatever wall-clock wait it would otherwise need
    WriteGroupDemo,// 'w' - manually fire a demo WriteGroup (or other outbound
                   //       SendWriteProperty) instead of waiting for whatever
                   //       triggers it normally
    DiscoverRemote, // 'd' - send a demo SendWhoIs to discover a remote device
                    //       this example writes to or reads from
    RouterAnnounce, // 'r' - manually (re-)send I-Am-Router-To-Network now, instead
                     //       of waiting for the one sent at start-up, so routing
                     //       can be demonstrated on demand
    Metrics,        // 'm' - print a health/metrics snapshot (uptime, connection
                     //       counts, rate-limit rejections, RX/TX counters, etc.)
                     //       to stdout. Added in common/ 2.7.0 for
                     //       BACnetProfileExample-B-SCHUB-CPP's health/metrics
                     //       keypress (Task 2); generic (not BACnet/SC-specific)
                     //       so any example that later tracks its own
                     //       connections/throughput can reuse it the same way.
    SimulatedPeerToggle, // 'k' - kill / revive a SIMULATED peer (a foreign-bus slave, a
                        //       door contact - whatever the example's Simulation stands
                        //       in for) so the example's Failure Mode can be shown on
                        //       demand. Added in common/ 3.1.0 for
                        //       BACnetProfileExample-B-GW-CPP (kill/revive a slave on
                        //       the simulated foreign bus); docs/menu-keys.md.
    ContactToggle,  // 'o' - open/close a simulated door contact (or other two-state
                     //       physical input an example simulates). Added in
                     //       common/ 3.3.0 for B-ACDC's door simulation.
    ForceOpen,      // 'f' - force a simulated door open without a valid unlock (an
                     //       access-control Failure Mode demo). common/ 3.3.0.
    BadgePulse      // 'p' - a local credential/badge "pulse unlock" command, as a
                     //       card reader wired to the controller would issue it.
                     //       common/ 3.3.0.
};

// Non-blocking: returns a pending key command, or None if nothing was pressed.
// Call once per tick of the main loop.
KeyCommand PollKey();

// Restore the terminal to its normal mode (POSIX); no-op on Windows. Call once
// before the program exits.
void RestoreInput();

} // namespace CASExampleHelper

#endif // CAS_EXAMPLE_HELPER_H
