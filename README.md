> [!WARNING]
> **This is an example** of using the CAS BACnet Stack to build a B-SCHUB (BACnet/SC hub) profile. It is for evaluation and testing only.
> **Looking for a production-ready BACnet/SC hub?** See the Chipkin BACnet SC Hub: Contact Chipkin sales@chipkin.com

# BACnet B-SCHUB (BACnet/SC Hub) - C++ example

A minimal example showing how to implement the BACnet **B-SCHUB (BACnet
Secure Connect Hub)** device profile in C++ with the
[CAS BACnet Stack](https://store.chipkin.com/services/stacks/bacnet-stack).
BACnet/SC devices connect to it over TLS 1.3 WebSockets with mutual
certificate authentication, and it relays their BACnet traffic - the way a
BACnet/IP broadcast domain does for UDP devices. By default it has **no
BACnet/IP port**: the hub's own device is reachable only over BACnet/SC,
through the hub. `--port <n>` adds a BACnet/IP port (Network Port 1) on request,
for finding and managing the hub over plain BACnet/IP.

It does what the B-SCHUB profile requires: the hub function, the objects and
services the profile needs, and the BACnet/SC certificate procedures. It also
supports a few BIBBs beyond the profile (see
[What this example supports](#what-this-example-supports)) and a few options
for a hub in a larger network: the optional BACnet/IP port, a hub connector
with a failover hub, limits on connection attempts, a lower connection limit,
a configurable device name and the BACnet network numbers. It accepts **at
most 4 BACnet/SC devices** and **stops after 24 hours** (restart it to
continue).

**[Download a prebuilt binary](https://github.com/chipkin/BACnetProfileExample-B-SCHUB-CPP/releases)**
(Windows and Linux x64) - or build it yourself if you have a CAS BACnet Stack
licence, see [Build](#build).

- **[TUTORIAL.md](TUTORIAL.md)** - how the code works, and how to review it
  for conformance.
- **[docs/PICS.md](docs/PICS.md)** - the Protocol Implementation Conformance
  Statement: every object, every property, and who answers it.

> **Versions:** this document describes **example v1.9.0**, built and verified
> against **CAS BACnet Stack 6.4.0** (`6.x` @ `1cafa459b`), at
> **Protocol_Revision 30**, with the vendored `common/` helper at **v3.7.0**.
> Running the example prints all three - if what it prints disagrees with this
> line, trust the program and check `CHANGELOG.md`.

## What is the B-SCHUB (BACnet/SC Hub) profile?

**B-SCHUB**, defined in Annex L of ANSI/ASHRAE 135, is a device that hosts a
**BACnet Secure Connect hub function** (BIBB NM-SCH-B). BACnet/SC (Annex AB)
carries BACnet over TLS-secured WebSockets; nodes connect to a hub, and the hub
relays unicast and broadcast messages between them. Every device on a
BACnet/SC network authenticates with a certificate from the site's
Certificate Authority.

A B-SCHUB device is still a full BACnet device: it has a Device object and a
Network Port object, answers ReadProperty, and is found with Who-Is and
Who-Has - here over BACnet/SC: a device connected to the hub sends its
requests through the hub function. With `--port` the same requests are also
answered over BACnet/IP.

More: [the B-SCHUB profile](https://bacnetstack.com/documentation/profiles/b-schub/) on
bacnetstack.com, and [all the profiles](https://bacnetstack.com/profiles/).
How BACnet/SC works with the stack:
[BACnet/SC](https://bacnetstack.com/documentation/data-links/bacnet-sc/).

## The device this example creates

```
Device 389022  "Chipkin Example B-SCHUB"   (Vendor 389 - Chipkin Automation Systems)
    │
    ├── Analog Input 1   "Bronze"                       Present_Value 21.5 (REAL, degrees Celsius)
    ├── Network Port 1   "BACnet IP"                    only with --port <n>: the optional BACnet/IP port (UDP)
    ├── Network Port 2   "BACnet SC"                    the BACnet/SC port: the hub function (wss://...:4443/)
    ├── File 1           "Operational Certificate"      the hub's certificate (writable, clause 19.8.3)
    ├── File 2           "Certificate Signing Request"  the hub's CSR (read-only)
    ├── File 3           "Issuer Certificate Slot 1"    a CA the hub trusts (writable)
    └── File 4           "Issuer Certificate Slot 2"    a second CA (writable)
```

The Network Port and File objects are named for what they are rather than
with a colour, so it is obvious which port is the SC one and which File is
the CSR. Network Port 1 exists only when `--port` is given; the BACnet/SC port
keeps instance 2 either way, the port the CARI certificate tree names
(`cert1/device-<n>/port-2/`). In [`main.cpp`](main.cpp) the hub function is
sections 4 to 6 and its set-up steps in section 9.

## The scenario: devices connect to the hub and reach each other through it

What a B-SCHUB is for: BACnet/SC devices, each with a certificate from the
site's Certificate Authority, connect to the hub (`wss://<this computer>:4443/`),
and the hub relays their traffic - a Who-Is from one reaches the others, and
their answers come back through the hub. The hub's own device (389022) is one
of the devices they can talk to: a client connected to the hub finds it with
Who-Is and reads it with ReadProperty, through the hub function.

The hub checks every device's certificate when it connects, and accepts at
most 4 devices at a time. A fifth is refused (the hub logs why); the first four
keep working.

### BACnet/IP (optional)

The hub is BACnet/SC-only unless you ask for more. `--port 47808` (any UDP
port) adds **Network Port 1 "BACnet IP"**: the hub opens a UDP socket, answers
Who-Is, ReadProperty and ReadPropertyMultiple for its own device over
BACnet/IP, and broadcasts an I-Am when it starts. It is for finding and
managing the hub with the tools you already have; the hub function, which
relays the BACnet/SC devices' traffic, is still BACnet/SC only - a BACnet/IP
device is not relayed to them. `--ip-network-number` gives the BACnet/IP port a
network number.

```bash
./BACnetExampleBSCHUB --port 47808
```

Allow UDP `n` through your firewall in addition to TCP 4443.

### Connecting to another hub

`--sc-hub wss://other-hub:4443/` makes this hub also connect, as a node, to
another BACnet/SC hub (the hub connector, BACnet/SC Annex AB): the hub dials
the other hub with its own certificate and checks the other hub's certificate
against its issuers. `--sc-failover-hub` names a second hub that is dialled
when the primary can't be reached. The BACnet stack owns the timers: it
re-dials after a close and switches between the two hubs. A hub that leaves out
the Hello option of its Connect-Accept needs `--sc-accept-hub-without-hello`
(a deliberate deviation from ANSI/ASHRAE 135 AB.2.2; the hub logs a warning).
If `issuer-crl.pem` exists but holds no certificate revocation list, the hub
connects to no hub until it is fixed. `tests/sc/fake_hub_server.py` is a fake hub for trying
it out.

More: [operating BACnet/SC](https://bacnetstack.com/documentation/data-links/bacnet-sc/operations/)
(reconnect and failover) on bacnetstack.com.

### Certificates

The hub reads its certificates from `--sc-cert-dir` in the **CARI** format
(Certificate Authority Requirements Interchange, ANSI/ASHRAE 135-2024 Annex
AA.2):

```
cert1/device-389022/port-2/hub/          marks Network Port 2 as a hub function
cert1/device-389022/port-2/opr-hub.pem   the hub's certificate     (File 1)
cert1/device-389022/port-2/key-hub.pem   the hub's private key     (no File object)
cert1/device-389022/port-2/csr-hub.pem   the hub's request         (File 2)
cert1/issuer/iss-1.pem, iss-2.pem        the CAs the hub trusts    (Files 3, 4)
issuer-crl.pem                           optional revocation list(s) from the CA
```

**The hub never signs certificates.** A Certificate Authority does - the
Chipkin BACnet SC Certificate Authority
([contact Chipkin](https://store.chipkin.com/contact-us) to use it), BACnet
International's BACCARI, or your own. To use your own CA:

1. `BACnetExampleBSCHUB --sc-cert-dir site-certs` - at start-up the hub makes
   `site-certs/hub-cari-request.zip` (the request only, never the key) if it
   doesn't exist, and logs its path. With no key yet, it first makes the hub's
   private key and certificate request; **an existing key is never replaced**,
   and an existing zip is never overwritten (delete it to have it made again).
   The hub can't serve BACnet/SC until step 3, so stop it (`q`) once the zip is
   there.
2. Send `hub-cari-request.zip` to the CA. It returns a CARI response zip: the
   hub's certificate and the issuer certificate(s).
3. `BACnetExampleBSCHUB --sc-cert-dir site-certs --import-cari response.zip` -
   checks the certificate is for the hub's request and signed by an issuer in
   the zip, then installs it.
4. `BACnetExampleBSCHUB --sc-cert-dir site-certs` - and give each device its
   own certificate from the same CA.

Certificates can also be replaced over BACnet while the hub runs (clause
19.8.3, e.g. from the CAS BACnet Explorer): write the new certificate into
File 1 (or a new CA into File 3 or 4), then ReinitializeDevice
`ACTIVATE_CHANGES`. The hub checks the set first - it must parse, match the
hub's key and chain to an issuer - so it never locks itself out. A new or
changed `issuer-crl.pem` is picked up within a few seconds.

`tools/make_test_certs.py` makes a throwaway test set (a CA, the hub's tree
and device zips) - it is how the demo set was made, and it is for testing
only.

More: [BACnet/SC certificates](https://bacnetstack.com/documentation/data-links/bacnet-sc/certificates/)
on bacnetstack.com.

## What this example supports

Annex L allows a **Miscellaneous** profile like B-SCHUB to be **combined** with
one other family. This example claims only B-SCHUB, demonstrating the hub
function on a small device.

### BIBBs (BACnet Interoperability Building Blocks)

B-SCHUB requires four BIBBs; NM-SCH-B is the profile's defining one. This
example also supports DS-RPM-B, DM-DCC-B, DM-TS-B and DM-UTC-B, which B-SCHUB
does not require.

| BIBB | Description | Supported |
|------|-------------|:---------:|
| [DS-RP-B](https://bacnetstack.com/documentation/bibbs/ds-rp-b/) | Data Sharing - ReadProperty - B | ✅ |
| [DM-DDB-B](https://bacnetstack.com/documentation/bibbs/dm-ddb-b/) | Device Management - Dynamic Device Binding - B | ✅ |
| [DM-DOB-B](https://bacnetstack.com/documentation/bibbs/dm-dob-b/) | Device Management - Dynamic Object Binding - B | ✅ |
| [NM-SCH-B](https://bacnetstack.com/documentation/bibbs/nm-sch-b/) | Network Management - BACnet/SC Hub Function - B | ✅ (at most 4 devices) |
| [DS-RPM-B](https://bacnetstack.com/documentation/bibbs/ds-rpm-b/) | Data Sharing - ReadPropertyMultiple - B (not required by B-SCHUB) | ✅ |
| [DM-DCC-B](https://bacnetstack.com/documentation/bibbs/dm-dcc-b/) | Device Management - DeviceCommunicationControl - B (not required by B-SCHUB) | ✅ (password: `--dcc-password`) |
| [DM-TS-B](https://bacnetstack.com/documentation/bibbs/dm-ts-b/) | Device Management - TimeSynchronization - B (not required by B-SCHUB) | ✅ |
| [DM-UTC-B](https://bacnetstack.com/documentation/bibbs/dm-utc-b/) | Device Management - UTCTimeSynchronization - B (not required by B-SCHUB) | ✅ |

**Deliberately NOT included** - a B-SCHUB does not require them:
SubscribeCOV, alarms and events, scheduling, and trending. WriteProperty is
accepted only for the certificate procedures, the File objects' `Archive`
flag and the Device's time zone (below).

### Services (executed / B-side)

| Service | Notes |
|---------|-------|
| ReadProperty, ReadPropertyMultiple | Every property of every object (DS-RP-B, DS-RPM-B). Segmented in both directions. |
| Who-Is / I-Am, Who-Has / I-Have | Discovery, through the hub (DM-DDB-B, DM-DOB-B), and over BACnet/IP with `--port`. An I-Am is broadcast at start-up only with `--port`: otherwise no device is connected yet. |
| DeviceCommunicationControl | DM-DCC-B. The password is `--dcc-password` (none by default), also for ReinitializeDevice. |
| TimeSynchronization | DM-TS-B. Sets the Device's clock (`Local_Date`, `Local_Time`); a request with an unspecified field or a day the month does not have is ignored. The correction is kept in memory only. |
| UTCTimeSynchronization | DM-UTC-B. Sets the same clock from UTC: the local time is the UTC minus `UTC_Offset`, plus an hour while `Daylight_Savings_Status` is TRUE. Ignored the same way. |
| AtomicReadFile | The four certificate File objects (never the private key). |
| WriteProperty, AtomicWriteFile, ReinitializeDevice | The BACnet/SC certificate procedures (clause 19.8.3): `File_Size` and AtomicWriteFile into Files 1, 3 and 4, applied by ReinitializeDevice `ACTIVATE_CHANGES`; and the File objects' `Archive` flag (cl. 12.13). |
| Network Port `Command` | `DISCARD_CHANGES` and `GENERATE_CSR_FILE` (a new key pair and CSR for the hub). |

**The clock and the time zone.** The Device keeps UTC (the host's clock plus the correction the last time synchronization applied) and a time zone: `UTC_Offset` (minutes between local standard time and UTC, west of Greenwich positive, so a host at UTC-8 reads 480) and `Daylight_Savings_Status`. They start from the host's time zone when the example starts (0 and FALSE if it cannot be determined) and are **writable**: `UTC_Offset` takes any multiple of 15 minutes from -1440 to +1440, anything else is refused (value-out-of-range). Writing either one changes `Local_Date` / `Local_Time`, not UTC. The example does not follow a daylight saving transition by itself: write `Daylight_Savings_Status` when it happens. Nothing is kept across a restart.

More: [DeviceCommunicationControl](https://bacnetstack.com/documentation/using-the-stack/device-communication-control/),
[ReinitializeDevice](https://bacnetstack.com/documentation/using-the-stack/reinitialize-device/),
[the device clock](https://bacnetstack.com/documentation/platforms/time/)
and the [BACnet/SC API](https://bacnetstack.com/documentation/api-reference/sc/)
on bacnetstack.com.

### Object types

| Object type | Instance | Name |
|-------------|:--------:|------|
| Device | 389022 | Chipkin Example B-SCHUB |
| Analog Input | 1 | Bronze |
| Network Port | 1 | BACnet IP (only with `--port`) |
| Network Port | 2 | BACnet SC |
| File | 1 | Operational Certificate |
| File | 2 | Certificate Signing Request |
| File | 3 | Issuer Certificate Slot 1 |
| File | 4 | Issuer Certificate Slot 2 |

Every required property of every object, and who answers it, is in
[docs/PICS.md](docs/PICS.md), with the data link, segmentation and networking
details.

## Requires the CAS BACnet Stack (licensed product)

This example **builds against the CAS BACnet Stack, which is a commercial
Chipkin product** - it is not free or open source, and there is no public or
trial build. The stack is the **private** git submodule
`submodules/cas-bacnet-stack`, so **the public can't build this example**:
you can fetch and build it once you have a CAS BACnet Stack licence and access
to that repository. To get one, contact Chipkin:
<https://store.chipkin.com/services/stacks/bacnet-stack>.

You do not need a licence to *read* the code, or to run a
[prebuilt release](https://github.com/chipkin/BACnetProfileExample-B-SCHUB-CPP/releases).

## What's in this repository

This is a **self-contained** project. It ships:

- `main.cpp` - the example device: objects, BACnet/SC configuration, the
  certificate procedures, the command line and the main loop.
- `sc_transport/` - the BACnet/SC WebSocket/TLS transport (libwebsockets and
  OpenSSL) and the glue between it and the stack; its
  [README](sc_transport/README.md) is the wire-level contract.
- `cert_layout.*`, `cert_store.*`, `cert_tool.*`, `cari.*` - the hub's
  certificate files (the CARI tree), the certificate File objects and their
  clause 19.8.3 procedures, the start-up certificate request and
  `--import-cari`, and the CARI zip files.
- `log_file.*` - `logs/B-SCHUB.log`, a copy of the console output.
- `common/` - the shared helper (callbacks, CLI, keyboard) vendored in.
- `certs/` - the demo certificate set (public keys and private keys - see
  [certs/README.md](certs/README.md)).
- `tools/make_test_certs.py` - test certificates (testing only).
- `CMakeLists.txt` and `vcpkg.json` - the build, and the libraries vcpkg
  supplies.
- `docs/PICS.md` - the conformance statement.
- `TODO.md` - known gaps and what is not implemented on purpose.
- `tests/sc/` - the [Wire Tests](#wire-tests).
- `submodules/cas-bacnet-stack/` - the **CAS BACnet Stack as a git submodule**
  (private; requires a license - see above). Its sources are compiled into the
  executable, so there is no library or DLL to build, ship, or install.

**Licences.** This example (everything outside `submodules/`) is public domain
under [CC0-1.0](LICENSE) - copy it into your own product. The CAS BACnet Stack
is a separate, commercial Chipkin product, not covered by CC0.
**libwebsockets** (MIT), **OpenSSL 3** (Apache-2.0) and **zlib** (Zlib) come
through vcpkg - see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Security
issues: see [SECURITY.md](SECURITY.md).

## Prerequisites

- A C++17 compiler (MSVC, GCC, or Clang).
- CMake >= 3.15.
- Git (to fetch the stack submodule).
- [vcpkg](https://vcpkg.io/) with `VCPKG_ROOT` set: it supplies OpenSSL,
  libwebsockets and zlib (`vcpkg.json`).
- Python 3 for the Wire Tests and `tools/make_test_certs.py`
  (`pip install -r tests/sc/requirements.txt`).

### Windows

- **C++ compiler** - install
  [Visual Studio Community](https://visualstudio.microsoft.com/downloads/)
  (free) and select the **"Desktop development with C++"** workload. Its
  Developer Command Prompt already has vcpkg and `VCPKG_ROOT`.
- **CMake** - from <https://cmake.org/download/>, or `winget install Kitware.CMake`.

### Linux / macOS

- Debian/Ubuntu: `sudo apt install build-essential cmake git pkg-config`, plus vcpkg.

## Build

You need a CAS BACnet Stack licence and access to its repository (see above).

```bash
git clone --recursive https://github.com/chipkin/BACnetProfileExample-B-SCHUB-CPP.git
cd BACnetProfileExample-B-SCHUB-CPP

cmake -B build -S .
cmake --build build --config Release
```

Already cloned without `--recursive`? Run `git submodule update --init --recursive`
first. The first build compiles the CAS BACnet Stack (about 600 files) and,
the first time on a machine, OpenSSL (10-15 minutes); later builds are
incremental. To use a stack outside the submodule:
`cmake -B build -S . -D CAS_STACK_DIR=/path/to/cas-bacnet-stack`.

More: [Building the examples](https://bacnetstack.com/documentation/getting-started/building-the-examples/)
and [stack presets](https://bacnetstack.com/documentation/configuration/presets/)
on bacnetstack.com. This example builds with the stack's default options. For a
smaller build, the `STACK_OPTION_PROFILE_B_SCHUB` preset (with
`STACK_OPTION_DATA_LINK_LAYER_SC`) turns on only what the profile requires,
not the services this example adds: define
`STACK_OPTION_DM_DCC_DEVICE_COMMUNICATION_CONTROL`,
`STACK_OPTION_DM_RD_REINITIALIZE_DEVICE`, `STACK_OPTION_TIME_SYNCHRONIZATION`
and `STACK_OPTION_SEGMENTATION` as well, turn on the file services the
certificate File objects need, and choose its object types (Analog Input,
File, Network Port) and, for `--port`, `STACK_OPTION_DATA_LINK_LAYER_IPV4`
yourself.

## Run

```bash
# Linux (a release, or build/ from a source build)
./BACnetExampleBSCHUB

# Windows (a release, or build\Release\ from a source build)
.\BACnetExampleBSCHUB.exe
```

Options such as `--sc-port`, `--sc-cert-dir`, `--deviceID`, `--deviceName`,
`--port` and `--dcc-password` are listed under
[Command-line options](#command-line-options).

Run it from the repository (or release) folder so it finds `./certs`, the
**demo certificate set** that comes with the example. Each
[release](https://github.com/chipkin/BACnetProfileExample-B-SCHUB-CPP/releases)
has a Windows `.zip` and a Linux `.tar.gz`, each holding the executable, the
demo certificates, this README, the licence, the third-party notices and the
PICS, plus `SHA256SUMS.txt` to check the downloads (`sha256sum -c
SHA256SUMS.txt`, or `Get-FileHash` on Windows). The Windows executable is
code-signed by Chipkin.

Expected output:

```
BACnet B-SCHUB (BACnet/SC Hub) Example - C++ v1.9.0
CAS BACnet Stack version: 6.4.0.0
Common helper (common/) version: 3.7.0

================================================================================
This is an example of using the CAS BACnet Stack to build a BACnet/SC hub (B-SCHUB profile). It is for evaluation and testing only, not for production. It accepts at most 4 BACnet/SC devices and stops after 24 hours. For a production-ready BACnet/SC hub, the Chipkin BACnet SC Hub: Contact Chipkin sales@chipkin.com
================================================================================

2026-10-08 05:28:16 [INFO] log file: "/home/me/BACnetExampleBSCHUB/logs/B-SCHUB.log" (a copy of this console output, emptied at each start-up)
2026-10-08 05:28:16 [INFO] certificates: CARI tree in "./certs", hub port folder cert1/device-389022/port-2
2026-10-08 05:28:16 [WARNING] certificate request: not made: the hub's key (cert1/device-389022/port-2/key-hub.pem) is the demo key published with this example (certs/README.md): anyone can download it, so it must never get a certificate from a Certificate Authority. For a real certificate, start the hub with a new, empty certificate folder (for example --sc-cert-dir site-certs): it makes its own private key and request there.
FYI: BACnet/SC hub function is CONFIGURED on Network Port 2 (BACnet SC), accept URI wss://0.0.0.0:4443/, at most 4 devices. Certificates: ./certs.
FYI: Device 389022 ("Chipkin Example B-SCHUB") ready. Vendor ID 389. Press 'h' for help.
...
BACnet/SC: listening for WebSocket/TLS connections on wss://0.0.0.0:4443/ (subprotocol "hub.bsc.bacnet.org", TLS 1.3, mutual auth)
```

Then connect a BACnet/SC device to `wss://<this computer>:4443/` with one of
the demo device certificates, `certs/clients/client-01-cari.zip` ...
`client-03-cari.zip` (each zip holds the device's certificate, its private key
and the issuer, with a note on how to install them), and talk to the hub's own
device (389022) through the hub. Allow TCP 4443 through your firewall - it is
the only port the example opens (unless you give it `--port`, which opens a UDP port too).

The demo hub certificate names only `localhost` and `127.0.0.1`. A client on
another computer that checks the host name will refuse it; for that, make a
test set for your address with
`python tools/make_test_certs.py --cert-dir my-certs --hub-uri wss://<this computer>:4443/`
and run the hub with `--sc-cert-dir my-certs`.

> **The demo certificates are public, not secret.** Every private key in
> `certs/`, including the CA's, is published with this example, so anyone can
> make a certificate this hub trusts. Use them only for testing on an isolated
> network - see [certs/README.md](certs/README.md).

After 24 hours the example stops by itself (exit code 0, saying why); start it
again to continue.

> **Red `Error:` lines at start-up are mostly the stack's own debug logging**
> (a one-time BACnet/SC UUID notice). [TUTORIAL.md](TUTORIAL.md#troubleshooting)
> explains them. More: [Troubleshooting](https://bacnetstack.com/documentation/getting-started/troubleshooting/)
> and [debug logging](https://bacnetstack.com/documentation/using-the-stack/debug-logging/)
> on bacnetstack.com.

**Files it writes:**

| File | What it is |
|------|------------|
| `logs/B-SCHUB.log` | A copy of everything shown on the console - the example's own lines, the CAS BACnet Stack's and libwebsockets' - in the folder the example runs in (`logs/` is made if missing). **Emptied at each start-up**, never rotated. Its full path is printed at start-up; send it to support with a question. |
| `<sc-cert-dir>/hub-cari-request.zip` | The hub's certificate request, for a Certificate Authority (see [Certificates](#certificates)). Made at start-up if it doesn't exist; never overwritten. |

### Command-line options

| Option | Default | Meaning |
|--------|---------|---------|
| `--sc-cert-dir <dir>` | `./certs` | The certificate folder (a CARI tree - see [Certificates](#certificates)). |
| `--deviceID <n>` | `389022` | Device instance; give each device on a BACnet network a unique one. |
| `--deviceName <name>` | `Chipkin Example B-SCHUB` | The Device's `Object_Name` (1 to 128 bytes of UTF-8, ASCII on Windows), which must be unique on the BACnet internetwork. Also the name in the hub's certificate request. |
| `--port <n>` | off | Also open a BACnet/IP port - Network Port 1 on UDP port `n` (47808 is the usual one) - for finding and managing the hub over plain BACnet/IP. Without it the hub is reachable only over BACnet/SC and opens no UDP socket. See [BACnet/IP (optional)](#bacnetip-optional). |
| `--ip-network-number <n>`, `--sc-network-number <n>` | none | The BACnet network number (1 to 65534) of Network Port 1 (only with `--port`) and of the BACnet/SC port, reported as configured; they must differ. This device is not a router, so the number is informational. |
| `--sc-port <n>` | `4443` | BACnet/SC (WebSocket/TLS) port devices connect to. |
| `--sc-max-hub-connections <n>` | `4` | Accept at most `n` BACnet/SC devices (1 to 4). The limit can only be lowered: a larger value is refused. |
| `--sc-rate-limit <n>`, `--sc-rate-limit-total <n>` | `10`, `50` | New BACnet/SC connection attempts accepted per second from one address, and in total; `0` turns a limit off. A refused attempt is cut off before the TLS handshake and logged (at most one line every 10 seconds). |
| `--sc-hub <wss://host:port/path>` | none | Also connect to another BACnet/SC hub - the hub connector - with this hub's certificate. See [Connecting to another hub](#connecting-to-another-hub). |
| `--sc-failover-hub <wss://host:port/path>` | none | The failover hub, dialled when the primary hub (`--sc-hub`) can't be reached. |
| `--dcc-password <string>` | `""` (none) | The password DeviceCommunicationControl and ReinitializeDevice require. It crosses the wire in plaintext, and a command-line argument shows in process listings and shell history: a guard against accidents, not a security boundary. |
| `--sc-accept-device-without-hello [on\|off]` | off | Accept a device whose Connect-Request leaves out the Hello option ANSI/ASHRAE 135 AB.2.2 requires. YABE needs it - see [Testing with YABE](#testing-with-yabe). |
| `--sc-accept-hub-without-hello [on\|off]` | off | The hub connector accepts a Connect-Accept without the Hello option, from a hub that leaves it out. |
| `--import-cari <zip>` | - | Install a CA's CARI response (the hub's certificate and issuers) in the certificate folder; then exit. |
| `--help`, `-h` | - | Show usage and exit. |
| `--version` | - | Print the example, stack and `common/` versions, then exit. |

Any other option is refused, and so is an option with no value or a bad one.
The connection limit (4 BACnet/SC devices) can be lowered but not raised, and
the run limit (24 hours) is fixed. `--help` also names the files the example
writes and links to this repository.

The old names `--device-name`, `--sc-hub-uri` and `--sc-failover-uri` still
work in this release (each prints a note); they will be removed in the next
one. Use `--deviceName`, `--sc-hub` and `--sc-failover-hub`, the series' names.

**For automated tests only**, the environment variable
`BSCHUB_TEST_RUN_LIMIT_SECONDS=<n>` shortens the run limit to `n` seconds (1
to 86400; it can't raise it), so a test can watch the example stop. The
start-up says when it is set. It is deliberately not a command-line option.
`BSCHUB_TEST_CRASH=1` makes the example fail on purpose right after starting,
so a test can check the reason for a crash reaches the console and the log file.

### Interactive commands

While the example runs, these keys are available:

| Key | Action |
|-----|--------|
| `h` | Show the version information and the command list. |
| `q` | Quit. |
| up arrow / down arrow | Increase / decrease Analog Input 1 (`Bronze`) by 1.1. |
| `m` | Show the BACnet/SC counters: connected devices, connects, refusals, traffic. |

## Verify

Use a BACnet client with BACnet/SC, such as the
[**CAS BACnet Explorer**](https://store.chipkin.com/products/tools/cas-bacnet-explorer),
and one of the demo device certificates (`certs/clients/client-01-cari.zip`):

1. **Connect** to the hub at `wss://<this computer>:4443/`. The hub logs the
   accepted connection; press `m` to see it counted.
2. **Discover** - send a **Who-Is** through the hub. The hub's device answers
   with an **I-Am** from instance **389022** (vendor **389**).
3. **Browse the object model** - the Device's `Object_List` holds the Device,
   Analog Input 1, Network Port 2 and Files 1 to 4 (and Network Port 1 with
   `--port`). Network Port 2's `Network_Type` is `secure-connect`.
4. **Read the Device** - `Object_Name` returns `"Chipkin Example B-SCHUB"`;
   `Protocol_Revision` returns `30`.
5. **Read a certificate** - AtomicReadFile File 2 returns the hub's
   certificate signing request (PEM). No File object serves the private key.
6. **Reach another device through the hub** - connect a second device with
   `client-02-cari.zip`; a Who-Is from one reaches the other, and its I-Am
   comes back through the hub.
7. **The connection limit** - a fifth device is refused, and the hub logs why.

For a property-by-property review against the conformance statement, see
[TUTORIAL.md](TUTORIAL.md).

### Testing with YABE

YABE's BACnet/SC client leaves out the Hello option ANSI/ASHRAE 135 requires in a Connect-Request, so start the hub with
`--sc-accept-device-without-hello` for it. YABE uses Windows' own TLS, which
makes TLS 1.3 client connections only on Windows 11 / Server 2022 or later;
on Windows 10 use another client (the CAS BACnet Explorer has its own TLS
1.3). Give YABE a device certificate and key from a `certs/clients/*.zip` and
the issuer `cert1/issuer/iss-1.pem`.

## Wire Tests

The **Wire Tests** are the checks above, automated: Python scripts that start the
example and act as a BACnet client, talking to it from outside as a real device
would - over BACnet/SC, connected to the hub as a BACnet/SC device
(`tests/sc/sc_client.py`, a bacpypes3 application on a hub connection), and
over the optional BACnet/IP port in `ip_port_test.py`. CI runs them on Windows
and Linux; [tests/sc/README.md](tests/sc/README.md) has the command for each.

| Script | Checks |
|---|---|
| `hub_listener_test.py` | TLS 1.3 and subprotocol negotiation, refusal of bad clients, Connect-Request/Accept, the Hello option (and `--sc-accept-device-without-hello`). |
| `connection_limit_test.py` | The start-up banner; 4 devices accepted, the 5th refused and logged; the limit can't be raised. |
| `startup_test.py` | `--help` (repository link, the request-file note, `--port`, `--dcc-password`, the series' option names), `logs/B-SCHUB.log` (everything, emptied at start-up), BACnet/IP off unless `--port`. |
| `ip_port_test.py` | The optional BACnet/IP port: Who-Is/I-Am, `Object_List`, Network Port 1's addressing and network numbers over UDP; the option checks. |
| `hub_options_test.py` | `--deviceName` (and the old name `--device-name`), `--sc-max-hub-connections` (lowering only) and the rate limits. |
| `connector_test.py` | The hub connector against a fake hub: dial-out, reconnect, failover, `--sc-accept-hub-without-hello`, an unusable revocation list, the old names `--sc-hub-uri` / `--sc-failover-uri`, the option checks. |
| `dcc_test.py` | DeviceCommunicationControl and ReinitializeDevice with `--dcc-password`: a wrong or missing password refused (password-failure), the deprecated DISABLE refused, DISABLE_INITIATION and ENABLE accepted with the hub still answering; no password required without the option. |
| `time_sync_test.py` | TimeSynchronization (DM-TS-B): the service sets `Local_Date` / `Local_Time` (over BACnet/IP and over BACnet/SC), the clock keeps running, and bad requests are ignored. |
| `utc_time_sync_test.py` | UTCTimeSynchronization (DM-UTC-B): `UTC_Offset` and `Daylight_Savings_Status` start from the host's time zone and are writable (bad `UTC_Offset` values refused); the service sets `Local_Date` / `Local_Time` to UTC minus `UTC_Offset` (plus an hour for daylight saving) over BACnet/IP and BACnet/SC, across midnight, a year end and a leap day; bad requests are ignored. |
| `run_limit_test.py` | The 24-hour run limit, with the test-only shorter limit. |
| `hub_cert_test.py` | The start-up certificate request (made once, never overwritten, the key never replaced), `--import-cari` and its refusals; options the example doesn't have refused. |
| `file_object_test.py` | The certificate File objects over BACnet/SC; the private key is never served. |
| `cert_procedure_test.py` | The clause 19.8.3 certificate procedures over BACnet/SC. |
| `rpm_test.py`, `segmentation_test.py` | ReadPropertyMultiple, `Object_List` (one Network Port without `--port`), and segmentation in both directions - over BACnet/SC. |
| `cert_files_test.py` | The device CARI zips `tools/make_test_certs.py` writes. |
| `discovery_test.py` | Discovery over BACnet/SC: every property in every object's `Property_List` reads as a value. |

What the Wire Tests do **not** show: the relay between two connected
BACnet/SC devices (step 6 of [Verify](#verify)). The tests connect one device
at a time; [TODO.md](TODO.md) tracks it.

## The BACnet profile example series

<!-- PROFILE-TABLE:BEGIN (the same table is in every example repository: change them all together) -->
There is one example repository per standardized device profile in ASHRAE 135-2024 Annex L. An example marked ⛔ is blocked: the stack cannot yet perform that profile's function through its public API, and the example's README says what it does today. Pick the profile your device claims, then the language you build in. "Ask" means the example hasn't been built yet for that language - [contact Chipkin](https://store.chipkin.com/contact-us) if you need one.

### Controllers (Annex L.4)

| Profile | C++ | Node.js | C# | Rust | Python | Go |
|---|---|---|---|---|---|---|
| [**B-SS**](https://bacnetstack.com/documentation/profiles/b-ss/) Smart Sensor | [B-SS-CPP](https://github.com/chipkin/BACnetProfileExample-B-SS-CPP) | [B-SS-Node](https://github.com/chipkin/BACnetProfileExample-B-SS-Node) | [B-SS-CS](https://github.com/chipkin/BACnetProfileExample-B-SS-CS) | [B-SS-Rust](https://github.com/chipkin/BACnetProfileExample-B-SS-Rust) | [B-SS-Python](https://github.com/chipkin/BACnetProfileExample-B-SS-Python) | [B-SS-Go](https://github.com/chipkin/BACnetProfileExample-B-SS-Go) |
| [**B-SA**](https://bacnetstack.com/documentation/profiles/b-sa/) Smart Actuator | [B-SA-CPP](https://github.com/chipkin/BACnetProfileExample-B-SA-CPP) | Ask | Ask | Ask | Ask | Ask |
| [**B-ASC**](https://bacnetstack.com/documentation/profiles/b-asc/) Application Specific Controller | [B-ASC-CPP](https://github.com/chipkin/BACnetProfileExample-B-ASC-CPP) | [B-ASC-Node](https://github.com/chipkin/BACnetProfileExample-B-ASC-Node) | [B-ASC-CS](https://github.com/chipkin/BACnetProfileExample-B-ASC-CS) | Ask | [B-ASC-Python](https://github.com/chipkin/BACnetProfileExample-B-ASC-Python) | Ask |
| [**B-AAC**](https://bacnetstack.com/documentation/profiles/b-aac/) Advanced Application Controller | [B-AAC-CPP](https://github.com/chipkin/BACnetProfileExample-B-AAC-CPP) | Ask | Ask | Ask | Ask | Ask |
| [**B-BC**](https://bacnetstack.com/documentation/profiles/b-bc/) Building Controller | [B-BC-CPP](https://github.com/chipkin/BACnetProfileExample-B-BC-CPP) | Ask | [B-BC-CS](https://github.com/chipkin/BACnetProfileExample-B-BC-CS) | Ask | [B-BC-Python](https://github.com/chipkin/BACnetProfileExample-B-BC-Python) | Ask |

### Life safety controllers (Annex L.5)

| Profile | C++ | Node.js | C# | Rust | Python | Go |
|---|---|---|---|---|---|---|
| [**B-LSC**](https://bacnetstack.com/documentation/profiles/b-lsc/) Life Safety Controller | [B-LSC-CPP](https://github.com/chipkin/BACnetProfileExample-B-LSC-CPP) | Ask | Ask | Ask | Ask | Ask |
| [**B-ALSC**](https://bacnetstack.com/documentation/profiles/b-alsc/) Advanced Life Safety Controller | [B-ALSC-CPP](https://github.com/chipkin/BACnetProfileExample-B-ALSC-CPP) | Ask | Ask | Ask | Ask | Ask |

### Access control controllers (Annex L.6)

| Profile | C++ | Node.js | C# | Rust | Python | Go |
|---|---|---|---|---|---|---|
| [**B-ACC**](https://bacnetstack.com/documentation/profiles/b-acc/) Access Control Controller | [B-ACC-CPP](https://github.com/chipkin/BACnetProfileExample-B-ACC-CPP) ⛔ blocked on stack #2150, #2044 | Ask | Ask | Ask | Ask | Ask |
| [**B-AACC**](https://bacnetstack.com/documentation/profiles/b-aacc/) Advanced Access Control Controller | [B-AACC-CPP](https://github.com/chipkin/BACnetProfileExample-B-AACC-CPP) ⛔ blocked on stack #2150, #2044 | Ask | Ask | Ask | Ask | Ask |

### Lighting controllers (Annex L.11)

| Profile | C++ | Node.js | C# | Rust | Python | Go |
|---|---|---|---|---|---|---|
| [**B-LD**](https://bacnetstack.com/documentation/profiles/b-ld/) Lighting Device | [B-LD-CPP](https://github.com/chipkin/BACnetProfileExample-B-LD-CPP) | Ask | Ask | Ask | Ask | Ask |
| [**B-LS**](https://bacnetstack.com/documentation/profiles/b-ls/) Lighting Supervisor | [B-LS-CPP](https://github.com/chipkin/BACnetProfileExample-B-LS-CPP) | Ask | Ask | Ask | Ask | Ask |

### Elevator controllers (Annex L.13)

| Profile | C++ | Node.js | C# | Rust | Python | Go |
|---|---|---|---|---|---|---|
| [**B-EM**](https://bacnetstack.com/documentation/profiles/b-em/) Elevator Monitor | [B-EM-CPP](https://github.com/chipkin/BACnetProfileExample-B-EM-CPP) | Ask | Ask | Ask | Ask | Ask |
| [**B-EC**](https://bacnetstack.com/documentation/profiles/b-ec/) Elevator Controller | [B-EC-CPP](https://github.com/chipkin/BACnetProfileExample-B-EC-CPP) | Ask | Ask | Ask | Ask | Ask |
| [**B-AEC**](https://bacnetstack.com/documentation/profiles/b-aec/) Advanced Elevator Controller | [B-AEC-CPP](https://github.com/chipkin/BACnetProfileExample-B-AEC-CPP) | Ask | Ask | Ask | Ask | Ask |

### Authentication and authorization (Annex L.14)

| Profile | C++ | Node.js | C# | Rust | Python | Go |
|---|---|---|---|---|---|---|
| [**B-AS**](https://bacnetstack.com/documentation/profiles/b-as/) Authorization Server | [B-AS-CPP](https://github.com/chipkin/BACnetProfileExample-B-AS-CPP) ⛔ blocked on stack #2043 | Ask | Ask | Ask | Ask | Ask |

### Miscellaneous (Annex L.7, combinable with any one family)

| Profile | C++ | Node.js | C# | Rust | Python | Go |
|---|---|---|---|---|---|---|
| [**B-BBMD**](https://bacnetstack.com/documentation/profiles/b-bbmd/) Broadcast Management Device | [B-BBMD-CPP](https://github.com/chipkin/BACnetProfileExample-B-BBMD-CPP) | Ask | Ask | Ask | Ask | Ask |
| [**B-ACDC**](https://bacnetstack.com/documentation/profiles/b-acdc/) Access Control Door Controller | [B-ACDC-CPP](https://github.com/chipkin/BACnetProfileExample-B-ACDC-CPP) | Ask | Ask | Ask | Ask | Ask |
| [**B-ACCR**](https://bacnetstack.com/documentation/profiles/b-accr/) Access Control Credential Reader | [B-ACCR-CPP](https://github.com/chipkin/BACnetProfileExample-B-ACCR-CPP) | Ask | Ask | Ask | Ask | Ask |
| [**B-RTR**](https://bacnetstack.com/documentation/profiles/b-rtr/) Router | [B-RTR-CPP](https://github.com/chipkin/BACnetProfileExample-B-RTR-CPP) | Ask | Ask | Ask | Ask | Ask |
| [**B-GW**](https://bacnetstack.com/documentation/profiles/b-gw/) Gateway | [B-GW-CPP](https://github.com/chipkin/BACnetProfileExample-B-GW-CPP) | Ask | Ask | Ask | Ask | Ask |
| [**B-DAP**](https://bacnetstack.com/documentation/profiles/b-dap/) Device Address Proxy | [B-DAP-CPP](https://github.com/chipkin/BACnetProfileExample-B-DAP-CPP) ⛔ blocked on stack #2032 | Ask | Ask | Ask | Ask | Ask |
| [**B-SCHUB**](https://bacnetstack.com/documentation/profiles/b-schub/) BACnet/SC Hub | [B-SCHUB-CPP](https://github.com/chipkin/BACnetProfileExample-B-SCHUB-CPP) | Ask | Ask | Ask | Ask | Ask |
| [**B-GENERAL**](https://bacnetstack.com/documentation/profiles/b-general/) General device (Annex L.8) | *(satisfied by every example above)* | — | — | — | — | — |

### Operator interfaces and workstations (Annex L.1–L.3, L.9–L.10, L.12)

Client-side profiles.

| Profile | C++ | Node.js | C# | Rust | Python | Go |
|---|---|---|---|---|---|---|
| [**B-OD**](https://bacnetstack.com/documentation/profiles/b-od/) Operator Display | [B-OD-CPP](https://github.com/chipkin/BACnetProfileExample-B-OD-CPP) | Ask | Ask | Ask | Ask | Ask |
| [**B-OWS**](https://bacnetstack.com/documentation/profiles/b-ows/) Operator Workstation | planned | — | — | — | — | — |
| [**B-AWS**](https://bacnetstack.com/documentation/profiles/b-aws/) Advanced Operator Workstation | planned | — | — | — | — | — |
| [**B-XAWS**](https://bacnetstack.com/documentation/profiles/b-xaws/) Extended Advanced Operator Workstation | planned | — | — | — | — | — |
| [**B-LSAP**](https://bacnetstack.com/documentation/profiles/b-lsap/) Life Safety Annunciator Panel | planned | — | — | — | — | — |
| [**B-LSWS**](https://bacnetstack.com/documentation/profiles/b-lsws/) Life Safety Workstation | planned | — | — | — | — | — |
| [**B-ALSWS**](https://bacnetstack.com/documentation/profiles/b-alsws/) Advanced Life Safety Workstation | planned | — | — | — | — | — |
| [**B-ACSD**](https://bacnetstack.com/documentation/profiles/b-acsd/) Access Control Security Display | planned | — | — | — | — | — |
| [**B-ACWS**](https://bacnetstack.com/documentation/profiles/b-acws/) Access Control Workstation | planned | — | — | — | — | — |
| [**B-AACWS**](https://bacnetstack.com/documentation/profiles/b-aacws/) Advanced Access Control Workstation | planned | — | — | — | — | — |
| [**B-LOD**](https://bacnetstack.com/documentation/profiles/b-lod/) Lighting Operator Display | planned | — | — | — | — | — |
| [**B-ALWS**](https://bacnetstack.com/documentation/profiles/b-alws/) Advanced Lighting Workstation | planned | — | — | — | — | — |
| [**B-LCS**](https://bacnetstack.com/documentation/profiles/b-lcs/) Lighting Control Station | planned | — | — | — | — | — |
| [**B-ALCS**](https://bacnetstack.com/documentation/profiles/b-alcs/) Advanced Lighting Control Station | planned | — | — | — | — | — |
| [**B-ED**](https://bacnetstack.com/documentation/profiles/b-ed/) Elevator Display | planned | — | — | — | — | — |
| [**B-EWS**](https://bacnetstack.com/documentation/profiles/b-ews/) Elevator Workstation | planned | — | — | — | — | — |
| [**B-AEWS**](https://bacnetstack.com/documentation/profiles/b-aews/) Advanced Elevator Workstation | planned | — | — | — | — | — |

⛔ = Blocked Example (blocked on the named stack gap). "Ask" = not yet built for that language; contact Chipkin if you need it. Profile definitions: ANSI/ASHRAE 135-2024 Annex L, and each profile's page on <https://bacnetstack.com/profiles/>. BIBB definitions: Annex K. Get the stack: <https://store.chipkin.com/services/stacks/bacnet-stack>.
<!-- PROFILE-TABLE:END -->

## References

- **ANSI/ASHRAE Standard 135** (BACnet) - the protocol standard. Objects
  (Clause 12), services (Clause 16), certificate management (Clause 19.8),
  BACnet/SC (Annex AB), CARI (Annex AA.2), device profiles (Annex L). Purchase /
  preview via the
  [ASHRAE store](https://www.ashrae.org/technical-resources/standards-and-guidelines).
- **What is BACnet?** - the BACnet primer:
  <https://bacnetstack.com/documentation/getting-started/bacnet-primer/>.
- **CAS BACnet Stack documentation** - <https://bacnetstack.com/documentation/>.
- **CAS BACnet Stack** - product page:
  <https://store.chipkin.com/services/stacks/bacnet-stack>.
- **CAS BACnet Explorer** - client for testing this device:
  <https://store.chipkin.com/products/tools/cas-bacnet-explorer>.
- **Shared helper used by this example** - [`common/README.md`](common/README.md).

See also [TUTORIAL.md](TUTORIAL.md), [docs/PICS.md](docs/PICS.md),
[CHANGELOG.md](CHANGELOG.md) and [TODO.md](TODO.md) (known gaps).
