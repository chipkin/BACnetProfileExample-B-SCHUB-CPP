# BACnet Protocol Implementation Conformance Statement (PICS)

**BACnet B-SCHUB (BACnet/SC Hub) Example - C++, version 1.8.1**

Date: 2026-11-02. Chipkin Automation Systems Inc., <https://store.chipkin.com/>.

> This is the conformance statement of an **example**, for evaluation and
> testing only. It accepts at most 4 BACnet/SC devices and stops after 24
> hours.

> This device has **not** been submitted for BTL certification.

## 1. Product description

| | |
|---|---|
| **Vendor Name** | Chipkin Automation Systems |
| **Vendor Identifier** | 389 |
| **Product Name** | BACnet B-SCHUB (BACnet/SC Hub) Example - C++ |
| **Product Model Number** | CAS BACnet Stack Example - B-SCHUB |
| **Application Software Version** | 1.8.1 |
| **Firmware Revision** | 6.0.23.0 (the CAS BACnet Stack version) |
| **BACnet Protocol Version** | 1 |
| **BACnet Protocol Revision** | 30 |

**Product Description:** an example BACnet Secure Connect hub built on the
CAS BACnet Stack. Up to 4 BACnet/SC devices connect to it over TLS 1.3
WebSockets with mutual certificate authentication, and it relays their
traffic. By default it has no BACnet/IP port: the device itself is reachable
only over BACnet/SC, through its hub function. Started with `--port <n>` it also
has a BACnet/IP port (Network Port 1, UDP port `n`). It can also connect out to
another hub (`--sc-hub`, with an optional `--sc-failover-hub`). Its
certificates can be replaced over BACnet with the BACnet/SC certificate
procedures.

## 2. BACnet standardized device profile (Annex L)

**B-SCHUB - BACnet Secure Connect Hub.**

This device claims exactly one profile. Because the B-SCHUB requirements are a
superset of B-GENERAL's, a conformant B-SCHUB device also satisfies
**B-GENERAL** (Annex L.8); that is subsumption, not a second claim.

## 3. BIBBs supported (Annex K)

| BIBB | Description | Notes |
|---|---|---|
| DS-RP-B | Data Sharing - ReadProperty - B | |
| DS-RPM-B | Data Sharing - ReadPropertyMultiple - B | not required by B-SCHUB |
| DM-DDB-B | Device Management - Dynamic Device Binding - B | |
| DM-DOB-B | Device Management - Dynamic Object Binding - B | |
| DM-DCC-B | Device Management - DeviceCommunicationControl - B | not required by B-SCHUB; password `--dcc-password` (none by default) |
| DM-TS-B | Device Management - TimeSynchronization - B | not required by B-SCHUB; see §4 |
| DM-UTC-B | Device Management - UTCTimeSynchronization - B | not required by B-SCHUB; see §4 |
| NM-SCH-B | Network Management - BACnet/SC Hub Function - B | Network Port 2; see §9 |

B-SCHUB requires DS-RP-B, DM-DDB-B, DM-DOB-B and NM-SCH-B; the others are
supported beyond the profile. DM-TS-B and DM-UTC-B are both claimed; either one meets the "at least one time
synchronization method" the NM-SCH-B options ask for.

No other BIBBs are supported. In particular this device does **not** claim
DS-WP-B, DS-COV-B, any alarm and event (AE-*) BIBB, scheduling (SCHED-*), or
trending (T-*).

It executes the device-B side of the BACnet/SC certificate procedures
(135-2024 clause 19.8.3): WriteProperty `File_Size` and AtomicWriteFile into
the operational and issuer certificate File objects, applied by
ReinitializeDevice `ACTIVATE_CHANGES`/`WARMSTART` after validation, and the
Network Port `Command` values `DISCARD_CHANGES` (drops staged certificate
writes) and `GENERATE_CSR_FILE` (new key pair and certificate signing request,
Network Port 2).

## 4. Application services supported

| Service | Initiate | Execute |
|---|:---:|:---:|
| ReadProperty | no | **yes** |
| ReadPropertyMultiple | no | **yes** |
| Who-Is | no | **yes** |
| I-Am | **yes** | - |
| Who-Has | no | **yes** |
| I-Have | **yes** | - |
| DeviceCommunicationControl | no | **yes** |
| TimeSynchronization | no | **yes** (sets the Device's clock, see below) |
| UTCTimeSynchronization | no | **yes** (sets the Device's clock from UTC, see below) |
| AtomicReadFile | no | **yes** |
| AtomicWriteFile | no | **yes** (certificate File objects 1, 3, 4) |
| WriteProperty | no | **yes** (`File_Size` of File objects 1, 3, 4, `Archive` of the File objects, and Network Port `Command`, and the Device's `UTC_Offset` and `Daylight_Savings_Status`, only) |
| ReinitializeDevice | no | **yes** (`ACTIVATE_CHANGES`, `WARMSTART` only) |

TimeSynchronization (cl. 16.7) and UTCTimeSynchronization (cl. 16.8) set the
Device's clock. The device keeps UTC (the host's wall clock plus a correction)
and the time zone it is in, and `Local_Date` / `Local_Time` are
UTC - `UTC_Offset`, plus one hour while `Daylight_Savings_Status` is TRUE
(cl. 12.11.25, 12.11.26). A synchronization changes what they report and the
clock keeps running from the new time. TimeSynchronization names the local time;
UTCTimeSynchronization names UTC, from which the stack subtracts `UTC_Offset` and
allows for `Daylight_Savings_Status` (cl. 16.8.2). Both services are unconfirmed:
a request with an unspecified field in the date or time, or a day the month does
not have, is ignored and the clock stays as it was. The correction is kept in
memory and is lost at restart (the device then follows the host clock again).

`UTC_Offset` (Integer, minutes between local standard time and UTC, west of
Greenwich positive, -1440 to +1440) and `Daylight_Savings_Status` (Boolean) start
from the host's time zone when the example starts (UTC_Offset 0 and
Daylight_Savings_Status FALSE when the host's cannot be determined). Both are
**writable** over BACnet: `UTC_Offset` accepts any multiple of 15 minutes across
the full range (cl. 12.11.25; any other value is refused with value-out-of-range);
writing either one changes `Local_Date` / `Local_Time` and leaves UTC as it was.
The example does not follow a daylight saving transition by itself: write
`Daylight_Savings_Status` when it changes. Neither value is kept across a restart.

I-Am is sent in response to Who-Is. An unsolicited I-Am is broadcast at start-up
only with `--port` (on the BACnet/IP port's subnet); without it the only data
link is BACnet/SC and no device is connected to the hub yet.

Any other confirmed service is rejected, and WriteProperty to any other
property is refused with write-access-denied.

## 5. Segmentation capability

Segmentation is **supported in both directions**
(`Segmentation_Supported` = `segmented-both`). Segmentation is part of the
application layer; it applies to both Network Ports (BACnet/SC, and BACnet/IP
when started with `--port`).

| | |
|---|---|
| **Able to transmit segmented messages** | Yes. Window size 1. No limit on the number of segments sent. |
| **Able to receive segmented messages** | Yes. Window size 1. `Max_Segments_Accepted` = 16. |
| `Max_APDU_Length_Accepted` | 1476 octets (the stack's default; BACnet/SC carries it). |
| `APDU_Segment_Timeout` | 5000 ms |

`tests/sc/segmentation_test.py` checks both directions: a ReadPropertyMultiple
answer segmented for a client that accepts only 128-octet APDUs, and a
segmented ReadPropertyMultiple request longer than 1476 octets. It runs over
BACnet/SC, connected to the hub as a device (`tests/sc/sc_client.py`).

## 6. Standard object types supported

No object is dynamically creatable or deletable. The only writable properties
are `File_Size` of File objects 1, 3 and 4, `Archive` of the File objects and
`Command` of the Network Port
object (certificate procedures), and the Device's `UTC_Offset` and
`Daylight_Savings_Status`.

| Object type | Instance | Object_Name | Optional properties supported |
|---|:---:|---|---|
| Device | 389022 | Chipkin Example B-SCHUB | Description |
| Analog Input | 1 | Bronze | Description |
| Network Port | 1 (only with `--port`) | BACnet IP | Description |
| Network Port | 2 | BACnet SC | Description |
| File | 1 | Operational Certificate | Description |
| File | 2 | Certificate Signing Request | Description |
| File | 3 | Issuer Certificate Slot 1 | Description |
| File | 4 | Issuer Certificate Slot 2 | Description |

The device instance is 389022 by default, this example's entry in the series'
device-instance table, and `--deviceID` changes it. `--deviceName` changes the
Device's `Object_Name` (1 to 128 bytes of UTF-8).

## 7. Data link layer options

**BACnet/SC (Annex AB)** on Network Port 2 (it keeps instance 2, the port the
CARI certificate tree names): hub function on `wss://0.0.0.0:4443/` by default
(configurable with `--sc-port`). TLS 1.3 with mutual authentication, WebSocket
subprotocol `hub.bsc.bacnet.org`. The hub connector (the hub as a node of another
hub, with a failover hub) is off unless `--sc-hub` is given. No direct
connections.

**BACnet/IP (Annex J)**, only when started with `--port <n>`, on Network Port 1
(UDP port `n`): the device is reachable over BACnet/IP for discovery and
management. It is a plain BACnet/IP device: not a BBMD, no Foreign Device
registration, and no relaying between BACnet/IP and BACnet/SC. Without `--port`
the hub has no BACnet/IP port and opens no UDP socket.

MS/TP, Ethernet (Annex H) and PTP are not supported.

## 8. Device address binding

Static device binding is **not supported**. The device answers Who-Is/Who-Has
and does not initiate any confirmed request, so it never needs to bind a peer.

## 9. Networking options

Not a router, not a BBMD, and does not register as a foreign device. The
Network Ports report `Network_Number` 0 with `Network_Number_Quality`
`unknown` unless `--ip-network-number` (Network Port 1) or `--sc-network-number`
(Network Port 2) is given, which reports that number as `configured`.

**BACnet/SC hub function (NM-SCH-B):** accepts at most 4 connections at once
(the example's ceiling: `--sc-max-hub-connections` can only lower it) and refuses
connection attempts faster than 10 a second from one address, or 50 a second in
total, before the TLS handshake (`--sc-rate-limit`, `--sc-rate-limit-total`; 0
turns a limit off). It relays unicast and broadcast BVLC-SC messages
between them and the local device (the relay between two connected devices
was checked by hand at v1.7.1 - Who-Is and ReadProperty from one Python
BACnet/SC device to another - and is not yet a CI test). Connecting devices
must present a
certificate that chains to an issuer in File 3 or File 4. Certificate
revocation lists (`issuer-crl.pem`) are checked when present.
`--sc-accept-device-without-hello` accepts a Connect-Request without the Hello
option AB.2.2 requires (a deliberate, opt-in deviation for YABE).

**BACnet/SC hub connector (optional, `--sc-hub`):** the hub also connects, as
a node, to a primary hub (`--sc-hub`) and, when that can't be reached, to a
failover hub (`--sc-failover-hub`), with its own certificate; the other hub's
certificate must chain to an issuer in File 3 or File 4 and is checked against
`issuer-crl.pem` when present (an `issuer-crl.pem` that holds no CRL makes the
connector refuse every hub). `--sc-accept-hub-without-hello` accepts a
Connect-Accept without the Hello option (opt-in, as above).

## 10. Character sets supported

UTF-8 (ANSI X3.4). Supporting a character set does not imply the device can
handle data in all character sets.

## 11. Objects and properties

<!-- OBJECTS-PROPERTIES:BEGIN (generated by tools/gen-objects-properties.py from docs/objects.json - do not edit here) -->
Every object this example creates, and every REQUIRED property of each (per ANSI/ASHRAE 135-2024 clause 12 and the CAS BACnet Stack's property profiles), plus the optional properties the example turns on. **Served by** says who answers a ReadProperty: the **stack** generates it, or the **app** serves it from a `GetProperty*` callback in `main.cpp`. A ⚠ row is a required property the app does not serve and the stack would fill with a default - that is a defect, not a feature.

### Device 389022 "Chipkin Example B-SCHUB" - vendor 389 (Chipkin Automation Systems); the series' device instance for B-SCHUB; instance configurable with --deviceID and name with --deviceName. The stack rows are device-wide facts only the stack knows - the protocol version and revision it implements, the services and object types it was configured with, the live object list and address-binding table. The accepted rows are the stack's configured defaults for APDU limits, segmentation, system status and database revision; an application that answered them from its own constants could contradict the stack, so the example does not. Segmentation_Supported is segmented-both, the CAS BACnet Stack's segmentation configuration (its 6.x default); with it the stack also serves Max_Segments_Accepted (16) and APDU_Segment_Timeout (5000 ms) - see section 5

| Property | Datatype | Served by | Writable |
|---|---|---|:---:|
| Object_Identifier | BACnetObjectIdentifier | stack | no |
| Object_Name | CharacterString | app | no |
| Object_Type | BACnetObjectType | stack | no |
| System_Status | BACnetDeviceStatus | stack default, accepted (Generic Enumerated default: `0`) | no |
| Vendor_Name | CharacterString | app | no |
| Vendor_Identifier | Unsigned16 | app | no |
| Model_Name | CharacterString | app | no |
| Firmware_Revision | CharacterString | app | no |
| Application_Software_Version | CharacterString | app | no |
| Description *(optional, enabled)* | CharacterString | app | no |
| Local_Date *(present because TimeSynchronization is executed)* | Date | app (the host clock plus the last TimeSynchronization correction) | no |
| Local_Time *(present because TimeSynchronization is executed)* | Time | app (as Local_Date) | no |
| UTC_Offset *(present because UTCTimeSynchronization is executed)* | Integer | app (minutes between local standard time and UTC, west of Greenwich positive; the host's time zone at start-up) | yes |
| Daylight_Savings_Status *(present because UTCTimeSynchronization is executed)* | Boolean | app (the host's daylight saving status at start-up) | yes |
| Protocol_Version | Unsigned | stack | no |
| Protocol_Revision | Unsigned | stack | no |
| Protocol_Services_Supported | BACnetServicesSupported | stack | no |
| Protocol_Object_Types_Supported | BACnetObjectTypesSupported | stack | no |
| Object_List | BACnetARRAY[N] of BACnetObjectIdentifier | stack | no |
| Max_APDU_Length_Accepted | Unsigned | stack default, accepted (`CAS_BACNET_DEVICE_DEFAULT_MAX_APDU_LENGTH_ACCEPTED`) | no |
| Segmentation_Supported | BACnetSegmentation | stack | no |
| APDU_Timeout | Unsigned | stack default, accepted (`CAS_BACNET_DEVICE_DEFAULT_APDU_TIMEOUT`) | no |
| Number_Of_APDU_Retries | Unsigned | stack default, accepted (`CAS_BACNET_DEVICE_DEFAULT_NUMBER_OF_APDU_RETRIES`) | no |
| Device_Address_Binding | BACnetLIST of BACnetAddressBinding | stack | no |
| Database_Revision | Unsigned | stack default, accepted (Generic UnsignedInteger default: `0`) | no |
| Property_List | BACnetARRAY[N] of BACnetPropertyIdentifier | stack | no |

### Analog Input 1 "Bronze" - REAL, degrees Celsius; starts at 21.5; read-only (a sample value, changed with the arrow keys)

| Property | Datatype | Served by | Writable |
|---|---|---|:---:|
| Object_Identifier | BACnetObjectIdentifier | stack | no |
| Object_Name | CharacterString | app | no |
| Object_Type | BACnetObjectType | stack | no |
| Present_Value | Real | app | no |
| Description *(optional, enabled)* | CharacterString | app | no |
| Status_Flags | BACnetStatusFlags | stack | no |
| Event_State | BACnetEventState | stack default, accepted (Generic Enumerated default: `0`) | no |
| Out_Of_Service | Boolean | app | no |
| Units | BACnetEngineeringUnits | app | no |
| Property_List | BACnetARRAY[N] of BACnetPropertyIdentifier | stack | no |

### Network Port 1 "BACnet IP" - BACnet/IP; present only when the example is started with --port <n> (BACnet/SC is the only data link otherwise). Network_Type and Protocol_Level are set from BACnetStack_AddNetworkPortObject()'s arguments (IPv4, BACnet Application) at start-up, not a GetProperty callback like the object's other app-served rows; Changes_Pending is likewise computed and answered natively by the stack's Network Port object. IP_Address and IP_Subnet_Mask are read from the computer's primary interface at start-up, IP_Default_Gateway is 0.0.0.0, BACnet_IP_UDP_Port is the --port value. Reliability has no fault condition this example detects, so it is accepted at the generic default (normal). Network_Number is 0 with Network_Number_Quality unknown unless --ip-network-number sets it (then quality configured); the device is not a router. Command (cl. 12.56.16) is present and writable, executed by the stack (DISCARD_CHANGES reverts the port's pending changes)

| Property | Datatype | Served by | Writable |
|---|---|---|:---:|
| Object_Identifier | BACnetObjectIdentifier | stack | no |
| Object_Name | CharacterString | app | no |
| Object_Type | BACnetObjectType | stack | no |
| Description *(optional, enabled)* | CharacterString | app | no |
| Status_Flags | BACnetStatusFlags | stack | no |
| Reliability | BACnetReliability | stack default, accepted (Generic Enumerated default: `0`) | no |
| Out_Of_Service | Boolean | app | no |
| Network_Type | BACnetNetworkType | app | no |
| Protocol_Level | BACnetProtocolLevel | app | no |
| Changes_Pending | Boolean | app | no |
| APDU_Length | Unsigned | stack | no |
| IP_Address | OCTET STRING | app | no |
| IP_Subnet_Mask | OCTET STRING | app | no |
| IP_Default_Gateway | OCTET STRING | app | no |
| BACnet_IP_Mode | BACnetIPMode | app | no |
| BACnet_IP_UDP_Port | Unsigned16 | app | no |
| Command *(optional, enabled)* | BACnetNetworkPortCommand | stack default (Generic Enumerated default: `0`) | yes |
| Property_List | BACnetARRAY[N] of BACnetPropertyIdentifier | stack | no |

### Network Port 2 "BACnet SC" - BACnet/SC (Network_Type = secureConnect(11)); the device's only Network Port unless the example is started with --port (then Network Port 1 is the BACnet/IP port). Hosts the NM-SCH-B hub function (listener, at most 4 devices) and, with --sc-hub, the hub connector; the WebSocket/TLS transport is sc_transport/ScTransport. Network_Type and Protocol_Level are set from BACnetStack_AddNetworkPortObject()'s arguments at start-up, not a GetProperty callback like the object's other app-served rows; Changes_Pending is likewise computed and answered natively by the stack's Network Port object. Reliability has no fault condition the hub detects, so it is accepted at the generic default (normal). Network_Number is 0 with Network_Number_Quality unknown unless --sc-network-number sets it (then quality configured); the device is not a router. Command (cl. 12.56.16) is writable: DISCARD_CHANGES also drops staged certificate writes, and GENERATE_CSR_FILE makes a new key pair and Certificate Signing Request (File 2) - the NetworkPortCommand callback in main.cpp

| Property | Datatype | Served by | Writable |
|---|---|---|:---:|
| Object_Identifier | BACnetObjectIdentifier | stack | no |
| Object_Name | CharacterString | app | no |
| Object_Type | BACnetObjectType | stack | no |
| Description *(optional, enabled)* | CharacterString | app | no |
| Status_Flags | BACnetStatusFlags | stack | no |
| Reliability | BACnetReliability | stack default, accepted (Generic Enumerated default: `0`) | no |
| Out_Of_Service | Boolean | app | no |
| Network_Type | BACnetNetworkType | app | no |
| Protocol_Level | BACnetProtocolLevel | app | no |
| Changes_Pending | Boolean | app | no |
| Command *(optional, enabled)* | BACnetNetworkPortCommand | stack default (Generic Enumerated default: `0`) | yes |
| Property_List | BACnetARRAY[N] of BACnetPropertyIdentifier | stack | no |

### File 1 "Operational Certificate" - writable over BACnet (clause 19.8.3): File_Size and AtomicWriteFile, staged until ReinitializeDevice ACTIVATE_CHANGES/WARMSTART, which validates the set (parses, matches the hub's private key, chains to an issuer) before writing opr-hub.pem and reloading TLS. Serves the hub's operational certificate via AtomicReadFile (stream access) - bound to Network Port 2's Operational_Certificate_File. File_Size/Modification_Date come from the staged copy or the file on disk

| Property | Datatype | Served by | Writable |
|---|---|---|:---:|
| Object_Identifier | BACnetObjectIdentifier | stack | no |
| Object_Name | CharacterString | app | no |
| Object_Type | BACnetObjectType | stack | no |
| Description *(optional, enabled)* | CharacterString | app | no |
| File_Type | CharacterString | app | no |
| File_Size | Unsigned | app | yes |
| Modification_Date | BACnetDateTime | app | no |
| Archive | Boolean | app | yes |
| Read_Only | Boolean | app | no |
| File_Access_Method | BACnetFileAccessMethod | stack | no |
| Property_List | BACnetARRAY[N] of BACnetPropertyIdentifier | stack | no |

### File 2 "Certificate Signing Request" - read-only; serves the hub's certificate signing request (CARI cert1/device-<n>/port-2/csr-hub.pem) - bound to Network Port 2's Certificate_Signing_Request_File. rewritten by the hub on Network Port 2 Command GENERATE_CSR_FILE, for a new key that replaces the hub's key when a certificate signed for it is activated

| Property | Datatype | Served by | Writable |
|---|---|---|:---:|
| Object_Identifier | BACnetObjectIdentifier | stack | no |
| Object_Name | CharacterString | app | no |
| Object_Type | BACnetObjectType | stack | no |
| Description *(optional, enabled)* | CharacterString | app | no |
| File_Type | CharacterString | app | no |
| File_Size | Unsigned | app | no |
| Modification_Date | BACnetDateTime | app | no |
| Archive | Boolean | app | yes |
| Read_Only | Boolean | app | no |
| File_Access_Method | BACnetFileAccessMethod | stack | no |
| Property_List | BACnetARRAY[N] of BACnetPropertyIdentifier | stack | no |

### File 3 "Issuer Certificate Slot 1" - writable over BACnet (clause 19.8.3), same staging as File 1; issuer certificate slot 1 (CARI cert1/issuer/iss-1.pem) - one of Network Port 2's 2 Issuer_Certificate_Files entries

| Property | Datatype | Served by | Writable |
|---|---|---|:---:|
| Object_Identifier | BACnetObjectIdentifier | stack | no |
| Object_Name | CharacterString | app | no |
| Object_Type | BACnetObjectType | stack | no |
| Description *(optional, enabled)* | CharacterString | app | no |
| File_Type | CharacterString | app | no |
| File_Size | Unsigned | app | yes |
| Modification_Date | BACnetDateTime | app | no |
| Archive | Boolean | app | yes |
| Read_Only | Boolean | app | no |
| File_Access_Method | BACnetFileAccessMethod | stack | no |
| Property_List | BACnetARRAY[N] of BACnetPropertyIdentifier | stack | no |

### File 4 "Issuer Certificate Slot 2" - writable over BACnet (clause 19.8.3), same staging as File 1; issuer certificate slot 2 (CARI cert1/issuer/iss-2.pem once written; until then it serves slot 1's certificate). TLS trusts every issuer in both slots (trusted-issuers.pem)

| Property | Datatype | Served by | Writable |
|---|---|---|:---:|
| Object_Identifier | BACnetObjectIdentifier | stack | no |
| Object_Name | CharacterString | app | no |
| Object_Type | BACnetObjectType | stack | no |
| Description *(optional, enabled)* | CharacterString | app | no |
| File_Type | CharacterString | app | no |
| File_Size | Unsigned | app | yes |
| Modification_Date | BACnetDateTime | app | no |
| Archive | Boolean | app | yes |
| Read_Only | Boolean | app | no |
| File_Access_Method | BACnetFileAccessMethod | stack | no |
| Property_List | BACnetARRAY[N] of BACnetPropertyIdentifier | stack | no |

<!-- OBJECTS-PROPERTIES:END -->

## 12. References

- ANSI/ASHRAE Standard 135-2024, Annex A (PICS template), Annex K (BIBBs),
  Annex L (device profiles), Annex AB (BACnet/SC), Clause 12 (object types).
- [README.md](../README.md) - running the example.
