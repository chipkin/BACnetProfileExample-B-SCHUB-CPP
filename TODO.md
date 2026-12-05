# TODO

Known gaps in this example. Each line says what is missing and why.

## Testing

- **The relay between two connected BACnet/SC devices is not a Wire Test.**
  The relay is the profile's core function, but the tests use one connected
  device at a time. Check it by hand with two BACnet/SC devices (README
  "Verify", step 6): a Who-Is from one reaches the other through the hub and its
  I-Am comes back; a ReadProperty from one to the other is answered.
- **The hub connector is tested against a fake hub, not a second real hub.**
  `tests/sc/connector_test.py` runs `tests/sc/fake_hub_server.py`; a run against
  a second instance of this example, or another hub, is a manual check.
- **BACnet/IP (`--port`) is tested for discovery and addressing, not
  segmentation.** `ip_port_test.py` covers Who-Is/I-Am, `Object_List` and
  Network Port 1's addressing; segmentation is tested over BACnet/SC
  (`segmentation_test.py`), where the same stack code runs.
- **Daylight saving is not followed automatically.** `UTC_Offset` and
  `Daylight_Savings_Status` start from the host's time zone and are state; a
  transition needs a write of `Daylight_Savings_Status`. A device with a time-zone
  database would derive it from the clock.

## Features

- Longer names than 128 bytes, or non-ASCII names, in `--device-name`: on
  Windows the command line reaches the program in the system code page, so a
  name with accented letters is refused as not UTF-8. Use an ASCII name.
- Not part of this example (not part of the B-SCHUB profile): an HTTP status
  page, a configuration file, running as a service, a TLS key log, and
  certificate signing by the example itself.
