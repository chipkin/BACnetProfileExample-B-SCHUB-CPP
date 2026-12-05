#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
# Public-domain example code (CC0) - see ../../LICENSE.
"""DeviceCommunicationControl and ReinitializeDevice with a password (--dcc-password).

    python tests/sc/dcc_test.py --exe build/BACnetExampleBSCHUB

B-SCHUB does not require DM-DCC-B; this example carries it as an extra (main.cpp
section 3). Cl. 16.1.1.3.1: an invalid or absent password, when one is required,
gets an Error-PDU with Error Class SECURITY and Error Code PASSWORD_FAILURE.
Cl. 16.1.2: with DISABLE_INITIATION the device stops initiating messages and keeps
answering. The plain DISABLE (stop answering too) is deprecated, and a device at
Protocol_Revision 30 refuses it.

Starts the hub itself (test certificates from tools/make_test_certs.py) and talks
to it as a BACnet/SC device (sc_client.py):

    1. Started with --dcc-password: the console says a password is required, and
       not what it is.
    2. When it fails: DISABLE_INITIATION with a wrong password, and with none ->
       password-failure; the deprecated DISABLE with the right password ->
       service-request-denied. The hub still answers a ReadProperty.
    3. DISABLE_INITIATION with the right password -> SimpleACK, and the console says
       so; a ReadProperty and a Who-Is are still answered.
    4. ENABLE with the right password -> SimpleACK; the hub answers as before.
    5. ReinitializeDevice takes the same password: a wrong one -> password-failure,
       the right one -> SimpleACK (nothing staged, so nothing changes).
    6. Started without --dcc-password, the hub requires none: a request with no
       password is accepted.

Exit code 0 = every check passed. Never touches UDP port 47808.
"""
import argparse
import asyncio
import subprocess
import sys
import tempfile
from pathlib import Path

from bacpypes3.apdu import DeviceCommunicationControlRequest, ReinitializeDeviceRequest, SimpleAckPDU
from bacpypes3.primitivedata import ObjectIdentifier

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ip_port_test as ip  # noqa: E402 - start/stop helpers
from sc_client import ScClient  # noqa: E402

record = ip.record
RESULTS = ip.RESULTS
PASSWORD = "olive"  # the hub is started with --dcc-password olive
HUB_INSTANCE = 389022


async def answer_of(client, request):
    """The response PDU, or the text of the error bacpypes3 raised for an Error/Reject/Abort."""
    try:
        return await client.app.request(request)
    except BaseException as e:  # bacpypes3's Error is not an Exception subclass
        return str(e) or type(e).__name__


async def dcc(client, hub, enable_disable, password=None):
    request = DeviceCommunicationControlRequest(enableDisable=enable_disable, destination=hub)
    if password is not None:
        request.password = password
    return await answer_of(client, request)


async def reinitialize(client, hub, password=None):
    request = ReinitializeDeviceRequest(reinitializedStateOfDevice="activate-changes", destination=hub)
    if password is not None:
        request.password = password
    return await answer_of(client, request)


async def answers(client, hub):
    """True if the hub still answers a ReadProperty (its Device object's Object_Name)."""
    try:
        name = await asyncio.wait_for(
            client.app.read_property(hub, ObjectIdentifier(("device", HUB_INSTANCE)), "object-name"), 10)
        return bool(str(name))
    except BaseException:  # noqa: B036 - an error or a timeout both mean "no answer"
        return False


def acked(answer):
    return isinstance(answer, SimpleAckPDU)


def refused_with(answer, code):
    return not acked(answer) and code in str(answer)


async def with_password(exe, certs, tmp):
    sc_port = ip.free_tcp_port()
    log_path = tmp / "with-password.log"
    hub_process, log = ip.start_hub(exe, certs, log_path, "--sc-port", str(sc_port), "--dcc-password", PASSWORD)
    try:
        if not ip.wait_for(log_path, ") ready. Vendor ID"):
            record("the hub starts with --dcc-password", False)
            return
        output = log_path.read_text(errors="replace")
        record("started with --dcc-password: the console says a password is required (and not what it is)",
               "require a password (--dcc-password)" in output and PASSWORD not in output)

        async with ScClient(sc_port, certs) as client:
            hub = await client.find_device(HUB_INSTANCE)

            # 2. When it fails.
            answer = await dcc(client, hub, "disableInitiation", "wrong")
            record("DISABLE_INITIATION, wrong password -> password-failure",
                   refused_with(answer, "password-failure"), str(answer))
            answer = await dcc(client, hub, "disableInitiation")
            record("DISABLE_INITIATION, no password -> password-failure",
                   refused_with(answer, "password-failure"), str(answer))
            answer = await dcc(client, hub, "disable", PASSWORD)
            record("DISABLE (deprecated), right password -> service-request-denied",
                   refused_with(answer, "service-request-denied"), str(answer))
            record("... and after the refusals the hub still answers a ReadProperty", await answers(client, hub))

            # 3. Disable initiation: still answering.
            answer = await dcc(client, hub, "disableInitiation", PASSWORD)
            record("DISABLE_INITIATION, right password -> SimpleACK", acked(answer), str(answer))
            await asyncio.sleep(0.5)  # the console line comes from the hub's main loop
            record("... the console shows the request",
                   "DeviceCommunicationControl: disable-initiation" in log_path.read_text(errors="replace"))
            record("... a ReadProperty is still answered", await answers(client, hub))
            i_ams = await client.app.who_is(HUB_INSTANCE, HUB_INSTANCE, timeout=3)
            record("... a Who-Is is still answered with an I-Am (cl. 16.1.2 exempts it)", bool(i_ams))

            # 4. Enable.
            answer = await dcc(client, hub, "enable", PASSWORD)
            record("ENABLE, right password -> SimpleACK", acked(answer), str(answer))
            await asyncio.sleep(0.5)
            record("... the console shows the request",
                   "DeviceCommunicationControl: enable" in log_path.read_text(errors="replace"))
            record("... and the hub answers a ReadProperty", await answers(client, hub))

            # 5. ReinitializeDevice takes the same password.
            answer = await reinitialize(client, hub, "wrong")
            record("ReinitializeDevice ACTIVATE_CHANGES, wrong password -> password-failure",
                   refused_with(answer, "password-failure"), str(answer))
            answer = await reinitialize(client, hub, PASSWORD)
            record("ReinitializeDevice ACTIVATE_CHANGES, right password -> SimpleACK (nothing staged)",
                   acked(answer), str(answer))
    finally:
        ip.stop_hub(hub_process, log)


async def without_password(exe, certs, tmp):
    sc_port = ip.free_tcp_port()
    log_path = tmp / "without-password.log"
    hub_process, log = ip.start_hub(exe, certs, log_path, "--sc-port", str(sc_port))
    try:
        if not ip.wait_for(log_path, ") ready. Vendor ID"):
            record("the hub starts without --dcc-password", False)
            return
        record("started without --dcc-password: the console says nothing about a password",
               "--dcc-password" not in log_path.read_text(errors="replace"))
        async with ScClient(sc_port, certs) as client:
            hub = await client.find_device(HUB_INSTANCE)
            answer = await dcc(client, hub, "enable")
            record("started without --dcc-password: ENABLE with no password -> SimpleACK (none required)",
                   acked(answer), str(answer))
    finally:
        ip.stop_hub(hub_process, log)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--exe", required=True, help="path to BACnetExampleBSCHUB")
    args = parser.parse_args()
    exe = Path(args.exe).resolve()
    make_certs = Path(__file__).resolve().parents[2] / "tools" / "make_test_certs.py"

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        certs = tmp / "certs"
        subprocess.run([sys.executable, str(make_certs), "--cert-dir", str(certs), "--devices", "1"], check=True,
                       capture_output=True, timeout=60)
        asyncio.run(with_password(exe, certs, tmp))
        asyncio.run(without_password(exe, certs, tmp))

    print(f"\n{sum(RESULTS)}/{len(RESULTS)} checks passed")
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
