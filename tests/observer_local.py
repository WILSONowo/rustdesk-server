"""Validate an hbbs release in a loopback-only Linux test container.

Example inside a disposable container started with --network none:
    python3 tests/observer_local.py /server/bin/hbbs
"""

import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

IP = "127.0.0.1"
ID = 26326
SECOND = ID - 1
HELLO = b"\x00RDMP01?"
REGISTER = b"\x32\x0c\x0a\x0a9000000123"  # RendezvousMessage.register_peer
REQUEST_PK = b"\x3a\x02\x10\x01"  # RegisterPeerResponse.request_pk


def ask(client, port, payload, wait=0.2):
    client.sendto(payload, (IP, port))
    client.settimeout(wait)
    try:
        reply, source = client.recvfrom(2048)
    except socket.timeout:
        return None
    assert source == (IP, port)
    return reply


def exercise(client, enabled, second, initial):
    assert ask(client, ID, REGISTER, 1) == REQUEST_PK
    nonce = secrets.token_bytes(32)
    request = HELLO + nonce + bytes(88)
    marked = HELLO + b"RDMP41V6" + nonce[8:] + bytes(88)
    assert (ask(client, ID, marked) is not None) == (enabled and initial)
    for port, available in [(ID, enabled), (SECOND, second)]:
        data = ask(client, port, request)
        if not available:
            assert data is None
            continue
        assert len(data) == 72 and data[:40] == b"\x00RDMP01!" + nonce
        confirmed = request[:40] + data[40:] + request[72:]
        proof = ask(client, port, confirmed)
        assert len(proof) == 122 and proof[64:104] == b"\x00RDMP01+" + nonce
        assert proof[-6:-2] == socket.inet_aton(IP)
        assert int.from_bytes(proof[-2:], "big") == client.getsockname()[1]
        if second:
            assert ask(client, SECOND if port == ID else ID, confirmed) is None
        for invalid in (request[:-1], request + b"\x00", request[:-1] + b"\x01"):
            assert ask(client, port, invalid) is None
    if second:
        # Fresh window, 64 challenges at each port exhaust one per-address budget.
        time.sleep(1.1)
        start = time.monotonic()
        for port in (ID, SECOND) * 64:
            assert ask(client, port, request)[:40] == b"\x00RDMP01!" + nonce
        assert time.monotonic() - start < 0.8, "quota sample spanned a window"
        assert ask(client, SECOND, request, 0.1) is None
        assert ask(client, ID, REGISTER, 1) == REQUEST_PK
        time.sleep(1.05)
        assert ask(client, ID, request)[:40] == b"\x00RDMP01!" + nonce
    # Registration must continue independently of the optional observer.
    assert ask(client, ID, REGISTER, 1) == REQUEST_PK
    for port in (ID, SECOND):
        with socket.create_connection((IP, port), timeout=1):
            pass


def check(hbbs, name, *, observe=True, disable=False, force=False, busy=False, signed=True, initial=True):
    with tempfile.TemporaryDirectory(prefix="rdrev-observer-") as work, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserved:
        client.bind((IP, 0))
        if busy:
            reserved.bind(("0.0.0.0", SECOND))
        env = dict(HOME=work, PATH=os.defpath, TEST_HBBS="no", DISABLE_UPDATE_CHECK="Y",
                   DISABLE_MULTIPATH="Y" if disable else "N",
                   ALWAYS_USE_RELAY="Y" if force else "N")
        if initial:
            env["MP_INITIAL_PROBE"] = "Y"
        if observe:
            env["MP_SECONDARY_PROBE"] = "Y"
        with subprocess.Popen(
            [hbbs, "-p", str(ID), "-k", "_" if signed else "local-fixture", "-r", IP + ":26327"],
            env=env, cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ) as process:
            try:
                deadline = time.monotonic() + 6
                while True:
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("test server did not start")
                    try:
                        with socket.create_connection((IP, ID), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.05)
                primary = signed and not disable and not force
                exercise(client, primary, primary and observe and not busy, initial)
                assert process.poll() is None
            finally:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
        print("PASS", name)


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 2 or os.listdir("/sys/class/net") != ["lo"]:
        raise SystemExit("Use python3 without -O, in a Linux container with --network none")
    os.umask(0o077)
    path = Path(sys.argv[1]).resolve(strict=True)
    check(path, "raw defaults", observe=False, initial=False)
    check(path, "both ports")
    check(path, "secondary port busy", busy=True)
    check(path, "disabled", disable=True)
    check(path, "forced relay", force=True)
    check(path, "no signing identity", signed=False)
