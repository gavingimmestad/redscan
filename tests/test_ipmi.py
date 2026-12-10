"""Asking a BMC on 623/udp what it supports, the way an IPMI client does before a login."""

from __future__ import annotations

import socket
import threading

import pytest

from redscan import audit, udp
from redscan.net import PortResult, Target

LAN = Target(raw="10.0.0.5", ip="10.0.0.5")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


def answer(auth: int = 0x97, login: int = 0x04, extended: int = 0x03, completion: int = 0,
           command: int = 0x38, auth_code: bytes = b"") -> bytes:
    """A BMC's reply: by default IPMI 1.5 and 2.0, named users only (a Supermicro's)."""
    message = bytes([0x81, 0x1C, 0x63, 0x20, 0x00, command, completion, 0x01,
                     auth, login, extended, 0, 0, 0, 0])
    message += bytes([-sum(message[3:]) & 0xFF])
    session = (b"\x02" if auth_code else b"\x00") + bytes(8) + auth_code + bytes([len(message)])
    return b"\x06\x00\xff\x07" + session + message


def test_the_question_is_get_channel_authentication_capabilities():
    ask = udp.ipmi_query(0)
    assert ask[:4] == b"\x06\x00\xff\x07" and ask[13] == len(ask) - 14 == 9
    message = ask[14:]
    assert (message[0], message[1], message[5]) == (0x20, 0x18, 0x38)
    assert sum(message[:3]) & 0xFF == 0 and sum(message[3:]) & 0xFF == 0    # both checksums


@pytest.mark.parametrize("reply, facts", [
    (answer(), {"banner": "IPMI 2.0", "ipmi2": True, "anonymous": False}),
    (answer(login=0x07), {"banner": "IPMI 2.0, anonymous login enabled", "ipmi2": True,
                          "anonymous": True}),
    (answer(auth=0x17, extended=0x01), {"banner": "IPMI 1.5", "ipmi2": False,
                                        "anonymous": False}),
    (answer(login=0x05, auth_code=bytes(range(16))),
     {"banner": "IPMI 2.0, anonymous login enabled", "ipmi2": True, "anonymous": True}),
])
def test_what_the_bmc_said(reply, facts):
    assert udp.ipmi_reply(reply, 0) == facts


@pytest.mark.parametrize("reply", [answer(completion=0xC1), answer(command=0x01),
                                   answer()[:20], b"\x06\x00\xff\x06" + answer()[4:], b""])
def test_anything_else_says_nothing(reply):
    assert udp.ipmi_reply(reply, 0) is None


def test_a_bmc_on_a_real_socket(monkeypatch):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

    def bmc():
        question, peer = sock.recvfrom(4096)
        if question == udp.ipmi_query(0):
            sock.sendto(answer(login=0x07), peer)

    threading.Thread(target=bmc, daemon=True).start()
    monkeypatch.setitem(udp.UDP_PROBES, port, udp.UDP_PROBES[623])
    try:
        result = udp.probe_udp("127.0.0.1", port, timeout=1.0, tries=1)
    finally:
        sock.close()
    assert (result.state, result.service, result.banner) == (
        "open", "ipmi", "IPMI 2.0, anonymous login enabled")
    assert result.probe == {"ipmi2": True, "anonymous": True}


def ids(target: Target, anonymous: bool) -> dict[str, str]:
    result = PortResult(623, "open", "ipmi", banner="IPMI 2.0", proto="udp",
                        probe={"ipmi2": True, "anonymous": anonymous})
    return {finding.id: finding.severity for finding in audit.analyze(target, [result])}


def test_a_bmc_that_answers_is_flagged_and_more_so_with_anonymous_logins():
    assert ids(LAN, False) == {"exposed-ipmi": "medium"}
    assert ids(WAN, False) == {"exposed-ipmi": "critical"}
    assert ids(LAN, True) == {"exposed-ipmi": "medium", "ipmi-anonymous": "high"}
    assert ids(WAN, True) == {"exposed-ipmi": "critical", "ipmi-anonymous": "critical"}
    finding = next(f for f in audit.analyze(LAN, [PortResult(623, "open", "ipmi", proto="udp",
                                                             banner="IPMI 2.0")]))
    assert finding.detail.endswith("It answered: IPMI 2.0.") and finding.proto == "udp"
