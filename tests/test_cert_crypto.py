"""Reading a certificate's signature hash and RSA key size, and judging them."""

from __future__ import annotations

import contextlib
import socketserver
import ssl
import threading
from pathlib import Path

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

HERE = Path(__file__).parent
WEAK = HERE / "weak.pem"            # RSA 1024, sha1WithRSAEncryption, valid until 2126
STRONG = HERE / "selfsigned.pem"    # EC P-256, ecdsa-with-SHA256
LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


def der(path: Path) -> bytes:
    pem = path.read_text()
    return ssl.PEM_cert_to_DER_cert(pem[pem.index("-----BEGIN CERTIFICATE"):])


def test_a_weak_certificate_is_read_for_what_it_is():
    assert net._cert_crypto(der(WEAK)) == ("sha1WithRSAEncryption", 1024)


def test_an_ec_certificate_with_sha256_has_nothing_to_report():
    assert net._cert_crypto(der(STRONG)) == (None, None)


@pytest.mark.parametrize("junk", [b"", b"\x30", b"\x30\x82\xff\xff", der(WEAK)[:200],
                                  b"\x30\x03\x02\x01\x00"])
def test_a_mangled_certificate_reads_as_nothing(junk):
    assert net._cert_crypto(junk) == (None, None)


def test_the_handshake_records_both(request):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.set_ciphers("DEFAULT:@SECLEVEL=0")    # or OpenSSL refuses to serve the key
    context.load_cert_chain(WEAK)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                self.request.recv(1)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    with net._tls_connect("127.0.0.1", server.server_address[1], "any", None, 2.0) as tls:
        facts = net._tls_facts(tls)
    assert (facts["weak_signature"], facts["rsa_bits"]) == ("sha1WithRSAEncryption", 1024)


# --- The audit ------------------------------------------------------------------

def tls_facts(**changes) -> dict:
    return {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "bits": 256,
            "subject": "nas.lan", "issuer": "Example CA", "expires": "2030-01-01",
            "days_left": 1000, "weak_signature": None, "rsa_bits": 2048, "trusted": True,
            "trust_error": None, "verify_code": None, "legacy": None, **changes}


def ids(target: Target, tls: dict) -> dict[str, str]:
    result = PortResult(443, "open", "https", tls=tls)
    return {finding.id: finding.severity for finding in audit.analyze(target, [result])}


def test_a_short_key_and_a_broken_hash_are_flagged():
    tls = tls_facts(weak_signature="sha1WithRSAEncryption", rsa_bits=1024)
    assert ids(LAN, tls) == {"tls-weak-signature": "low", "tls-weak-key": "low"}
    assert ids(WAN, tls) == {"tls-weak-signature": "medium", "tls-weak-key": "medium"}
    details = {f.id: f.detail for f in audit.analyze(LAN, [PortResult(443, "open", "https",
                                                                       tls=tls)])}
    assert details["tls-weak-key"].startswith("The certificate has a 1024-bit RSA key.")
    assert "sha1WithRSAEncryption" in details["tls-weak-signature"]


def test_a_2048_bit_key_or_an_ec_key_is_long_enough():
    assert ids(LAN, tls_facts(rsa_bits=2048)) == {}
    assert ids(LAN, tls_facts(rsa_bits=None)) == {}


def test_a_self_signed_certificate_is_not_also_faulted_for_its_own_signature():
    tls = tls_facts(weak_signature="sha1WithRSAEncryption", rsa_bits=1024, trusted=False,
                    trust_error="self-signed certificate", verify_code=18)
    assert ids(LAN, tls) == {"tls-self-signed": "low", "tls-weak-key": "low"}
    # Signed by a private CA (19 is a self-signed certificate further up the chain), the
    # leaf's signature is what vouches for it, so a broken hash there still counts.
    tls.update(verify_code=19, trust_error="self-signed certificate in certificate chain")
    assert "tls-weak-signature" in ids(LAN, tls)


def test_facts_from_before_these_checks_still_audit():
    tls = tls_facts()
    del tls["weak_signature"], tls["rsa_bits"]
    assert ids(LAN, tls) == {}
