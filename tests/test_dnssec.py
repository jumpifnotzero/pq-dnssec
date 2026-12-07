"""Signer tests.

ML-DSA-44 is checked against the worked example in draft-westerbaan-dnssec-mldsa-04 §6.
The draft's signature was made with deterministic ML-DSA. `cryptography` only signs hedged,
so instead of reproducing it we (a) reproduce the key, key tag and DS from the seed exactly, and
(b) verify the draft's signature with our signing input, which pins pure ML-DSA, the empty
context string and the RFC 4034 signing-input construction.

ECDSA and RSA are cross-checked with dnspython's own validator, which exercises our
signing-input code (including wildcards) against an independent implementation.
"""

import base64
import time
from pathlib import Path

import dns.dnssec
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import dns.zone
import pytest
from cryptography.exceptions import InvalidSignature

from zonegen.dnssec import KSK_FLAGS, Alg, Key, sign_rrset, signing_input, verify_mldsa44

VECTORS = Path(__file__).parent / "vectors"
ORIGIN = dns.name.from_text("example.com.")


@pytest.fixture(scope="module")
def draft():
    zone = dns.zone.from_file(
        str(VECTORS / "draft-westerbaan-dnssec-mldsa-04.zone"), origin=ORIGIN, relativize=False, check_origin=False
    )
    node = zone[ORIGIN]
    get = lambda t, covers=dns.rdatatype.NONE: node.find_rdataset(dns.rdataclass.IN, t, covers)
    private = (VECTORS / "draft-westerbaan-dnssec-mldsa-04.private").read_text()
    seed_b64 = next(l.split(":", 1)[1].strip() for l in private.splitlines() if l.startswith("PrivateKey:"))
    return {
        "seed": base64.b64decode(seed_b64),
        "dnskey": get(dns.rdatatype.DNSKEY)[0],
        "ds": get(dns.rdatatype.DS)[0],
        "mx": dns.rrset.from_rdata_list(ORIGIN, 3600, list(get(dns.rdatatype.MX))),
        "rrsig": get(dns.rdatatype.RRSIG, dns.rdatatype.MX)[0],
    }


# --- ML-DSA-44 vs the draft --------------------------------------------------------------


def test_seed_is_00_to_1f(draft):
    assert draft["seed"] == bytes(range(32))


def test_public_key_matches_draft(draft):
    key = Key.mldsa44_from_seed(draft["seed"], KSK_FLAGS)
    assert len(key.public_key_bytes()) == 1312
    assert key.dnskey() == draft["dnskey"]


def test_key_tag_and_ds_match_draft(draft):
    key = Key.mldsa44_from_seed(draft["seed"], KSK_FLAGS)
    assert key.key_tag == 59829
    assert key.ds(ORIGIN) == draft["ds"]
    assert draft["ds"].digest.hex() == "812cb1a22af04380e2f72d91c06c14eb1a918cf30037a8a9c67497e9264b4bfa"


def test_draft_signature_verifies_with_our_signing_input(draft):
    assert len(draft["rrsig"].signature) == 2420
    verify_mldsa44(draft["mx"], draft["rrsig"], draft["dnskey"])


def test_draft_signature_fails_if_bit_flipped(draft):
    sig = bytearray(draft["rrsig"].signature)
    sig[100] ^= 0x01
    with pytest.raises(InvalidSignature):
        verify_mldsa44(draft["mx"], draft["rrsig"].replace(signature=bytes(sig)), draft["dnskey"])


def test_draft_signature_fails_with_nonempty_context(draft):
    from cryptography.hazmat.primitives.asymmetric import mldsa

    pub = mldsa.MLDSA44PublicKey.from_public_bytes(draft["dnskey"].key)
    with pytest.raises(InvalidSignature):
        pub.verify(draft["rrsig"].signature, signing_input(draft["mx"], draft["rrsig"]), b"dnssec")


def test_our_mldsa_rrsig_verifies(draft):
    key = Key.mldsa44_from_seed(draft["seed"], KSK_FLAGS)
    rrsig = sign_rrset(draft["mx"], key, ORIGIN, 1438207200, 1440021600)
    # Same header fields as the draft's RRSIG; only the (hedged) signature differs.
    assert rrsig.replace(signature=b"") == draft["rrsig"].replace(signature=b"")
    verify_mldsa44(draft["mx"], rrsig, draft["dnskey"])


# --- ECDSA / RSA cross-checked with dnspython -------------------------------------------


@pytest.mark.parametrize(
    "alg,bits",
    [(Alg.ECDSAP256SHA256, 0), (Alg.RSASHA256, 2048), (Alg.RSASHA256, 4096)],
)
@pytest.mark.parametrize("owner", ["www.example.com.", "abc123.ok-rsa.example.com."])
def test_classical_rrsig_validates_with_dnspython(alg, bits, owner):
    key = Key.generate(alg, KSK_FLAGS, rsa_bits=bits or 2048)
    now = int(time.time())
    name = dns.name.from_text(owner)
    rrset = dns.rrset.from_text(name, 300, "IN", "A", "192.0.2.1", "192.0.2.2")

    signed_name = name
    if owner.startswith("abc123."):  # sign as the wildcard, serve as the expansion
        signed_name = dns.name.from_text("*.ok-rsa.example.com.")
    rrsig = sign_rrset(dns.rrset.from_rdata_list(signed_name, 300, list(rrset)), key, ORIGIN, now - 60, now + 3600)

    keys = {ORIGIN: dns.rrset.from_rdata_list(ORIGIN, 300, [key.dnskey()])}
    dns.dnssec.validate(rrset, dns.rrset.from_rdata_list(name, 300, [rrsig]), keys)


def test_rsa_4096_sizes():
    key = Key.generate(Alg.RSASHA256, rsa_bits=4096)
    assert len(key.public_key_bytes()) == 1 + 3 + 512
    assert len(key.sign_raw(b"x")) == 512
