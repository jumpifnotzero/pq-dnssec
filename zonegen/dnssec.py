"""DNSSEC keys and RRSIG generation for ECDSA P-256 (13), RSA/SHA-256 (8) and ML-DSA-44 (18).

dnspython has no ML-DSA support, so RRSIGs are built here for every algorithm in the same way:
the RFC 4034 §3.1.8.1 signing input, signed by the key's algorithm.
"""

from __future__ import annotations

import enum
import struct
from dataclasses import dataclass

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from dns.rdtypes.ANY.DNSKEY import DNSKEY
from dns.rdtypes.ANY.RRSIG import RRSIG


DEFAULT_RSA_BITS = 2048


class Alg(enum.IntEnum):
    RSASHA256 = 8
    ECDSAP256SHA256 = 13
    MLDSA44 = 18  # draft-westerbaan-dnssec-mldsa-04


ZONE = 0x0100
SEP = 0x0001
KSK_FLAGS = ZONE | SEP  # 257
ZSK_FLAGS = ZONE  # 256


@dataclass
class Key:
    alg: Alg
    private: object
    flags: int = ZSK_FLAGS

    # --- construction -------------------------------------------------------------------

    @classmethod
    def generate(cls, alg: Alg, flags: int = ZSK_FLAGS, rsa_bits: int = DEFAULT_RSA_BITS) -> "Key":
        if alg == Alg.ECDSAP256SHA256:
            priv = ec.generate_private_key(ec.SECP256R1())
        elif alg == Alg.RSASHA256:
            priv = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)
        elif alg == Alg.MLDSA44:
            priv = mldsa.MLDSA44PrivateKey.generate()
        else:
            raise ValueError(f"unsupported algorithm {alg}")
        return cls(alg, priv, flags)

    @classmethod
    def mldsa44_from_seed(cls, seed: bytes, flags: int = ZSK_FLAGS) -> "Key":
        """ML-DSA-44 key from the 32-byte FIPS 204 seed (the draft's private key format)."""
        return cls(Alg.MLDSA44, mldsa.MLDSA44PrivateKey.from_seed_bytes(seed), flags)

    # --- public key / DNSKEY / DS -------------------------------------------------------

    def public_key_bytes(self) -> bytes:
        """The DNSKEY 'Public Key' field for this algorithm."""
        pub = self.private.public_key()
        if self.alg == Alg.ECDSAP256SHA256:  # RFC 6605 §4: Q = x | y
            raw = pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            return raw[1:]
        if self.alg == Alg.RSASHA256:  # RFC 3110 §2
            nums = pub.public_numbers()
            e = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
            n = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
            prefix = bytes([len(e)]) if len(e) < 256 else b"\x00" + struct.pack("!H", len(e))
            return prefix + e + n
        if self.alg == Alg.MLDSA44:  # draft §3: raw FIPS 204 pkEncode, 1312 octets
            return pub.public_bytes_raw()
        raise ValueError(self.alg)

    def dnskey(self) -> DNSKEY:
        return DNSKEY(dns.rdataclass.IN, dns.rdatatype.DNSKEY, self.flags, 3, int(self.alg), self.public_key_bytes())

    @property
    def key_tag(self) -> int:
        return dns.dnssec.key_id(self.dnskey())

    def ds(self, owner: dns.name.Name | str):
        return dns.dnssec.make_ds(_name(owner), self.dnskey(), "SHA256")

    # --- signing ------------------------------------------------------------------------

    def sign_raw(self, data: bytes) -> bytes:
        """The RRSIG 'Signature' field over `data`."""
        if self.alg == Alg.ECDSAP256SHA256:  # RFC 6605 §4: r | s, 32 octets each
            r, s = decode_dss_signature(self.private.sign(data, ec.ECDSA(hashes.SHA256())))
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        if self.alg == Alg.RSASHA256:  # RFC 5702
            return self.private.sign(data, padding.PKCS1v15(), hashes.SHA256())
        if self.alg == Alg.MLDSA44:  # draft §4: pure ML-DSA, empty context; hedged signing
            return self.private.sign(data, b"")
        raise ValueError(self.alg)


def _name(n: dns.name.Name | str) -> dns.name.Name:
    return n if isinstance(n, dns.name.Name) else dns.name.from_text(n)


def _label_count(name: dns.name.Name) -> int:
    """RRSIG Labels field: labels excluding the root, and excluding a leading '*' (RFC 4034 §3.1.3)."""
    labels = len(name) - 1
    if name.is_wild():
        labels -= 1
    return labels


def signing_input(rrset: dns.rrset.RRset, rrsig: RRSIG) -> bytes:
    """RFC 4034 §3.1.8.1: RRSIG_RDATA (without signature) | RR(1) | RR(2) | ..., in canonical form (§6)."""
    template = rrsig.replace(signature=b"")
    data = template.to_digestable()

    # §6.2 / RFC 4035 §5.3.2: owner name in canonical form; wildcard-expanded owners are
    # reconstructed as '*.' + the rightmost `labels` labels.
    owner = rrset.name
    if _label_count(owner) > rrsig.labels:
        owner = dns.name.Name((b"*",) + owner.labels[-(rrsig.labels + 1):])
    owner_wire = owner.to_digestable()
    head = owner_wire + struct.pack("!HHI", rrset.rdtype, rrset.rdclass, rrsig.original_ttl)

    rdatas = sorted({rd.to_digestable() for rd in rrset})  # §6.3: canonical order, no duplicates
    for rd in rdatas:
        data += head + struct.pack("!H", len(rd)) + rd
    return data


def sign_rrset(
    rrset: dns.rrset.RRset,
    key: Key,
    signer: dns.name.Name | str,
    inception: int,
    expiration: int,
) -> RRSIG:
    template = RRSIG(
        dns.rdataclass.IN,
        dns.rdatatype.RRSIG,
        type_covered=rrset.rdtype,
        algorithm=int(key.alg),
        labels=_label_count(rrset.name),
        original_ttl=rrset.ttl,
        expiration=expiration,
        inception=inception,
        key_tag=key.key_tag,
        signer=_name(signer),
        signature=b"",
    )
    return template.replace(signature=key.sign_raw(signing_input(rrset, template)))


def verify_mldsa44(rrset: dns.rrset.RRset, rrsig: RRSIG, dnskey: DNSKEY) -> None:
    """Verify an ML-DSA-44 RRSIG (raises cryptography.exceptions.InvalidSignature on failure)."""
    pub = mldsa.MLDSA44PublicKey.from_public_bytes(dnskey.key)
    pub.verify(rrsig.signature, signing_input(rrset, rrsig), b"")
