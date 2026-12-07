"""Choose RSA key sizes so an RSA-signed zone's responses are in the same ballpark as an ML-DSA-44 zone's.

The ML-DSA zone has one KSK and one ZSK. Its two large responses are:
  DNSKEY:     2 DNSKEY RRs (1312-byte keys) + 1 RRSIG (2420-byte signature)
  wildcard A: A + 1 RRSIG, plus the NSEC proof + 1 RRSIG

The RSA zone has a fixed layout: 4 KSKs that each sign the DNSKEY RRset once, and 4 ZSKs that each
sign every other RRset once. Every KSK has a DS in the parent, so whichever DNSKEY signature a
validator tries first is anchored (validators hardened after KeyTrap may only look at a few).
Only the key sizes vary, chosen from the common 2048/3072/4096 bits to get closest to the ML-DSA sizes.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations_with_replacement

MLDSA44_KEY = 1312
MLDSA44_SIG = 2420

KSK_COUNT = 4
ZSK_COUNT = 4
SIZES_BITS = (4096, 3072, 2048)
RR_FIXED = 12  # compressed owner (2) + type, class, TTL, rdlength (10)
RRSIG_FIXED = 18  # RRSIG rdata before signer name
DNSKEY_FIXED = 4  # flags, protocol, algorithm
RSA_EXP = 4  # RFC 3110 exponent length byte + 3-byte exponent 65537


@dataclass(frozen=True)
class RsaProfile:
    zsk_bits: list[int]
    ksk_bits: list[int]


def _closest(count: int, target: int, cost) -> list[int]:
    """The `count` standard key sizes whose total cost is closest to `target`."""
    combos = combinations_with_replacement(SIZES_BITS, count)
    return list(min(combos, key=lambda c: abs(sum(cost(b // 8) for b in c) - target)))


def solve(signer_len_mldsa: int, signer_len_rsa: int) -> RsaProfile:
    """signer_len_*: wire length of the zone apex name (the RRSIG signer field) in each zone."""
    rrsig_rr = RR_FIXED + RRSIG_FIXED
    dnskey_rr = RR_FIXED + DNSKEY_FIXED

    # Each signed RRset carries one RRSIG per ZSK; ML-DSA carries one 2420-byte RRSIG.
    target_sigs = rrsig_rr + signer_len_mldsa + MLDSA44_SIG
    zsk = _closest(ZSK_COUNT, target_sigs, lambda m: rrsig_rr + signer_len_rsa + m)

    # DNSKEY response: every DNSKEY, plus one RRSIG per KSK.
    target_dnskey = 2 * (dnskey_rr + MLDSA44_KEY) + target_sigs
    zsk_part = sum(dnskey_rr + RSA_EXP + b // 8 for b in zsk)
    ksk = _closest(KSK_COUNT, target_dnskey - zsk_part,
                   lambda m: (dnskey_rr + RSA_EXP + m) + (rrsig_rr + signer_len_rsa + m))
    return RsaProfile(zsk, ksk)
