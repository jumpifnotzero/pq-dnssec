"""Build a signed zone: SOA, NS, DNSKEY, CAA at the apex, optional wildcard A/AAAA, extra records,
an NSEC chain, and RRSIGs.

The DNSKEY RRset is signed by every KSK and all other RRsets by every ZSK. Delegation NS RRsets
are not signed. In "broken" zones only the wildcard A/AAAA RRSIGs are corrupted, so everything a
CA or resolver needs (DNSKEY, NSEC, _acme-challenge TXT, CAA) still validates.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.NSEC
import dns.rrset
import dns.zone

from .dnssec import Key, sign_rrset


@dataclass
class ZoneSpec:
    origin: dns.name.Name
    ksks: list[Key]
    zsks: list[Key]
    nameservers: list[str]
    serial: int
    ipv4: list[str] = field(default_factory=list)  # wildcard targets (test zones only)
    ipv6: list[str] = field(default_factory=list)
    caa_issuer: str = "letsencrypt.org"
    ttl: int = 60
    extra: list[dns.rrset.RRset] = field(default_factory=list)  # delegations, DS, _acme-challenge TXT
    break_wildcard: bool = False


def _rr(name, ttl, rdtype, *texts) -> dns.rrset.RRset:
    return dns.rrset.from_text(name, ttl, "IN", rdtype, *texts)


def flip_bit(sig: bytes) -> bytes:
    b = bytearray(sig)
    b[len(b) // 2] ^= 0x01
    return bytes(b)


def build(spec: ZoneSpec, inception: int, expiration: int) -> dns.zone.Zone:
    o = spec.origin
    ttl = spec.ttl
    wild = dns.name.from_text("*", o)
    primary_ns = spec.nameservers[0]

    rrsets: list[dns.rrset.RRset] = [
        _rr(o, ttl, "SOA", f"{primary_ns} hostmaster.{o} {spec.serial} 3600 600 86400 {ttl}"),
        _rr(o, ttl, "NS", *spec.nameservers),
        dns.rrset.from_rdata_list(o, ttl, [k.dnskey() for k in (*spec.ksks, *spec.zsks)]),
        _rr(o, ttl, "CAA", f'0 issue "{spec.caa_issuer}"', f'0 issuewild "{spec.caa_issuer}"'),
    ]
    if spec.ipv4:
        rrsets.append(_rr(wild, ttl, "A", *spec.ipv4))
    if spec.ipv6:
        rrsets.append(_rr(wild, ttl, "AAAA", *spec.ipv6))
    rrsets += spec.extra

    delegated = {r.name for r in rrsets if r.rdtype == dns.rdatatype.NS and r.name != o}

    # NSEC chain in canonical order (RFC 4034 §4.1, §6.1).
    names = sorted({r.name for r in rrsets})
    for i, name in enumerate(names):
        nxt = names[(i + 1) % len(names)]
        types = {r.rdtype for r in rrsets if r.name == name} | {dns.rdatatype.NSEC, dns.rdatatype.RRSIG}
        bitmap = dns.rdtypes.ANY.NSEC.Bitmap.from_rdtypes(sorted(types))
        nsec = dns.rdtypes.ANY.NSEC.NSEC(dns.rdataclass.IN, dns.rdatatype.NSEC, nxt, bitmap)
        rrsets.append(dns.rrset.from_rdata_list(name, ttl, [nsec]))

    zone = dns.zone.Zone(o, relativize=False)
    for r in rrsets:
        zone.find_rdataset(r.name, r.rdtype, create=True).update(r)
        if r.name in delegated and r.rdtype == dns.rdatatype.NS:
            continue  # delegation NS is not authoritative, so not signed
        signers = spec.ksks if r.rdtype == dns.rdatatype.DNSKEY else spec.zsks
        sigs = [sign_rrset(r, k, o, inception, expiration) for k in signers]
        if spec.break_wildcard and r.name == wild and r.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            sigs = [s.replace(signature=flip_bit(s.signature)) for s in sigs]
        zone.find_rdataset(r.name, dns.rdatatype.RRSIG, r.rdtype, create=True).update(
            dns.rrset.from_rdata_list(r.name, r.ttl, sigs)
        )
    return zone
