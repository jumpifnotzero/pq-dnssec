"""Build and write every zone: the t.<site> parent and the test zones below it."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass

import dns.name
import dns.rdatatype
import dns.rrset
import dns.zone

from . import knot, parentkeys, rsa_match, sizes
from .config import TESTS, TESTS_BY_LABEL, Settings, TestZone
from .dnssec import DEFAULT_RSA_BITS, Alg
from .fsutil import write_atomic
from .keystore import KeySpec, ZoneKeys, has_matching, load_or_create
from .zone import ZoneSpec, build

SIZE_TOLERANCE = 0.10  # RSA responses must be within 10% of the ML-DSA ones ("ballpark")


def sizes_close(mldsa: int, rsa: int) -> bool:
    return abs(rsa - mldsa) <= SIZE_TOLERANCE * mldsa


@dataclass
class BuildResult:
    zones: dict[str, dns.zone.Zone]  # zone name (text) -> zone
    parent_keys: ZoneKeys
    size_report: list[tuple[str, int, int]]  # (query, mldsa bytes, rsa bytes)

    def parent_ds(self, settings: Settings) -> list[str]:
        return [f"{settings.parent} {settings.ttl} IN DS {k.ds(settings.parent)}" for k in self.parent_keys.ksks]


def _specs(t: TestZone, settings: Settings) -> list[KeySpec]:
    if t.alg == Alg.RSASHA256 and t.size_match:
        match = TESTS_BY_LABEL[t.size_match]
        assert match.alg == Alg.MLDSA44, "size matching targets an ML-DSA zone"
        prof = rsa_match.solve(
            len(settings.zone_name(match.label).to_wire()), len(settings.zone_name(t.label).to_wire())
        )
        return [KeySpec("ksk", t.alg, b) for b in prof.ksk_bits] + [KeySpec("zsk", t.alg, b) for b in prof.zsk_bits]
    bits = DEFAULT_RSA_BITS if t.alg == Alg.RSASHA256 else 0
    return [KeySpec("ksk", t.alg, bits), KeySpec("zsk", t.alg, bits)]


def acme_records(settings: Settings) -> dict[str, list[str]]:
    if settings.acme_file.exists():
        return json.loads(settings.acme_file.read_text())
    return {}


def build_all(settings: Settings, now: int | None = None,
              lookup_ds: parentkeys.DsLookup = parentkeys.published_ds) -> BuildResult:
    """Build and sign every zone, reusing stored keys. `lookup_ds` is only used if the t.<site> keys
    must be generated, to refuse doing so while a DS for the old ones is published."""
    now = int(time.time()) if now is None else now
    inception = now - 3600  # tolerate validator clock skew
    expiration = now + settings.validity_days * 86400
    serial = now
    acme = acme_records(settings)

    zones: dict[str, dns.zone.Zone] = {}
    delegations: list[dns.rrset.RRset] = []

    for t in TESTS:
        origin = settings.zone_name(t.label)
        keys, created = load_or_create(settings.keys_dir, t.label, _specs(t, settings))
        if created:
            print(f"keys: generated {len(keys.all)} {t.alg.name} keys for {origin}")
        extra = []
        challenge = dns.name.from_text("_acme-challenge", origin)
        if values := acme.get(challenge.to_text()):
            extra.append(dns.rrset.from_text(challenge, 60, "IN", "TXT", *[f'"{v}"' for v in values]))
        spec = ZoneSpec(
            origin=origin, ksks=keys.ksks, zsks=keys.zsks, nameservers=[settings.nameserver], serial=serial,
            ipv4=settings.ipv4, ipv6=settings.ipv6, ttl=settings.ttl, extra=extra, break_wildcard=t.broken,
        )
        zones[origin.to_text()] = build(spec, inception, expiration)
        delegations.append(dns.rrset.from_text(origin, settings.ttl, "IN", "NS", settings.nameserver))
        # A DS for every KSK: any DNSKEY signature a validator picks is then anchored.
        delegations.append(dns.rrset.from_rdata_list(origin, settings.ttl, [k.ds(origin) for k in keys.ksks]))

    parent_specs = [KeySpec("ksk", Alg.ECDSAP256SHA256), KeySpec("zsk", Alg.ECDSAP256SHA256)]
    if not has_matching(settings.keys_dir, "parent", parent_specs):
        parentkeys.guard_new_keys(settings, lookup_ds)
    parent_keys, created = load_or_create(settings.keys_dir, "parent", parent_specs)
    if created:
        print(f"keys: generated new keys for {settings.parent}; the DS at the parent domain must be updated")
    parent = ZoneSpec(
        origin=settings.parent, ksks=parent_keys.ksks, zsks=parent_keys.zsks, nameservers=[settings.nameserver],
        serial=serial, ttl=settings.ttl, extra=delegations,
    )
    zones[settings.parent.to_text()] = build(parent, inception, expiration)

    return BuildResult(zones, parent_keys, measure_sizes(settings, zones))


def measure_sizes(settings: Settings, zones: dict[str, dns.zone.Zone]) -> list[tuple[str, int, int]]:
    report = []
    for t in TESTS:
        if not t.size_match:
            continue
        rz, mz = zones[settings.zone_name(t.label).to_text()], zones[settings.zone_name(t.size_match).to_text()]
        queries = [("DNSKEY", "", dns.rdatatype.DNSKEY)]
        if settings.ipv4:
            queries.append(("wildcard A", "x7q2nonce1ab", dns.rdatatype.A))
        if settings.ipv6:
            queries.append(("wildcard AAAA", "x7q2nonce1ab", dns.rdatatype.AAAA))
        for what, label, rdtype in queries:
            m = sizes.response_size(mz, dns.name.from_text(label, mz.origin) if label else mz.origin, rdtype)
            r = sizes.response_size(rz, dns.name.from_text(label, rz.origin) if label else rz.origin, rdtype)
            report.append((f"{what} ({t.label} vs {t.size_match})", m, r))
    return report


def write(settings: Settings, result: BuildResult) -> None:
    settings.zones_dir.mkdir(parents=True, exist_ok=True)
    for name, zone in result.zones.items():
        text = zone.to_text(relativize=False, want_origin=True)
        write_atomic(settings.zones_dir / f"{name}zone", text)
    write_atomic(knot.conf_path(settings), knot.render(settings, list(result.zones)))
