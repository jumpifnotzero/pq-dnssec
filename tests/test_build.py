"""Zone build tests: what the built zones contain and whether their signatures validate.

Classical signatures are checked with dnspython's validator; ML-DSA ones with our verifier, which
tests/test_dnssec.py checks against the draft's published example.
"""

import json
import time

import dns.dnssec
import dns.message
import dns.name
import dns.rdatatype
import dns.rrset
import pytest
from cryptography.exceptions import InvalidSignature

from zonegen.build import build_all, sizes_close, write
from zonegen.config import TESTS, Settings
from zonegen.dnssec import Alg, verify_mldsa44

NOW = int(time.time())
CLOCK_SKEW = 3600  # signatures start this long before the build, for validators with slow clocks


def no_published_ds(settings):
    """Tests use made-up names; never look them up in real DNS."""
    return []


def make_settings(data_dir, site="pq.example"):
    return Settings(site=site, ns_name="ns-pq.example", ipv4=["192.0.2.10"], ipv6=["2001:db8::10"],
                    data_dir=data_dir, knot_socket=data_dir / "none")


@pytest.fixture(scope="module")
def settings(tmp_path_factory):
    return make_settings(tmp_path_factory.mktemp("data"))


@pytest.fixture(scope="module")
def built(settings):
    settings.acme_file.parent.mkdir(parents=True, exist_ok=True)
    settings.acme_file.write_text(json.dumps({"_acme-challenge.bad-ecdsa.t.pq.example.": ["tok-123"]}))
    result = build_all(settings, now=NOW, lookup_ds=no_published_ds)
    write(settings, result)
    return result


def zone(settings, built, label):
    return built.zones[settings.zone_name(label).to_text()]


def rrset(z, name, rdtype):
    rds = z.get_rdataset(name, rdtype)
    return dns.rrset.from_rdata_list(name, rds.ttl, list(rds))


def sigs(z, name, covers):
    rds = z.get_rdataset(name, dns.rdatatype.RRSIG, covers)
    return dns.rrset.from_rdata_list(name, rds.ttl, list(rds))


def validates(z, name, rdtype) -> bool:
    """Whether every RRSIG over the RRset validates against the zone's own DNSKEYs."""
    keys = rrset(z, z.origin, dns.rdatatype.DNSKEY)
    data = rrset(z, name, rdtype)
    for sig in sigs(z, name, rdtype):
        if sig.algorithm == Alg.MLDSA44:
            key = next(k for k in keys if dns.dnssec.key_id(k) == sig.key_tag)
            try:
                verify_mldsa44(data, sig, key)
            except InvalidSignature:
                return False
        else:
            one = dns.rrset.from_rdata_list(name, 60, [sig])
            try:
                dns.dnssec.validate(data, one, {z.origin: keys}, now=NOW)
            except dns.dnssec.ValidationFailure:
                return False
    return True


def test_all_zones_built(settings, built):
    assert set(built.zones) == {settings.parent.to_text()} | {settings.zone_name(t.label).to_text() for t in TESTS}
    for name in built.zones:
        assert (settings.zones_dir / f"{name}zone").exists()
    assert "udp-max-payload: 1232" in (settings.knot_dir / "knot.conf").read_text()


@pytest.mark.parametrize("t", TESTS, ids=lambda t: t.label)
def test_wildcard_valid_only_in_ok_zones(settings, built, t):
    z = zone(settings, built, t.label)
    wild = dns.name.from_text("*", z.origin)
    for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
        assert validates(z, wild, rdtype) is not t.broken


@pytest.mark.parametrize("t", TESTS, ids=lambda t: t.label)
def test_everything_else_valid(settings, built, t):
    """DNSKEY, SOA, CAA and NSEC must validate even in broken zones (resolvers and CAs need them)."""
    z = zone(settings, built, t.label)
    for rdtype in (dns.rdatatype.DNSKEY, dns.rdatatype.SOA, dns.rdatatype.CAA, dns.rdatatype.NSEC):
        assert validates(z, z.origin, rdtype), dns.rdatatype.to_text(rdtype)
    assert validates(z, dns.name.from_text("*", z.origin), dns.rdatatype.NSEC)


def test_acme_txt_valid_in_broken_zone(settings, built):
    z = zone(settings, built, "bad-ecdsa")
    name = dns.name.from_text("_acme-challenge", z.origin)
    assert [b"".join(r.strings) for r in rrset(z, name, dns.rdatatype.TXT)] == [b"tok-123"]
    assert validates(z, name, dns.rdatatype.TXT)


@pytest.mark.parametrize("t", TESTS, ids=lambda t: t.label)
def test_parent_has_a_ds_for_every_ksk(settings, built, t):
    parent = built.zones[settings.parent.to_text()]
    child = zone(settings, built, t.label)
    ksks = [k for k in rrset(child, child.origin, dns.rdatatype.DNSKEY) if k.flags & 1]  # SEP bit
    assert ksks
    assert set(rrset(parent, child.origin, dns.rdatatype.DS)) == {dns.dnssec.make_ds(child.origin, k, "SHA256") for k in ksks}
    assert {k.algorithm for k in ksks} == {t.alg}
    assert validates(parent, child.origin, dns.rdatatype.DS)
    assert parent.get_rdataset(child.origin, dns.rdatatype.RRSIG, dns.rdatatype.NS) is None  # NS unsigned


@pytest.mark.parametrize("t", TESTS, ids=lambda t: t.label)
def test_each_key_signs_once(settings, built, t):
    """KSKs sign the DNSKEY RRset once each, ZSKs everything else; a single signature per key keeps
    resolvers with post-KeyTrap limits on signature checks happy."""
    z = zone(settings, built, t.label)
    keys = rrset(z, z.origin, dns.rdatatype.DNSKEY)
    ksk_tags = sorted(dns.dnssec.key_id(k) for k in keys if k.flags & 1)
    zsk_tags = sorted(dns.dnssec.key_id(k) for k in keys if not k.flags & 1)
    assert sorted(s.key_tag for s in sigs(z, z.origin, dns.rdatatype.DNSKEY)) == ksk_tags
    assert sorted(s.key_tag for s in sigs(z, z.origin, dns.rdatatype.SOA)) == zsk_tags


def test_mldsa_zones_signed_with_mldsa_only(settings, built):
    for label in ("ok-mldsa", "bad-mldsa"):
        z = zone(settings, built, label)
        algs = {rd.algorithm for _, rds in z.iterate_rdatasets() if rds.rdtype == dns.rdatatype.RRSIG for rd in rds}
        assert algs == {Alg.MLDSA44}


def test_key_tags_unique(settings, built):
    for t in TESTS:
        keys = rrset(zone(settings, built, t.label), settings.zone_name(t.label), dns.rdatatype.DNSKEY)
        tags = [dns.dnssec.key_id(k) for k in keys]
        assert len(tags) == len(set(tags))


def test_rebuild_reuses_every_key(settings, built):
    again = build_all(settings, now=NOW + 86400, lookup_ds=pytest.fail)
    for name, z in built.zones.items():
        assert rrset(again.zones[name], z.origin, dns.rdatatype.DNSKEY) == rrset(z, z.origin, dns.rdatatype.DNSKEY)


def test_signature_window(settings, built):
    z = built.zones[settings.parent.to_text()]
    s = sigs(z, z.origin, dns.rdatatype.SOA)[0]
    assert s.inception == NOW - CLOCK_SKEW
    assert s.expiration == NOW + settings.validity_days * 86400


def answer_size(z, qname, rdtype) -> int:
    """Wire size of an authoritative answer: the RRset and its signatures, plus, for a wildcard
    answer, the NSEC proving the name doesn't exist and its signatures."""
    name = dns.name.from_text(qname, z.origin) if qname else z.origin
    owner = name if z.get_node(name) else dns.name.from_text("*", z.origin)
    reply = dns.message.make_response(dns.message.make_query(name, rdtype, want_dnssec=True))
    data, data_sigs = rrset(z, owner, rdtype), sigs(z, owner, rdtype)
    data.name = data_sigs.name = name  # a wildcard answer carries the queried name
    reply.answer += [data, data_sigs]
    if owner != name:
        nsec = max(n for n, rds in z.iterate_rdatasets(dns.rdatatype.NSEC) if n < name)
        reply.authority += [rrset(z, nsec, dns.rdatatype.NSEC), sigs(z, nsec, dns.rdatatype.NSEC)]
    return len(reply.to_wire(max_size=65535))  # the full answer, as sent over TCP


@pytest.mark.parametrize("site", ["pq.example", "pq.jumpifnotzero.com", "a.long.subdomain.of.example.org"])
def test_rsa_control_responses_as_large_as_mldsa(tmp_path, site):
    """Whatever keys it takes, ok-rsa-big's big answers must be in the same ballpark as ok-mldsa's."""
    s = make_settings(tmp_path, site)
    result = build_all(s, now=NOW, lookup_ds=no_published_ds)
    mldsa = result.zones[s.zone_name("ok-mldsa").to_text()]
    rsa = result.zones[s.zone_name("ok-rsa-big").to_text()]
    for qname, rdtype in [("", dns.rdatatype.DNSKEY), ("nonce123", dns.rdatatype.A), ("nonce123", dns.rdatatype.AAAA)]:
        m, r = answer_size(mldsa, qname, rdtype), answer_size(rsa, qname, rdtype)
        assert m > 1232 and r > 1232  # both too big for one UDP response
        assert sizes_close(m, r), (dns.rdatatype.to_text(rdtype), m, r)


def test_refuses_new_parent_keys_while_ds_published(tmp_path, monkeypatch):
    s = make_settings(tmp_path)
    monkeypatch.delenv("ALLOW_NEW_PARENT_KEYS", raising=False)
    with pytest.raises(SystemExit, match="Restore parent.json"):
        build_all(s, now=NOW, lookup_ds=lambda settings: ["12345 13 2 abcd"])
    assert not (tmp_path / "keys" / "parent.json").exists()

    monkeypatch.setenv("ALLOW_NEW_PARENT_KEYS", "1")
    build_all(s, now=NOW, lookup_ds=lambda settings: ["12345 13 2 abcd"])
    assert (tmp_path / "keys" / "parent.json").exists()
