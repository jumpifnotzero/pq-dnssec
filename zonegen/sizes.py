"""Simulate an authoritative server's DNSSEC response from a built zone, to measure its size.

It mirrors what Knot returned in the spike: the answer with its RRSIGs, plus the covering NSEC
and its RRSIG for wildcard answers, with EDNS and DO set. The end-to-end test checks the real
sizes from Knot.
"""

from __future__ import annotations

import dns.flags
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import dns.zone


def _rrset(name, rdataset) -> dns.rrset.RRset:
    return dns.rrset.from_rdata_list(name, rdataset.ttl, list(rdataset))


def _covering_nsec(zone: dns.zone.Zone, qname: dns.name.Name):
    for name, node in zone.items():
        nsec = node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.NSEC)
        if nsec is None:
            continue
        nxt = nsec[0].next
        if name < qname < nxt or (nxt == zone.origin and qname > name):
            return name, nsec, node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.RRSIG, dns.rdatatype.NSEC)
    raise LookupError(f"no NSEC covers {qname}")


def response(zone: dns.zone.Zone, qname: dns.name.Name | str, rdtype: dns.rdatatype.RdataType) -> dns.message.Message:
    qname = dns.name.from_text(qname) if isinstance(qname, str) else qname
    q = dns.message.make_query(qname, rdtype, want_dnssec=True, payload=1232)
    r = dns.message.make_response(q)
    r.flags |= dns.flags.AA

    node = zone.get_node(qname)
    wildcard = False
    if node is None:
        node = zone.get_node(dns.name.from_text("*", zone.origin))
        wildcard = True
    data = node.get_rdataset(dns.rdataclass.IN, rdtype)
    sigs = node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.RRSIG, rdtype)
    r.answer.append(_rrset(qname, data))
    r.answer.append(_rrset(qname, sigs))
    if wildcard:
        name, nsec, nsec_sigs = _covering_nsec(zone, qname)
        r.authority.append(_rrset(name, nsec))
        r.authority.append(_rrset(name, nsec_sigs))
    return r


def response_size(zone: dns.zone.Zone, qname, rdtype) -> int:
    return len(response(zone, qname, rdtype).to_wire(max_size=65535))

