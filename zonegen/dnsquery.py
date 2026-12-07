"""One DNS query with DNSSEC records requested, retried over TCP if the UDP answer is truncated."""

from __future__ import annotations

import dns.flags
import dns.message
import dns.query


def query(server: str, qname, rdtype, *, port: int = 53, recursion: bool = True, timeout: float = 10) -> dns.message.Message:
    q = dns.message.make_query(qname, rdtype, want_dnssec=True, payload=1232)
    if not recursion:
        q.flags &= ~dns.flags.RD
    r = dns.query.udp(q, server, port=port, timeout=timeout)
    if r.flags & dns.flags.TC:
        r = dns.query.tcp(q, server, port=port, timeout=timeout)
    return r
