"""End-to-end test: zonegen → Knot → real resolvers, all in Podman (or Docker) containers.

  uv run python tests/e2e/run.py            # build zones, start containers, check, stop
  uv run python tests/e2e/run.py --keep     # leave the containers running afterwards

Checks, failing (exit 1) if any doesn't hold:
  1. Knot's real response sizes: ok-rsa-big is within tolerance of ok-mldsa, and both are truncated over UDP.
  2. Each validating resolver (Unbound, PowerDNS Recursor, BIND, Knot Resolver) gives the expected result for
     every test name, and the page's verdict logic turns those results into "validates-no-mldsa".
     None of them supports ML-DSA yet; if one starts to, this reports it.
  3. A non-validating resolver resolves everything ("no-validation").
"""

from __future__ import annotations

import argparse
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import zonegen  # noqa: F401  (imported first: it silences dnspython's DSA deprecation warning)

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype

from zonegen.build import build_all, sizes_close, write
from zonegen.config import TESTS, Settings
from zonegen.dnsquery import query
from zonegen.verdict import decide

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ENGINE = shutil.which("podman") or shutil.which("docker") or "podman"
NET, SUBNET = "pq-e2e", "10.89.77"
KNOT_IP, KNOT_PORT = f"{SUBNET}.10", 25300
KNOT_IMAGE = "docker.io/cznic/knot:v3.6.2"
SITE, NS = "pq.example", "ns-pq.example"
PARENT = f"t.{SITE}"


@dataclass
class Resolver:
    name: str
    image: str
    conf_path: str  # where the config is mounted in the container
    conf: str  # template: {knot}, {parent}, and the trust anchor in the resolver's own syntax
    validating: bool = True
    command: tuple[str, ...] = ()
    port: int = 53  # inside the container


BUILT_IMAGES = {  # images we build from Alpine packages (multi-arch, current versions)
    "localhost/pq-e2e-unbound": "Containerfile.unbound",
    "localhost/pq-e2e-bind": "Containerfile.bind",
}


UNBOUND_IMAGE = "localhost/pq-e2e-unbound"

RESOLVERS = [
    Resolver(
        "Unbound", UNBOUND_IMAGE, "/etc/unbound/unbound.conf",
        """server:
  interface: 0.0.0.0
  access-control: 0.0.0.0/0 allow
  do-not-query-localhost: no
  use-syslog: no
  logfile: ""
  val-log-level: 2
  module-config: "validator iterator"
  trust-anchor: "{ds_text}"
stub-zone:
  name: "{parent}"
  stub-addr: {knot}
""",
    ),
    Resolver(
        "PowerDNS Recursor", "docker.io/powerdns/pdns-recursor-54:5.4.9", "/etc/powerdns/recursor.yml",
        """incoming:
  listen: [0.0.0.0]
  port: 5353
  allow_from: [0.0.0.0/0]
dnssec:
  validation: validate
  trustanchors:
    - name: {parent}
      dsrecords: ['{ds_rdata}']
recursor:
  forward_zones:
    - zone: {parent}
      forwarders: [{knot}]
logging:
  loglevel: 6
""",
        port=5353,  # the image runs unprivileged and can't bind port 53
    ),
    Resolver(
        "BIND", "localhost/pq-e2e-bind", "/etc/bind/named.conf",
        """options {{
  directory "/var/bind";
  listen-on {{ any; }};
  listen-on-v6 {{ none; }};
  allow-query {{ any; }};
  recursion yes;
  dnssec-validation yes;
}};
trust-anchors {{ {parent}. static-ds {ds_bind}; }};
// Forward the whole subtree to Knot, like the other resolvers here. (The test zones' NS name,
// ns-pq.example, doesn't exist in this offline setup, so BIND can't follow the delegations itself.)
zone "{parent}" {{ type forward; forward only; forwarders {{ {knot}; }}; }};
""",
    ),
    Resolver(
        "Knot Resolver", "docker.io/cznic/knot-resolver:v6.5.1", "/etc/knot-resolver/config.yaml",
        """network:
  listen:
    - interface: 0.0.0.0
dnssec:
  trust-anchors:
    - "{ds_text}"
forward:
  - subtree: {parent}
    servers: [{knot}]
    options:
      authoritative: true
      dnssec: true
""",
    ),
    Resolver(
        "Unbound (not validating)", UNBOUND_IMAGE, "/etc/unbound/unbound.conf",
        """server:
  interface: 0.0.0.0
  access-control: 0.0.0.0/0 allow
  do-not-query-localhost: no
  use-syslog: no
  logfile: ""
  module-config: "iterator"
stub-zone:
  name: "{parent}"
  stub-addr: {knot}
""",
        validating=False,
    ),
]


def sh(*args, check=True):
    return subprocess.run([ENGINE, *args], check=check, text=True, capture_output=True)


def container(i: int) -> str:
    return f"pq-e2e-{i}"


def cleanup():
    sh("rm", "-f", "pq-e2e-knot", *[container(i) for i in range(len(RESOLVERS))], check=False)


def wait_until_answering(port: int, qname: str, recursion: bool, timeout: float = 60) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            query("127.0.0.1", qname, dns.rdatatype.SOA, port=port, recursion=recursion, timeout=2)
            return
        except (OSError, dns.exception.DNSException):
            time.sleep(0.5)
    raise RuntimeError(f"nothing answering on port {port} after {timeout}s")


def start_knot(data: Path) -> None:
    if sh("network", "exists", NET, check=False).returncode:
        sh("network", "create", "--subnet", f"{SUBNET}.0/24", NET)
    # Mount the data dir at the same path so knot.conf's paths work inside the container.
    sh("run", "-d", "--name", "pq-e2e-knot", "--network", NET, "--ip", KNOT_IP,
       "-p", f"{KNOT_PORT}:53/udp", "-p", f"{KNOT_PORT}:53/tcp", "-v", f"{data}:{data}:Z",
       KNOT_IMAGE, "knotd", "-c", str(data / "knot" / "knot.conf"))
    wait_until_answering(KNOT_PORT, PARENT, recursion=False)


def start_resolver(i: int, r: Resolver, data: Path, ds) -> int:
    port = KNOT_PORT + 1 + i
    conf = data / f"resolver-{i}.conf"
    conf.write_text(r.conf.format(
        knot=KNOT_IP, parent=PARENT,
        ds_text=f"{PARENT}. 60 IN DS {ds}", ds_rdata=str(ds),
        ds_bind=f'{ds.key_tag} {ds.algorithm} {ds.digest_type} "{ds.digest.hex()}"',
    ))
    conf.chmod(0o644)
    sh("run", "-d", "--name", container(i), "--network", NET, "--ip", f"{SUBNET}.{11 + i}",
       "-p", f"{port}:{r.port}/udp", "-p", f"{port}:{r.port}/tcp", "-v", f"{conf}:{r.conf_path}:ro,Z",
       r.image, *r.command)
    wait_until_answering(port, PARENT, recursion=True)
    return port


def check_sizes(settings: Settings) -> bool:
    print("\n1. Real response sizes from Knot")
    ok = True
    for t in TESTS:
        if not t.size_match:
            continue
        for what, label, rdtype in [("DNSKEY", None, dns.rdatatype.DNSKEY),
                                    ("wildcard A", "x7q2nonce1ab", dns.rdatatype.A),
                                    ("wildcard AAAA", "x7q2nonce1ab", dns.rdatatype.AAAA)]:
            sizes, truncated = [], []
            for lbl in (t.size_match, t.label):
                zone = settings.zone_name(lbl)
                qname = dns.name.from_text(label, zone) if label else zone
                full = query("127.0.0.1", qname, rdtype, port=KNOT_PORT, recursion=False)
                sizes.append(len(full.to_wire()))
                udp = dns.query.udp(dns.message.make_query(qname, rdtype, want_dnssec=True, payload=1232),
                                    "127.0.0.1", port=KNOT_PORT, timeout=5)
                truncated.append(bool(udp.flags & dns.flags.TC))
            m, r = sizes
            good = sizes_close(m, r) and all(truncated)
            ok &= good
            print(f"   {what:14s} ML-DSA {m:5d} B   RSA {r:5d} B   diff {r - m:+5d}   "
                  f"truncated over UDP: {'yes' if all(truncated) else 'NO'}   {'ok' if good else 'FAIL'}")
    return ok


def check_resolver(r: Resolver, port: int) -> bool:
    print(f"\n{r.name}")
    nonce = secrets.token_hex(6)
    ok, outcomes = True, {}
    for t in TESTS:
        try:
            reply = query("127.0.0.1", f"{nonce}.{t.label}.{PARENT}.", dns.rdatatype.A, port=port, timeout=15)
            rcode, ad = dns.rcode.to_text(reply.rcode()), bool(reply.flags & dns.flags.AD)
        except dns.exception.Timeout:
            rcode, ad = "TIMEOUT", False
        resolved = rcode == "NOERROR"
        outcomes[t.label] = "timeout" if rcode == "TIMEOUT" else "resolved" if resolved else "failed"
        want = t.resolves_on_validating_resolver if r.validating else True
        want_ad = r.validating and want and t.alg.name != "MLDSA44"
        good = resolved == want and (ad == want_ad if resolved else True)
        if t.label == "bad-mldsa" and r.validating and not resolved:
            print("   NOTE: rejects bad-mldsa: this resolver may validate ML-DSA!")
        ok &= good
        print(f"   {t.label:11s} {rcode:8s} AD={'yes' if ad else 'no ':3s}  expected "
              f"{('resolve' + (' + AD' if want_ad else '')) if want else 'reject':15s} {'ok' if good else 'FAIL'}")
    expected = "validates-no-mldsa" if r.validating else "no-validation"
    v = decide([outcomes])
    ok &= v == expected
    print(f"   page verdict: {v}  (expected {expected})  {'ok' if v == expected else 'FAIL'}")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()

    # Under the repo: the Podman VM on macOS shares /Users, but not the per-user temp folder.
    (ROOT / ".e2e").mkdir(exist_ok=True)
    data = Path(tempfile.mkdtemp(prefix="run-", dir=ROOT / ".e2e"))
    data.chmod(0o755)
    settings = Settings(site=SITE, ns_name=NS, ipv4=["192.0.2.10"], ipv6=["2001:db8::10"], data_dir=data,
                        knot_socket=data / "no-socket", knot_listen=["0.0.0.0@53"])
    os.environ["ALLOW_NEW_PARENT_KEYS"] = "1"  # fresh keys every run; pq.example has no real DS
    result = build_all(settings)
    write(settings, result)
    ds = result.parent_keys.ksks[0].ds(settings.parent)
    print(f"zones in {data}\ntrust anchor: {PARENT}. DS {ds}")

    cleanup()
    try:
        for image, containerfile in BUILT_IMAGES.items():
            sh("build", "-q", "-t", image, "-f", str(HERE / containerfile), str(HERE))
        start_knot(data)
        ok = check_sizes(settings)
        print("\n2. Resolvers")
        for i, r in enumerate(RESOLVERS):
            try:
                port = start_resolver(i, r, data, ds)
                ok &= check_resolver(r, port)
            except (RuntimeError, subprocess.CalledProcessError) as e:
                ok = False
                print(f"\n{r.name}: could not start ({e})")
                print(sh("logs", "--tail", "30", container(i), check=False).stderr)
        print("\nE2E PASSED" if ok else "\nE2E FAILED")
        return 0 if ok else 1
    finally:
        if not args.keep:
            cleanup()


if __name__ == "__main__":
    sys.exit(main())
