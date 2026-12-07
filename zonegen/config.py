"""Settings (from environment variables) and the fixed list of test zones."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import dns.name

from .dnssec import Alg


@dataclass(frozen=True)
class TestZone:
    label: str
    alg: Alg
    broken: bool = False
    size_match: str | None = None  # label of the zone whose response sizes this zone mimics

    @property
    def resolves_on_validating_resolver(self) -> bool:
        """Whether a validating resolver *without* ML-DSA support resolves this test's names.

        It rejects broken classical signatures, and treats every ML-DSA zone as unsigned.
        """
        return not (self.broken and self.alg != Alg.MLDSA44)


# Order is the order shown on the page.
TESTS: list[TestZone] = [
    TestZone("ok-ecdsa", Alg.ECDSAP256SHA256),
    TestZone("bad-ecdsa", Alg.ECDSAP256SHA256, broken=True),
    TestZone("ok-rsa-big", Alg.RSASHA256, size_match="ok-mldsa"),
    TestZone("ok-mldsa", Alg.MLDSA44),
    TestZone("bad-mldsa", Alg.MLDSA44, broken=True),
]
TESTS_BY_LABEL = {t.label: t for t in TESTS}


def _list(v: str) -> list[str]:
    return [x for x in v.replace(",", " ").split() if x]


@dataclass
class Settings:
    site: str  # e.g. pq.jumpifnotzero.com: the page; tests live under t.<site>
    ns_name: str  # e.g. ns-pq.jumpifnotzero.com: the server's name, outside t.<site> (no glue)
    ipv4: list[str] = field(default_factory=list)  # where test hostnames point (the server)
    ipv6: list[str] = field(default_factory=list)
    data_dir: Path = Path("/data")
    knot_socket: Path = Path("/rundir/knot.sock")
    knot_listen: list[str] = field(default_factory=lambda: ["0.0.0.0@53", "::@53"])
    knot_addr: str = "127.0.0.1"  # where to query Knot to confirm reloads (ACME)
    acme_email: str = ""
    ttl: int = 60
    validity_days: int = 21

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        missing = [k for k in ("SITE", "NS_NAME") if not env.get(k)]
        if missing:
            raise SystemExit(f"missing required settings: {', '.join(missing)}")
        s = cls(
            site=env["SITE"].rstrip("."),
            ns_name=env["NS_NAME"].rstrip("."),
            ipv4=_list(env.get("TARGET_IPV4", "")),
            ipv6=_list(env.get("TARGET_IPV6", "")),
            data_dir=Path(env.get("DATA_DIR", "/data")),
            knot_socket=Path(env.get("KNOT_SOCKET", "/rundir/knot.sock")),
            knot_addr=env.get("KNOT_ADDR", "127.0.0.1"),
            acme_email=env.get("ACME_EMAIL", ""),
        )
        if env.get("KNOT_LISTEN"):
            s.knot_listen = _list(env["KNOT_LISTEN"])
        if not (s.ipv4 or s.ipv6):
            raise SystemExit("set TARGET_IPV4 and/or TARGET_IPV6")
        return s

    # Names --------------------------------------------------------------------------------

    @property
    def parent(self) -> dns.name.Name:
        return dns.name.from_text(f"t.{self.site}.")

    def zone_name(self, label: str) -> dns.name.Name:
        return dns.name.from_text(label, self.parent)

    @property
    def nameserver(self) -> str:
        return f"{self.ns_name}."

    # Paths --------------------------------------------------------------------------------

    @property
    def keys_dir(self) -> Path:
        return self.data_dir / "keys"

    @property
    def knot_dir(self) -> Path:
        """Everything Knot reads (knot.conf + zones). Knot mounts only this folder, not the keys."""
        return self.data_dir / "knot"

    @property
    def zones_dir(self) -> Path:
        return self.knot_dir / "zones"

    @property
    def acme_file(self) -> Path:
        return self.data_dir / "acme.json"

    @property
    def letsencrypt_dir(self) -> Path:
        return self.data_dir / "letsencrypt"
