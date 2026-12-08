"""zonegen command line.

  zonegen build [--no-reload]   build, sign and write all zones + knot.conf; reload Knot
  zonegen records               print the records to add at the parent domain's DNS provider
  zonegen sizes                 show the RSA-vs-ML-DSA response size match
  zonegen certs issue|renew     run certbot (DNS-01 through our own zones)
  zonegen acme-hook add|del     certbot manual hook (uses CERTBOT_DOMAIN / CERTBOT_VALIDATION)
"""

from __future__ import annotations

import argparse
import sys

from . import acme, knot
from .build import build_all, sizes_close, write
from .config import Settings
from .fsutil import locked


def _print_sizes(report) -> bool:
    ok = True
    for what, m, r in report:
        diff = r - m
        flag = "ok" if sizes_close(m, r) else "MISMATCH"
        ok &= flag == "ok"
        print(f"  {what:44s} ML-DSA {m:5d} B   RSA {r:5d} B   diff {diff:+4d}  {flag}")
    return ok


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="zonegen")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--no-reload", action="store_true")
    sub.add_parser("records")
    sub.add_parser("sizes")
    c = sub.add_parser("certs")
    c.add_argument("mode", choices=["issue", "renew"])
    c.add_argument("--staging", action="store_true", help="use Let's Encrypt staging")
    h = sub.add_parser("acme-hook")
    h.add_argument("action", choices=["add", "del"])
    args = p.parse_args(argv)

    settings = Settings.from_env()

    if args.cmd == "build":
        with locked(settings.lock_file):
            result = build_all(settings)
            write(settings, result)
        print(f"wrote {len(result.zones)} zones to {settings.zones_dir}")
        if not _print_sizes(result.size_report):
            print("WARNING: the RSA control no longer matches ML-DSA sizes; see `zonegen sizes`")
        if not args.no_reload:
            knot.reload(settings)
        return 0

    if args.cmd == "records":
        with locked(settings.lock_file):
            result = build_all(settings)
        ips = [("A", a) for a in settings.ipv4] + [("AAAA", a) for a in settings.ipv6]
        print("Add these at the DNS provider for the parent domain:\n")
        for t, ip in ips:
            print(f"{settings.nameserver} 300 IN {t} {ip}")
        print(f"{settings.parent} 300 IN NS {settings.nameserver}")
        for ds in result.parent_ds(settings):
            print(ds)
        return 0

    if args.cmd == "sizes":
        with locked(settings.lock_file):
            result = build_all(settings)
        return 0 if _print_sizes(result.size_report) else 2

    if args.cmd == "certs":
        acme.certbot(settings, args.mode, staging=args.staging)
        return 0

    if args.cmd == "acme-hook":
        acme.hook(settings, args.action)
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
