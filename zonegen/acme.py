"""Let's Encrypt DNS-01: certbot manual hooks that publish _acme-challenge TXT records.

certbot runs `zonegen acme-hook add` / `del` with CERTBOT_DOMAIN and CERTBOT_VALIDATION set. We
record the token in <data>/acme.json, rebuild (the TXT is validly signed even in the broken zones),
reload Knot, and wait until Knot serves it.
"""

from __future__ import annotations

import json
import os
import subprocess
import time

import dns.exception
import dns.name
import dns.rdatatype

from . import knot
from .build import acme_records, build_all, write
from .config import TESTS, Settings
from .dnsquery import query
from .fsutil import locked, write_atomic


def _save(settings: Settings, records: dict[str, list[str]]) -> None:
    write_atomic(settings.acme_file, json.dumps({k: v for k, v in records.items() if v}, indent=1))


def _rebuild(settings: Settings) -> bool:
    """Rebuild the zones; True if a running Knot was told to reload them."""
    write(settings, build_all(settings))
    return knot.reload(settings)


def _wait_visible(settings: Settings, name: str, value: str, present: bool, timeout: float = 30) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = query(settings.knot_addr, name, dns.rdatatype.TXT, recursion=False, timeout=2)
            values = {b"".join(rd.strings).decode() for rr in r.answer if rr.rdtype == dns.rdatatype.TXT for rd in rr}
            if (value in values) == present:
                return
        except (OSError, dns.exception.DNSException):
            pass
        time.sleep(1)
    raise SystemExit(f"acme: Knot did not {'publish' if present else 'remove'} {name} TXT within {timeout}s")


def hook(settings: Settings, action: str) -> None:
    domain = os.environ["CERTBOT_DOMAIN"].removeprefix("*.").rstrip(".")
    value = os.environ["CERTBOT_VALIDATION"]
    name = dns.name.from_text(f"_acme-challenge.{domain}.").to_text()
    with locked(settings.lock_file):
        records = acme_records(settings)
        values = records.setdefault(name, [])
        if action == "add" and value not in values:
            values.append(value)
        elif action == "del" and value in values:
            values.remove(value)
        _save(settings, records)
        reloaded = _rebuild(settings)
    if reloaded:
        _wait_visible(settings, name, value, present=(action == "add"))


def cert_domains(settings: Settings) -> list[str]:
    return [f"*.{settings.zone_name(t.label).to_text(omit_final_dot=True)}" for t in TESTS]


CERT_NAME = "pq"
STAGING_SERVER = "acme-staging-v02.api.letsencrypt.org"


def _existing_is_staging(settings: Settings) -> bool | None:
    """Whether the stored certificate came from Let's Encrypt's staging server (None: no certificate)."""
    conf = settings.letsencrypt_dir / "renewal" / f"{CERT_NAME}.conf"
    return STAGING_SERVER in conf.read_text() if conf.exists() else None


def certbot(settings: Settings, mode: str, staging: bool = False) -> None:
    """issue: get the certificate (replacing one from the other server, staging vs real); renew: renew if due."""
    base = ["certbot", "--config-dir", str(settings.letsencrypt_dir),
            "--work-dir", str(settings.data_dir / "certbot-work"), "--logs-dir", str(settings.data_dir / "certbot-logs"),
            "--non-interactive"]
    if mode == "renew":
        subprocess.run(base + ["renew"], check=True)
        return

    existing = _existing_is_staging(settings)
    if existing is not None and existing != staging:
        print(f"certs: replacing the {'staging' if existing else 'real'} certificate")
        subprocess.run(base + ["delete", "--cert-name", CERT_NAME], check=True)
    cmd = base + ["certonly", "--manual", "--preferred-challenges", "dns", "--cert-name", CERT_NAME,
                  "--manual-auth-hook", "zonegen acme-hook add", "--manual-cleanup-hook", "zonegen acme-hook del",
                  "--agree-tos", "--key-type", "ecdsa", "--keep-until-expiring"]
    cmd += ["-m", settings.acme_email] if settings.acme_email else ["--register-unsafely-without-email"]
    for d in cert_domains(settings):
        cmd += ["-d", d]
    if staging:
        cmd.append("--staging")
    subprocess.run(cmd, check=True)
