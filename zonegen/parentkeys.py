"""Protect the t.<site> keys: the only keys pinned outside our server, by the DS at the parent domain."""

from __future__ import annotations

import os
from collections.abc import Callable

import dns.exception
import dns.resolver

from .config import Settings

DsLookup = Callable[[Settings], list[str]]


def published_ds(settings: Settings) -> list[str]:
    """The DS records the parent domain currently publishes for t.<site>, from the system resolver."""
    try:
        return [rd.to_text() for rd in dns.resolver.resolve(settings.parent, "DS", lifetime=10)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as e:
        raise SystemExit(f"keys: can't check for a published DS for {settings.parent} ({e!r}); "
                         "set ALLOW_NEW_PARENT_KEYS=1 to generate new keys anyway") from e


def guard_new_keys(settings: Settings, lookup_ds: DsLookup = published_ds) -> None:
    """Refuse to replace the t.<site> keys while the parent domain publishes a DS for them.

    New keys would no longer match that DS, and every validating resolver would fail until it's updated.
    """
    if os.environ.get("ALLOW_NEW_PARENT_KEYS") == "1":
        return
    if ds := lookup_ds(settings):
        raise SystemExit(
            f"keys: no usable keys in {settings.keys_dir / 'parent.json'}, but {settings.parent} has a published DS:\n"
            + "".join(f"  DS {d}\n" for d in ds)
            + "Restore parent.json from backup. To deliberately start over with new keys, run with ALLOW_NEW_PARENT_KEYS=1 "
            "and replace the DS record at the parent DNS provider (see README: Key management)."
        )
