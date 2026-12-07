"""Persistent key storage: one JSON file per zone under <data>/keys.

A zone's keys are reused while they match the wanted spec (role, algorithm, RSA size) and
regenerated when the spec changes. Test-zone keys are disposable, because zonegen rewrites their
DS records in t.<site> on every build. Only the t.<site> KSK is pinned outside, by the DS record
at the parent domain.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from .dnssec import KSK_FLAGS, ZSK_FLAGS, Alg, Key
from .fsutil import write_atomic


@dataclass(frozen=True)
class KeySpec:
    role: str  # "ksk" or "zsk"
    alg: Alg
    rsa_bits: int = 0  # RSA only (0 for other algorithms)

    @property
    def flags(self) -> int:
        return KSK_FLAGS if self.role == "ksk" else ZSK_FLAGS


@dataclass
class ZoneKeys:
    ksks: list[Key]
    zsks: list[Key]

    @property
    def all(self) -> list[Key]:
        return [*self.ksks, *self.zsks]


def _key_bits(key: Key) -> int:
    return key.private.key_size if key.alg == Alg.RSASHA256 else 0


def _encode(key: Key, spec: KeySpec) -> dict:
    if key.alg == Alg.MLDSA44:
        private = key.private.private_bytes_raw()  # the 32-byte seed
    else:
        private = key.private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    return {"role": spec.role, "alg": int(key.alg), "rsa_bits": _key_bits(key), "key_tag": key.key_tag,
            "private": base64.b64encode(private).decode()}


def _decode(d: dict) -> tuple[KeySpec, Key]:
    alg = Alg(d["alg"])
    spec = KeySpec(d["role"], alg, d.get("rsa_bits", 0))
    raw = base64.b64decode(d["private"])
    if alg == Alg.MLDSA44:
        priv = mldsa.MLDSA44PrivateKey.from_seed_bytes(raw)
    else:
        priv = serialization.load_pem_private_key(raw, password=None)
    key = Key(alg, priv, spec.flags)
    if "key_tag" in d and d["key_tag"] != key.key_tag:
        raise SystemExit(f"keys: stored key tag {d['key_tag']} doesn't match the key ({key.key_tag}); file is corrupt")
    return spec, key


def _generate(specs: list[KeySpec]) -> list[Key]:
    """Generate keys with unique key tags (validators match RRSIG to DNSKEY by tag)."""
    keys: list[Key] = []
    for spec in specs:
        while True:
            k = Key.generate(spec.alg, spec.flags, rsa_bits=spec.rsa_bits)
            if k.key_tag not in {x.key_tag for x in keys}:
                keys.append(k)
                break
    return keys


def has_matching(keys_dir: Path, name: str, specs: list[KeySpec]) -> bool:
    """True if stored keys for `name` exist and match `specs` (so load_or_create won't generate new ones)."""
    path = keys_dir / f"{name}.json"
    return path.exists() and [_decode(d)[0] for d in json.loads(path.read_text())] == specs


def load_or_create(keys_dir: Path, name: str, specs: list[KeySpec]) -> tuple[ZoneKeys, bool]:
    """Keys for zone `name` matching `specs`. Returns (keys, created)."""
    path = keys_dir / f"{name}.json"
    if path.exists():
        stored = [_decode(d) for d in json.loads(path.read_text())]
        if [s for s, _ in stored] == specs:
            keys = [k for _, k in stored]
            return _split(keys), False
    keys = _generate(specs)
    keys_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_atomic(path, json.dumps([_encode(k, s) for k, s in zip(keys, specs)], indent=1), mode=0o600)
    return _split(keys), True


def _split(keys: list[Key]) -> ZoneKeys:
    return ZoneKeys([k for k in keys if k.flags == KSK_FLAGS], [k for k in keys if k.flags == ZSK_FLAGS])
