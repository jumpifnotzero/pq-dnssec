"""Key storage: keys survive a reload, are private on disk, and are replaced only when the wanted keys change."""

import json
import stat

import pytest

from zonegen.dnssec import Alg
from zonegen.keystore import KeySpec, has_matching, load_or_create

SPECS = [KeySpec("ksk", Alg.ECDSAP256SHA256), KeySpec("zsk", Alg.MLDSA44), KeySpec("zsk", Alg.RSASHA256, 2048)]


def dnskeys(keys):
    return [k.dnskey() for k in keys.all]


def test_new_keys_match_the_request(tmp_path):
    keys, created = load_or_create(tmp_path, "z", SPECS)
    assert created
    assert [k.alg for k in keys.ksks] == [Alg.ECDSAP256SHA256]
    assert [k.alg for k in keys.zsks] == [Alg.MLDSA44, Alg.RSASHA256]
    assert [k.dnskey().flags for k in keys.ksks] == [257]
    assert {k.dnskey().flags for k in keys.zsks} == {256}
    assert len({k.key_tag for k in keys.all}) == 3


def test_keys_are_reloaded_unchanged(tmp_path):
    first, _ = load_or_create(tmp_path, "z", SPECS)
    again, created = load_or_create(tmp_path, "z", SPECS)
    assert not created
    assert dnskeys(again) == dnskeys(first)
    assert has_matching(tmp_path, "z", SPECS)


def test_reloaded_keys_still_sign(tmp_path):
    first, _ = load_or_create(tmp_path, "z", SPECS)
    again, _ = load_or_create(tmp_path, "z", SPECS)
    for a, b in zip(first.all, again.all):
        assert a.public_key_bytes() == b.public_key_bytes()
        assert b.sign_raw(b"data")


def test_files_are_private(tmp_path):
    keys_dir = tmp_path / "keys"
    load_or_create(keys_dir, "z", SPECS)
    assert stat.S_IMODE(keys_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((keys_dir / "z.json").stat().st_mode) == 0o600


def test_changed_request_replaces_keys(tmp_path):
    first, _ = load_or_create(tmp_path, "z", SPECS)
    wanted = SPECS[:2] + [KeySpec("zsk", Alg.RSASHA256, 3072)]
    assert not has_matching(tmp_path, "z", wanted)
    second, created = load_or_create(tmp_path, "z", wanted)
    assert created
    assert second.zsks[1].private.key_size == 3072
    assert dnskeys(second) != dnskeys(first)


def test_no_keys_yet(tmp_path):
    assert not has_matching(tmp_path, "z", SPECS)


def test_corrupt_file_is_refused(tmp_path):
    load_or_create(tmp_path, "z", SPECS)
    path = tmp_path / "z.json"
    stored = json.loads(path.read_text())
    stored[0]["key_tag"] = (stored[0]["key_tag"] + 1) % 65536
    path.write_text(json.dumps(stored))
    with pytest.raises(SystemExit, match="key tag"):
        load_or_create(tmp_path, "z", SPECS)
