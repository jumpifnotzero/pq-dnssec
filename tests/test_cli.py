"""The zonegen command line and the certbot hook, run as an operator would (no Knot running)."""

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.zone
import pytest

from zonegen import acme, cli
from zonegen.config import TESTS, Settings

SITE = "pq.example"
PARENT = f"t.{SITE}."


@pytest.fixture(scope="module")
def data_dir(tmp_path_factory):
    return tmp_path_factory.mktemp("data")


@pytest.fixture(autouse=True)
def env(monkeypatch, data_dir):
    monkeypatch.setenv("SITE", SITE)
    monkeypatch.setenv("NS_NAME", "ns-pq.example")
    monkeypatch.setenv("TARGET_IPV4", "192.0.2.10")
    monkeypatch.setenv("DATA_DIR", str(data_dir))
    monkeypatch.setenv("KNOT_SOCKET", str(data_dir / "no-knot"))
    monkeypatch.setenv("ALLOW_NEW_PARENT_KEYS", "1")  # made-up domain: no DS to check


def zone_file(data_dir, name):
    return dns.zone.from_file(str(data_dir / "knot" / "zones" / f"{name}zone"), origin=name, relativize=False)


def test_build_writes_zones(data_dir, capsys):
    assert cli.main(["build"]) == 0
    assert "wrote 6 zones" in capsys.readouterr().out
    assert (data_dir / "knot" / "knot.conf").exists()
    zone_file(data_dir, PARENT)


def test_records_gives_a_ds_matching_the_served_parent_keys(data_dir, capsys):
    cli.main(["build"])
    capsys.readouterr()
    assert cli.main(["records"]) == 0
    out = capsys.readouterr().out
    assert "ns-pq.example. 300 IN A 192.0.2.10" in out
    assert f"{PARENT} 300 IN NS ns-pq.example." in out
    ds = [dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS, line.split(" DS ", 1)[1])
          for line in out.splitlines() if " IN DS " in line]
    keys = zone_file(data_dir, PARENT).get_rdataset(PARENT, dns.rdatatype.DNSKEY)
    ksks = [k for k in keys if k.flags & 1]
    assert ds and set(ds) == {dns.dnssec.make_ds(PARENT, k, "SHA256") for k in ksks}


def acme_txt(data_dir, label):
    name = f"{label}.{PARENT}"
    rds = zone_file(data_dir, name).get_rdataset(f"_acme-challenge.{name}", dns.rdatatype.TXT)
    return [b"".join(r.strings).decode() for r in rds] if rds else []


def test_acme_hook_publishes_and_removes_the_challenge(data_dir, monkeypatch):
    monkeypatch.setenv("CERTBOT_DOMAIN", f"*.bad-mldsa.{PARENT[:-1]}")
    monkeypatch.setenv("CERTBOT_VALIDATION", "token-abc")
    assert cli.main(["acme-hook", "add"]) == 0
    assert acme_txt(data_dir, "bad-mldsa") == ["token-abc"]

    monkeypatch.setenv("CERTBOT_VALIDATION", "token-def")  # certbot may add a second before cleanup
    cli.main(["acme-hook", "add"])
    assert sorted(acme_txt(data_dir, "bad-mldsa")) == ["token-abc", "token-def"]

    cli.main(["acme-hook", "del"])
    monkeypatch.setenv("CERTBOT_VALIDATION", "token-abc")
    cli.main(["acme-hook", "del"])
    assert acme_txt(data_dir, "bad-mldsa") == []


def test_certificate_covers_every_test_zone():
    s = Settings.from_env()
    assert acme.cert_domains(s) == [f"*.{t.label}.{PARENT[:-1]}" for t in TESTS]
