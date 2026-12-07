"""The page's verdict logic (site/verdict.js) and its Python mirror (zonegen/verdict.py).

The examples state the rules; the cross-check runs the JavaScript with Node in a container and
requires both to agree on every single-round combination of outcomes, and on multi-round runs.
"""

import itertools
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from zonegen.verdict import LABELS, decide, needs_confirmation

SITE = Path(__file__).resolve().parents[1] / "site"
ENGINE = shutil.which("podman") or shutil.which("docker")
OUTCOMES = ["resolved", "failed", "timeout"]

SUPPORTS = {"ok-ecdsa": "resolved", "bad-ecdsa": "failed", "ok-rsa-big": "resolved",
            "ok-mldsa": "resolved", "bad-mldsa": "failed"}
TODAY = {**SUPPORTS, "bad-mldsa": "resolved"}


def test_verdicts_for_one_round():
    assert decide([TODAY]) == "validates-no-mldsa"
    assert decide([SUPPORTS]) == "supports-mldsa"
    assert decide([{**TODAY, "bad-ecdsa": "resolved"}]) == "no-validation"
    assert decide([{**TODAY, "ok-ecdsa": "failed"}]) == "cannot-test"
    assert decide([{**TODAY, "ok-rsa-big": "failed"}]) == "inconclusive-size"
    assert decide([{**TODAY, "ok-mldsa": "failed"}]) == "broken-mldsa"


def test_a_timeout_is_never_read_as_a_rejection():
    assert decide([{**TODAY, "bad-mldsa": "timeout"}]) == "timed-out"
    assert decide([{**TODAY, "bad-ecdsa": "timeout"}]) == "timed-out"


def test_mldsa_headlines_need_confirming():
    assert needs_confirmation("supports-mldsa")
    assert needs_confirmation("broken-mldsa")
    assert not needs_confirmation("validates-no-mldsa")


def test_rounds_must_agree():
    assert decide([SUPPORTS, SUPPORTS, SUPPORTS]) == "supports-mldsa"
    assert decide([SUPPORTS, TODAY, SUPPORTS]) == "unstable"  # one lost packet on bad-mldsa
    assert decide([SUPPORTS, SUPPORTS, {**SUPPORTS, "ok-ecdsa": "timeout"}]) == "timed-out"


SINGLE = [[dict(zip(LABELS, combo))] for combo in itertools.product(OUTCOMES, repeat=len(LABELS))]
MULTI = [list(rounds) for rounds in itertools.product([SUPPORTS, TODAY, {**TODAY, "ok-mldsa": "failed"}], repeat=3)]


@pytest.mark.skipif(not ENGINE, reason="needs podman or docker")
def test_js_matches_python():
    cases = SINGLE + MULTI
    script = (
        "import('/site/verdict.js').then(m => {"
        f"  const cases = {json.dumps(cases)};"
        "  console.log(JSON.stringify({labels: m.TESTS, out: cases.map(m.decide),"
        "    confirm: ['supports-mldsa', 'broken-mldsa', 'validates-no-mldsa'].map(m.needsConfirmation)}));"
        "})"
    )
    out = subprocess.run(
        [ENGINE, "run", "--rm", "-v", f"{SITE}:/site:ro,Z", "docker.io/library/node:22-alpine", "node", "-e", script],
        check=True, capture_output=True, text=True, timeout=300,
    ).stdout
    js = json.loads(out)
    assert js["labels"] == LABELS
    assert js["out"] == [decide(c) for c in cases]
    assert js["confirm"] == [True, True, False]
