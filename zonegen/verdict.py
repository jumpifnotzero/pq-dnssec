"""Python mirror of site/verdict.js, used by the end-to-end test. tests/test_verdict.py checks the
two agree on every combination of results.

Each test outcome is "resolved", "failed" (e.g. SERVFAIL) or "timeout" (no answer; tells us nothing).
"""

from .config import TESTS

LABELS = [t.label for t in TESTS]
MAX_TRIES = 3
CONFIRM_ROUNDS = 3


def verdict(resolved: dict[str, bool]) -> str:
    if not resolved["ok-ecdsa"]:
        return "cannot-test"  # even the plain control failed: network, blocker, or our server
    if resolved["bad-ecdsa"]:
        return "no-validation"  # resolver accepts a broken classical signature
    if not resolved["ok-rsa-big"]:
        return "inconclusive-size"  # large responses don't arrive, so ML-DSA results can't be trusted
    if not resolved["ok-mldsa"]:
        return "broken-mldsa"  # rejects a valid ML-DSA zone
    if resolved["bad-mldsa"]:
        return "validates-no-mldsa"  # treats ML-DSA zones as unsigned
    return "supports-mldsa"


def needs_confirmation(key: str) -> bool:
    return key in ("supports-mldsa", "broken-mldsa")


def decide(rounds: list[dict[str, str]]) -> str:
    """The verdict over all rounds; each round maps test label -> outcome."""
    if any(r[t] == "timeout" for r in rounds for t in LABELS):
        return "timed-out"
    keys = [verdict({t: r[t] == "resolved" for t in LABELS}) for r in rounds]
    return keys[0] if all(k == keys[0] for k in keys) else "unstable"
