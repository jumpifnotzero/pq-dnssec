// Turns test results into a verdict. Mirrored in zonegen/verdict.py; tests/test_verdict.py checks
// that both agree on every combination.
//
// Each test hostname has one of three outcomes:
//   "resolved" – the browser got an HTTP response, so the name resolved
//   "failed"   – the request failed quickly (e.g. the resolver returned SERVFAIL)
//   "timeout"  – no answer before our own timer ran out; tells us nothing, so it's retried

export const TESTS = ["ok-ecdsa", "bad-ecdsa", "ok-rsa-big", "ok-mldsa", "bad-mldsa"];

// A test that times out is tried this many times in all before its round counts as timed out.
export const MAX_TRIES = 3;

// "Supports ML-DSA" and "rejects valid ML-DSA" hinge on one name failing, so they're only shown
// if this many complete rounds (fresh names each time) all agree.
export const CONFIRM_ROUNDS = 3;

// The verdict for one round, from which names resolved. Timeouts must be dealt with before this.
export function verdict(resolved) {
  if (!resolved["ok-ecdsa"]) return "cannot-test";
  if (resolved["bad-ecdsa"]) return "no-validation";
  if (!resolved["ok-rsa-big"]) return "inconclusive-size";
  if (!resolved["ok-mldsa"]) return "broken-mldsa";
  if (resolved["bad-mldsa"]) return "validates-no-mldsa";
  return "supports-mldsa";
}

export function needsConfirmation(key) {
  return key === "supports-mldsa" || key === "broken-mldsa";
}

// The verdict over all rounds run so far. Each round maps test -> outcome.
export function decide(rounds) {
  if (rounds.some((round) => TESTS.some((t) => round[t] === "timeout"))) return "timed-out";
  const keys = rounds.map((round) => verdict(Object.fromEntries(TESTS.map((t) => [t, round[t] === "resolved"]))));
  return keys.every((k) => k === keys[0]) ? keys[0] : "unstable";
}
