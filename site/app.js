import { CONFIRM_ROUNDS, MAX_TRIES, TESTS, decide, needsConfirmation } from "./verdict.js";

const TIMEOUT_MS = 10000;

const DESCRIPTIONS = {
  "ok-ecdsa": "A correctly signed zone (ECDSA). Every resolver should resolve it.",
  "bad-ecdsa": "A broken ECDSA signature. Validating resolvers refuse it.",
  "ok-rsa-big": "A correctly signed RSA zone with responses as large as ML-DSA's. Checks that large responses are received.",
  "ok-mldsa": "A correctly signed ML-DSA-44 zone.",
  "bad-mldsa": "A broken ML-DSA-44 signature. Only resolvers that validate ML-DSA refuse it.",
};

// What a fully protective resolver does with each test, and how to describe each outcome.
// "resolved"/"failed" per test; a timeout is described separately (it says nothing about the resolver).
// tone: "good" = the right result; "bad" = wrong; "warn" = wrong but normal today (no ML-DSA support yet).
const OUTCOMES = {
  "ok-ecdsa": {
    resolved: { tone: "good", text: "Resolved: correctly signed names work" },
    failed: { tone: "bad", text: "Failed: even a valid name didn't resolve" },
  },
  "bad-ecdsa": {
    resolved: { tone: "bad", text: "Resolved: forged signature accepted" },
    failed: { tone: "good", text: "Rejected: forged signature refused" },
  },
  "ok-rsa-big": {
    resolved: { tone: "good", text: "Resolved: large responses are received" },
    failed: { tone: "bad", text: "Failed: large response not received" },
  },
  "ok-mldsa": {
    resolved: { tone: "good", text: "Resolved: ML-DSA-signed names work" },
    failed: { tone: "bad", text: "Failed: valid ML-DSA signature refused" },
  },
  "bad-mldsa": {
    resolved: { tone: "warn", text: "Resolved: ML-DSA signatures aren't checked" },
    failed: { tone: "good", text: "Rejected: forged ML-DSA signature refused" },
  },
};
const TIMED_OUT = { tone: "unknown", text: "Timed out: no answer within 10 seconds" };
const ICONS = { good: "✓", bad: "✕", warn: "!", unknown: "?" };

const VERDICTS = {
  "supports-mldsa": {
    tone: "good",
    title: "Yes, your resolver validates ML-DSA",
    text: "Your DNS resolver checks post-quantum ML-DSA-44 signatures and rejects forged ones.",
  },
  "validates-no-mldsa": {
    tone: "partial",
    title: "Not yet: your resolver validates DNSSEC, but not ML-DSA",
    text: "Your resolver checks today's DNSSEC signatures, but treats ML-DSA-signed zones as unsigned. " +
      "Zones signed only with ML-DSA aren't protected for you. This is expected for now: ML-DSA for DNSSEC is still an IETF draft.",
  },
  "no-validation": {
    tone: "bad",
    title: "Your resolver doesn't validate DNSSEC",
    text: "Your resolver accepted a record with a broken signature, so it isn't checking DNSSEC at all, " +
      "post-quantum or otherwise. Resolvers such as 1.1.1.1, 8.8.8.8 and 9.9.9.9 do validate.",
  },
  "inconclusive-size": {
    tone: "unknown",
    title: "Inconclusive: large DNS responses aren't received",
    text: "Your resolver validates DNSSEC, but a name with responses as large as ML-DSA ones didn't resolve, even with a classical signature. " +
      "Large DNS responses aren't being received somewhere along the way, so we can't tell whether ML-DSA is supported.",
  },
  "broken-mldsa": {
    tone: "bad",
    title: "Your resolver rejects valid ML-DSA signatures",
    text: "A correctly signed ML-DSA-44 name didn't resolve while everything else worked. " +
      "Your resolver may implement a different version of the draft. Please tell its operator.",
  },
  "timed-out": {
    tone: "unknown",
    title: "Inconclusive: some tests timed out",
    text: "Some test names got no answer within 10 seconds, even after retrying, so we can't give a reliable result. " +
      "Your network may be slow or dropping DNS traffic. Try again later or from another network.",
  },
  unstable: {
    tone: "unknown",
    title: "Inconclusive: results changed between runs",
    text: "We ran the tests several times with fresh names and got different answers, so we can't give a reliable result. " +
      "Your device may be switching between resolvers (for example IPv4 and IPv6 ones), or the network is unreliable. Try again.",
  },
  "cannot-test": {
    tone: "unknown",
    title: "The test couldn't run",
    text: "Even the plain control name didn't resolve. A blocker, VPN, firewall or network problem is likely in the way, or our test server is down.",
  },
};

// ?demo=<verdict> simulates results without any network requests, to preview each outcome.
const R = "resolved", F = "failed", T = "timeout";
const DEMO = {
  "supports-mldsa": { "ok-ecdsa": R, "bad-ecdsa": F, "ok-rsa-big": R, "ok-mldsa": R, "bad-mldsa": F },
  "validates-no-mldsa": { "ok-ecdsa": R, "bad-ecdsa": F, "ok-rsa-big": R, "ok-mldsa": R, "bad-mldsa": R },
  "no-validation": { "ok-ecdsa": R, "bad-ecdsa": R, "ok-rsa-big": R, "ok-mldsa": R, "bad-mldsa": R },
  "inconclusive-size": { "ok-ecdsa": R, "bad-ecdsa": F, "ok-rsa-big": F, "ok-mldsa": F, "bad-mldsa": F },
  "broken-mldsa": { "ok-ecdsa": R, "bad-ecdsa": F, "ok-rsa-big": R, "ok-mldsa": F, "bad-mldsa": F },
  "timed-out": { "ok-ecdsa": R, "bad-ecdsa": F, "ok-rsa-big": R, "ok-mldsa": R, "bad-mldsa": T },
  "cannot-test": { "ok-ecdsa": F, "bad-ecdsa": F, "ok-rsa-big": F, "ok-mldsa": F, "bad-mldsa": F },
};
const demo = new URLSearchParams(location.search).get("demo");

async function demoProbe(label) {
  const outcome = DEMO[demo][label];
  const ms = outcome === "resolved" ? 200 + Math.round(Math.random() * 900) : 600 + Math.round(Math.random() * 500);
  await new Promise((r) => setTimeout(r, ms));
  return { outcome, ms };
}

// ?base=<domain> points the tests at another deployment, but only when the page itself is served
// locally: on the real site it would let a crafted link show a verdict from someone else's DNS.
function testBase() {
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
  const override = new URLSearchParams(location.search).get("base");
  return local && override ? override : `t.${location.hostname}`;
}

function newNonce() {
  const bytes = crypto.getRandomValues(new Uint8Array(6));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// A name counts as resolved if the browser gets any HTTP response from it. A DNS failure (SERVFAIL)
// rejects the fetch quickly. If our own timer aborts the fetch first, the outcome is "timeout".
async function probe(url) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  const start = performance.now();
  let outcome;
  try {
    await fetch(url, { mode: "no-cors", cache: "no-store", signal: ctrl.signal });
    outcome = "resolved";
  } catch {
    outcome = ctrl.signal.aborted ? "timeout" : "failed";
  } finally {
    clearTimeout(timer);
  }
  return { outcome, ms: Math.round(performance.now() - start) };
}

// One test, retried with a fresh name if it times out.
async function runTest(label, base) {
  let r;
  for (let attempt = 1; attempt <= MAX_TRIES; attempt++) {
    r = DEMO[demo] ? await demoProbe(label) : await probe(`https://${newNonce()}.${label}.${base}/`);
    if (r.outcome !== "timeout") break;
    if (attempt < MAX_TRIES) showRetrying(label, attempt + 1);
  }
  showResult(label, r);
  return [label, r.outcome];
}

async function runRound(base) {
  return Object.fromEntries(await Promise.all(TESTS.map((label) => runTest(label, base))));
}

function renderRows() {
  const body = document.getElementById("tests");
  body.replaceChildren(
    ...TESTS.map((label) => {
      const tr = document.createElement("tr");
      tr.id = `row-${label}`;
      const name = document.createElement("td");
      name.innerHTML = `<code>${label}</code>`;
      const desc = document.createElement("td");
      desc.textContent = DESCRIPTIONS[label];
      const res = document.createElement("td");
      res.className = "status";
      res.textContent = "Testing…";
      tr.append(name, desc, res);
      return tr;
    }),
  );
}

function setStatus(label, tone, word, text, title) {
  const cell = document.querySelector(`#row-${label} .status`);
  const icon = document.createElement("span");
  icon.className = "icon";
  icon.setAttribute("aria-hidden", "true");
  icon.textContent = tone ? ICONS[tone] : "";
  const hidden = document.createElement("span");
  hidden.className = "visually-hidden";
  hidden.textContent = word;
  const span = document.createElement("span");
  span.textContent = text;
  cell.replaceChildren(icon, hidden, span);
  if (tone) cell.dataset.tone = tone;
  else delete cell.dataset.tone;
  cell.title = title;
}

function showRetrying(label, attempt) {
  setStatus(label, null, "", `Timed out, trying again (${attempt} of ${MAX_TRIES})…`, "");
}

function showResult(label, r) {
  const o = r.outcome === "timeout" ? TIMED_OUT : OUTCOMES[label][r.outcome];
  const word = { good: "Correct. ", warn: "Expected today. ", bad: "Wrong. ", unknown: "Unknown. " }[o.tone];
  setStatus(label, o.tone, word, o.text, `${r.ms} ms`);
}

function showVerdict(key) {
  const v = VERDICTS[key];
  const box = document.getElementById("result");
  box.className = `result ${v.tone}`;
  box.dataset.verdict = key;
  document.getElementById("verdict-title").textContent = v.title;
  document.getElementById("verdict-text").textContent = v.text;
}

function showProgress(text) {
  const box = document.getElementById("result");
  box.className = "result pending";
  delete box.dataset.verdict;
  document.getElementById("verdict-title").textContent = "Testing your resolver…";
  document.getElementById("verdict-text").textContent = text;
}

async function run() {
  const button = document.getElementById("rerun");
  button.disabled = true;
  showProgress("This takes a few seconds.");
  renderRows();

  const base = testBase();
  const rounds = [await runRound(base)];
  let key = decide(rounds);
  // An ML-DSA headline rests on a single name failing, so check it holds with fresh names first.
  while (needsConfirmation(key) && rounds.length < CONFIRM_ROUNDS) {
    showProgress(`Checking the result again with fresh names (${rounds.length + 1} of ${CONFIRM_ROUNDS})…`);
    rounds.push(await runRound(base));
    key = decide(rounds);
  }

  showVerdict(key);
  if (key !== "supports-mldsa" && key !== "validates-no-mldsa") {
    document.getElementById("details").open = true;
  }
  button.disabled = false;
}

if (DEMO[demo]) {
  const note = document.createElement("p");
  note.className = "demo-note";
  note.textContent = `Demo mode: simulated “${demo}” results, no real test.`;
  document.querySelector("header").append(note);
}

document.getElementById("rerun").addEventListener("click", run);
run();
