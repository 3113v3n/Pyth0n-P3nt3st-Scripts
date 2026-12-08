"""System-Two reasoning for En3L: decompose a stuck problem into a ranked chain
of hypotheses, test each against evidence, and converge on a root cause.

Why this exists: En3L already has fast judgments (``jev_decision`` — System One:
one forward pass, a label, no reasoning) and rule-based next-steps
(``decision_engine``). What it lacked is the slow, deliberate move an analyst
makes when something is *stuck* and the cause is unknown: "it should work but it
doesn't — why?". That is not a single label; it is a *differential diagnosis* —
list the plausible causes, order them, design a cheap test for each, run the
test, read the result, and either confirm the cause or cross it off and move to
the next one. This module runs exactly that loop.

The shape mirrors how the hard interception bug in this repo was actually solved:
  observe (traffic not captured) -> hypothesize (proxy unreachable? invisible
  mode? HTTP/2? TLS 1.3? pinning?) -> test one at a time -> refute, refine, and
  keep going until one hypothesis is confirmed (TLS 1.3 + empty peer-cert list).
That chain is encoded here as a reusable pattern, so En3L can reason through the
same *class* of problem without an LLM, and with one the hypotheses are
generated for the problem at hand.

What it is / is not:
  * It is a planner for *investigation*, not for exploitation. It proposes tests
    and reads results; it never runs anything with a side effect itself — the
    caller supplies an ``observe`` callable and keeps authority over what runs.
  * It degrades, it does not raise. No LLM, no Jev, no observations → it still
    returns a trace built from the pattern library, with ``confidence`` lowered
    and the gaps named in ``limitations``.
  * Egress is redacted. Problem text and context go through
    ``apply_egress_redaction`` before any third-party model sees them, like
    every other remote path in this repo.

Typical use::

    from utils.shared.reasoning_engine import ReasoningEngine

    engine = ReasoningEngine(ask=my_llm_ask)       # ask(system, user) -> str | None
    trace = engine.reason(
        "Burp shows no traffic from the app, but the device proxy is set.",
        context={"proxy": "192.168.1.9:9095", "pinning": "bypassed"},
        observe=run_one_check,                      # observe(hypothesis) -> observation str
    )
    for line in trace.narrative():
        print(line)
    if trace.root_cause:
        do_something(trace.next_action)
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from utils.shared.redaction import apply_egress_redaction

#: Verdicts a hypothesis evaluation can reach.
CONFIRMED = "confirmed"
REFUTED = "refuted"
INCONCLUSIVE = "inconclusive"

#: An ``observe`` callable turns a hypothesis into an observation string.
ObserveFn = Callable[["Hypothesis"], str]
#: An ``ask`` callable is any LLM entry point: ``ask(system, user) -> str | None``.
AskFn = Callable[[str, str], "str | None"]


@dataclass(frozen=True)
class Hypothesis:
    """One candidate cause, with the cheap test that would confirm or refute it."""

    id: str
    statement: str
    test: str
    rationale: str = ""
    confirm_if: str = ""   # keywords/phrase in an observation that confirms it
    refute_if: str = ""    # keywords/phrase that refutes it
    fix: str = ""          # what to do if confirmed

    def as_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "statement": self.statement,
            "test": self.test,
            "rationale": self.rationale,
            "confirm_if": self.confirm_if,
            "refute_if": self.refute_if,
            "fix": self.fix,
        }


@dataclass
class Finding:
    """The result of testing one hypothesis against an observation."""

    hypothesis: Hypothesis
    verdict: str
    observation: str = ""
    confidence: float = 0.0

    def as_dict(self) -> dict[str, object]:
        return {
            "hypothesis": self.hypothesis.as_dict(),
            "verdict": self.verdict,
            "observation": self.observation,
            "confidence": round(self.confidence, 3),
        }


@dataclass
class ReasoningTrace:
    """The full differential: the ordered steps, the conclusion, and what to do."""

    problem: str
    steps: list[Finding] = field(default_factory=list)
    root_cause: Hypothesis | None = None
    conclusion: str = ""
    confidence: float = 0.0
    next_action: str = ""
    source: str = "library"   # "llm" or "library": where the hypotheses came from
    limitations: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return self.root_cause is not None

    def as_dict(self) -> dict[str, object]:
        return {
            "problem": self.problem,
            "source": self.source,
            "root_cause": self.root_cause.as_dict() if self.root_cause else None,
            "conclusion": self.conclusion,
            "confidence": round(self.confidence, 3),
            "next_action": self.next_action,
            "steps": [s.as_dict() for s in self.steps],
            "limitations": list(self.limitations),
        }

    def narrative(self) -> tuple[str, ...]:
        """A human-readable account of the differential, step by step."""
        lines = [f"Problem: {self.problem}", ""]
        for i, step in enumerate(self.steps, 1):
            mark = {CONFIRMED: "✓ CONFIRMED", REFUTED: "✗ refuted", INCONCLUSIVE: "? inconclusive"}[step.verdict]
            lines.append(f"{i}. [{mark}] {step.hypothesis.statement}")
            lines.append(f"     test: {step.hypothesis.test}")
            if step.observation:
                lines.append(f"     saw : {step.observation}")
            if step.verdict == CONFIRMED and step.hypothesis.fix:
                lines.append(f"     fix : {step.hypothesis.fix}")
        lines.append("")
        if self.root_cause:
            lines.append(f"Conclusion: {self.conclusion}  (confidence {self.confidence:.0%})")
            lines.append(f"Next: {self.next_action}")
        else:
            lines.append("Conclusion: no hypothesis confirmed — " + (self.conclusion or "needs more observation"))
        for note in self.limitations:
            lines.append(f"  · limitation: {note}")
        return tuple(lines)


# --------------------------------------------------------------------------- #
# Pattern library: encoded differentials for recurring pentest problem classes.
# These let En3L reason without an LLM, and seed/validate LLM output when present.
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class ProblemPattern:
    name: str
    keywords: tuple[str, ...]
    hypotheses: tuple[Hypothesis, ...]

    def matches(self, text: str) -> int:
        low = text.lower()
        return sum(1 for k in self.keywords if k in low)


#: The interception differential — the one we ran by hand, encoded. Ordered from
#: cheapest/most-common cause to subtlest, which is how a differential is read.
_INTERCEPT = ProblemPattern(
    name="mitm-capture-fails",
    keywords=("intercept", "capture", "burp", "mitm", "proxy", "no traffic", "not captured", "decrypt"),
    hypotheses=(
        Hypothesis(
            id="reachable",
            statement="The device cannot reach the proxy (wrong bind / loopback-only / firewall).",
            test="From the device, open a TCP connection to the proxy host:port.",
            rationale="If the proxy is bound to 127.0.0.1 the device can never connect.",
            confirm_if="refused|unreachable|timeout|no route|connection refused",
            refute_if="open|connected|yes|reachable",
            fix="Bind the proxy to all interfaces / the LAN IP, or use adb reverse.",
        ),
        Hypothesis(
            id="invisible",
            statement="The proxy listener is in invisible/transparent mode but the device uses an explicit proxy.",
            test="Check the listener's invisible-proxy setting against the device proxy mode.",
            rationale="Invisible mode misreads explicit CONNECT requests and corrupts the stream.",
            confirm_if="invisible on|transparent|invisible=true",
            refute_if="invisible off|explicit|regular listener",
            fix="Turn invisible proxying OFF for an explicit device proxy.",
        ),
        Hypothesis(
            id="tls_version",
            statement="A TLS-version mismatch breaks the read after the handshake (e.g. JSSE TLS 1.3 vs Conscrypt).",
            test="Force the proxy to TLS 1.2 only and re-test; watch for SSLProtocolException on read.",
            rationale="'Failure in SSL library, usually a protocol error' on read, h1/h2-independent, is the tell.",
            confirm_if="sslprotocolexception|failure in ssl library|protocol error|fixed by tls 1.2|tls1.2",
            refute_if="no change|still fails after tls 1.2",
            fix="Set the proxy listener to TLS 1.2 only.",
        ),
        Hypothesis(
            id="http2",
            statement="The proxy mishandles the app's HTTP/2 multiplexing.",
            test="Compare: does the first request work but concurrent ones fail? Toggle h2 on the proxy.",
            rationale="One request succeeds, the rest die — classic proxy h2 corruption.",
            confirm_if="first works rest fail|h2|http/2 fixed|disabling http2 helped",
            refute_if="h2 off made it worse|not http2|h1 also fails",
            fix="Disable HTTP/2 on the proxy (only if the app tolerates h1).",
        ),
        Hypothesis(
            id="pinning",
            statement="Certificate pinning (or an empty peer-cert list after a trust-all hook) rejects the proxy cert.",
            test="Check the TLS exception type: SSLPeerUnverified / 'No peer certificates' vs a clean handshake.",
            rationale="A trust-all hook that returns an empty chain makes OkHttp throw 'No peer certificates'.",
            confirm_if="no peer certificates|sslpeerunverified|pinning|certificate",
            refute_if="handshake ok|certs present|pinning bypassed",
            fix="Unpin AND return the real cert chain from the trust-manager hooks.",
        ),
    ),
)

#: Instrumentation/Frida attach failures.
_FRIDA = ProblemPattern(
    name="frida-attach-fails",
    keywords=("frida", "attach", "gadget", "connection is closed", "rasp", "spawn", "inject"),
    hypotheses=(
        Hypothesis(
            id="rasp_kill",
            statement="The app's anti-Frida RASP detects and kills a default frida-server on spawn.",
            test="Does the process die with 'connection is closed'/'need Gadget' right after spawn?",
            confirm_if="connection is closed|need gadget|process terminated|killed on spawn",
            refute_if="attaches fine|no rasp",
            fix="Run a renamed frida-server on a non-default port, as root; connect with -H.",
        ),
        Hypothesis(
            id="server_down",
            statement="frida-server is not actually listening (crashed, reverted, or killed by reboot).",
            test="Probe the frida-server port from the host.",
            confirm_if="closed|refused|not listening|no such process",
            refute_if="open|listening",
            fix="Relaunch frida-server (as root, detached) and confirm the port is open.",
        ),
        Hypothesis(
            id="version_flag",
            statement="A CLI flag or API removed in this Frida version is being used.",
            test="Check the exact CLI error against the installed frida version's help.",
            confirm_if="unrecognized arguments|invalid choice|no such|removed|findexportbyname",
            refute_if="flag accepted",
            fix="Gate the flag on the version; use the current Frida 17 resolve/export APIs.",
        ),
    ),
)

#: A request that is sent fine but the server rejects it.
_REQUEST_REJECTED = ProblemPattern(
    name="request-rejected",
    keywords=("rejected", "failed", "error response", "expired", "unauthorized", "forbidden", "activation", "403", "401"),
    hypotheses=(
        Hypothesis(
            id="server_rule",
            statement="The server enforces a business rule the client cannot change (account state, window, entitlement).",
            test="Is the request well-formed and encrypted/signed correctly, with a human-readable business error back?",
            confirm_if="well-formed|business|account|expired|not eligible|visit branch|valid request",
            refute_if="malformed|signature|decrypt error|400 bad request",
            fix="Nothing client-side fixes it; record it as a backend decision for the report.",
        ),
        Hypothesis(
            id="attestation",
            statement="Server-side device attestation (Play Integrity / signature) rejects the compromised device.",
            test="Does failure correlate with root/hook presence despite a client-side root bypass?",
            confirm_if="attestation|integrity|safetynet|signature invalid|device not trusted",
            refute_if="passes with hooks|no attestation",
            fix="Attestation is server-verified; a client root-hide won't pass it. Note the limitation.",
        ),
        Hypothesis(
            id="tamper",
            statement="The proxy/tool altered the request so a signature or MAC no longer validates.",
            test="Turn off intercept/modify rules; does the same request then succeed?",
            confirm_if="intercept on|modified|downgrade|reorder|works with intercept off",
            refute_if="fails with intercept off too",
            fix="Keep the proxy passive; avoid HTTP/2 downgrade or header reordering.",
        ),
    ),
)

DEFAULT_LIBRARY: tuple[ProblemPattern, ...] = (_INTERCEPT, _FRIDA, _REQUEST_REJECTED)


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #

_LLM_SYSTEM = (
    "You are a meticulous security-testing diagnostician. Given a stuck problem "
    "and its context, output a differential diagnosis: the plausible root causes, "
    "ordered cheapest/most-likely first, each with a concrete one-step test. "
    "Return ONLY JSON: {\"hypotheses\":[{\"id\":str,\"statement\":str,\"test\":str,"
    "\"rationale\":str,\"confirm_if\":str,\"refute_if\":str,\"fix\":str}]}. "
    "confirm_if/refute_if are lowercase keyword phrases (use | between alternatives) "
    "that would appear in an observation. Propose at most 8. No prose outside the JSON."
)


class ReasoningEngine:
    """Run a differential-diagnosis loop over a stuck problem.

    ``ask`` is an optional LLM entry point ``ask(system, user) -> str | None``;
    without it, hypotheses come from the pattern library. ``jev`` is an optional
    ``JevClient``-like object used to judge an observation when its keywords are
    ambiguous. Both are injectable so the whole engine runs offline in tests.
    """

    def __init__(
        self,
        *,
        ask: AskFn | None = None,
        jev: object | None = None,
        library: Sequence[ProblemPattern] = DEFAULT_LIBRARY,
        max_steps: int = 8,
    ) -> None:
        self._ask = ask
        self._jev = jev
        self._library = tuple(library)
        self._max_steps = max(1, int(max_steps))

    # -- decomposition ----------------------------------------------------- #
    def decompose(self, problem: str, context: Mapping[str, object] | None = None) -> tuple[list[Hypothesis], str]:
        """Return (hypotheses, source). LLM first if present and usable, else library."""
        if self._ask is not None:
            llm = self._decompose_llm(problem, context)
            if llm:
                return llm[: self._max_steps], "llm"
        return list(self._library_match(problem)[: self._max_steps]), "library"

    def _library_match(self, problem: str) -> tuple[Hypothesis, ...]:
        best: ProblemPattern | None = None
        best_score = 0
        for pattern in self._library:
            score = pattern.matches(problem)
            if score > best_score:
                best, best_score = pattern, score
        return best.hypotheses if best else ()

    def _decompose_llm(self, problem: str, context: Mapping[str, object] | None) -> list[Hypothesis]:
        payload = {"problem": problem, "context": dict(context or {})}
        redacted = apply_egress_redaction(json.dumps(payload, default=str))
        try:
            raw = self._ask(_LLM_SYSTEM, redacted)  # type: ignore[misc]
        except Exception:
            return []
        data = _json_object(raw)
        if not data:
            return []
        out: list[Hypothesis] = []
        for i, item in enumerate(data.get("hypotheses", []) or []):
            if not isinstance(item, Mapping):
                continue
            out.append(
                Hypothesis(
                    id=str(item.get("id") or f"h{i + 1}"),
                    statement=str(item.get("statement") or "").strip(),
                    test=str(item.get("test") or "").strip(),
                    rationale=str(item.get("rationale") or "").strip(),
                    confirm_if=str(item.get("confirm_if") or "").strip().lower(),
                    refute_if=str(item.get("refute_if") or "").strip().lower(),
                    fix=str(item.get("fix") or "").strip(),
                )
            )
        return [h for h in out if h.statement and h.test]

    # -- evaluation -------------------------------------------------------- #
    def evaluate(self, hypothesis: Hypothesis, observation: str) -> Finding:
        """Judge one observation against a hypothesis -> confirmed/refuted/inconclusive."""
        obs = (observation or "").strip()
        if not obs:
            return Finding(hypothesis, INCONCLUSIVE, "", 0.0)
        low = obs.lower()
        if hypothesis.confirm_if and _any_phrase(low, hypothesis.confirm_if):
            return Finding(hypothesis, CONFIRMED, obs, 0.9)
        if hypothesis.refute_if and _any_phrase(low, hypothesis.refute_if):
            return Finding(hypothesis, REFUTED, obs, 0.8)
        verdict = self._jev_verdict(hypothesis, obs)
        if verdict is not None:
            return verdict
        return Finding(hypothesis, INCONCLUSIVE, obs, 0.3)

    def _jev_verdict(self, hypothesis: Hypothesis, observation: str) -> Finding | None:
        """Use the System-One client, if present, to judge an ambiguous observation."""
        jev = self._jev
        if jev is None or not getattr(jev, "available", lambda: False)():
            return None
        try:
            from utils.shared.jev_decision import choice  # local import: optional dependency

            outcome = jev.decide(
                f"Hypothesis: {hypothesis.statement}\nTest: {hypothesis.test}\nObservation: {observation}",
                {"verdict": choice(
                    "Does the observation confirm or refute the hypothesis?",
                    {"confirmed": "it confirms", "refuted": "it rules out", "inconclusive": "neither"},
                )},
            )
        except Exception:
            return None
        if not getattr(outcome, "ok", False):
            return None
        label = outcome.value("verdict", INCONCLUSIVE)
        conf = outcome.confidence("verdict")
        if label not in (CONFIRMED, REFUTED, INCONCLUSIVE):
            label = INCONCLUSIVE
        return Finding(hypothesis, label, observation, float(conf))

    # -- the loop ---------------------------------------------------------- #
    def reason(
        self,
        problem: str,
        *,
        context: Mapping[str, object] | None = None,
        observe: ObserveFn | None = None,
        observations: Mapping[str, str] | None = None,
    ) -> ReasoningTrace:
        """Decompose, then test hypotheses one at a time until one is confirmed.

        ``observe(hypothesis) -> observation`` gathers evidence on demand (the
        deliberate, one-test-at-a-time loop). Alternatively pass ``observations``
        keyed by hypothesis id. With neither, every step is inconclusive and the
        trace reports the differential and what to test next.
        """
        hypotheses, source = self.decompose(problem, context)
        trace = ReasoningTrace(problem=problem, source=source)
        limitations: list[str] = []
        if not hypotheses:
            trace.conclusion = "no matching diagnostic pattern and no model available"
            trace.limitations = ("no hypotheses could be formed — supply an ``ask`` LLM or extend the library",)
            return trace
        if observe is None and not observations:
            limitations.append("no observations provided — steps are a test plan, not results")

        obs_map = {k.lower(): v for k, v in (observations or {}).items()}
        for hypothesis in hypotheses[: self._max_steps]:
            observation = ""
            if observe is not None:
                try:
                    observation = observe(hypothesis) or ""
                except Exception as exc:  # the caller's probe failed; note and continue
                    observation = ""
                    limitations.append(f"observe() failed for {hypothesis.id}: {exc}")
            elif obs_map:
                observation = obs_map.get(hypothesis.id.lower(), "")
            finding = self.evaluate(hypothesis, observation)
            trace.steps.append(finding)
            if finding.verdict == CONFIRMED:
                trace.root_cause = hypothesis
                trace.conclusion = hypothesis.statement
                trace.confidence = finding.confidence
                trace.next_action = hypothesis.fix or hypothesis.test
                break

        if trace.root_cause is None:
            tested = [s for s in trace.steps if s.verdict != INCONCLUSIVE]
            if tested and all(s.verdict == REFUTED for s in tested):
                trace.conclusion = "every tested hypothesis was refuted — the cause is outside the known differential"
                limitations.append("extend the pattern library or gather a fresh observation")
            else:
                nxt = next((s.hypothesis for s in trace.steps if s.verdict == INCONCLUSIVE), None)
                if nxt:
                    trace.next_action = nxt.test
                    trace.conclusion = f"most likely: {nxt.statement}"
                    trace.confidence = 0.4
        trace.limitations = tuple(dict.fromkeys(limitations))
        return trace


# --------------------------------------------------------------------------- helpers


def _any_phrase(haystack: str, spec: str) -> bool:
    """True if any ``|``-separated phrase in ``spec`` occurs in ``haystack``."""
    return any(part.strip() and part.strip() in haystack for part in spec.split("|"))


def _json_object(raw: str | None) -> dict | None:
    """Parse the first JSON object out of a model reply, tolerating fences/prose."""
    if not raw:
        return None
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\n?|\n?```$", "", text).strip()
    try:
        value = json.loads(text)
        return value if isinstance(value, dict) else None
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match:
        try:
            value = json.loads(match.group(0))
            return value if isinstance(value, dict) else None
        except json.JSONDecodeError:
            return None
    return None
