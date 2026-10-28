"""Turn one free-text request into a validated run plan for the AI module.

The En3L agent used to be configured by a chain of selections — backend, model,
then "which modules", then a scope string — and the module question was the worst
of them: picking "All Modules" still left the operator reasoning about modules,
and the choice was only ever a single module or "everything". This module replaces
that with one prompt: the operator says what they want, and the request is turned
into a plan.

Two passes, in this order:

* **heuristics** — deterministic patterns over the request (an APK path implies
  the mobile module, a CIDR implies internal, a report file implies VA, …). Always
  available, no network, no credentials.
* **model** — the selected backend reads the same request and returns strict JSON
  naming modules, targets, plan and rationale. It is *validated*, not trusted:
  unknown modules, modules the configuration disables, and unusable targets are
  dropped, and an invalid answer falls back to the heuristic plan.

The modules in the plan are what actually enable the agent's toolsets — the
runtime gates every tool by module, so a request that names an APK yields a run
whose tool catalog contains the mobile tool and not, say, the VA tool.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

#: Known modules, in the order the surfaces present them.
KNOWN_MODULES: tuple[str, ...] = ("mobile", "internal", "external", "va", "password")

#: Which agent tools each module enables. Mirrors ``agent.pentest_agent``'s
#: ``_module_for_tool``; ``tests/test_agent_intent.py`` asserts the two agree, so
#: a new tool cannot silently fall outside every toolset.
MODULE_TOOLSETS: dict[str, tuple[str, ...]] = {
    "mobile": ("run_mobile_assessment",),
    "internal": ("run_internal_assessment",),
    "external": ("run_external_assessment", "dns_resolve", "http_fetch", "tls_inspect", "validate_finding"),
    "va": ("run_vulnerability_assessment",),
    "password": ("run_password_operations",),
}

#: Tools that belong to no module: memory, evidence, output inspection, reporting.
SHARED_TOOLSETS: tuple[str, ...] = (
    "read_memory",
    "query_evidence",
    "inspect_output",
    "deterministic_next_step",
    "list_skills",
    "final_report",
)

#: Request patterns per module. Ordered by specificity: file-based evidence is
#: matched before the loose "looks like a domain" rule.
_MODULE_PATTERNS: dict[str, tuple[str, ...]] = {
    "mobile": (
        r"\.(?:apk|aab|ipa)\b",
        r"\bandroid\b",
        r"\bios\b",
        r"\bmobile (?:app|application|binary|package)\b",
        r"\bplay store\b",
        r"\bapp store\b",
        r"\bpackage name\b",
    ),
    "va": (
        r"\.nessus\b",
        r"\bnessus\b",
        r"\bqualys\b",
        r"\bvulnerability (?:report|assessment|scan|data)\b",
        r"\bscanner (?:report|output|export)\b",
        r"\bva (?:report|scan|data)\b",
        r"\bcsv (?:report|export)\b",
    ),
    "password": (
        r"\.pcap\b",
        r"\bhashes?\b",
        r"\bhashcat\b",
        r"\bjohn\b",
        r"\bwordlist\b",
        r"\bpassword (?:list|file|audit|reuse|spray)\b",
        r"\bcrack(?:ing|ed)?\b",
    ),
    "internal": (
        r"\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b",
        r"\bsubnet\b",
        r"\binternal (?:network|subnet|assessment|hosts?)\b",
        r"\blan\b",
        r"\b192\.168\.\d{1,3}\.\d{1,3}\b",
        r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
        r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b",
        r"\blateral movement\b",
        r"\bpivot\b",
        r"\bhost discovery\b",
        r"\battack path",
    ),
    "external": (
        r"https?://",
        r"\bwww\.",
        r"\bdomain\b",
        r"\brecon(?:naissance)?\b",
        r"\bosint\b",
        r"\bexternal (?:assessment|recon|surface|attack)\b",
        r"\battack surface\b",
        r"\bweb app",
        r"\bsubdomain",
    ),
}

#: A bare domain (matched only after file paths have been removed from the text).
_DOMAIN_RE = re.compile(r"\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\b", re.IGNORECASE)
_CIDR_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b")
# a bare IP, but not the network address of a CIDR ("10.10.0.0/24")
_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b(?!\s*/)")
_URL_RE = re.compile(r"https?://[^\s,;\"']+", re.IGNORECASE)
_PATH_RE = re.compile(r"(?:[~./]?[\w.@+-]+/)+[\w.@+-]+")
_FILE_SUFFIXES = (".apk", ".aab", ".ipa", ".nessus", ".csv", ".pcap", ".xml", ".txt", ".json", ".har", ".log", ".md")
_NON_TARGET_EXTENSIONS = {".py", ".md", ".sh", ".log", ".txt", ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini"}

_MAX_TARGETS = 8
_MAX_PLAN_STEPS = 6

#: Module names as the operator writes them.
_MODULE_WORDS: dict[str, tuple[str, ...]] = {
    "mobile": ("mobile", "apk", "android", "ios", "ipa"),
    "internal": ("internal", "subnet", "network", "lan", "host discovery"),
    "external": ("external", "recon", "domain", "osint", "web"),
    "va": ("va", "vulnerability", "nessus", "scanner"),
    "password": ("password", "hashes", "hash", "pcap"),
}


@dataclass(frozen=True)
class AgentIntent:
    """A validated plan derived from one operator request."""

    request: str
    targets: tuple[str, ...] = ()
    modules: tuple[str, ...] = ()
    toolsets: tuple[str, ...] = ()
    plan: tuple[str, ...] = ()
    rationale: str = ""
    source: str = "heuristic"
    confidence: float = 0.5
    matchers: tuple[str, ...] = field(default=())

    @property
    def scope(self) -> str:
        """The task text handed to the agent (the request, unembellished)."""
        return self.request.strip()

    def summary_line(self) -> str:
        modules = ", ".join(self.modules) or "none"
        target = ", ".join(self.targets[:3]) or "as described in the request"
        return f"{modules} · {target} · {self.source} plan ({self.confidence:.0%})"


def toolsets_for_modules(modules: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """The agent tools enabled by *modules*, shared tools included."""
    toolsets: list[str] = list(SHARED_TOOLSETS)
    for module in modules:
        for tool in MODULE_TOOLSETS.get(str(module).strip().lower(), ()):
            if tool not in toolsets:
                toolsets.append(tool)
    return tuple(toolsets)


def normalise_modules(values: Any, *, enabled: tuple[str, ...] | list[str] | None = None) -> tuple[str, ...]:
    """Keep only known modules (optionally only enabled ones), order preserved."""
    enabled_set = {str(module).strip().lower() for module in (enabled or KNOWN_MODULES)}
    allowed = {module for module in KNOWN_MODULES if module in enabled_set or not enabled}
    result: list[str] = []
    for value in _as_list(values):
        module = str(value).strip().lower()
        if module in allowed and module not in result:
            result.append(module)
    return tuple(result)


def extract_targets(request: str) -> tuple[str, ...]:
    """CIDRs, URLs, IPs, hostnames and evidence-file paths named in the request."""
    text = str(request or "")
    targets: list[str] = []

    def _add(value: str) -> None:
        candidate = value.strip().strip(".,;:()[]<>\"'")
        if candidate and candidate not in targets and len(candidate) <= 200:
            targets.append(candidate)

    for pattern in (_CIDR_RE, _URL_RE, _IP_RE):
        for match in pattern.findall(text):
            _add(match if isinstance(match, str) else match[0])

    paths = _PATH_RE.findall(text)
    stripped = text
    for path in paths:
        # Every path-shaped match leaves the text before the hostname scan: a CIDR
        # ("10.10.0.0/24") and a URL both look path-shaped from here, and neither
        # should come back out of it as a bare hostname.
        stripped = stripped.replace(path, " ")
        if path.lower().endswith(_FILE_SUFFIXES):
            _add(path)

    for match in _DOMAIN_RE.findall(stripped):
        lowered = match.lower()
        # a bare filename extension is not a target
        if lowered.rsplit(".", 1)[-1] in {suffix.lstrip(".") for suffix in _NON_TARGET_EXTENSIONS}:
            continue
        _add(match)

    return tuple(targets[:_MAX_TARGETS])


def _is_web_target(value: str) -> bool:
    """True for a hostname or URL — *not* for a file path, IP or CIDR."""
    candidate = str(value or "").strip()
    if not candidate:
        return False
    if _CIDR_RE.fullmatch(candidate) or _IP_RE.fullmatch(candidate):
        return False
    if candidate.lower().endswith(_FILE_SUFFIXES):
        return False
    if "/" in candidate.rstrip("/") and not candidate.lower().startswith(("http://", "https://")):
        return False
    if candidate.lower().startswith(("http://", "https://")):
        return True
    return bool(_DOMAIN_RE.fullmatch(candidate.strip("/")))


def heuristic_intent(request: str, *, enabled_modules: tuple[str, ...] | list[str] | None = None) -> AgentIntent:
    """Deterministic plan: pattern-match the request onto modules and targets."""
    text = str(request or "")
    lowered = text.lower()
    detected: list[str] = []
    matchers: list[str] = []

    for module in KNOWN_MODULES:
        for pattern in _MODULE_PATTERNS.get(module, ()):
            if re.search(pattern, lowered, flags=re.IGNORECASE):
                if module not in detected:
                    detected.append(module)
                    matchers.append(f"{module}:{pattern}")
                break

    targets = extract_targets(text)
    # A hostname or URL in the request is external work even when the operator
    # never writes the word "external".
    if "external" not in detected and any(_is_web_target(target) for target in targets):
        detected.append("external")
        matchers.append("external:hostname")

    if not detected:
        # No target type in the request: name the module it mentions, else leave
        # the choice to the agent by enabling everything the config allows.
        for module, words in _MODULE_WORDS.items():
            if any(re.search(rf"\b{re.escape(word)}\b", lowered) for word in words):
                if module not in detected:
                    detected.append(module)
                    matchers.append(f"{module}:word")

    # deterministic, module-catalogue order regardless of how they were found
    detected.sort(key=KNOWN_MODULES.index)

    enabled = tuple(enabled_modules) if enabled_modules is not None else KNOWN_MODULES
    modules = normalise_modules(detected, enabled=enabled) or tuple(enabled)

    if detected and targets:
        confidence = 0.82
        rationale = "the request names " + ", ".join(detected) + " evidence"
    elif detected:
        confidence = 0.66
        rationale = "the request names " + ", ".join(detected) + " work without a concrete target"
    else:
        confidence = 0.4
        rationale = "no module-specific evidence in the request — every enabled module stays available"

    return AgentIntent(
        request=text.strip(),
        targets=targets,
        modules=tuple(modules),
        toolsets=toolsets_for_modules(modules),
        plan=_plan_steps(tuple(modules), targets),
        rationale=rationale,
        source="heuristic",
        confidence=confidence,
        matchers=tuple(matchers),
    )


def _plan_steps(modules: tuple[str, ...], targets: tuple[str, ...]) -> tuple[str, ...]:
    steps: list[str] = []
    for module in modules:
        tools = MODULE_TOOLSETS.get(module, ())
        label = {
            "mobile": "the mobile package",
            "internal": "the internal hosts",
            "external": "the external surface",
            "va": "the vulnerability evidence",
            "password": "the password evidence",
        }.get(module, module)
        steps.append(f"{module}: run {tools[0] if tools else 'the module'} against {label}")
    if targets:
        steps.insert(0, "scope: " + ", ".join(targets[:3]))
    return tuple(steps[:_MAX_PLAN_STEPS])


# --------------------------------------------------------------------------- #
# model-assisted pass
# --------------------------------------------------------------------------- #

_INTENT_INSTRUCTIONS = (
    "You plan a single autonomous pentest run. Read the operator's request and reply with strict "
    "JSON only — no prose, no markdown fence:\n"
    '{"modules": [...], "targets": [...], "plan": [...], "rationale": "..."}\n'
    "modules: which of these apply, best first: {modules}. Only these names are allowed.\n"
    "targets: the concrete hostnames, IPs, CIDRs, URLs or file paths the run will work on — copy them "
    "from the request; never invent one.\n"
    "plan: at most {steps} short lines, one per module, naming what it does.\n"
    "rationale: one sentence on why this set of modules is the right one.\n"
    "If the request does not name a concrete target, say so in rationale and still choose the modules."
)


def _json_payload(raw: str) -> dict[str, Any] | None:
    """Tolerant extraction: strict JSON first, then the outermost object."""
    text = str(raw or "").strip()
    if not text:
        return None
    candidates = [text]
    fenced = re.findall(r"```(?:json)?\s*(.*?)```", text, flags=re.IGNORECASE | re.DOTALL)
    candidates.extend(match.strip() for match in fenced if match.strip())
    if "{" in text and "}" in text:
        candidates.append(text[text.find("{") : text.rfind("}") + 1].strip())
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except Exception:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _ask_model(ai_client: Any, system: str, user: str) -> str | None:
    """Send one prompt through whatever shape the caller handed us.

    Accepted: a backend (``ask(system, user)``), the assistant wrapper
    (``_ask(system, user)`` — that is where egress redaction and telemetry live, so
    it is preferred when both exist), or anything holding one of those.
    """
    for owner in (ai_client, getattr(ai_client, "_backend", None)):
        if owner is None:
            continue
        for attribute in ("_ask", "ask"):
            ask = getattr(owner, attribute, None)
            if not callable(ask):
                continue
            try:
                answer = ask(system, user)
            except Exception:
                continue
            if isinstance(answer, str) and answer.strip():
                return answer
    return None


def model_intent(
    request: str,
    ai_client: Any,
    *,
    enabled_modules: tuple[str, ...] | list[str] | None = None,
) -> AgentIntent | None:
    """Ask the selected backend for a plan; return None when it cannot be used.

    The answer is validated like any other untrusted input: modules must be known
    and enabled, targets are re-extracted from the request when the model invents
    them, and the request itself is carried through unchanged.
    """
    if ai_client is None:
        return None
    enabled = tuple(enabled_modules) if enabled_modules is not None else KNOWN_MODULES
    if not enabled:
        return None

    instructions = _INTENT_INSTRUCTIONS.replace("{modules}", ", ".join(enabled)).replace(
        "{steps}", str(_MAX_PLAN_STEPS)
    )
    raw = _ask_model(ai_client, instructions, f"Operator request:\n{str(request or '').strip()}")
    if raw is None:
        return None

    payload = _json_payload(str(raw or ""))
    if not payload:
        return None

    modules = normalise_modules(payload.get("modules"), enabled=enabled)
    if not modules:
        return None

    # Targets the model reports are only kept when they really appear in the request.
    request_targets = extract_targets(request)
    lowered_request = str(request or "").lower()
    reported = [str(item).strip() for item in _as_list(payload.get("targets")) if str(item).strip()]
    kept = tuple(
        target for target in reported if target.lower() in lowered_request and target not in request_targets
    )
    targets = (request_targets + kept)[:_MAX_TARGETS]

    plan = tuple(
        str(step).strip()[:140] for step in _as_list(payload.get("plan")) if str(step).strip()
    )[:_MAX_PLAN_STEPS] or _plan_steps(modules, targets)
    rationale = str(payload.get("rationale", "") or "").strip()[:300] or "the selected backend planned this run"

    return AgentIntent(
        request=str(request or "").strip(),
        targets=targets,
        modules=modules,
        toolsets=toolsets_for_modules(modules),
        plan=plan,
        rationale=rationale,
        source="model",
        confidence=0.85,
        matchers=("model",),
    )


def infer_intent(
    request: str,
    *,
    ai_client: Any = None,
    enabled_modules: tuple[str, ...] | list[str] | None = None,
    use_model: bool = False,
) -> AgentIntent:
    """The plan for *request*: the backend's answer when usable, else heuristics."""
    baseline = heuristic_intent(request, enabled_modules=enabled_modules)
    if not use_model:
        return baseline
    assisted = model_intent(request, ai_client, enabled_modules=enabled_modules)
    if assisted is None:
        return baseline
    # a model plan that names no target keeps the ones the request itself carries
    if not assisted.targets and baseline.targets:
        assisted = AgentIntent(
            request=assisted.request,
            targets=baseline.targets,
            modules=assisted.modules,
            toolsets=assisted.toolsets,
            plan=assisted.plan,
            rationale=assisted.rationale,
            source=assisted.source,
            confidence=assisted.confidence,
            matchers=assisted.matchers,
        )
    return assisted


def describe_intent(intent: AgentIntent) -> tuple[str, ...]:
    """Lines for the confirm screen and the runtime transcript."""
    lines = [
        f"Modules: {', '.join(intent.modules) or 'none'}",
        f"Toolsets: {', '.join(intent.toolsets) or 'none'}",
        f"Targets: {', '.join(intent.targets) or 'not named — the agent will confirm the scope from the request'}",
        f"Plan source: {intent.source} ({intent.confidence:.0%}) — {intent.rationale}",
    ]
    for index, step in enumerate(intent.plan, start=1):
        lines.append(f"  {index}. {step}")
    return tuple(lines)


def _as_list(values: Any) -> list[Any]:
    if values is None:
        return []
    if isinstance(values, str):
        return [part for part in re.split(r"[,\n;]", values) if part.strip()]
    if isinstance(values, dict):
        return list(values.values())
    try:
        return list(values)
    except TypeError:
        return [values]
