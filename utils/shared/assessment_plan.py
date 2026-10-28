"""
assessment_plan.py — the assessment's phase chain as data.

The autonomous run already reasons its way through discovery → service inventory
→ credential-free enumeration → vulnerability work → proof. That reasoning lived
only in the agent's prompt, so the manual flow could not follow it: an operator
picking "Internal" got a menu of isolated stages and had to know the order
themselves, which is how an internal assessment ends with four live hosts and no
service inventory.

This module makes the chain explicit and derived from evidence, so both surfaces
run the same plan. Each step carries the reason it exists and the evidence that
justified it, which is what the manual flow shows before it runs anything.

Pure functions only: no I/O, no network, no modules imported from the framework's
runtime layer, so the rules are testable offline and cannot drift from the tests
that pin them.
"""

from __future__ import annotations

import textwrap
from dataclasses import dataclass, field
from typing import Any, Mapping

# ---------------------------------------------------------------------------
# Stages, in the order an internal assessment is meant to run them.
# ---------------------------------------------------------------------------

STAGE_SCAN = "scan"
STAGE_PORTS = "ports"
STAGE_ENUM = "enum"
STAGE_VA = "va"
STAGE_PROOF = "proof"
STAGE_CREDENTIALS = "credentials"
STAGE_TARGETED = "targeted"

#: Phase order. A stage never runs before the evidence it consumes exists, so
#: this doubles as the tie-breaker when several steps are eligible.
STAGE_ORDER: tuple[str, ...] = (
    STAGE_SCAN,
    STAGE_PORTS,
    STAGE_ENUM,
    STAGE_VA,
    STAGE_CREDENTIALS,
    STAGE_TARGETED,
    STAGE_PROOF,
)

PRIORITY_HIGH = "high"
PRIORITY_MEDIUM = "medium"
PRIORITY_LOW = "low"
_PRIORITY_RANK = {PRIORITY_HIGH: 0, PRIORITY_MEDIUM: 1, PRIORITY_LOW: 2}


@dataclass(frozen=True)
class PlanStep:
    """One derived next action, with the reasoning that produced it.

    ``reason`` and ``evidence`` are not decoration: the manual flow shows them
    before the operator confirms, so a step whose justification is wrong is
    visible rather than silently executed.
    """

    stage: str
    module: str
    action: str
    title: str
    reason: str
    priority: str = PRIORITY_MEDIUM
    tool_name: str = ""
    arguments: Mapping[str, Any] = field(default_factory=dict)
    evidence: tuple[str, ...] = ()
    produces: tuple[str, ...] = ()

    @property
    def order(self) -> int:
        try:
            return STAGE_ORDER.index(self.stage)
        except ValueError:
            return len(STAGE_ORDER)

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "module": self.module,
            "action": self.action,
            "tool_name": self.tool_name,
            "title": self.title,
            "reason": self.reason,
            "priority": self.priority,
            "arguments": dict(self.arguments),
            "evidence": list(self.evidence),
            "produces": list(self.produces),
        }


def _as_int(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def internal_evidence(
    *,
    hosts_up: Any = 0,
    services: Any = 0,
    endpoints: Any = 0,
    secrets: Any = 0,
    findings: Any = 0,
    proven: Any = 0,
    credentials: Any = 0,
    attack_paths: Any = 0,
    credentials_tested: Any = 0,
    completed: Any = (),
) -> dict[str, Any]:
    """Normalise whatever a run knows into the counters the planner reads.

    Callers hand over the real numbers they have; anything absent stays zero, and
    zero means "not known yet" — never "known to be absent". That distinction is
    why the chain re-plans after every stage instead of running a fixed script.

    ``completed`` names the stages already run. Without it the chain re-derives
    the stage it just finished — services stay in the counts after enumeration, so
    "services are known" is true forever and the planner would ask for the same
    enumeration until the step ceiling stopped it.
    """
    if isinstance(completed, str):
        done = {completed}
    else:
        done = {str(item) for item in (completed or ()) if str(item).strip()}
    return {
        "hosts_up": _as_int(hosts_up),
        "services": _as_int(services),
        "endpoints": _as_int(endpoints),
        "secrets": _as_int(secrets),
        "findings": _as_int(findings),
        "proven": _as_int(proven),
        "credentials": _as_int(credentials),
        "attack_paths": _as_int(attack_paths),
        "credentials_tested": _as_int(credentials_tested),
        "completed": done,
    }


def _only_unrun(steps: list[PlanStep], completed: set[str]) -> list[PlanStep]:
    """Drop steps whose stage has already run in this chain.

    Kept separate from the rule bodies so every early return filters the same way
    — a filter applied on only one exit path is how a completed stage sneaks back
    into the plan.
    """
    return [step for step in steps if step.stage not in completed]


def plan_internal_chain(evidence: Mapping[str, Any], *, limit: int = 8) -> list[PlanStep]:
    """Derive the internal assessment chain from what the run actually knows.

    The rules, in the order they gate each other:

    1. No live host yet — nothing else can be targeted, so discovery is the only
       step that can produce evidence the rest consume.
    2. Hosts up but no service inventory — the service list is what makes every
       later stage targetable instead of subnet-wide.
    3. Services known — enumerate them credential-free first, because that costs
       no lockout budget and is where internal footholds usually appear.
    4. Services known — run the vulnerability pass against *those services*, not
       the subnet. A service is in scope the moment discovery put its host in
       scope; the exposure is not.
    5. Unproven findings — a finding asserted without a reproducible proof is a
       hypothesis. Producing the PoC is what turns it into a result.
    6. Credentials held but never replayed — replaying them is how "we found a
       hash" becomes "this account authenticates to this service".
    """
    counts = internal_evidence(**dict(evidence))
    hosts_up = counts["hosts_up"]
    services = counts["services"]
    completed: set[str] = counts["completed"]  # type: ignore[assignment]
    steps: list[PlanStep] = []

    if hosts_up <= 0:
        steps.append(
            PlanStep(
                stage=STAGE_SCAN,
                module="internal",
                action="scan",
                tool_name="run_internal_assessment",
                title="Discover live hosts",
                reason=(
                    "No live host is known yet, so there is nothing to scan for "
                    "services or vulnerabilities. Discovery is the only stage that "
                    "can create that evidence."
                ),
                priority=PRIORITY_HIGH,
                produces=("asset",),
                arguments={"action": "scan"},
            )
        )
        return _only_unrun(steps, completed)[: max(1, int(limit or 8))]

    if services <= 0:
        steps.append(
            PlanStep(
                stage=STAGE_PORTS,
                module="internal",
                action="ports",
                tool_name="run_internal_assessment",
                title=f"Inventory services on {hosts_up} live host(s)",
                reason=(
                    f"{hosts_up} host(s) answered, but no service inventory exists. "
                    "Without it every later stage has to scan the whole subnet "
                    "instead of the services that are actually exposed."
                ),
                priority=PRIORITY_HIGH,
                evidence=(f"live-hosts:{hosts_up}",),
                produces=("service",),
                arguments={"action": "ports"},
            )
        )
        return _only_unrun(steps, completed)[: max(1, int(limit or 8))]

    # Services are known: enumerate them, then run the vulnerability pass on the
    # same set. Both are derived from the inventory, so they stay in step.
    steps.append(
        PlanStep(
            stage=STAGE_ENUM,
            module="internal",
            action="enum",
            tool_name="run_internal_assessment",
            title=f"Enumerate {services} service(s) without credentials",
            reason=(
                f"{services} service(s) are known across {hosts_up} host(s). "
                "Credential-free checks (name-resolution exposure, SNMP defaults, "
                "zone transfer, Kerberos principals) are the highest yield per hour "
                "here and carry no lockout risk."
            ),
            priority=PRIORITY_HIGH,
            evidence=(f"services:{services}",),
            produces=("secret", "endpoint"),
            arguments={"action": "enum"},
        )
    )
    steps.append(
        PlanStep(
            stage=STAGE_VA,
            module="va",
            action="scan_triage",
            tool_name="run_vulnerability_assessment",
            title=f"Assess {services} exposed service(s) for vulnerabilities",
            reason=(
                f"{services} service(s) are reachable, so the vulnerability pass has "
                "concrete targets: version-specific exposure on those services only, "
                "rather than a subnet-wide sweep that reports what it cannot reach."
            ),
            priority=PRIORITY_HIGH,
            evidence=(f"services:{services}", f"live-hosts:{hosts_up}"),
            produces=("vulnerability",),
            arguments={"action": "scan_triage"},
        )
    )

    if counts["credentials"] > counts["credentials_tested"]:
        steps.append(
            PlanStep(
                stage=STAGE_CREDENTIALS,
                module="internal",
                action="credentials",
                tool_name="run_internal_assessment",
                title="Replay the recovered credentials",
                reason=(
                    f"{counts['credentials']} credential(s) are held and have not "
                    "been replayed against the discovered services. Replay is what "
                    "turns a recovered hash into 'this account authenticates here'."
                ),
                priority=PRIORITY_MEDIUM,
                evidence=(f"credentials:{counts['credentials']}",),
                produces=("credential_login",),
                arguments={"action": "credentials"},
            )
        )

    if counts["endpoints"] > 0 or counts["secrets"] > 0:
        steps.append(
            PlanStep(
                stage=STAGE_TARGETED,
                module="external",
                action="targeted_surface",
                tool_name="run_external_assessment",
                title="Validate the discovered endpoints and secrets",
                reason=(
                    f"{counts['endpoints']} endpoint(s) and {counts['secrets']} "
                    "secret(s) were disclosed by internal services. An internal "
                    "endpoint is still a surface, and a disclosed secret needs to be "
                    "shown working (or shown dead) before it is reported."
                ),
                priority=PRIORITY_MEDIUM,
                evidence=(f"endpoints:{counts['endpoints']}", f"secrets:{counts['secrets']}"),
                produces=("http_validation",),
                arguments={"action": "targeted"},
            )
        )

    unproven = max(0, counts["findings"] - counts["proven"])
    if unproven > 0:
        steps.append(
            PlanStep(
                stage=STAGE_PROOF,
                module="internal",
                action="proof",
                tool_name="run_internal_assessment",
                title=f"Produce proof of concept for {unproven} finding(s)",
                reason=(
                    f"{unproven} finding(s) are asserted without a reproducible "
                    "proof. A finding without a PoC is a hypothesis; assembling the "
                    "proof is what makes it reportable and defensible in a retest."
                ),
                priority=PRIORITY_HIGH,
                evidence=(f"unproven-findings:{unproven}",),
                produces=("proof",),
                arguments={"action": "proof"},
            )
        )

    steps = _only_unrun(steps, completed)
    # Ordered by dependency, not by enthusiasm: a stage cannot run before the
    # evidence it consumes exists, so the phase order IS the priority and
    # `priority` only breaks ties. Sorting priority-first put the proof ahead of
    # the targeted pass, which then added unproven findings after the proof had
    # already been marked done.
    steps.sort(key=lambda step: (step.order, _PRIORITY_RANK.get(step.priority, 1)))
    return steps[: max(1, int(limit or 8))]


def next_internal_step(evidence: Mapping[str, Any]) -> PlanStep | None:
    """The single step to run next, or ``None`` when the chain is complete."""
    steps = plan_internal_chain(evidence, limit=1)
    return steps[0] if steps else None


def describe_chain(evidence: Mapping[str, Any]) -> str:
    """Render the derived chain for an operator: the plan, with its reasons."""
    steps = plan_internal_chain(evidence)
    if not steps:
        return "Nothing left to derive: the evidence this chain needs is already complete."
    lines = [f"Derived plan ({len(steps)} step(s)):"]
    for index, step in enumerate(steps, start=1):
        lines.append(f"  {index}. [{step.priority}] {step.title}")
        for line in _wrap(step.reason, width=88, indent="       "):
            lines.append(line)
        if step.evidence:
            lines.append(f"       evidence: {', '.join(step.evidence)}")
    return "\n".join(lines)


def _wrap(text: str, *, width: int, indent: str) -> list[str]:
    """Wrap *text* to *width*, prefixing every line with *indent*."""
    body = " ".join(str(text or "").split())
    if not body:
        return []
    return [f"{indent}{line}" for line in textwrap.wrap(body, width=width)]
