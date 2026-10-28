from __future__ import annotations

from typing import Any

from utils.shared.evidence_store import EvidenceStore
from utils.shared.skills import plan_bridges


class DecisionEngine:
    """Deterministic next-step ranking over persisted evidence.

    The engine is intentionally simple and transparent: fixed rules derive a
    ranked shortlist of validation actions from current evidence. The LLM can
    still decide how to explain and sequence work, but its candidate set is now
    grounded in code-backed heuristics instead of prompt-only reasoning.

    Cross-module candidates come from the skill registry
    (:func:`utils.shared.skills.plan_bridges`), so evidence produced by one
    module is routed to the module whose techniques can act on it — for example
    an endpoint extracted from an APK is offered to the external module's
    targeted surface assessment instead of being left as a bare observation.
    """

    #: Confidence floor below which a bridge is not worth proposing.
    MIN_BRIDGE_CONFIDENCE = 0.6

    def __init__(self, store: EvidenceStore) -> None:
        self.store = store

    def recommend_next_steps(
        self,
        *,
        scope: str,
        module: str | None = None,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        active_module = str(module or "").strip().lower()
        candidates: list[dict[str, Any]] = []

        # Cross-module bridges first: they represent evidence that already exists
        # and can be pushed further by another module's techniques.
        candidates.extend(self._recommend_cross_module_bridges(active_module))

        if active_module == "external":
            candidates.extend(self._recommend_external_validations())
        elif active_module == "mobile":
            candidates.extend(self._recommend_mobile_followups())
        elif active_module == "internal":
            candidates.extend(self._recommend_internal_followups())
        elif active_module == "va":
            candidates.extend(self._recommend_va_followups())
        elif active_module == "password":
            candidates.extend(self._recommend_password_followups())

        if not candidates and active_module in {"mobile", "internal", "external", "va", "password"}:
            candidates.append(
                {
                    "priority": "medium",
                    "module": active_module,
                    "tool_name": self._module_tool_name(active_module),
                    "arguments": self._default_module_arguments(active_module),
                    "action": f"Run the {active_module} workflow to collect baseline evidence.",
                    "reason": f"No stored evidence exists yet for module '{active_module}'.",
                    "evidence": [],
                }
            )

        deduped: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for candidate in candidates:
            key = (str(candidate.get("tool_name", "")), str(candidate.get("action", "")))
            if key in seen:
                continue
            seen.add(key)
            deduped.append(candidate)
        return deduped[: max(1, min(int(limit or 5), 10))]

    def _recommend_external_validations(self) -> list[dict[str, Any]]:
        candidates: list[dict[str, Any]] = []
        known_validations = {record["value"] for record in self.store.query(kind="http_validation", module="external", limit=50)}
        for record in self.store.query(kind="url", module="external", limit=25):
            url = str(record.get("value", "") or "").strip()
            if not url or url in known_validations:
                continue
            priority = "high" if any(token in url.lower() for token in ("login", "admin", "auth", "api")) else "medium"
            candidates.append(
                {
                    "priority": priority,
                    "module": "external",
                    "tool_name": "http_fetch",
                    "arguments": {"url": url, "method": "GET"},
                    "action": f"Validate discovered external URL {url} with a live HTTP fetch.",
                    "reason": "A discovered URL should be verified before broader follow-up actions are chosen.",
                    "evidence": [f"url:{url}"],
                }
            )

        known_tls = {record["value"] for record in self.store.query(kind="tls_observation", module="external", limit=50)}
        for record in self.store.query(kind="service", module="external", limit=25):
            value = str(record.get("value", "") or "").strip()
            data = dict(record.get("data") or {})
            host = str(data.get("host", "") or value.split(":", 1)[0]).strip()
            port = int(data.get("port", 0) or 0)
            if not host or port not in {443, 8443, 9443}:
                continue
            lookup_key = f"{host}:{port}"
            if lookup_key in known_tls:
                continue
            candidates.append(
                {
                    "priority": "medium",
                    "module": "external",
                    "tool_name": "tls_inspect",
                    "arguments": {"host": host, "port": port},
                    "action": f"Inspect TLS details for {lookup_key} to validate the exposed service configuration.",
                    "reason": "HTTPS-like services should be validated with certificate and protocol inspection.",
                    "evidence": [f"service:{lookup_key}"],
                }
            )
        return candidates

    def _recommend_mobile_followups(self) -> list[dict[str, Any]]:
        candidates: list[dict[str, Any]] = []
        # Cross-module first: an endpoint lifted out of the application should be
        # validated with the external module's techniques, not just fetched.
        candidates.extend(self._recommend_cross_module_bridges("mobile"))
        for record in self.store.query(kind="url", module="mobile", limit=10):
            url = str(record.get("value", "") or "").strip()
            if not url:
                continue
            if any(url in str(item.get("evidence")) for item in candidates):
                # Already covered by a richer cross-module candidate.
                break
            candidates.append(
                {
                    "priority": "high",
                    "module": "external",
                    "tool_name": "http_fetch",
                    "arguments": {"url": url, "method": "GET"},
                    "action": f"Validate backend endpoint {url} extracted from mobile artifacts.",
                    "reason": "Mobile-discovered endpoints should be validated directly to confirm exposure and behavior.",
                    "evidence": [f"mobile-url:{url}"],
                }
            )
            break
        return candidates

    def _recommend_cross_module_bridges(self, active_module: str) -> list[dict[str, Any]]:
        """Turn cross-module bridge plans into ranked next-step candidates."""
        try:
            plans = plan_bridges(self.store, module=active_module or None, limit=4)
        except Exception:
            return []
        candidates: list[dict[str, Any]] = []
        for plan in plans:
            if plan.confidence < self.MIN_BRIDGE_CONFIDENCE:
                continue
            candidates.append(
                {
                    "priority": plan.priority,
                    "module": plan.module,
                    "tool_name": plan.tool_name,
                    "arguments": dict(plan.arguments),
                    "action": (
                        f"Run {plan.skill} against "
                        f"{self._target_hint(plan.arguments)} to validate this evidence with a captured proof."
                    ),
                    "reason": plan.reason,
                    "evidence": list(plan.evidence),
                    "skill": plan.skill,
                    "origin": plan.origin,
                }
            )
        return candidates

    @staticmethod
    def _target_hint(arguments: dict[str, Any]) -> str:
        targets = arguments.get("targets")
        if isinstance(targets, (list, tuple)) and targets:
            first = str(targets[0])
            if len(targets) > 1:
                return f"{first} (+{len(targets) - 1} more)"
            return first
        return str(arguments.get("domain") or arguments.get("path") or "the supplied target")

    def _recommend_internal_followups(self) -> list[dict[str, Any]]:
        """Derive internal follow-ups from the shared chain planner.

        This used to hard-code a single rule (assets present, attack paths absent
        → run attack-paths). That is one step of a chain whose order matters, and
        the manual flow needed the whole thing — so both surfaces now read the
        same plan instead of each keeping its own idea of what comes next.
        """
        from utils.shared.assessment_plan import plan_internal_chain

        kinds = self.store.summary_by_kind(module="internal")
        recommendations: list[dict[str, Any]] = []
        for step in plan_internal_chain(
            {
                "hosts_up": kinds.get("asset", 0),
                "services": kinds.get("service", 0),
                "endpoints": kinds.get("endpoint", 0),
                "secrets": kinds.get("secret", 0),
                "findings": kinds.get("vulnerability", 0),
                "proven": kinds.get("proof", 0),
                "credentials": kinds.get("credential", 0),
            }
        ):
            if step.module != "internal":
                continue
            recommendations.append(
                {
                    "priority": step.priority,
                    "module": step.module,
                    "tool_name": step.tool_name,
                    "arguments": {"action": step.action, **dict(step.arguments)},
                    "action": step.title,
                    "reason": step.reason,
                    "evidence": list(step.evidence),
                }
            )
        return recommendations

    def _recommend_va_followups(self) -> list[dict[str, Any]]:
        if self.store.summary_by_kind(module="va").get("report_artifact", 0) > 0:
            return [
                {
                    "priority": "medium",
                    "module": "external",
                    "tool_name": "query_evidence",
                    "arguments": {"module": "va", "limit": 10},
                    "action": "Review the highest-signal VA evidence before selecting the next validation workflow.",
                    "reason": "Recent vulnerability artifacts exist and should be correlated before more scanning is launched.",
                    "evidence": ["va-artifacts"],
                }
            ]
        return []

    def _recommend_password_followups(self) -> list[dict[str, Any]]:
        if self.store.summary_by_kind(module="password").get("report_artifact", 0) > 0:
            return [
                {
                    "priority": "medium",
                    "module": "password",
                    "tool_name": "query_evidence",
                    "arguments": {"module": "password", "limit": 10},
                    "action": "Inspect recovered password artifacts before selecting credential validation targets.",
                    "reason": "Password artifacts exist and should guide the next internal validation steps.",
                    "evidence": ["password-artifacts"],
                }
            ]
        return []

    @staticmethod
    def _module_tool_name(module: str) -> str:
        return {
            "mobile": "run_mobile_assessment",
            "internal": "run_internal_assessment",
            "external": "run_external_assessment",
            "va": "run_vulnerability_assessment",
            "password": "run_password_operations",
        }.get(module, "")

    @staticmethod
    def _default_module_arguments(module: str) -> dict[str, Any]:
        defaults = {
            "mobile": {"path": ""},
            "internal": {"ip_cidr": "", "action": "scan"},
            "external": {"domain": ""},
            "va": {"file_path": "", "output_name": "va_report"},
            "password": {"hash_file": "", "action": "identify"},
        }
        return dict(defaults.get(module, {}))
