#!/usr/bin/env python3
"""Run En3L's differential diagnosis on a stuck problem from the terminal.

Use it when something should work but doesn't and the cause is unknown. En3L lists
the plausible causes, orders them cheapest-first, and reads whatever observations
you supply. Each run is written under <workspace>/.agents/diagnoses/ for review.

Nothing here touches a target. Observations are facts you gathered yourself.

Usage
-----
    # the pattern library, with observations you already have
    python scripts/en3l_diagnose.py "Burp shows no traffic from the app" \
        --observations-file obs.json

    # ask the model for hypotheses too (needs a configured AI backend)
    python scripts/en3l_diagnose.py "login fails with a certificate error" --use-llm

    # print the reasoning as a narrative instead of JSON
    python scripts/en3l_diagnose.py "..." --observations-file obs.json --narrative

observations.json maps hypothesis ids to what you saw::

    {"reachable": "device connected ok", "tls_version": "SSLProtocolException ..."}

Exit codes: 0 = a root cause was confirmed, 1 = no cause confirmed (a test plan or
a refuted differential was returned), 2 = bad usage.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from utils.shared.en3l_agent import En3LAgent  # noqa: E402


def _load_observations(path: str | None) -> dict[str, str]:
    if not path:
        return {}
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("observations file must be a JSON object of id -> observation")
    return {str(k): str(v) for k, v in data.items()}


def _model_client(enabled: bool):
    if not enabled:
        return None
    from utils.shared.ai_assistant import PentestAI  # imported lazily: needs the backend config

    return PentestAI()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("problem", help="the stuck problem, in one or two sentences")
    parser.add_argument("--workspace", default=str(REPO_ROOT / "output_directory"),
                        help="workspace whose .agents/diagnoses/ receives the record")
    parser.add_argument("--observations-file", help="JSON object of hypothesis id -> observation")
    parser.add_argument("--context-file", help="optional JSON object of context (proxy, version, ...)")
    parser.add_argument("--use-llm", action="store_true", help="ask the model for hypotheses")
    parser.add_argument("--narrative", action="store_true", help="print the step-by-step narrative")
    args = parser.parse_args(argv)

    try:
        observations = _load_observations(args.observations_file)
        context = {}
        if args.context_file:
            with open(args.context_file, encoding="utf-8") as handle:
                context = json.load(handle)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    agent = En3LAgent(args.workspace)
    record = agent.diagnose(
        args.problem,
        context=context,
        observations=observations,
        ai_client=_model_client(args.use_llm),
    )

    if args.narrative:
        sys.stdout.write("\n".join(record["narrative"]) + "\n")
    else:
        sys.stdout.write(json.dumps(record, indent=2, ensure_ascii=False) + "\n")
    sys.stderr.write(f"record: {record['artifact_path']}\n")
    return 0 if record.get("root_cause") else 1


if __name__ == "__main__":
    raise SystemExit(main())
