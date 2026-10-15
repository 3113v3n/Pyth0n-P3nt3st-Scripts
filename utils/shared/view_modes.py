"""Canonical view modes for the OpenTUI progress display.

The progress viewer renders a different layout per kind of work, and the layout
is chosen from the ``view_mode`` key of the progress snapshot the module
publishes. Before this module existed the renderer hard-coded a fallback of
``"scan"``, which meant *every* module that did not explicitly opt in rendered
the internal-network layout — a mobile APK scan showed "Responsive Hosts",
"Unresponsive Hosts", "Subnet" and "Interface" panels filled with mobile values.

Every progress snapshot must therefore declare its mode explicitly:

``VIEW_MODE_NETWORK``
    Internal network discovery: responsive/unresponsive host panels, subnet and
    interface context. Published by ``utils/shared/progress_bar.py``.

``VIEW_MODE_AGENT``
    The autonomous agent loop: step counter, active tool, token budget.
    Published by ``agent/pentest_agent.py``.

``VIEW_MODE_TASK``
    Everything else — mobile static analysis, vulnerability analysis, password
    operations, external pipeline phases. A single task with a status, a
    progress meter, an item counter and a recent-activity list.

Anything that publishes no ``view_mode`` at all falls back to
``VIEW_MODE_TASK``, never to the network layout: a module must opt *in* to a
specialised view, it must not inherit one by omission.
"""

from __future__ import annotations

VIEW_MODE_AGENT = "agent"
VIEW_MODE_NETWORK = "network_scan"
VIEW_MODE_TASK = "task"

ALL_VIEW_MODES = (VIEW_MODE_AGENT, VIEW_MODE_NETWORK, VIEW_MODE_TASK)


def normalize_view_mode(value: object) -> str:
    """Return a known view mode, defaulting to the generic task layout.

    Legacy aliases are accepted so older snapshots keep working:
    ``scan``/``network``/``internal`` map to the network layout.
    """
    mode = str(value or "").strip().lower()
    if mode in {VIEW_MODE_AGENT, "agent_console"}:
        return VIEW_MODE_AGENT
    if mode in {VIEW_MODE_NETWORK, "scan", "network", "internal"}:
        return VIEW_MODE_NETWORK
    return VIEW_MODE_TASK


def progress_layout_for(snapshot: object) -> str:
    """Return the layout the OpenTUI progress renderer will use.

    This is the single decision point the renderer branches on, so it is also
    the assertion point for regression tests: a mobile/VA/credential/external
    snapshot must never resolve to :data:`VIEW_MODE_NETWORK`.
    """
    if not isinstance(snapshot, dict):
        return VIEW_MODE_TASK
    return normalize_view_mode(snapshot.get("view_mode"))
