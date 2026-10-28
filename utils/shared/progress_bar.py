from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Any

from .validators import Validator
from .view_modes import VIEW_MODE_NETWORK


def token_usage_snapshot(ai_client: Any | None) -> dict[str, int]:
    """Token usage an AI client reports, in the shape the surfaces render.

    One helper for every progress snapshot: the modules used to hard-code zeros
    here, so four modules spent tokens behind a counter that read 0.
    """
    empty = {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
    if ai_client is None or not hasattr(ai_client, "get_token_usage_snapshot"):
        return empty
    try:
        usage = ai_client.get_token_usage_snapshot() or {}
    except Exception:  # a broken client must not break the progress screen
        return empty
    input_tokens = int(usage.get("input_tokens", 0) or 0)
    output_tokens = int(usage.get("output_tokens", 0) or 0)
    return {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": int(usage.get("total_tokens", input_tokens + output_tokens) or 0),
    }


def model_name_from(ai_client: Any | None) -> str:
    """The backend/model label for the usage rail, empty when unknown."""
    if ai_client is None or not hasattr(ai_client, "get_runtime_summary_snapshot"):
        return ""
    try:
        summary = ai_client.get_runtime_summary_snapshot() or {}
    except Exception:
        return ""
    model = str(summary.get("model") or "").strip()
    backend = str(summary.get("backend") or "").strip()
    if model and backend:
        return f"{model}"
    return model or backend


class ProgressBar(Validator):
    """Thread-safe internal scan progress tracker for OpenTUI displays."""

    def __init__(self) -> None:
        super().__init__()
        self.total_scanned = 0
        self.total_hosts = 0
        self.live_hosts: set[str] = set()
        self.unresponsive_hosts: set[str] = set()
        self.mode = "scan"
        self.subnet = ""
        self.interface = ""
        self.status_message = "Preparing scan..."
        self.last_scanned_ip = ""
        self.started_at = time.monotonic()
        self.finished = False
        self.interrupted = False
        self.recent_live: deque[str] = deque(maxlen=18)
        self.recent_unresponsive: deque[str] = deque(maxlen=18)
        self.token_usage = {
            "input_tokens": 0,
            "output_tokens": 0,
            "total_tokens": 0,
        }
        self._lock = threading.Lock()
        self._ai_client: Any | None = None

    def configure(self, *, mode: str, subnet: str, interface: str) -> None:
        with self._lock:
            self.mode = mode
            self.subnet = subnet
            self.interface = interface
            self.status_message = "Preparing scan..."
            self.last_scanned_ip = ""
            self.started_at = time.monotonic()
            self.finished = False
            self.interrupted = False
            self.total_scanned = 0
            self.total_hosts = 0
            self.live_hosts.clear()
            self.unresponsive_hosts.clear()
            self.recent_live.clear()
            self.recent_unresponsive.clear()
            self.token_usage = {
                "input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
            }

    def set_total_hosts(self, total: int) -> None:
        with self._lock:
            self.total_hosts = max(0, int(total))

    def set_status_message(self, message: str) -> None:
        with self._lock:
            self.status_message = str(message or "")

    def set_token_usage(self, input_tokens: int = 0, output_tokens: int = 0) -> None:
        with self._lock:
            self.token_usage["input_tokens"] = max(0, int(input_tokens or 0))
            self.token_usage["output_tokens"] = max(0, int(output_tokens or 0))
            self.token_usage["total_tokens"] = (
                self.token_usage["input_tokens"] + self.token_usage["output_tokens"]
            )

    def attach_ai_usage(self, ai_client: Any | None) -> None:
        """Mirror an AI client's token usage onto the bar's snapshot.

        The internal sweep reports host counts; without this call the screen showed
        a token counter that could only ever read zero.
        """
        self._ai_client = ai_client
        self.refresh_ai_usage()

    def refresh_ai_usage(self) -> None:
        """Re-read the attached client, so the rail tracks the run instead of a
        one-off copy taken before it started."""
        if self._ai_client is None:
            return
        usage = token_usage_snapshot(self._ai_client)
        self.set_token_usage(
            input_tokens=int(usage.get("input_tokens", 0) or 0),
            output_tokens=int(usage.get("output_tokens", 0) or 0),
        )

    def mark_finished(self, *, interrupted: bool = False) -> None:
        with self._lock:
            self.finished = True
            self.interrupted = bool(interrupted)
            if interrupted:
                self.status_message = "Scan interrupted. Review partial results below."
            else:
                self.status_message = "Scan completed. Review responsive and unresponsive hosts below."

    def _append_recent(self, bucket: deque[str], ip: str) -> None:
        if ip in bucket:
            try:
                bucket.remove(ip)
            except ValueError:
                pass
        bucket.appendleft(ip)

    def update_ips(
        self,
        filename: str,
        mode: str,
        ip: str,
        is_alive: bool,
        save_file: Callable[[str, str], Any],
        generate_filename: Callable[[str, bool, str], str],
        existing_unresponsive_ips: set,
    ) -> None:
        """Update scan progress and persist live/unresponsive host outputs."""
        filename_ = generate_filename(mode, is_alive, filename)

        if is_alive:
            save_file(filename_, ip)
        else:
            should_save = mode == "scan" or (mode == "resume" and ip not in existing_unresponsive_ips)
            if should_save:
                save_file(filename_, ip)
                if mode == "resume":
                    existing_unresponsive_ips.add(ip)

        with self._lock:
            if is_alive:
                self.live_hosts.add(ip)
                self._append_recent(self.recent_live, ip)
            else:
                self.unresponsive_hosts.add(ip)
                self._append_recent(self.recent_unresponsive, ip)
            self.total_scanned += 1
            self.last_scanned_ip = ip
            host_state = "responsive" if is_alive else "unresponsive"
            self.status_message = f"Scanned {ip} — marked {host_state}."

    def snapshot(self) -> dict[str, Any]:
        self.refresh_ai_usage()
        with self._lock:
            elapsed = max(0.0, time.monotonic() - self.started_at)
            total_hosts = max(0, self.total_hosts)
            total_scanned = max(0, self.total_scanned)
            progress_ratio = (total_scanned / total_hosts) if total_hosts else 0.0
            return {
                "view_mode": VIEW_MODE_NETWORK,
                "mode": self.mode,
                "subnet": self.subnet,
                "interface": self.interface,
                "status_message": self.status_message,
                "last_scanned_ip": self.last_scanned_ip,
                "total_scanned": total_scanned,
                "total_hosts": total_hosts,
                "live_count": len(self.live_hosts),
                "unresponsive_count": len(self.unresponsive_hosts),
                "recent_live": list(self.recent_live),
                "recent_unresponsive": list(self.recent_unresponsive),
                "token_usage": dict(self.token_usage),
                "model": model_name_from(self._ai_client),
                "progress_ratio": progress_ratio,
                "elapsed_seconds": elapsed,
                "finished": self.finished,
                "interrupted": self.interrupted,
            }
