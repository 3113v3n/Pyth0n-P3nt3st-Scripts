from __future__ import annotations

import argparse
import os
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Serve the En3L OpenWebUI-style AI telemetry dashboard for this project."
    )
    parser.add_argument(
        "--workspace",
        default=os.getcwd(),
        help="Project workspace that contains .openwebui/ and .ai_telemetry/",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host")
    parser.add_argument("--port", default=8765, type=int, help="Bind port")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    workspace = Path(args.workspace).resolve()
    dashboard_path = workspace / ".openwebui" / "ai_runtime_dashboard.html"
    telemetry_path = workspace / ".ai_telemetry" / "latest_run.json"

    if not dashboard_path.exists():
        raise SystemExit(
            f"Dashboard not found: {dashboard_path}. Run a monitored module execution first."
        )
    if not telemetry_path.exists():
        raise SystemExit(
            f"Telemetry JSON not found: {telemetry_path}. Run a monitored module execution first."
        )

    handler = partial(SimpleHTTPRequestHandler, directory=str(workspace))
    server = ThreadingHTTPServer((args.host, args.port), handler)
    url = f"http://{args.host}:{args.port}/.openwebui/ai_runtime_dashboard.html"
    print(f"Serving En3L OpenWebUI telemetry dashboard from {workspace}")
    print(f"Dashboard URL: {url}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
