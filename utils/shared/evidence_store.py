from __future__ import annotations

import json
import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from utils.shared.project_meta import AI_WORKSPACE_DIRNAME

_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HOST_PORT_RE = re.compile(r"\b([A-Za-z0-9._-]+):(\d{1,5})\b")
_TEXT_SUFFIXES = {".txt", ".md", ".json", ".csv", ".html", ".xml", ".gnmap"}


class EvidenceStore:
    """SQLite-backed evidence store for En3L autonomy state.

    The store intentionally favors deterministic structured queries over fuzzy
    retrieval. It records low-level evidence extracted from module artifacts and
    primitive validation tools, then exposes small query helpers the agent can
    use during planning.
    """

    def __init__(self, workspace: str | Path, db_path: str | Path | None = None) -> None:
        self.workspace = Path(workspace).resolve()
        default_db = self.workspace / AI_WORKSPACE_DIRNAME / "evidence.db"
        self.db_path = Path(db_path).resolve() if db_path else default_db
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @staticmethod
    def _utc_now_iso() -> str:
        return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _init_db(self) -> None:
        connection = self._connect()
        try:
            with connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS evidence (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        run_id TEXT NOT NULL,
                        module TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        value TEXT NOT NULL,
                        confidence REAL NOT NULL DEFAULT 0.5,
                        source_path TEXT,
                        data_json TEXT NOT NULL DEFAULT '{}',
                        observed_at TEXT NOT NULL,
                        UNIQUE(run_id, module, kind, value, source_path)
                    );

                    CREATE INDEX IF NOT EXISTS idx_evidence_kind ON evidence(kind);
                    CREATE INDEX IF NOT EXISTS idx_evidence_module ON evidence(module);
                    CREATE INDEX IF NOT EXISTS idx_evidence_observed_at ON evidence(observed_at DESC);
                    """
                )
        finally:
            connection.close()

    def add_records(self, *, run_id: str, module: str, records: list[dict[str, Any]]) -> int:
        if not records:
            return 0
        inserted = 0
        observed_at = self._utc_now_iso()
        connection = self._connect()
        try:
            with connection:
                for record in records:
                    kind = str(record.get("kind", "") or "").strip().lower()
                    value = str(record.get("value", "") or "").strip()
                    if not kind or not value:
                        continue
                    payload = dict(record.get("data") or {})
                    confidence = float(record.get("confidence", 0.5) or 0.5)
                    source_path = str(record.get("source_path", "") or "").strip() or None
                    cursor = connection.execute(
                        """
                        INSERT OR IGNORE INTO evidence (
                            run_id, module, kind, value, confidence, source_path, data_json, observed_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            str(run_id or "unknown"),
                            str(module or "unknown"),
                            kind,
                            value,
                            confidence,
                            source_path,
                            json.dumps(payload, ensure_ascii=False, sort_keys=True),
                            observed_at,
                        ),
                    )
                    inserted += int(cursor.rowcount or 0)
        finally:
            connection.close()
        return inserted

    def query(
        self,
        *,
        kind: str | None = None,
        module: str | None = None,
        value: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if kind:
            clauses.append("kind = ?")
            params.append(str(kind).strip().lower())
        if module:
            clauses.append("module = ?")
            params.append(str(module).strip().lower())
        if value:
            clauses.append("value LIKE ?")
            params.append(f"%{str(value).strip()}%")

        sql = "SELECT * FROM evidence"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY observed_at DESC, id DESC LIMIT ?"
        params.append(max(1, min(int(limit or 20), 100)))

        connection = self._connect()
        try:
            rows = connection.execute(sql, params).fetchall()
        finally:
            connection.close()
        return [self._row_to_dict(row) for row in rows]

    def summary_by_kind(self, *, module: str | None = None) -> dict[str, int]:
        sql = "SELECT kind, COUNT(*) AS count FROM evidence"
        params: list[Any] = []
        if module:
            sql += " WHERE module = ?"
            params.append(str(module).strip().lower())
        sql += " GROUP BY kind ORDER BY count DESC, kind ASC"
        connection = self._connect()
        try:
            rows = connection.execute(sql, params).fetchall()
        finally:
            connection.close()
        return {str(row["kind"]): int(row["count"] or 0) for row in rows}

    def ingest_artifact(self, *, module: str, run_id: str, artifact_path: str | Path) -> int:
        path = Path(artifact_path).expanduser()
        if not path.is_absolute():
            path = (self.workspace / path).resolve()
        if not path.exists():
            return 0

        targets: list[Path] = []
        if path.is_dir():
            for candidate in path.rglob("*"):
                if candidate.is_file() and candidate.suffix.lower() in _TEXT_SUFFIXES:
                    targets.append(candidate)
        elif path.is_file():
            targets.append(path)

        inserted = 0
        for target in targets:
            records = self._records_from_artifact(module=str(module), run_id=str(run_id), artifact_path=target)
            inserted += self.add_records(run_id=str(run_id), module=str(module), records=records)
        return inserted

    def _records_from_artifact(self, *, module: str, run_id: str, artifact_path: Path) -> list[dict[str, Any]]:
        suffix = artifact_path.suffix.lower()
        records: list[dict[str, Any]] = []
        source_path = self._display_path(artifact_path)

        records.append(
            {
                "kind": "report_artifact",
                "value": source_path,
                "data": {
                    "name": artifact_path.name,
                    "suffix": suffix,
                    "module": module,
                },
                "confidence": 1.0,
                "source_path": source_path,
            }
        )

        if suffix == ".json":
            records.extend(self._records_from_json(module=module, source_path=source_path, artifact_path=artifact_path))

        try:
            text = artifact_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return records

        lines = [line.strip() for line in text.splitlines() if line.strip()]
        lowered_name = artifact_path.name.lower()

        for url in sorted({match.rstrip('.,)') for match in _URL_RE.findall(text)}):
            records.append(
                {
                    "kind": "url",
                    "value": url,
                    "data": {"module": module, "source": artifact_path.name},
                    "confidence": 0.8,
                    "source_path": source_path,
                }
            )

        for ip in sorted(set(_IP_RE.findall(text))):
            records.append(
                {
                    "kind": "asset",
                    "value": ip,
                    "data": {"module": module, "source": artifact_path.name},
                    "confidence": 0.75,
                    "source_path": source_path,
                }
            )

        for host, port_text in sorted(set(_HOST_PORT_RE.findall(text))):
            try:
                port = int(port_text)
            except ValueError:
                continue
            records.append(
                {
                    "kind": "service",
                    "value": f"{host}:{port}",
                    "data": {"host": host, "port": port, "module": module},
                    "confidence": 0.7,
                    "source_path": source_path,
                }
            )

        if "url" in lowered_name:
            for line in lines:
                if line.startswith("http://") or line.startswith("https://"):
                    records.append(
                        {
                            "kind": "url",
                            "value": line,
                            "data": {"module": module, "source": artifact_path.name},
                            "confidence": 0.9,
                            "source_path": source_path,
                        }
                    )
        if "ip" in lowered_name or "host" in lowered_name:
            for line in lines:
                match = _IP_RE.search(line)
                if match:
                    records.append(
                        {
                            "kind": "asset",
                            "value": match.group(0),
                            "data": {"module": module, "source": artifact_path.name},
                            "confidence": 0.9,
                            "source_path": source_path,
                        }
                    )
        return records

    def _records_from_json(self, *, module: str, source_path: str, artifact_path: Path) -> list[dict[str, Any]]:
        try:
            payload = json.loads(artifact_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return []
        records: list[dict[str, Any]] = []
        if isinstance(payload, dict):
            if "application" in payload and "platform" in payload:
                records.append(
                    {
                        "kind": "mobile_summary",
                        "value": str(payload.get("application") or artifact_path.name),
                        "data": payload,
                        "confidence": 0.95,
                        "source_path": source_path,
                    }
                )
            if "recommendations" in payload and isinstance(payload.get("recommendations"), list):
                for item in payload.get("recommendations") or []:
                    if not isinstance(item, dict):
                        continue
                    title = str(item.get("title", "") or "").strip()
                    if not title:
                        continue
                    records.append(
                        {
                            "kind": "attack_path",
                            "value": title,
                            "data": item,
                            "confidence": 0.85,
                            "source_path": source_path,
                        }
                    )
            if "target_domain" in payload:
                records.append(
                    {
                        "kind": "target",
                        "value": str(payload.get("target_domain") or "").strip(),
                        "data": payload,
                        "confidence": 0.8,
                        "source_path": source_path,
                    }
                )
        return records

    def _display_path(self, path: Path) -> str:
        try:
            return str(path.resolve().relative_to(self.workspace))
        except ValueError:
            return str(path.resolve())

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        data = json.loads(str(row["data_json"] or "{}"))
        return {
            "id": int(row["id"]),
            "run_id": str(row["run_id"]),
            "module": str(row["module"]),
            "kind": str(row["kind"]),
            "value": str(row["value"]),
            "confidence": float(row["confidence"] or 0.0),
            "source_path": str(row["source_path"] or ""),
            "observed_at": str(row["observed_at"]),
            "data": data if isinstance(data, dict) else {},
        }
