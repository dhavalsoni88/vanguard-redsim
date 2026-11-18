"""SQLite run log for scenario fires and scorecards."""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


class RunStore:
    def __init__(self, data_dir: Path) -> None:
        self.path = Path(data_dir) / "redsim.db"
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._init()

    def _init(self) -> None:
        c = self._conn
        c.execute(
            """CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                started_at REAL,
                finished_at REAL,
                total INTEGER,
                hits INTEGER,
                misses INTEGER,
                coverage_pct REAL,
                scorecard_json TEXT
            )"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS scenario_results (
                run_id TEXT,
                scenario_id TEXT,
                outcome TEXT,
                technique TEXT,
                fire_status TEXT,
                latency_s REAL,
                result_json TEXT,
                ts REAL
            )"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS events (
                run_id TEXT,
                scenario_id TEXT,
                stage TEXT,
                message TEXT,
                ts REAL
            )"""
        )
        c.commit()

    def add_event(self, run_id: str, scenario_id: str, stage: str, message: str) -> None:
        self._conn.execute(
            "INSERT INTO events (run_id, scenario_id, stage, message, ts) VALUES (?,?,?,?,?)",
            (run_id, scenario_id, stage, message, time.time()),
        )
        self._conn.commit()

    def save_result(self, run_id: str, result: Dict[str, Any]) -> None:
        self._conn.execute(
            """INSERT INTO scenario_results
               (run_id, scenario_id, outcome, technique, fire_status, latency_s, result_json, ts)
               VALUES (?,?,?,?,?,?,?,?)""",
            (
                run_id,
                result.get("scenario_id"),
                result.get("outcome"),
                result.get("technique"),
                (result.get("fire") or {}).get("status"),
                result.get("detection_latency_s"),
                json.dumps(result),
                time.time(),
            ),
        )
        self._conn.commit()

    def save_scorecard(self, card: Dict[str, Any]) -> None:
        self._conn.execute(
            """INSERT OR REPLACE INTO runs
               (run_id, started_at, finished_at, total, hits, misses, coverage_pct, scorecard_json)
               VALUES (?,?,?,?,?,?,?,?)""",
            (
                card.get("run_id"),
                card.get("started_at"),
                time.time(),
                card.get("total"),
                card.get("hits"),
                card.get("misses"),
                card.get("coverage_pct"),
                json.dumps(card),
            ),
        )
        self._conn.commit()

    def recent_runs(self, limit: int = 20) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT run_id, started_at, total, hits, misses, coverage_pct FROM runs "
            "ORDER BY started_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        row = self._conn.execute(
            "SELECT scorecard_json FROM runs WHERE run_id=?", (run_id,)
        ).fetchone()
        return json.loads(row["scorecard_json"]) if row else None
