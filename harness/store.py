"""SQLite run log for scenario fires and scorecards."""
from __future__ import annotations

import json
import sqlite3
import statistics
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


def is_scored(result: Dict[str, Any]) -> bool:
    """True when a stored result says something about the sensor.

    Older runs recorded a MISS even when the attack never went out; those don't count.
    """
    if result.get("outcome") == "MISS":
        return result["fire"]["status"] == "FIRED" and bool(result.get("expected"))
    return result.get("outcome") in ("HIT", "PARTIAL")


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
            "SELECT run_id, started_at, total, hits, misses, coverage_pct, scorecard_json "
            "FROM runs ORDER BY started_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            results = json.loads(d.pop("scorecard_json") or "{}").get("results", [])
            scored = [x for x in results if is_scored(x)]
            lat = [x["detection_latency_s"] for x in scored
                   if x.get("detection_latency_s") is not None]
            d["label"] = results[0]["scenario_name"] if len(results) == 1 else f"{len(results)} attacks"
            d["scored"] = len(scored)
            d["seen"] = sum(1 for x in scored if x["outcome"] == "HIT")
            d["not_fired"] = sum(1 for x in results if x["fire"]["status"] != "FIRED"
                                 and x["outcome"] != "STOPPED" and not is_scored(x))
            d["median_latency_s"] = round(statistics.median(lat), 1) if lat else None
            out.append(d)
        return out

    def results_since(self, since: float) -> List[Dict[str, Any]]:
        """Scored results, newest first, each with its run_id and ts."""
        rows = self._conn.execute(
            "SELECT run_id, ts, result_json FROM scenario_results WHERE ts >= ? ORDER BY ts DESC",
            (since,),
        ).fetchall()
        out = [{**json.loads(r["result_json"]), "run_id": r["run_id"], "ts": r["ts"]} for r in rows]
        return [r for r in out if is_scored(r)]

    def run_events(self, run_id: str) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT scenario_id, stage, message, ts FROM events WHERE run_id=? ORDER BY rowid",
            (run_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        row = self._conn.execute(
            "SELECT scorecard_json FROM runs WHERE run_id=?", (run_id,)
        ).fetchone()
        return json.loads(row["scorecard_json"]) if row else None
