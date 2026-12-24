"""
Vanguard-RedSim web console — FastAPI server.

Serves a dark single-page console, exposes a small REST API, and streams the
orchestrator's Febel-5 stage events over a WebSocket so the UI can show the live
run on a timeline.

The orchestrator runs synchronously (it sleeps during dwell), so runs execute on a
single worker thread, one after another; the event sink hands frames back to the
event loop with call_soon_threadsafe and the broadcaster fans them out to every
subscribed WebSocket, replaying history to late joiners.

Run:  uvicorn web.server:app --host 0.0.0.0 --port 8077
  or: python cli.py serve
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import shutil
import subprocess
import threading
import time
import traceback
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from fastapi import FastAPI, File, Request, UploadFile, WebSocket
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from config import DEFAULT_HOSTS, get_settings, apply_env_updates, env_file_path, reload_settings
from harness import coverage as coverage_map
from harness.scenarios import load_scenarios
from harness.orchestrator import Orchestrator
from harness.store import RunStore
from harness.inventory import LabInventory, is_private_range
from harness.generators import build_registry
from harness.models import RunScoreCard, Scenario
from web import auth

BASE = Path(__file__).resolve().parent
SCEN_DIR = BASE.parent / "scenarios"

app = FastAPI(title="Vanguard-RedSim Console")
app.add_middleware(auth.RequireSignIn)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")

# One worker = a queue. Two runs at once would credit each other's detections.
_runner = ThreadPoolExecutor(max_workers=1, thread_name_prefix="redsim-run")
_active: Dict[str, dict] = {}  # queued and running runs, oldest first
_jobs: Dict[str, Tuple[threading.Event, Future]] = {}  # how to stop each of them
_HISTORY_DAYS = 30

_loop: Optional[asyncio.AbstractEventLoop] = None


class Broadcaster:
    """In-memory pub/sub with per-run history replay."""

    def __init__(self) -> None:
        self.subs: Dict[str, Set[asyncio.Queue]] = {}
        self.history: Dict[str, List[dict]] = {}

    def register(self, run_id: str) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue()
        self.subs.setdefault(run_id, set()).add(q)
        for frame in self.history.get(run_id, []):
            q.put_nowait(frame)
        return q

    def unregister(self, run_id: str, q: asyncio.Queue) -> None:
        self.subs.get(run_id, set()).discard(q)

    def publish(self, run_id: str, frame: dict) -> None:
        self.history.setdefault(run_id, []).append(frame)
        for q in list(self.subs.get(run_id, set())):
            q.put_nowait(frame)

    def publish_threadsafe(self, run_id: str, frame: dict) -> None:
        if _loop is not None:
            _loop.call_soon_threadsafe(self.publish, run_id, frame)
        else:  # pragma: no cover
            self.publish(run_id, frame)


bc = Broadcaster()


@app.on_event("startup")
async def _startup() -> None:
    global _loop
    _loop = asyncio.get_running_loop()


@app.on_event("shutdown")
async def _shutdown() -> None:
    # Tools run in their own session, so they would outlive the console: stop them and see it done.
    jobs = [asyncio.wrap_future(job) for _, job in _jobs.values()]
    _stop_runs(list(_active))
    if jobs:
        await asyncio.wait(jobs, timeout=5)


# ----------------------------- REST -----------------------------
@app.get("/", response_class=HTMLResponse)
async def index() -> str:
    return (BASE / "templates" / "index.html").read_text(encoding="utf-8")


class PasswordReq(BaseModel):
    password: str
    current: str = ""


def _client(request: Request) -> str:
    return request.client.host if request.client else ""


@app.get("/api/session")
async def api_session(request: Request) -> dict:
    return {"signed_in": auth.signed_in(request), "first_visit": not auth.is_set()}


@app.post("/api/session")
async def api_sign_in(req: PasswordReq, request: Request) -> JSONResponse:
    problem = auth.check(req.password, _client(request))
    return JSONResponse({"error": problem}, status_code=403) if problem else auth.open_session(request)


@app.delete("/api/session")
async def api_sign_out(request: Request) -> JSONResponse:
    return auth.close_session(request)


@app.post("/api/password")
async def api_password(req: PasswordReq, request: Request) -> JSONResponse:
    """Choose the password on the first visit; after that the current one is needed."""
    problem = auth.check(req.current, _client(request)) if auth.is_set() else ""
    if problem:
        return JSONResponse({"error": problem}, status_code=403)
    try:
        auth.set_password(req.password)
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    return auth.open_session(request)


def _inventory(s) -> LabInventory:
    return LabInventory(s.scopes_list, s.egress_mode, getattr(s, "allow_public_targets", False))


def _generators(s) -> dict:
    return build_registry(s, _inventory(s))


def _is_hostname(target: str) -> bool:
    try:
        ipaddress.ip_network(target, strict=False)
        return False
    except ValueError:
        return bool(target)


def _scenario_state(sc: Scenario, gens: dict, s) -> tuple:
    """Could this scenario fire right now? -> (ready|tool|egress|capture|scope, why)."""
    gen = gens.get(sc.generator)
    if gen is None:
        return "tool", f"unknown generator '{sc.generator}'"
    ok, why = gen.tool_available()
    if not ok:
        return "tool", why
    if sc.generator == "external_tool":
        binary = gen._tool_binary(sc)
        if binary and not shutil.which(binary):
            return "tool", f"'{binary}' is not installed"
    if _is_hostname(sc.target):  # answered without DNS, which can hang in a sealed lab
        if s.egress_mode == "sealed" and not sc.allow_egress and sc.target not in s.canary_egress_list:
            return "egress", f"{sc.target} is outside the lab and egress is sealed"
        return "ready", ""
    ok, why = gen.precheck(sc)
    if ok:
        return "ready", ""
    return ("egress" if "egress" in why else "capture" if "pcap" in why.lower() else "scope"), why


def _recent_results(s) -> List[dict]:
    rows = RunStore(s.resolved_data_dir()).results_since(time.time() - _HISTORY_DAYS * 86400)
    # A demo on mock data proves nothing about the real sensor connected later.
    return [r for r in rows if s.ndr_mock or not any(d["url"] == "(mock)" for d in r["matched_detections"])]


@app.get("/api/scenarios")
async def api_scenarios() -> dict:
    scens = load_scenarios(SCEN_DIR, get_settings().hosts)
    s = get_settings()
    gens = _generators(s)
    category = {n: c for (n, c, *_rest) in reversed(coverage_map.ENTRIES)}
    last: Dict[str, dict] = {}
    for r in _recent_results(s):
        last.setdefault(r["scenario_id"], {"outcome": r["outcome"], "ts": r["ts"], "run_id": r["run_id"],
                                           "latency_s": r["detection_latency_s"]})
    states = {sc.id: _scenario_state(sc, gens, s) for sc in scens.values()}
    return {
        "scenarios": [
            {
                "state": states[s.id][0], "why": states[s.id][1], "last": last.get(s.id),
                "category": next((category[d] for d in s.expected_detections if d in category), "Other"),
                "dwell_seconds": s.dwell_seconds,
                "id": s.id, "name": s.name, "technique": s.technique,
                "generator": s.generator, "target": s.target,
                "expected_detections": s.expected_detections, "tags": s.tags,
                "description": s.description,
            }
            for s in scens.values()
        ]
    }


@app.get("/api/doctor")
async def api_doctor() -> dict:
    s = get_settings()
    gens = _generators(s)
    gen_status = {}
    for key, g in gens.items():
        ok, info = g.tool_available()
        gen_status[key] = {"ready": ok, "info": info, "label": getattr(g, "label", key),
                           "optional": getattr(g, "optional", False)}
    from harness.llm_backend import build_backend
    backend = build_backend(s)
    bok, binfo = backend.available()
    return {
        "lab_scopes": s.scopes_list,
        "egress_mode": s.egress_mode,
        "dry_run": s.dry_run,
        "canary_egress_hosts": s.canary_egress_list,
        "allow_flightsim_egress": s.allow_flightsim_egress,
        "default_dwell_seconds": s.default_dwell_seconds,
        "ndr_vendor": getattr(s, "ndr_vendor", "NDR"),
        "ndr_configured": s.ndr_configured,
        "ndr_mock": getattr(s, "ndr_mock", False),
        "generators": gen_status,
        "explain_default": s.explain_default,
        "llm_backend": backend.name,
        "llm_ready": bok,
        "llm_info": binfo,
        "model_tiers": {"simple": s.model_simple, "moderate": s.model_moderate, "complex": s.model_complex},
    }


@app.get("/api/lab")
async def api_lab() -> dict:
    """The machines scenarios aim at, and the limits every attack is held to."""
    s = get_settings()
    inv = _inventory(s)
    raw = load_scenarios(SCEN_DIR, {}).values()  # names left in, to see who uses what
    return {
        "hosts": [{"name": name, "address": address, "allowed": inv.check_scope(address).ok,
                   "used_by": [sc.name for sc in raw if "{%s}" % name in f"{sc.target} {sc.params}"]}
                  for name, address in s.hosts.items()],
        "lab_domain": s.lab_domain,
        "lab_user": s.lab_user,
        "lab_password": "********" if s.lab_password else "",
        "lab_scopes": "\n".join(s.scopes_list),
        "egress_mode": s.egress_mode,
        "allow_public_targets": s.allow_public_targets,
        "canary_egress_hosts": ", ".join(s.canary_egress_list),
        "allow_flightsim_egress": s.allow_flightsim_egress,
        "dry_run": s.dry_run,
        "env_file": str(env_file_path()),
    }


class CheckReq(BaseModel):
    address: str


# Not async: looking up a name can hang in a sealed lab, and must not hold up the console.
@app.post("/api/lab/check")
def api_lab_check(req: CheckReq) -> dict:
    chk = _inventory(get_settings()).check_scope(req.address.strip())
    return {"ok": chk.ok, "reason": chk.reason}


@app.post("/api/lab/ping")
def api_lab_ping() -> dict:
    """Which lab hosts answer. Sends a ping to each allowed one, so never while a run is scored."""
    s = get_settings()
    if s.dry_run:
        return {"error": "Dry run is on, so nothing is sent"}
    if _active:
        return {"error": "Wait for the run to end: the sensor could mistake these pings for its attack"}
    nmap = shutil.which(s.nmap_path)
    if not nmap:
        return {"error": "This needs nmap, which is not installed"}
    inv = _inventory(s)
    # shortcut: IPv4 hosts only, add a second nmap -6 call when a lab uses IPv6
    ask = [a for n, a in s.hosts.items() if n != "replay_source" and "/" not in a and ":" not in a
           and inv.check_scope(a).ok]
    if not ask:
        return {"error": "No lab host is inside the allowed ranges"}
    try:
        out = subprocess.run([nmap, "-sn", "-n", "-oG", "-", *ask], capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return {"error": "nmap gave no answer within a minute"}
    if out.returncode:
        return {"error": f"nmap failed: {out.stderr.strip()[-200:]}"}
    up = set(re.findall(r"^Host: (\S+) .*Status: Up", out.stdout, re.M))
    return {"answers": {a: a in up for a in ask}}


# where each CLI stores its subscription OAuth session (service runs as root)
_SESSION_TARGETS = {
    "claude_code": ("~/.claude", ".credentials.json"),
    "codex": ("~/.codex", "auth.json"),
}


def _session_file(backend: str):
    tgt = _SESSION_TARGETS.get(backend)
    if not tgt:
        return None
    import pathlib
    return pathlib.Path(os.path.expanduser(tgt[0])) / tgt[1]


def _session_present(backend: str):
    fp = _session_file(backend)
    try:
        return bool(fp and fp.exists())
    except Exception:
        return None


def _backend_probe() -> Dict[str, Any]:
    """Live readiness of each AI backend, independent of which one is active —
    so the Settings UI can show 'Claude: ready / Codex: not found' at a glance."""
    from harness.llm_backend import ClaudeCodeBackend, CodexBackend
    s = get_settings()
    out = {}
    auth = {"claude_code": (getattr(s, "claude_auth", "subscription"), bool(getattr(s, "anthropic_api_key", None))),
            "codex": (getattr(s, "codex_auth", "subscription"), bool(getattr(s, "openai_api_key", None)))}
    for key, be in (("claude_code", ClaudeCodeBackend(s)), ("codex", CodexBackend(s))):
        ok, info = be.available()
        method, has_key = auth[key]
        out[key] = {"ready": ok, "info": info, "auth": method, "has_key": has_key,
                    "session": _session_present(key)}
    return out


@app.get("/api/settings")
async def api_settings_get() -> dict:
    """Current editable AI-backend settings + live readiness of each backend."""
    s = get_settings()
    return {
        "llm_backend": s.llm_backend,
        "claude_cli": s.claude_cli,
        "model_simple": s.model_simple,
        "model_moderate": s.model_moderate,
        "model_complex": s.model_complex,
        "codex_cli": s.codex_cli,
        "codex_model_simple": s.codex_model_simple,
        "codex_model_moderate": s.codex_model_moderate,
        "codex_model_complex": s.codex_model_complex,
        "claude_auth": getattr(s, "claude_auth", "subscription"),
        "anthropic_api_key": "********" if getattr(s, "anthropic_api_key", None) else "",
        "codex_auth": getattr(s, "codex_auth", "subscription"),
        "openai_api_key": "********" if getattr(s, "openai_api_key", None) else "",
        "explain_default": s.explain_default,
        "llm_timeout": s.llm_timeout,
        "guardrails_enabled": s.guardrails_enabled,
        "loop_threshold": s.loop_threshold,
        "max_llm_calls": s.max_llm_calls,
        "max_tokens_per_run": s.max_tokens_per_run,
        "run_ttl_seconds": s.run_ttl_seconds,
        "backends": _backend_probe(),
        # NDR detection source (vendor-neutral)
        "ndr_vendor": getattr(s, "ndr_vendor", "NDR"),
        "ndr_base_url": s.ndr_base_url or "",
        "ndr_api_version": s.ndr_api_version,
        "ndr_token": "********" if s.ndr_token else "",   # never echo the secret back
        "ndr_client_id": s.ndr_client_id or "",
        "ndr_client_secret": "********" if s.ndr_client_secret else "",
        "ndr_verify_tls": s.ndr_verify_tls,
        "ndr_mock": s.ndr_mock,
        "ndr_configured": s.ndr_configured,
    }


class SettingsReq(BaseModel):
    llm_backend: Optional[str] = None
    claude_cli: Optional[str] = None
    model_simple: Optional[str] = None
    model_moderate: Optional[str] = None
    model_complex: Optional[str] = None
    codex_cli: Optional[str] = None
    codex_model_simple: Optional[str] = None
    codex_model_moderate: Optional[str] = None
    codex_model_complex: Optional[str] = None
    claude_auth: Optional[str] = None
    anthropic_api_key: Optional[str] = None
    codex_auth: Optional[str] = None
    openai_api_key: Optional[str] = None
    explain_default: Optional[bool] = None
    llm_timeout: Optional[int] = None
    guardrails_enabled: Optional[bool] = None
    loop_threshold: Optional[int] = None
    max_llm_calls: Optional[int] = None
    max_tokens_per_run: Optional[int] = None
    run_ttl_seconds: Optional[int] = None
    # NDR detection source
    ndr_vendor: Optional[str] = None
    ndr_base_url: Optional[str] = None
    ndr_api_version: Optional[str] = None
    ndr_token: Optional[str] = None
    ndr_client_id: Optional[str] = None
    ndr_client_secret: Optional[str] = None
    ndr_verify_tls: Optional[bool] = None
    ndr_mock: Optional[bool] = None
    # Lab machines and limits
    lab_hosts: Optional[Dict[str, str]] = None
    lab_domain: Optional[str] = None
    lab_user: Optional[str] = None
    lab_password: Optional[str] = None
    lab_scopes: Optional[str] = None
    egress_mode: Optional[str] = None
    allow_public_targets: Optional[bool] = None
    canary_egress_hosts: Optional[str] = None
    allow_flightsim_egress: Optional[bool] = None
    dry_run: Optional[bool] = None


# field name -> (.env key, type)
_SETTINGS_ENV = {
    "llm_backend": "REDSIM_LLM_BACKEND",
    "claude_cli": "REDSIM_CLAUDE_CLI",
    "model_simple": "REDSIM_MODEL_SIMPLE",
    "model_moderate": "REDSIM_MODEL_MODERATE",
    "model_complex": "REDSIM_MODEL_COMPLEX",
    "codex_cli": "REDSIM_CODEX_CLI",
    "codex_model_simple": "REDSIM_CODEX_MODEL_SIMPLE",
    "codex_model_moderate": "REDSIM_CODEX_MODEL_MODERATE",
    "codex_model_complex": "REDSIM_CODEX_MODEL_COMPLEX",
    "claude_auth": "REDSIM_CLAUDE_AUTH",
    "anthropic_api_key": "ANTHROPIC_API_KEY",
    "codex_auth": "REDSIM_CODEX_AUTH",
    "openai_api_key": "OPENAI_API_KEY",
    "explain_default": "REDSIM_EXPLAIN_DEFAULT",
    "llm_timeout": "REDSIM_LLM_TIMEOUT",
    "guardrails_enabled": "REDSIM_GUARDRAILS",
    "loop_threshold": "REDSIM_LOOP_THRESHOLD",
    "max_llm_calls": "REDSIM_MAX_LLM_CALLS",
    "max_tokens_per_run": "REDSIM_MAX_TOKENS_PER_RUN",
    "run_ttl_seconds": "REDSIM_RUN_TTL",
    "ndr_vendor": "REDSIM_NDR_VENDOR",
    "ndr_base_url": "NDR_BASE_URL",
    "ndr_api_version": "NDR_API_VERSION",
    "ndr_token": "NDR_API_TOKEN",
    "ndr_client_id": "NDR_CLIENT_ID",
    "ndr_client_secret": "NDR_CLIENT_SECRET",
    "ndr_verify_tls": "NDR_VERIFY_TLS",
    "ndr_mock": "NDR_MOCK",
    "lab_hosts": "REDSIM_LAB_HOSTS",
    "lab_domain": "REDSIM_LAB_DOMAIN",
    "lab_user": "REDSIM_LAB_USER",
    "lab_password": "REDSIM_LAB_PASSWORD",
    "lab_scopes": "REDSIM_LAB_SCOPES",
    "egress_mode": "REDSIM_EGRESS_MODE",
    "allow_public_targets": "REDSIM_ALLOW_PUBLIC_TARGETS",
    "canary_egress_hosts": "REDSIM_CANARY_EGRESS_HOSTS",
    "allow_flightsim_egress": "REDSIM_FLIGHTSIM_EGRESS",
    "dry_run": "REDSIM_DRY_RUN",
}
_VALID_BACKENDS = {"none", "claude_code", "codex"}
# secret fields: a masked value ('****') echoed from GET must NOT overwrite the stored secret
_SECRET_FIELDS = {"ndr_token", "ndr_client_secret", "anthropic_api_key", "openai_api_key", "lab_password"}


def _words(text: str) -> List[str]:
    return list(dict.fromkeys(re.split(r"[\s,]+", text.strip()))) if text.strip() else []


def _clean_lab(data: dict, s) -> None:
    """Check the lab machines and limits in `data`, and put them in the form .env keeps.

    These decide what may be attacked, so a value that is not understood is refused, never dropped.
    """
    if "lab_hosts" in data:
        hosts = dict(s.hosts)
        for name, address in data["lab_hosts"].items():
            label = name.replace("_", " ").capitalize()
            if name not in hosts:
                raise ValueError(f"there is no lab host called '{name}'")
            is_range = "/" in DEFAULT_HOSTS.get(name, hosts[name])
            try:
                hosts[name] = str(ipaddress.ip_network(address.strip(), strict=False) if is_range
                                  else ipaddress.ip_address(address.strip()))
            except ValueError:
                raise ValueError(f"{label}: '{address}' is not " + (
                    "a range like 192.168.20.0/24" if is_range else "an IP address"))
        data["lab_hosts"] = ",".join(f"{k}={v}" for k, v in hosts.items())
    if "lab_scopes" in data:
        ranges = []
        for text in _words(data["lab_scopes"]):
            try:
                net = ipaddress.ip_network(text, strict=False)
            except ValueError:
                raise ValueError(f"'{text}' is not a range like 192.168.20.0/24")
            if not is_private_range(net) and text not in s.scopes_list:
                raise ValueError(f"{net} is not a private range. If this lab really uses it, "
                                 f"add it to REDSIM_LAB_SCOPES in {env_file_path()} and restart")
            ranges.append(str(net))
        if not ranges:
            raise ValueError("keep at least one allowed range, or turn on dry run to send nothing")
        data["lab_scopes"] = ",".join(dict.fromkeys(ranges))
    if data.get("egress_mode", "sealed") not in {"sealed", "controlled"}:
        raise ValueError("egress_mode is sealed or controlled")
    if "canary_egress_hosts" in data:
        names = _words(data["canary_egress_hosts"])
        for name in names:
            if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?", name):
                raise ValueError(f"'{name}' is not a host name like google.com")
        data["canary_egress_hosts"] = ",".join(names)


@app.post("/api/settings")
async def api_settings_post(req: SettingsReq) -> dict:
    data = req.model_dump(exclude_none=True) if hasattr(req, "model_dump") else req.dict(exclude_none=True)
    if "llm_backend" in data and data["llm_backend"] not in _VALID_BACKENDS:
        return {"error": f"invalid backend '{data['llm_backend']}' (none|claude_code|codex)"}
    try:
        _clean_lab(data, get_settings())
    except ValueError as e:
        return {"error": str(e)}
    if "llm_timeout" in data:
        try:
            data["llm_timeout"] = max(5, int(data["llm_timeout"]))
        except (TypeError, ValueError):
            return {"error": "llm_timeout must be an integer (seconds)"}
    for gk in ("loop_threshold", "max_llm_calls", "max_tokens_per_run", "run_ttl_seconds"):
        if gk in data:
            try:
                data[gk] = max(0, int(data[gk]))
            except (TypeError, ValueError):
                return {"error": f"{gk} must be a whole number (0 = unlimited/off)"}

    updates = {}
    for field, val in data.items():
        env_key = _SETTINGS_ENV.get(field)
        if not env_key:
            continue
        # a masked secret echoed back from GET means "unchanged" — don't clobber it
        if field in _SECRET_FIELDS and isinstance(val, str) and set(val) == {"*"}:
            continue
        if isinstance(val, bool):
            updates[env_key] = "1" if val else "0"
        else:
            updates[env_key] = str(val)

    if not updates:
        return {"error": "nothing to update"}

    try:
        path = apply_env_updates(updates)
    except Exception as e:
        return {"error": f"could not write settings: {e}"}
    reload_settings()

    s = get_settings()
    probe = _backend_probe()
    active = probe.get(s.llm_backend, {"ready": s.llm_backend == "none",
                                       "info": "deterministic KB only"})
    return {
        "ok": True,
        "saved_to": str(path),
        "llm_backend": s.llm_backend,
        "active_backend_ready": active["ready"],
        "active_backend_info": active["info"],
        "backends": probe,
    }


class LogoutReq(BaseModel):
    backend: str  # "claude_code" | "codex"


@app.post("/api/backend/logout")
async def api_backend_logout(req: LogoutReq) -> dict:
    """Disconnect a backend. In api_key mode: clear the stored key. In
    subscription mode: run the CLI's own `logout` so the saved OAuth creds
    are removed on the appliance."""
    s = get_settings()
    be = req.backend
    if be == "claude_code":
        cli, auth, key_env = s.claude_cli, getattr(s, "claude_auth", "subscription"), "ANTHROPIC_API_KEY"
    elif be == "codex":
        cli, auth, key_env = s.codex_cli, getattr(s, "codex_auth", "subscription"), "OPENAI_API_KEY"
    else:
        return {"error": f"unknown backend '{be}'"}

    if auth == "api_key":
        try:
            apply_env_updates({key_env: ""})
        except Exception as e:
            return {"error": f"could not clear key: {e}"}
        reload_settings()
        return {"ok": True, "detail": "API key cleared.", "backends": _backend_probe()}

    # subscription: remove the imported/stored session file AND run `<cli> logout`
    removed = False
    fp = _session_file(be)
    try:
        if fp and fp.exists():
            fp.unlink()
            removed = True
    except Exception:
        pass
    if shutil.which(cli):
        try:
            subprocess.run([cli, "logout"], capture_output=True, text=True, timeout=30)
        except Exception:
            pass
    detail = "logged out" + (" (session file removed)" if removed else "")
    return {"ok": True, "detail": detail, "backends": _backend_probe()}


class ImportSessionReq(BaseModel):
    backend: str
    credentials: str


@app.post("/api/backend/import_session")
async def api_import_session(req: ImportSessionReq) -> dict:
    """Write a subscription OAuth session, obtained by logging in on a machine
    that has a browser, into the CLI's config dir on the appliance — so the
    subscription backend works headless, with no API key and no console login.
    Paste the contents of ~/.claude/.credentials.json (Claude) or
    ~/.codex/auth.json (Codex) from that machine."""
    import json as _json
    if req.backend not in _SESSION_TARGETS:
        return {"error": f"unknown backend '{req.backend}'"}
    raw = (req.credentials or "").strip()
    if not raw:
        return {"error": "paste the session JSON from ~/.claude/.credentials.json or ~/.codex/auth.json"}
    try:
        _json.loads(raw)
    except Exception:
        return {"error": "that doesn't look like valid JSON credentials"}
    fp = _session_file(req.backend)
    try:
        fp.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(fp.parent, 0o700)
        fp.write_text(raw)
        os.chmod(fp, 0o600)
    except Exception as e:
        return {"error": f"could not write session file: {e}"}
    return {"ok": True, "detail": f"session imported to {fp}", "backends": _backend_probe()}


@app.get("/api/runs")
async def api_runs() -> dict:
    s = get_settings()
    store = RunStore(s.resolved_data_dir())
    return {"runs": store.recent_runs(50)}


@app.get("/api/active")
async def api_active() -> dict:
    return {"active": list(_active.values())}


@app.get("/api/runs/{run_id}")
async def api_run_detail(run_id: str) -> dict:
    s = get_settings()
    store = RunStore(s.resolved_data_dir())
    card = store.get_run(run_id)
    if not card:
        return {"error": "There is no run with this id"}
    return {**card, "events": store.run_events(run_id)}


class RunReq(BaseModel):
    scenario_ids: Optional[List[str]] = None
    all: bool = False
    dwell: Optional[int] = None
    explain: Optional[bool] = None
    target: Optional[str] = None       # override destination for this run
    source_ip: Optional[str] = None    # override source (where the generator supports it)
    allow_egress: Optional[bool] = None  # override sealed mode for this run
    tune: Optional[bool] = None        # re-shape traffic until the sensor detects it (null = off)


class CustomRunReq(BaseModel):
    name: str = "Custom run"
    generator: str
    technique: str = ""
    target: str = ""
    source_ip: Optional[str] = None
    allow_egress: Optional[bool] = None
    params: Dict[str, Any] = {}
    expected_detections: List[str] = []
    complexity: str = "moderate"
    dwell: Optional[int] = None
    explain: Optional[bool] = None


def _apply_overrides(sc: Scenario, target: Optional[str],
                     source_ip: Optional[str],
                     allow_egress: Optional[bool] = None) -> Scenario:
    """Return a copy of the scenario with destination/source overrides applied.

    source_ip is wired where the generator can honor it: pcap_reorigin (new_src),
    nmap (-S), and external_tool ({source_ip} substitution). Other generators
    record it but ignore it.
    """
    params = dict(sc.params)
    new_target = target or sc.target
    if source_ip:
        params["source_ip"] = source_ip
        if sc.generator == "pcap_reorigin":
            params["new_src"] = source_ip
        elif sc.generator == "nmap":
            flags = list(params.get("flags", []))
            flags += ["-S", source_ip]
            params["flags"] = flags
    ae = sc.allow_egress if allow_egress is None else bool(allow_egress)
    return replace(sc, target=new_target, params=params, allow_egress=ae)


@app.post("/api/run")
async def api_run(req: RunReq) -> dict:
    scens = load_scenarios(SCEN_DIR, get_settings().hosts)
    if req.all or not req.scenario_ids:
        ids = list(scens.keys())
    else:
        ids = [i for i in req.scenario_ids if i in scens]
    if not ids:
        return {"error": "no valid scenarios"}
    chosen = [_apply_overrides(scens[i], req.target, req.source_ip, req.allow_egress) for i in ids]
    run_id = _enqueue(chosen, req.dwell, req.explain, req.tune)
    return {"run_id": run_id, "scenario_ids": ids}


@app.post("/api/run_custom")
async def api_run_custom(req: CustomRunReq) -> dict:
    if not req.target and req.params.get("pcap") is None:
        return {"error": "target required"}
    sc = Scenario.from_dict({
        "id": "custom-" + uuid.uuid4().hex[:6],
        "name": req.name, "technique": req.technique, "generator": req.generator,
        "target": req.target, "params": req.params,
        "expected_detections": req.expected_detections, "complexity": req.complexity,
    })
    sc = _apply_overrides(sc, None, req.source_ip, req.allow_egress)
    run_id = _enqueue([sc], req.dwell, req.explain)
    return {"run_id": run_id, "scenario_ids": [sc.id]}


def _enqueue(scenarios: List[Scenario], dwell: Optional[int], explain: Optional[bool],
             tune: bool = False) -> str:
    run_id = uuid.uuid4().hex[:12]
    default = get_settings().default_dwell_seconds
    _active[run_id] = {
        "run_id": run_id, "done": 0, "total": len(scenarios), "running": False,
        "label": scenarios[0].name if len(scenarios) == 1 else f"{len(scenarios)} attacks",
    }
    bc.publish(run_id, {
        "type": "start", "run_id": run_id,
        "scenarios": [{"id": s.id, "name": s.name, "technique": s.technique,
                       "target": s.target, "expected_detections": s.expected_detections,
                       "dwell": next(d for d in (dwell, s.dwell_seconds, default) if d is not None)}
                      for s in scenarios],
    })
    stop = threading.Event()
    _jobs[run_id] = (stop, _runner.submit(_launch, run_id, scenarios, dwell, explain, stop, tune))
    return run_id


class StopReq(BaseModel):
    run_id: Optional[str] = None  # none = everything


@app.post("/api/stop")
async def api_stop(req: StopReq) -> dict:
    return {"stopped": _stop_runs([req.run_id] if req.run_id else list(_active))}


def _stop_runs(ids: List[str]) -> List[str]:
    stopped = []
    for run_id in reversed(ids):  # queued ones first, so none starts while we get to it
        run, (stop, job) = _active.get(run_id), _jobs.get(run_id, (None, None))
        if not run or not stop:
            continue  # it finished on its own
        stop.set()
        run["stopping"] = True
        if job.cancel():  # still queued: nothing was sent, nothing to save
            _active.pop(run_id, None)
            _jobs.pop(run_id, None)
            bc.publish(run_id, {"type": "done", "run_id": run_id, "error": "", "scorecard": None})
        stopped.append(run_id)
    return stopped


def _launch(run_id: str, scenarios: List[Scenario], dwell: Optional[int],
            explain: Optional[bool], stop: threading.Event, tune: bool = False) -> None:
    settings = get_settings()
    store = RunStore(settings.resolved_data_dir())

    def sink(rid: str, sid: str, stage: str, message: str) -> None:
        bc.publish_threadsafe(rid, {
            "type": "event", "run_id": rid, "scenario_id": sid,
            "stage": stage, "message": message, "ts": time.time(),
        })

    card = RunScoreCard(run_id=run_id, started_at=time.time())
    error = ""
    _active[run_id]["running"] = True
    try:
        orch = Orchestrator(settings, store=store, event_sink=sink, stop=stop)
        for sc in scenarios:
            if stop.is_set():
                break
            res = orch.run_scenario(sc, run_id=run_id, dwell_override=dwell, explain=explain, tune=tune)
            card.results.append(res)
            _active[run_id]["done"] += 1
            bc.publish_threadsafe(run_id, {"type": "result", "run_id": run_id,
                                           "result": res.to_dict()})
    except Exception as e:  # keep what already ran, and say why the rest did not
        traceback.print_exc()
        error = f"{type(e).__name__}: {e}"
    try:
        if card.results:
            store.save_scorecard(card.to_dict())
    finally:
        _active.pop(run_id, None)
        _jobs.pop(run_id, None)
        bc.publish_threadsafe(run_id, {"type": "done", "run_id": run_id, "error": error,
                                       "scorecard": card.to_dict()})


@app.post("/api/upload_pcap")
async def upload_pcap(file: UploadFile = File(...)) -> dict:
    settings = get_settings()
    updir = settings.resolved_data_dir() / "uploads"
    updir.mkdir(parents=True, exist_ok=True)
    safe = os.path.basename(file.filename or "capture.pcap").replace(" ", "_")
    dest = updir / f"{uuid.uuid4().hex[:8]}_{safe}"
    data = await file.read()
    dest.write_bytes(data)
    return {"path": str(dest), "name": safe, "size": len(data)}


@app.get("/api/coverage")
async def api_coverage() -> dict:
    s = get_settings()
    gens = _generators(s)
    ready = {k: g.tool_available()[0] for k, g in gens.items()}

    # map each detection NAME -> the scenario that claims it, preferring one that
    # could fire right now, so the Coverage page can offer it.
    scens = load_scenarios(SCEN_DIR, get_settings().hosts)
    states = {sc.id: _scenario_state(sc, gens, s) for sc in scens.values()}
    det_to_scenario: Dict[str, str] = {}
    for sc in sorted(scens.values(), key=lambda sc: states[sc.id][0] != "ready"):
        for det in (sc.expected_detections or []):
            det_to_scenario.setdefault(det, sc.id)
    history = coverage_map.detection_history(_recent_results(s))

    entries = []
    fire_now = 0
    for (n, c, a, g, how, st) in coverage_map.ENTRIES:
        sid = det_to_scenario.get(n)
        gready = ready.get(g, False)
        if sid:
            state, why = states[sid]
        else:
            state, why = {"pcap": ("capture", "Replay a capture that contains it"),
                          "behavioral": ("baseline", "The sensor has to learn normal behaviour first"),
                          }.get(st, ("scenario", "No scenario ships for this detection yet"))
        ready_now = state == "ready"
        if ready_now:
            fire_now += 1
        entries.append({
            "name": n, "category": c, "attack": a, "generator": g, "how": how,
            "status": st, "generator_ready": gready,
            "has_scenario": bool(sid), "scenario_id": sid, "ready_now": ready_now,
            "state": state, "why": why, "history": history.get(n, []),
        })
    summary = coverage_map.summarize(ready)
    summary["with_scenario"] = sum(1 for e in entries if e["has_scenario"])
    summary["fire_now"] = fire_now
    return {"entries": entries, "summary": summary}


@app.get("/api/stats")
async def api_stats() -> dict:
    s = get_settings()
    gens = _generators(s)
    agents = {}
    for key, g in gens.items():
        ok, info = g.tool_available()
        agents[key] = {"ready": ok, "info": info, "label": getattr(g, "label", key), "optional": getattr(g, "optional", False)}
    from harness.llm_backend import build_backend
    backend = build_backend(s)
    bok, binfo = backend.available()
    store = RunStore(s.resolved_data_dir())
    runs = store.recent_runs(50)
    total_runs = len(runs)
    avg_cov = round(sum(r["coverage_pct"] for r in runs) / total_runs, 1) if total_runs else 0.0
    last = runs[0] if runs else None
    scenarios = load_scenarios(SCEN_DIR, get_settings().hosts)
    return {
        "agents": agents,
        "ready_count": sum(1 for a in agents.values() if a["ready"]),
        "agent_count": len(agents),
        "ndr": {"configured": s.ndr_configured, "mock": getattr(s, "ndr_mock", False)},
        "llm": {"backend": backend.name, "ready": bok, "info": binfo,
                "tiers": {"simple": s.model_simple, "moderate": s.model_moderate, "complex": s.model_complex}},
        "egress_mode": s.egress_mode,
        "lab_scopes": s.scopes_list,
        "scenario_count": len(scenarios),
        "runs": {"total": total_runs, "avg_coverage": avg_cov,
                 "last_coverage": last["coverage_pct"] if last else None,
                 "recent": runs[:8]},
    }


# ----------------------------- WebSocket -----------------------------
@app.websocket("/ws/runs/{run_id}")
async def ws_runs(ws: WebSocket, run_id: str) -> None:
    await ws.accept()
    q = bc.register(run_id)

    async def send_frames() -> None:
        while True:
            await ws.send_json(await q.get())

    sender = asyncio.create_task(send_frames())
    try:
        # Listen for the goodbye: without it one open run page keeps the console from shutting down.
        while (await ws.receive())["type"] != "websocket.disconnect":
            pass
    finally:
        sender.cancel()
        await asyncio.gather(sender, return_exceptions=True)
        bc.unregister(run_id, q)
