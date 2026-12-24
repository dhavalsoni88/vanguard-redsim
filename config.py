"""
Vanguard-RedSim — configuration.

Environment-driven settings (pydantic-settings), mirroring the Vanguard-Triage
pattern so the two tools share an operational idiom. Everything optional degrades
gracefully: no NDR token => scenarios still fire and are logged, scoring reports
"collector not configured"; no hydra/flightsim => the affected generator reports
SKIPPED with a clear reason instead of crashing.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

try:
    from pydantic_settings import BaseSettings, SettingsConfigDict
    from pydantic import Field, field_validator, AliasChoices
    _PYDANTIC = True
except Exception:  # pragma: no cover - fallback if pydantic-settings absent
    _PYDANTIC = False


_DEFAULT_LAB_SCOPES = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"


# The lab machines scenarios refer to by name, as in target: "{windows_server}".
DEFAULT_HOSTS = {
    "windows_server": "192.168.20.30",
    "domain_controller": "192.168.20.20",
    "ubuntu_host": "192.168.20.55",
    "web_server": "192.168.20.40",
    "traffic_sink": "192.168.20.9",
    "whole_subnet": "192.168.20.0/24",
    "replay_source": "192.168.20.77",  # made-up sender for replayed captures, no machine behind it
}


def _hosts(self) -> dict:
    """DEFAULT_HOSTS with the changes from REDSIM_LAB_HOSTS ("name=address,name=address")."""
    pairs = (p.split("=", 1) for p in self.lab_hosts.split(",") if "=" in p)
    return {**DEFAULT_HOSTS, **{k.strip(): v.strip() for k, v in pairs}}


if _PYDANTIC:

    class Settings(BaseSettings):
        model_config = SettingsConfigDict(
            env_file=".env", env_file_encoding="utf-8", extra="ignore"
        )

        # --- Deployment / data ---
        data_dir: str = Field(default="/var/lib/vanguard-redsim", alias="REDSIM_DATA_DIR")

        # --- Lab safety: generators may only fire at these CIDRs ---
        lab_scopes: str = Field(default=_DEFAULT_LAB_SCOPES, alias="REDSIM_LAB_SCOPES")
        allow_public_targets: bool = Field(default=False, alias="REDSIM_ALLOW_PUBLIC_TARGETS")
        canary_egress_hosts: str = Field(default="", alias="REDSIM_CANARY_EGRESS_HOSTS")
        allow_flightsim_egress: bool = Field(default=False, alias="REDSIM_FLIGHTSIM_EGRESS")

        # --- Lab machines and the login scenarios use on them ---
        lab_hosts: str = Field(default="", alias="REDSIM_LAB_HOSTS")
        hosts = property(_hosts)
        lab_domain: str = Field(default="lab.local", alias="REDSIM_LAB_DOMAIN")
        lab_user: str = Field(default="admin", alias="REDSIM_LAB_USER")
        lab_password: str = Field(default="Lab123!", alias="REDSIM_LAB_PASSWORD")

        # --- Egress model for traffic generators ---
        # "sealed"  => generators must target internal sinks/hosts only
        # "controlled" => limited egress allowed (e.g. flightsim default sink)
        egress_mode: str = Field(default="sealed", alias="REDSIM_EGRESS_MODE")

        # --- NDR detection source (vendor-neutral; e.g. Vectra, Darktrace, any
        #     REST API that returns detections). Old VECTRA_* env vars still work. ---
        ndr_vendor: str = Field(default="NDR", alias="REDSIM_NDR_VENDOR")  # display label only
        ndr_base_url: Optional[str] = Field(default=None, validation_alias=AliasChoices("NDR_BASE_URL", "VECTRA_BASE_URL"))
        ndr_api_version: str = Field(default="v3", validation_alias=AliasChoices("NDR_API_VERSION", "VECTRA_API_VERSION"))  # v2|v3
        ndr_token: Optional[str] = Field(default=None, validation_alias=AliasChoices("NDR_API_TOKEN", "VECTRA_API_TOKEN"))
        ndr_client_id: Optional[str] = Field(default=None, validation_alias=AliasChoices("NDR_CLIENT_ID", "VECTRA_CLIENT_ID"))
        ndr_client_secret: Optional[str] = Field(default=None, validation_alias=AliasChoices("NDR_CLIENT_SECRET", "VECTRA_CLIENT_SECRET"))
        ndr_verify_tls: bool = Field(default=True, validation_alias=AliasChoices("NDR_VERIFY_TLS", "VECTRA_VERIFY_TLS"))
        ndr_mock: bool = Field(default=False, validation_alias=AliasChoices("NDR_MOCK", "VECTRA_MOCK"))

        # --- Tool paths (external, established tools we orchestrate) ---
        hydra_path: str = Field(default="hydra", alias="REDSIM_HYDRA_PATH")
        flightsim_path: str = Field(default="flightsim", alias="REDSIM_FLIGHTSIM_PATH")
        tcpreplay_path: str = Field(default="tcpreplay", alias="REDSIM_TCPREPLAY_PATH")
        tcprewrite_path: str = Field(default="tcprewrite", alias="REDSIM_TCPREWRITE_PATH")
        tcpprep_path: str = Field(default="tcpprep", alias="REDSIM_TCPPREP_PATH")
        nmap_path: str = Field(default="nmap", alias="REDSIM_NMAP_PATH")
        atomic_runner: str = Field(default="", alias="REDSIM_ATOMIC_RUNNER")

        # --- LLM reasoning backend (analysis narrative) ---
        # "none"        => deterministic KB analysis only (no AI calls)
        # "claude_code" => shell out to the `claude` CLI (runs under a Pro/Max sub)
        # "codex"       => shell out to the OpenAI `codex` CLI (runs under a
        #                  ChatGPT Plus/Pro sign-in; `codex exec`, no API key)
        llm_backend: str = Field(default="none", alias="REDSIM_LLM_BACKEND")
        claude_cli: str = Field(default="claude", alias="REDSIM_CLAUDE_CLI")
        # complexity -> model alias (sonnet|opus|haiku|fable or a full model id)
        model_simple: str = Field(default="haiku", alias="REDSIM_MODEL_SIMPLE")
        model_moderate: str = Field(default="sonnet", alias="REDSIM_MODEL_MODERATE")
        model_complex: str = Field(default="opus", alias="REDSIM_MODEL_COMPLEX")
        # Codex (ChatGPT) CLI + its complexity->model map. Empty model = let the
        # codex CLI pick its own default (safe; you can set e.g. gpt-5-codex).
        codex_cli: str = Field(default="codex", alias="REDSIM_CODEX_CLI")
        codex_model_simple: str = Field(default="", alias="REDSIM_CODEX_MODEL_SIMPLE")
        codex_model_moderate: str = Field(default="", alias="REDSIM_CODEX_MODEL_MODERATE")
        codex_model_complex: str = Field(default="", alias="REDSIM_CODEX_MODEL_COMPLEX")
        # auth method per backend: "subscription" (CLI login) or "api_key"
        claude_auth: str = Field(default="subscription", alias="REDSIM_CLAUDE_AUTH")
        anthropic_api_key: Optional[str] = Field(default=None, alias="ANTHROPIC_API_KEY")
        codex_auth: str = Field(default="subscription", alias="REDSIM_CODEX_AUTH")
        openai_api_key: Optional[str] = Field(default=None, alias="OPENAI_API_KEY")
        # whether the AI narrative runs by default (off conserves subscription usage)
        explain_default: bool = Field(default=False, alias="REDSIM_EXPLAIN_DEFAULT")
        llm_timeout: int = Field(default=120, alias="REDSIM_LLM_TIMEOUT")

        # --- Guardrails: loop circuit breaker + per-run AI budget (0 = unlimited) ---
        guardrails_enabled: bool = Field(default=True, alias="REDSIM_GUARDRAILS")
        loop_threshold: int = Field(default=3, alias="REDSIM_LOOP_THRESHOLD")
        max_llm_calls: int = Field(default=20, alias="REDSIM_MAX_LLM_CALLS")
        max_tokens_per_run: int = Field(default=80000, alias="REDSIM_MAX_TOKENS_PER_RUN")
        max_prompt_chars: int = Field(default=12000, alias="REDSIM_MAX_PROMPT_CHARS")
        run_ttl_seconds: int = Field(default=0, alias="REDSIM_RUN_TTL")

        # --- Timing ---
        default_dwell_seconds: int = Field(default=90, alias="REDSIM_DWELL_SECONDS")
        collect_pad_seconds: int = Field(default=30, alias="REDSIM_COLLECT_PAD_SECONDS")

        # --- Global kill switch: nothing fires, every generator simulates ---
        dry_run: bool = Field(default=False, alias="REDSIM_DRY_RUN")
        tune_max_iterations: int = Field(default=3, alias="REDSIM_TUNE_MAX_ITERATIONS")

        @field_validator("egress_mode")
        @classmethod
        def _egress(cls, v: str) -> str:
            v = (v or "sealed").lower()
            return v if v in {"sealed", "controlled"} else "sealed"

        @field_validator("ndr_api_version")
        @classmethod
        def _apiver(cls, v: str) -> str:
            v = (v or "v3").lower()
            return v if v in {"v2", "v3"} else "v3"

        @property
        def scopes_list(self) -> List[str]:
            return [s.strip() for s in self.lab_scopes.split(",") if s.strip()]

        @property
        def canary_egress_list(self) -> List[str]:
            return [h.strip() for h in self.canary_egress_hosts.split(",") if h.strip()]

        def model_for_complexity(self, complexity: Optional[str]) -> str:
            return {
                "simple": self.model_simple,
                "moderate": self.model_moderate,
                "complex": self.model_complex,
            }.get((complexity or "moderate").lower(), self.model_moderate)

        def codex_model_for_complexity(self, complexity: Optional[str]) -> str:
            return {
                "simple": self.codex_model_simple,
                "moderate": self.codex_model_moderate,
                "complex": self.codex_model_complex,
            }.get((complexity or "moderate").lower(), self.codex_model_moderate)

        def resolved_data_dir(self) -> Path:
            """Prefer the configured dir; fall back to ./data if not writable."""
            candidate = Path(self.data_dir)
            try:
                candidate.mkdir(parents=True, exist_ok=True)
                probe = candidate / ".write_probe"
                probe.write_text("ok")
                probe.unlink()
                return candidate
            except Exception:
                fallback = Path.cwd() / "data"
                fallback.mkdir(parents=True, exist_ok=True)
                return fallback

        @property
        def ndr_configured(self) -> bool:
            if self.ndr_mock:
                return True
            if not self.ndr_base_url:
                return False
            return bool(self.ndr_token or (self.ndr_client_id and self.ndr_client_secret))

else:  # pragma: no cover - minimal env-only fallback

    class Settings:
        hosts = property(_hosts)

        def __init__(self) -> None:
            self.data_dir = os.environ.get("REDSIM_DATA_DIR", "/var/lib/vanguard-redsim")
            self.lab_scopes = os.environ.get("REDSIM_LAB_SCOPES", _DEFAULT_LAB_SCOPES)
            self.allow_public_targets = os.environ.get("REDSIM_ALLOW_PUBLIC_TARGETS", "0") in {"1", "true", "True"}
            self.canary_egress_hosts = os.environ.get("REDSIM_CANARY_EGRESS_HOSTS", "")
            self.allow_flightsim_egress = os.environ.get("REDSIM_FLIGHTSIM_EGRESS", "0") in {"1", "true", "True"}
            self.egress_mode = os.environ.get("REDSIM_EGRESS_MODE", "sealed").lower()
            self.lab_hosts = os.environ.get("REDSIM_LAB_HOSTS", "")
            self.lab_domain = os.environ.get("REDSIM_LAB_DOMAIN", "lab.local")
            self.lab_user = os.environ.get("REDSIM_LAB_USER", "admin")
            self.lab_password = os.environ.get("REDSIM_LAB_PASSWORD", "Lab123!")
            # NDR_* preferred, VECTRA_* kept as backward-compatible fallback
            def _ndr(primary, legacy, default=None):
                return os.environ.get(primary, os.environ.get(legacy, default))
            self.ndr_vendor = os.environ.get("REDSIM_NDR_VENDOR", "NDR")
            self.ndr_base_url = _ndr("NDR_BASE_URL", "VECTRA_BASE_URL")
            self.ndr_api_version = (_ndr("NDR_API_VERSION", "VECTRA_API_VERSION", "v3")).lower()
            self.ndr_token = _ndr("NDR_API_TOKEN", "VECTRA_API_TOKEN")
            self.ndr_client_id = _ndr("NDR_CLIENT_ID", "VECTRA_CLIENT_ID")
            self.ndr_client_secret = _ndr("NDR_CLIENT_SECRET", "VECTRA_CLIENT_SECRET")
            self.ndr_verify_tls = _ndr("NDR_VERIFY_TLS", "VECTRA_VERIFY_TLS", "1") in {"1", "true", "True"}
            self.ndr_mock = _ndr("NDR_MOCK", "VECTRA_MOCK", "0") in {"1", "true", "True"}
            self.hydra_path = os.environ.get("REDSIM_HYDRA_PATH", "hydra")
            self.flightsim_path = os.environ.get("REDSIM_FLIGHTSIM_PATH", "flightsim")
            self.tcpreplay_path = os.environ.get("REDSIM_TCPREPLAY_PATH", "tcpreplay")
            self.tcprewrite_path = os.environ.get("REDSIM_TCPREWRITE_PATH", "tcprewrite")
            self.tcpprep_path = os.environ.get("REDSIM_TCPPREP_PATH", "tcpprep")
            self.nmap_path = os.environ.get("REDSIM_NMAP_PATH", "nmap")
            self.atomic_runner = os.environ.get("REDSIM_ATOMIC_RUNNER", "")
            self.llm_backend = os.environ.get("REDSIM_LLM_BACKEND", "none")
            self.claude_cli = os.environ.get("REDSIM_CLAUDE_CLI", "claude")
            self.model_simple = os.environ.get("REDSIM_MODEL_SIMPLE", "haiku")
            self.model_moderate = os.environ.get("REDSIM_MODEL_MODERATE", "sonnet")
            self.model_complex = os.environ.get("REDSIM_MODEL_COMPLEX", "opus")
            self.codex_cli = os.environ.get("REDSIM_CODEX_CLI", "codex")
            self.codex_model_simple = os.environ.get("REDSIM_CODEX_MODEL_SIMPLE", "")
            self.codex_model_moderate = os.environ.get("REDSIM_CODEX_MODEL_MODERATE", "")
            self.codex_model_complex = os.environ.get("REDSIM_CODEX_MODEL_COMPLEX", "")
            self.claude_auth = os.environ.get("REDSIM_CLAUDE_AUTH", "subscription")
            self.anthropic_api_key = os.environ.get("ANTHROPIC_API_KEY")
            self.codex_auth = os.environ.get("REDSIM_CODEX_AUTH", "subscription")
            self.openai_api_key = os.environ.get("OPENAI_API_KEY")
            self.explain_default = os.environ.get("REDSIM_EXPLAIN_DEFAULT", "0") in {"1", "true", "True"}
            self.llm_timeout = int(os.environ.get("REDSIM_LLM_TIMEOUT", "120"))
            self.guardrails_enabled = os.environ.get("REDSIM_GUARDRAILS", "1") in {"1", "true", "True"}
            self.loop_threshold = int(os.environ.get("REDSIM_LOOP_THRESHOLD", "3"))
            self.max_llm_calls = int(os.environ.get("REDSIM_MAX_LLM_CALLS", "20"))
            self.max_tokens_per_run = int(os.environ.get("REDSIM_MAX_TOKENS_PER_RUN", "80000"))
            self.max_prompt_chars = int(os.environ.get("REDSIM_MAX_PROMPT_CHARS", "12000"))
            self.run_ttl_seconds = int(os.environ.get("REDSIM_RUN_TTL", "0"))
            self.default_dwell_seconds = int(os.environ.get("REDSIM_DWELL_SECONDS", "90"))
            self.collect_pad_seconds = int(os.environ.get("REDSIM_COLLECT_PAD_SECONDS", "30"))
            self.dry_run = os.environ.get("REDSIM_DRY_RUN", "0") in {"1", "true", "True"}
            self.tune_max_iterations = int(os.environ.get("REDSIM_TUNE_MAX_ITERATIONS", "3"))

        @property
        def scopes_list(self):
            return [s.strip() for s in self.lab_scopes.split(",") if s.strip()]

        @property
        def canary_egress_list(self):
            return [h.strip() for h in self.canary_egress_hosts.split(",") if h.strip()]

        def model_for_complexity(self, complexity):
            return {
                "simple": self.model_simple,
                "moderate": self.model_moderate,
                "complex": self.model_complex,
            }.get((complexity or "moderate").lower(), self.model_moderate)

        def codex_model_for_complexity(self, complexity):
            return {
                "simple": self.codex_model_simple,
                "moderate": self.codex_model_moderate,
                "complex": self.codex_model_complex,
            }.get((complexity or "moderate").lower(), self.codex_model_moderate)

        def resolved_data_dir(self):
            candidate = Path(self.data_dir)
            try:
                candidate.mkdir(parents=True, exist_ok=True)
                return candidate
            except Exception:
                fb = Path.cwd() / "data"
                fb.mkdir(parents=True, exist_ok=True)
                return fb

        @property
        def ndr_configured(self):
            if self.ndr_mock:
                return True
            if not self.ndr_base_url:
                return False
            return bool(self.ndr_token or (self.ndr_client_id and self.ndr_client_secret))


_settings: Optional["Settings"] = None


def get_settings() -> "Settings":
    global _settings
    if _settings is None:
        # Read the same file apply_env_updates writes, or saved settings vanish on a restart.
        _settings = Settings(_env_file=env_file_path()) if _PYDANTIC else Settings()
    return _settings


# --------------------------------------------------------------------------
# Runtime settings persistence (used by the web console's Lab, Sensor and System pages).
#
# The appliance/service reads config from a `.env` in the working directory
# (see vanguard-redsim.service: WorkingDirectory=/opt/vanguard-redsim). Writing
# changes there makes them survive a restart; we also push them into os.environ
# and drop the cached Settings so the running process picks them up immediately,
# with no restart.
# --------------------------------------------------------------------------

def env_file_path() -> Path:
    override = os.environ.get("REDSIM_ENV_FILE")
    if override:
        return Path(override)
    return Path.cwd() / ".env"


def _env_value(val: str) -> str:
    """Written so that reading the file gives back exactly this value."""
    if any(c in val for c in "\r\n\0") or "${" in val:
        raise ValueError("a setting cannot contain a line break or ${")
    if not any(c in val for c in " #'\"\\"):
        return val
    return "'" + val.replace("\\", "\\\\").replace("'", "\\'") + "'"


def apply_env_updates(updates: dict) -> Path:
    """Merge {ENV_NAME: value} into the .env file and the live process env.

    Existing keys are rewritten in place; new keys are appended; comments and
    unrelated lines are preserved verbatim. Returns the path written.
    """
    path = env_file_path()
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    remaining = {k: _env_value(str(v)) for k, v in updates.items()}
    out = []
    for line in lines:
        stripped = line.lstrip()
        if stripped and not stripped.startswith("#") and "=" in line:
            key = line.split("=", 1)[0].strip()
            if key in remaining:
                out.append(f"{key}={remaining.pop(key)}")
                continue
        out.append(line)
    for key, val in remaining.items():
        out.append(f"{key}={val}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(out).rstrip("\n") + "\n", encoding="utf-8")
    # reflect into the current process so a reload sees them without a restart
    for key, val in updates.items():
        os.environ[key] = str(val)
    return path


def reload_settings() -> "Settings":
    """Drop the cached Settings so the next get_settings() rebuilds from env/.env."""
    global _settings
    _settings = None
    return get_settings()
