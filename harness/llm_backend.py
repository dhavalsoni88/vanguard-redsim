"""
LLM reasoning backend for the analysis narrative.

Two backends:
  - NullBackend      : no LLM; the deterministic KB analysis stands alone.
  - ClaudeCodeBackend: shells out to the `claude` CLI in headless print mode,
                       so it runs under a Claude Pro/Max subscription with no API
                       key. The model is chosen by scenario complexity:
                         simple -> haiku, moderate -> sonnet, complex -> opus
                       (all overridable in .env).

The Claude call is pure text-in/text-out: we pass --tools "" so the CLI has no
file/shell tools, --no-session-persistence so nothing is written to disk, and
--permission-prompts none so an unattended run never blocks. Any failure (CLI
missing, not logged in, timeout, error envelope) degrades to ok=False and the
caller keeps the deterministic analysis.

Note: headless `claude` calls consume the subscription's usage allowance, so the
analysis narrative is opt-in per run (see REDSIM_EXPLAIN_DEFAULT / --explain).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Dict, Optional, Tuple


@dataclass
class LLMResult:
    ok: bool
    text: str = ""
    model: str = ""
    detail: str = ""


class LLMBackend(ABC):
    name = "base"

    @abstractmethod
    def available(self) -> Tuple[bool, str]:
        ...

    @abstractmethod
    def reason(self, prompt: str, complexity: str = "moderate",
               system: Optional[str] = None) -> LLMResult:
        ...


class NullBackend(LLMBackend):
    name = "none"

    def available(self) -> Tuple[bool, str]:
        return True, "deterministic KB only (no LLM)"

    def reason(self, prompt: str, complexity: str = "moderate",
               system: Optional[str] = None) -> LLMResult:
        return LLMResult(ok=False, detail="LLM backend disabled")


class ClaudeCodeBackend(LLMBackend):
    name = "claude_code"

    def __init__(self, settings) -> None:
        self.s = settings

    def _api_key_mode(self) -> bool:
        return getattr(self.s, "claude_auth", "subscription") == "api_key"

    def available(self) -> Tuple[bool, str]:
        path = shutil.which(self.s.claude_cli)
        if not path:
            return False, f"'{self.s.claude_cli}' CLI not found on PATH"
        if self._api_key_mode() and not getattr(self.s, "anthropic_api_key", None):
            return False, "API-key mode selected but ANTHROPIC_API_KEY is not set"
        return True, path

    def _env(self) -> Dict[str, str]:
        env = dict(os.environ)
        if self._api_key_mode() and getattr(self.s, "anthropic_api_key", None):
            env["ANTHROPIC_API_KEY"] = self.s.anthropic_api_key
        return env

    def _model(self, complexity: str) -> str:
        return self.s.model_for_complexity(complexity)

    def reason(self, prompt: str, complexity: str = "moderate",
               system: Optional[str] = None) -> LLMResult:
        ok, info = self.available()
        if not ok:
            return LLMResult(ok=False, detail=info)

        model = self._model(complexity)
        cmd = [
            self.s.claude_cli, "-p", prompt,
            "--model", model,
            "--output-format", "json",
            "--tools", "",                     # no file/shell tools: pure completion
            "--no-session-persistence",        # don't write a transcript to disk
            "--permission-prompts", "none",    # never block on a prompt
        ]
        if system:
            cmd += ["--append-system-prompt", system]

        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.s.llm_timeout,
                env=self._env(),
            )
        except subprocess.TimeoutExpired:
            return LLMResult(ok=False, model=model,
                             detail=f"claude timed out after {self.s.llm_timeout}s")
        except FileNotFoundError:
            return LLMResult(ok=False, model=model, detail="claude CLI not found at run time")
        except Exception as e:  # pragma: no cover
            return LLMResult(ok=False, model=model, detail=f"claude error: {e}")

        if proc.returncode != 0:
            tail = (proc.stderr or proc.stdout or "").strip()[-300:]
            return LLMResult(ok=False, model=model,
                             detail=f"claude rc={proc.returncode}: {tail}")

        return self._parse(proc.stdout, model)

    @staticmethod
    def _parse(stdout: str, model: str) -> LLMResult:
        raw = (stdout or "").strip()
        if not raw:
            return LLMResult(ok=False, model=model, detail="empty claude output")
        try:
            env = json.loads(raw)
        except json.JSONDecodeError:
            # not JSON? treat the whole stdout as the answer
            return LLMResult(ok=True, text=raw, model=model)
        if isinstance(env, dict):
            if env.get("is_error"):
                return LLMResult(ok=False, model=model,
                                 detail=str(env.get("result") or "claude returned is_error"))
            text = env.get("result") or env.get("text") or ""
            if text:
                return LLMResult(ok=True, text=str(text).strip(), model=model)
        return LLMResult(ok=False, model=model, detail="could not find result in claude output")


class CodexBackend(LLMBackend):
    """OpenAI Codex CLI backend — shells out to `codex exec` in headless mode.

    Like the Claude backend, this runs under the operator's interactive sign-in
    (`codex login`, ChatGPT Plus/Pro), so no API key is needed. `codex exec`
    streams progress to stderr and prints only the final agent message to stdout,
    which is exactly the text we want. We force `--sandbox read-only` (no writes)
    and `--skip-git-repo-check` (the appliance workdir isn't a git repo). The
    model is chosen by scenario complexity; an empty tier means "let codex pick
    its default model", so this works even before you decide on specific models.
    """
    name = "codex"

    def __init__(self, settings) -> None:
        self.s = settings

    def _api_key_mode(self) -> bool:
        return getattr(self.s, "codex_auth", "subscription") == "api_key"

    def available(self) -> Tuple[bool, str]:
        path = shutil.which(self.s.codex_cli)
        if not path:
            return False, f"'{self.s.codex_cli}' CLI not found on PATH"
        if self._api_key_mode() and not getattr(self.s, "openai_api_key", None):
            return False, "API-key mode selected but OPENAI_API_KEY is not set"
        return True, path

    def _env(self) -> Dict[str, str]:
        env = dict(os.environ)
        if self._api_key_mode() and getattr(self.s, "openai_api_key", None):
            env["OPENAI_API_KEY"] = self.s.openai_api_key
        return env

    def _model(self, complexity: str) -> str:
        return self.s.codex_model_for_complexity(complexity)

    def reason(self, prompt: str, complexity: str = "moderate",
               system: Optional[str] = None) -> LLMResult:
        ok, info = self.available()
        if not ok:
            return LLMResult(ok=False, detail=info)

        model = self._model(complexity)
        # codex exec has no --append-system-prompt; fold the system instruction in.
        full = prompt if not system else f"{system}\n\n{prompt}"
        cmd = [self.s.codex_cli, "exec", "--sandbox", "read-only", "--skip-git-repo-check"]
        if model:
            cmd += ["--model", model]
        cmd += [full]

        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.s.llm_timeout,
                env=self._env(),
            )
        except subprocess.TimeoutExpired:
            return LLMResult(ok=False, model=model,
                             detail=f"codex timed out after {self.s.llm_timeout}s")
        except FileNotFoundError:
            return LLMResult(ok=False, model=model, detail="codex CLI not found at run time")
        except Exception as e:  # pragma: no cover
            return LLMResult(ok=False, model=model, detail=f"codex error: {e}")

        if proc.returncode != 0:
            tail = (proc.stderr or proc.stdout or "").strip()[-300:]
            return LLMResult(ok=False, model=model,
                             detail=f"codex rc={proc.returncode}: {tail}")

        text = (proc.stdout or "").strip()
        if not text:
            return LLMResult(ok=False, model=model, detail="empty codex output")
        return LLMResult(ok=True, text=text, model=model or "codex-default")


def build_backend(settings) -> LLMBackend:
    kind = (getattr(settings, "llm_backend", "none") or "none").lower()
    if kind == "claude_code":
        return ClaudeCodeBackend(settings)
    if kind == "codex":
        return CodexBackend(settings)
    return NullBackend()
