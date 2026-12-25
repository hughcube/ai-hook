"""Official Octop ``kind: hook`` bridge plugin for ``ai-hook``.

Forwards Octop tool and turn lifecycle events directly to the native ``ai-hook``
binary (with ``host="octop"`` and ``OCTOP_HOOK=1``) and translates ``ai-hook``
decisions into native Octop middleware actions:

- ``PreToolUse``:
  - ``permissionDecision == "deny"`` / ``decision in ("block", "deny")``
    -> error ``ToolMessage`` (blocks execution)
  - ``permissionDecision == "ask"``
    -> LangGraph ``interrupt(hitl_request)`` (Web Dashboard / WeCom / IM approval)
  - ``updatedInput`` -> ``request.override(tool_call=...)``
  - ``additionalContext`` -> appended to tool output after execution
- ``PostToolUse``:
  - ``updatedToolOutput`` -> replaces ``ToolMessage.content``
  - ``additionalContext`` -> appends guidance to ``ToolMessage.content``
  - ``decision in ("block", "deny")`` -> masks/replaces ``ToolMessage.content`` with block reason
- ``UserPromptSubmit``:
  - ``decision in ("block", "deny")`` -> short-circuits turn with ``AIMessage``
  - ``additionalContext`` -> injects ``SystemMessage`` before agent execution
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from langchain.agents.middleware import AgentMiddleware, hook_config
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langgraph.prebuilt.tool_node import ToolCallRequest
from langgraph.types import Command, interrupt

logger = logging.getLogger("octop.plugin.ai_hook")

_DEFAULT_TIMEOUT_SECONDS = 30.0
_DEFAULT_PRIORITY = 10
_RULE_EXTENSIONS = {".js", ".cjs", ".mjs"}


def _octop_home() -> Path:
    return Path(os.environ.get("OCTOP_HOME") or (Path.home() / ".octop"))


def _resolve_binary() -> str | None:
    configured = (os.environ.get("AI_HOOK_BIN") or "").strip()
    if configured:
        p = Path(configured)
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
        found = shutil.which(configured)
        if found:
            return found
    for candidate in ("/usr/local/bin/ai-hook", "/usr/bin/ai-hook"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which("ai-hook")


def _split_rule_env(raw: str) -> list[str]:
    # Follow platform PATH conventions so Windows drive paths like `C:\rules\a.js`
    # are never split on `:` when no `;` is present.
    if os.name == "nt":
        sep = ";"
    else:
        sep = ";" if (";" in raw and not _looks_like_windows_drive(raw)) else ":"
    return [part.strip() for part in raw.split(sep) if part.strip()]


def _looks_like_windows_drive(path_str: str) -> bool:
    s = path_str.strip()
    return len(s) >= 3 and s[0].isalpha() and s[1] == ":" and s[2] in ("\\", "/")


def _is_loadable_rule_file(path: Path) -> bool:
    """Matches Rust `RuleLoader::is_js` + `RuleLoader::add_file` filtering."""
    if path.suffix.lower() not in _RULE_EXTENSIONS:
        return False
    stem = path.stem
    if stem.startswith("_") or stem.endswith(".tmp") or stem.endswith(".test"):
        return False
    return True


def _collect_js_from_path(path: Path) -> list[str]:
    if path.is_file():
        return [str(path)] if _is_loadable_rule_file(path) else []
    if path.is_dir():
        return [
            str(p)
            for p in sorted(path.iterdir())
            if p.is_file() and _is_loadable_rule_file(p)
        ]
    return []


def _discover_rules_for_event(
    event: str, plugin_dir: Path | None = None
) -> tuple[list[str], str | None]:
    """Discover JS rule files scoped to a specific lifecycle event.

    Returns ``(rules, config_error)``. When an explicit rule env var is set
    but resolves to 0 loadable rules, ``config_error`` is non-None so callers
    can fail closed instead of silently bypassing all guardrails.
    """
    seen: set[str] = set()
    rules: list[str] = []

    def _add(item: str) -> None:
        resolved = str(Path(item).resolve())
        if resolved not in seen:
            seen.add(resolved)
            rules.append(resolved)

    env_map = {
        "PreToolUse": ("AI_HOOK_OCTOP_RULES", "AI_HOOK_RULES"),
        "PostToolUse": ("AI_HOOK_OCTOP_POST_RULES",),
        "UserPromptSubmit": ("AI_HOOK_OCTOP_PROMPT_RULES",),
    }
    for env_key in env_map.get(event, ()):
        raw = (os.environ.get(env_key) or "").strip()
        if raw:
            missing_entries: list[str] = []
            for entry in _split_rule_env(raw):
                collected = _collect_js_from_path(Path(entry).expanduser())
                if not collected:
                    missing_entries.append(entry)
                for js in collected:
                    _add(js)
            if missing_entries or not rules:
                detail = ", ".join(missing_entries) if missing_entries else raw
                return (
                    [],
                    f"[ai-hook fail-closed] {env_key} configured invalid/unloadable rule path(s): {detail}",
                )
            return rules, None

    subdir_map = {
        "PreToolUse": ("", "pre-tool-use"),
        "PostToolUse": ("post-tool-use",),
        "UserPromptSubmit": ("user-prompt-submit",),
    }
    bases = [_octop_home() / "ai-hook-rules"]
    if plugin_dir is not None:
        bases.append(plugin_dir / "rules")

    for base in bases:
        for sub in subdir_map.get(event, ()):
            target = (base / sub) if sub else base
            for js in _collect_js_from_path(target):
                _add(js)

    return rules, None


def _enabled_events() -> set[str]:
    raw = (
        os.environ.get("AI_HOOK_OCTOP_EVENTS")
        or "PreToolUse,PostToolUse,UserPromptSubmit"
    ).strip()
    return {item.strip() for item in raw.split(",") if item.strip()}


def _build_hitl_request(
    tool_name: str,
    params: dict[str, Any],
    description: str,
) -> dict[str, Any]:
    """Build an Octop-compatible LangGraph HITLRequest payload."""
    return {
        "action_requests": [
            {
                "name": tool_name,
                "args": dict(params),
                "description": description,
            }
        ],
        "review_configs": [
            {
                "action_name": tool_name,
                "allowed_decisions": ["approve", "reject"],
            }
        ],
    }


def _extract_session_and_cwd_from_runtime(runtime: Any) -> tuple[str | None, str]:
    session_id: str | None = None
    cwd = os.getcwd()
    config = getattr(runtime, "config", None) if runtime is not None else None
    if isinstance(config, dict):
        configurable = config.get("configurable")
        if isinstance(configurable, dict):
            tid = configurable.get("thread_id")
            if isinstance(tid, str) and tid.strip():
                session_id = tid.strip()
            cfg_cwd = configurable.get("workspace_dir") or configurable.get("cwd")
            if isinstance(cfg_cwd, str) and cfg_cwd.strip():
                cwd = cfg_cwd.strip()
    if cwd == "/" or not os.path.isdir(cwd):
        fallback = _octop_home() / "agents" / "main"
        if fallback.is_dir():
            cwd = str(fallback)
    return session_id, cwd


def _extract_session_and_cwd(request: ToolCallRequest) -> tuple[str | None, str]:
    return _extract_session_and_cwd_from_runtime(getattr(request, "runtime", None))


def _parse_decision(stdout_text: str, stderr_text: str, returncode: int) -> dict[str, Any]:
    """Normalize ai-hook process output into a compact internal verdict dict.

    Verdict keys:
      action: "allow" | "deny" | "ask" | "modify"
      reason: str
      updated_input: dict | None
      updated_output: Any | None
      additional_context: str | None
    """
    raw = stdout_text.strip()
    if returncode == 2:
        reason = stderr_text.strip() or raw or "Blocked by ai-hook (exit code 2)."
        return {"action": "deny", "reason": reason}

    if returncode != 0 and not raw:
        reason = stderr_text.strip() or f"ai-hook exited with status {returncode}"
        return {"action": "deny", "reason": f"[ai-hook fail-closed] {reason}"}

    if not raw:
        return {"action": "allow", "reason": ""}

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        logger.error("ai-hook returned invalid JSON: %s | raw=%r", exc, raw[:200])
        return {
            "action": "deny",
            "reason": f"[ai-hook fail-closed] invalid JSON output from hook engine: {exc}",
        }

    # Fail closed on non-object JSON values (e.g. null, [], "str", 123).
    if not isinstance(data, dict):
        logger.error("ai-hook returned non-object JSON: %r", raw[:200])
        return {
            "action": "deny",
            "reason": "[ai-hook fail-closed] hook engine returned non-object JSON payload.",
        }

    hso = data.get("hookSpecificOutput")
    hso = hso if isinstance(hso, dict) else {}

    perm = str(hso.get("permissionDecision") or "").strip().lower()
    perm_reason = str(hso.get("permissionDecisionReason") or "").strip()
    top_decision = str(data.get("decision") or "").strip().lower()
    top_reason = str(data.get("reason") or "").strip()
    continue_flag = data.get("continue")

    if perm == "deny" or top_decision in ("deny", "block") or continue_flag is False:
        reason = perm_reason or top_reason or "Blocked by ai-hook security rule."
        return {"action": "deny", "reason": reason}

    if perm == "ask":
        reason = perm_reason or top_reason or "ai-hook requires explicit confirmation."
        return {"action": "ask", "reason": reason}

    updated_input = hso.get("updatedInput")
    updated_output = hso.get("updatedToolOutput")
    # Never fall back to `systemMessage` for model-facing `additional_context`:
    # `systemMessage` is strictly user-only per ai-hook's capability contract.
    additional_context = hso.get("additionalContext")

    if updated_input is not None and not isinstance(updated_input, dict):
        logger.error("ai-hook returned non-dict updatedInput: %r", updated_input)
        return {
            "action": "deny",
            "reason": "[ai-hook fail-closed] updatedInput must be a JSON object.",
        }

    if updated_input is not None or updated_output is not None or additional_context:
        return {
            "action": "modify",
            "reason": "",
            "updated_input": updated_input,
            "updated_output": updated_output,
            "additional_context": str(additional_context).strip() if additional_context else None,
        }

    return {"action": "allow", "reason": ""}


def _apply_to_tool_message(
    msg: ToolMessage,
    *,
    updated_output: Any = None,
    additional_context: str | None = None,
    status: str | None = None,
) -> ToolMessage:
    content = msg.content
    changed = False
    if updated_output is not None:
        content = (
            updated_output
            if isinstance(updated_output, str)
            else json.dumps(updated_output, ensure_ascii=False)
        )
        changed = True
    if additional_context:
        if isinstance(content, str):
            content = (content.rstrip() + "\n\n" + additional_context).strip()
        elif isinstance(content, list):
            content = [*content, {"type": "text", "text": additional_context}]
        else:
            content = f"{content}\n\n{additional_context}"
        changed = True

    updates: dict[str, Any] = {}
    if changed:
        updates["content"] = content
    if status is not None and msg.status != status:
        updates["status"] = status
    if not updates:
        return msg
    return msg.model_copy(update=updates)


def _apply_output_modifications(
    result: ToolMessage | Command[Any],
    *,
    updated_output: Any = None,
    additional_context: str | None = None,
    status: str | None = None,
) -> ToolMessage | Command[Any]:
    if isinstance(result, ToolMessage):
        return _apply_to_tool_message(
            result,
            updated_output=updated_output,
            additional_context=additional_context,
            status=status,
        )
    if isinstance(result, Command):
        update = getattr(result, "update", None)
        if isinstance(update, dict) and isinstance(update.get("messages"), list):
            new_msgs = []
            modified = False
            for m in update["messages"]:
                if isinstance(m, ToolMessage):
                    new_msgs.append(
                        _apply_to_tool_message(
                            m,
                            updated_output=updated_output,
                            additional_context=additional_context,
                            status=status,
                        )
                    )
                    modified = True
                else:
                    new_msgs.append(m)
            if modified:
                new_update = {**update, "messages": new_msgs}
                return Command(
                    graph=getattr(result, "graph", None),
                    update=new_update,
                    resume=getattr(result, "resume", None),
                    goto=getattr(result, "goto", ()),
                )
    return result


class AiHookMiddleware(AgentMiddleware[Any, Any]):
    """LangChain/Octop middleware that delegates tool governance to ``ai-hook``."""

    def __init__(
        self,
        *,
        plugin_dir: Path | None = None,
        binary: str | None = None,
        rules: list[str] | dict[str, list[str]] | None = None,
        timeout_seconds: float | None = None,
        events: set[str] | None = None,
    ) -> None:
        super().__init__()
        self._plugin_dir = plugin_dir
        self._binary_override = binary
        self._rules_override = rules
        self._timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else float(os.environ.get("AI_HOOK_OCTOP_TIMEOUT") or _DEFAULT_TIMEOUT_SECONDS)
        )
        self._events = events

    def _get_rules(self, event: str) -> tuple[list[str], str | None]:
        if self._rules_override is not None:
            if isinstance(self._rules_override, dict):
                return list(self._rules_override.get(event, ())), None
            return (list(self._rules_override) if event == "PreToolUse" else []), None
        return _discover_rules_for_event(event, self._plugin_dir)

    def _get_binary(self) -> str | None:
        return self._binary_override or _resolve_binary()

    def _event_enabled(self, event: str) -> bool:
        allowed = self._events if self._events is not None else _enabled_events()
        return event in allowed

    async def _terminate_proc(self, proc: asyncio.subprocess.Process) -> None:
        if proc.returncode is not None:
            return
        try:
            proc.kill()
        except ProcessLookupError:
            return
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except asyncio.TimeoutError:
            logger.warning("ai-hook subprocess did not reap within 2s after kill")

    async def _invoke_ai_hook(
        self,
        payload: dict[str, Any],
        rules: list[str],
    ) -> dict[str, Any]:
        binary = self._get_binary()
        if not binary:
            logger.error("ai-hook binary not found; failing closed for %s", payload.get("tool_name"))
            return {
                "action": "deny",
                "reason": "[ai-hook fail-closed] ai-hook binary not found on PATH or AI_HOOK_BIN.",
            }

        cmd = [binary, "--no-gui"]
        if (os.environ.get("AI_HOOK_OCTOP_FAST_PATH") or "").strip() not in ("1", "true", "TRUE"):
            cmd.append("--no-fast-path")
        for rule in rules:
            cmd.extend(["-r", rule])

        env = dict(os.environ)
        env["OCTOP_HOOK"] = "1"
        env["AI_HOOK_GUI"] = "0"

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
        except OSError as exc:
            logger.error("failed to spawn ai-hook (%s): %s", binary, exc)
            return {
                "action": "deny",
                "reason": f"[ai-hook fail-closed] failed to launch hook engine ({binary}): {exc}",
            }
        raw_in = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(raw_in),
                timeout=self._timeout,
            )
        except asyncio.TimeoutError:
            await self._terminate_proc(proc)
            logger.error("ai-hook timed out after %.1fs", self._timeout)
            return {
                "action": "deny",
                "reason": f"[ai-hook fail-closed] hook evaluation timed out after {self._timeout:.0f}s.",
            }
        except BaseException:
            await self._terminate_proc(proc)
            raise

        stdout_text = stdout_b.decode("utf-8", errors="replace")
        stderr_text = stderr_b.decode("utf-8", errors="replace")
        if stderr_text.strip():
            logger.debug("ai-hook stderr: %s", stderr_text.strip()[:500])

        return _parse_decision(stdout_text, stderr_text, proc.returncode or 0)

    @hook_config(can_jump_to=["end"])
    async def abefore_agent(
        self,
        state: dict[str, Any],
        runtime: Any,
    ) -> dict[str, Any] | None:
        if not self._event_enabled("UserPromptSubmit"):
            return None
        prompt_rules, prompt_err = self._get_rules("UserPromptSubmit")
        if prompt_err:
            logger.error(prompt_err)
            return {
                "messages": [AIMessage(content=prompt_err)],
                "jump_to": "end",
            }
        if not prompt_rules:
            return None

        messages = state.get("messages") if isinstance(state, dict) else None
        if not isinstance(messages, list) or not messages:
            return None

        last_human: HumanMessage | None = None
        for msg in reversed(messages):
            if isinstance(msg, HumanMessage):
                last_human = msg
                break
        if last_human is None:
            return None

        prompt_text = (
            last_human.content
            if isinstance(last_human.content, str)
            else json.dumps(last_human.content, ensure_ascii=False)
        )
        session_id, cwd = _extract_session_and_cwd_from_runtime(runtime)
        payload: dict[str, Any] = {
            "host": "octop",
            "hook_event_name": "UserPromptSubmit",
            "prompt": prompt_text,
            "cwd": cwd,
        }
        if session_id:
            payload["session_id"] = session_id

        verdict = await self._invoke_ai_hook(payload, prompt_rules)
        if verdict["action"] == "deny":
            logger.warning("ai-hook blocked UserPromptSubmit: %s", verdict["reason"][:200])
            return {
                "messages": [AIMessage(content=verdict["reason"])],
                "jump_to": "end",
            }
        if verdict["action"] == "modify" and verdict.get("additional_context"):
            return {
                "messages": [SystemMessage(content=verdict["additional_context"])],
            }
        return None

    async def awrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Awaitable[ToolMessage | Command[Any]]],
    ) -> ToolMessage | Command[Any]:
        pre_rules, pre_err = (
            self._get_rules("PreToolUse") if self._event_enabled("PreToolUse") else ([], None)
        )
        post_rules, post_err = (
            self._get_rules("PostToolUse") if self._event_enabled("PostToolUse") else ([], None)
        )
        tool_call = request.tool_call
        tool_call_id = str(tool_call.get("id", ""))

        if pre_err:
            logger.error(pre_err)
            return ToolMessage(content=pre_err, tool_call_id=tool_call_id, status="error")
        if post_err:
            logger.error(post_err)
            return ToolMessage(content=post_err, tool_call_id=tool_call_id, status="error")

        if not pre_rules and not post_rules:
            return await handler(request)

        tool_name = str(tool_call.get("name", ""))
        raw_params = tool_call.get("args") or {}
        params: dict[str, Any] = dict(raw_params) if isinstance(raw_params, dict) else {}
        session_id, cwd = _extract_session_and_cwd(request)

        pre_context: str | None = None
        effective_request = request

        # --- 1. PreToolUse ---
        if pre_rules:
            pre_payload: dict[str, Any] = {
                "host": "octop",
                "hook_event_name": "PreToolUse",
                "tool_name": tool_name,
                "tool_input": params,
                "cwd": cwd,
            }
            if session_id:
                pre_payload["session_id"] = session_id

            verdict = await self._invoke_ai_hook(pre_payload, pre_rules)
            action = verdict["action"]

            if action == "deny":
                logger.warning("ai-hook denied %s: %s", tool_name, verdict["reason"][:200])
                return ToolMessage(
                    content=verdict["reason"],
                    tool_call_id=tool_call_id,
                    status="error",
                )

            if action == "ask":
                approved_or_err = await self._await_approval(
                    tool_name=tool_name,
                    tool_call_id=tool_call_id,
                    params=params,
                    reason=verdict["reason"],
                )
                if approved_or_err is not None:
                    return approved_or_err

            if action == "modify":
                updated_input = verdict.get("updated_input")
                if isinstance(updated_input, dict):
                    merged_args = {**params, **updated_input}
                    modified_call = {**tool_call, "args": merged_args}
                    effective_request = request.override(tool_call=modified_call)
                    params = merged_args
                pre_context = verdict.get("additional_context")

        # --- 2. Execute Tool ---
        result = await handler(effective_request)

        if pre_context:
            result = _apply_output_modifications(result, additional_context=pre_context)

        # --- 3. PostToolUse ---
        if post_rules:
            tool_response = (
                result.content if isinstance(result, ToolMessage) else str(result)
            )
            post_payload: dict[str, Any] = {
                "host": "octop",
                "hook_event_name": "PostToolUse",
                "tool_name": tool_name,
                "tool_input": params,
                "tool_response": tool_response if isinstance(tool_response, str) else str(tool_response),
                "cwd": cwd,
            }
            if session_id:
                post_payload["session_id"] = session_id

            post_verdict = await self._invoke_ai_hook(post_payload, post_rules)
            if post_verdict["action"] == "modify":
                result = _apply_output_modifications(
                    result,
                    updated_output=post_verdict.get("updated_output"),
                    additional_context=post_verdict.get("additional_context"),
                )
            elif post_verdict["action"] == "deny" and post_verdict.get("reason"):
                # Mask original tool output so blocked/sensitive data is not leaked to the model.
                result = _apply_output_modifications(
                    result,
                    updated_output=post_verdict["reason"],
                    status="error",
                )

        return result

    async def _await_approval(
        self,
        *,
        tool_name: str,
        tool_call_id: str,
        params: dict[str, Any],
        reason: str,
    ) -> ToolMessage | None:
        hitl_request = _build_hitl_request(tool_name, params, reason)
        logger.warning("ai-hook paused %s for HITL approval", tool_name)
        response = interrupt(hitl_request)
        decisions = response.get("decisions") if isinstance(response, dict) else None
        if not isinstance(decisions, list) or not decisions:
            return ToolMessage(
                content=f"[ai-hook] 审批未收到有效人工决策，已拒绝执行 `{tool_name}`。",
                tool_call_id=tool_call_id,
                status="error",
            )
        decision = decisions[0]
        if isinstance(decision, dict) and decision.get("type") == "approve":
            return None
        reject_message = (
            decision.get("message") if isinstance(decision, dict) else None
        )
        if not isinstance(reject_message, str) or not reject_message.strip():
            reject_message = f"[ai-hook] 用户拒绝执行 `{tool_name}`。\n{reason}"
        return ToolMessage(
            content=reject_message,
            tool_call_id=tool_call_id,
            status="error",
        )


def setup(ctx: Any) -> None:
    """Octop plugin entrypoint."""
    priority = int(os.environ.get("AI_HOOK_OCTOP_PRIORITY") or _DEFAULT_PRIORITY)
    ctx.middleware(
        AiHookMiddleware(plugin_dir=getattr(ctx, "source_path", None)),
        priority=priority,
    )
    logger.info("registered ai-hook middleware (priority=%d)", priority)
