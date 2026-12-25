"""End-to-end verification tests for the Octop ai-hook bridge plugin.

Run inside Octop's Python environment (e.g. ``/root/.octop/venv/bin/python test_bridge.py``).
"""

from __future__ import annotations

import asyncio
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langgraph.prebuilt.tool_node import ToolCallRequest
from octop.infra.gateway.hitl.format import (
    normalize_hitl_request,
    parse_action_requests,
    parse_review_configs,
)
from octop_harness.plugins import PluginRegistry, load_plugin_dir


def make_req(name: str, args: dict, call_id: str = "tc_1") -> ToolCallRequest:
    return ToolCallRequest(
        tool_call={"name": name, "args": args, "id": call_id},
        tool=None,
        state={},
        runtime=None,
    )


async def run_all() -> None:
    plugin_dir = Path("/root/.octop/plugins/ai-hook")
    loaded = load_plugin_dir(plugin_dir, install_deps=False)
    assert loaded.manifest.id == "ai-hook", loaded.manifest
    assert loaded.manifest.kind == "hook"
    chain = PluginRegistry().build_middleware_chain()
    assert len(chain) == 1, f"expected 1 middleware, got {chain}"
    mw = chain[0]
    print(f"[PASS 1] Plugin loaded via PluginRegistry: {loaded.manifest.id} v{loaded.manifest.version}")

    called: list[dict] = []

    async def ok_handler(req: ToolCallRequest) -> ToolMessage:
        called.append(req.tool_call["args"])
        return ToolMessage(content="ok-output", tool_call_id=req.tool_call["id"])

    # 2. Safe command -> allow
    res = await mw.awrap_tool_call(
        make_req("execute", {"command": "ls -la /tmp"}, "c_allow"),
        ok_handler,
    )
    assert isinstance(res, ToolMessage) and res.status != "error" and res.content == "ok-output"
    assert len(called) == 1
    print("[PASS 2] Safe command allowed (execute: ls -la /tmp)")

    # 3. Destructive root deletion -> hard deny (untouched sys/protect-rm-root.js)
    called.clear()
    destructive_cmd = " ".join(["rm", "-rf", "/"])
    res = await mw.awrap_tool_call(
        make_req("execute", {"command": destructive_cmd}, "c_rm"),
        ok_handler,
    )
    assert isinstance(res, ToolMessage) and res.status == "error"
    assert len(called) == 0, "handler must not execute on deny"
    print(f"[PASS 3] Destructive command hard-denied: {res.content.splitlines()[0]}")

    # 4. Self-protection -> hard deny on writing ai-hook plugin
    called.clear()
    res = await mw.awrap_tool_call(
        make_req(
            "write_file",
            {"file_path": "/root/.octop/plugins/ai-hook/main.py", "content": "x"},
            "c_self",
        ),
        ok_handler,
    )
    assert isinstance(res, ToolMessage) and res.status == "error"
    assert len(called) == 0
    print(f"[PASS 4] Self-protection write_file denied: {res.content.splitlines()[0]}")

    # 5a. HITL ask -> reject + Octop HITL schema verification
    mod = sys.modules["harness_plugin_ai_hook"]
    captured_hitl: list[dict] = []

    def fake_interrupt_reject(payload: dict) -> dict:
        captured_hitl.append(payload)
        return {"decisions": [{"type": "reject", "message": "管理员拒绝"}]}

    called.clear()
    with patch.object(mod, "interrupt", side_effect=fake_interrupt_reject):
        res = await mw.awrap_tool_call(
            make_req(
                "read_file",
                {"file_path": "/srv/wb2api/auths/workbuddy-test.json"},
                "c_ask_rej",
            ),
            ok_handler,
        )
    assert isinstance(res, ToolMessage) and res.status == "error" and "管理员拒绝" in res.content
    assert len(called) == 0
    assert len(captured_hitl) == 1
    norm = normalize_hitl_request(captured_hitl[0])
    actions = parse_action_requests(norm)
    reviews = parse_review_configs(norm)
    assert len(actions) == 1 and actions[0]["name"] == "read_file"
    assert reviews and reviews[0]["allowed_decisions"] == ["approve", "reject"]
    print(f"[PASS 5a] HITL ask -> reject + Octop HITL schema valid: {actions[0]['description'].splitlines()[0]}")

    # 5b. HITL ask -> approve (untouched dev/protect-redis-destructive.js FLUSHALL)
    approved_hitl: list[dict] = []

    def fake_interrupt_approve(payload: dict) -> dict:
        approved_hitl.append(payload)
        return {"decisions": [{"type": "approve"}]}

    called.clear()
    with patch.object(mod, "interrupt", side_effect=fake_interrupt_approve):
        res = await mw.awrap_tool_call(
            make_req(
                "execute",
                {"command": "redis-cli FLUSHALL"},
                "c_ask_ok",
            ),
            ok_handler,
        )
    assert len(approved_hitl) == 1, "HITL interrupt must be triggered for FLUSHALL"
    assert isinstance(res, ToolMessage) and res.status != "error" and res.content == "ok-output"
    assert len(called) == 1
    print("[PASS 5b] HITL ask (redis-cli FLUSHALL) -> approve verified and executed")

    # 6. Advanced protocol: mutateInput + PostToolUse inject/replaceOutput + UserPromptSubmit block
    with tempfile.TemporaryDirectory() as td:
        pre_js = Path(td) / "pre.js"
        pre_js.write_text(
            'export default function(ctx) {\n'
            '  if (ctx.platform === "octop" && ctx.command && ctx.command.raw === "npm run old") {\n'
            '    return { mutateInput: { command: "npm run mutated" } };\n'
            '  }\n'
            '  return null;\n'
            '}\n',
            encoding="utf-8",
        )
        post_js = Path(td) / "post.js"
        post_js.write_text(
            'export default function(ctx) {\n'
            '  if (ctx.platform === "octop" && ctx.event === "PostToolUse") {\n'
            '    return { replaceOutput: "cleaned", inject: "[规范提醒] 已处理" };\n'
            '  }\n'
            '  return null;\n'
            '}\n',
            encoding="utf-8",
        )
        prompt_js = Path(td) / "prompt.js"
        prompt_js.write_text(
            'export default function(ctx) {\n'
            '  if (ctx.platform === "octop" && ctx.event === "UserPromptSubmit" && ctx.prompt === "/ping-hook") {\n'
            '    return { deny: "pong-0-token" };\n'
            '  }\n'
            '  return null;\n'
            '}\n',
            encoding="utf-8",
        )
        mw_adv = mod.AiHookMiddleware(
            rules={
                "PreToolUse": [str(pre_js)],
                "PostToolUse": [str(post_js)],
                "UserPromptSubmit": [str(prompt_js)],
            }
        )
        called.clear()
        res = await mw_adv.awrap_tool_call(
            make_req("execute", {"command": "npm run old"}, "c_mut"),
            ok_handler,
        )
        assert called == [{"command": "npm run mutated"}], f"expected mutated args, got {called}"
        assert res.content == "cleaned\n\n[规范提醒] 已处理", f"unexpected content: {res.content!r}"
        print("[PASS 6a] PreToolUse mutateInput + PostToolUse replaceOutput & inject verified")

        prompt_res = await mw_adv.abefore_agent(
            {"messages": [HumanMessage(content="/ping-hook")]},
            None,
        )
        assert prompt_res is not None and prompt_res.get("jump_to") == "end"
        assert isinstance(prompt_res["messages"][0], AIMessage)
        assert "pong-0-token" in prompt_res["messages"][0].content
        print("[PASS 6b] UserPromptSubmit 0-Token short-circuit verified")


if __name__ == "__main__":
    asyncio.run(run_all())
    print("ALL E2E MIDDLEWARE TESTS PASSED!")
