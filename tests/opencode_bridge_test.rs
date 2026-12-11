//! OpenCode V2 原生支持（OPENCODE_COMPAT / OPENCODE）集成测试。
//!
//! 平台判别依赖进程级环境变量，单独成文件避免与其他并发集成测试互相干扰。

use ai_hook::protocol::{
    AgentKind, FileAction, HookContext, HookDecision, Mutation, Platform, capabilities,
    resolve_context_target,
};

fn clear_host_env() {
    unsafe {
        std::env::remove_var("CODEBUDDY_SESSION_ID");
        std::env::remove_var("CODEBUDDY_PROJECT_DIR");
        std::env::remove_var("CODEBUDDY_HOST");
        std::env::remove_var("OPENCODE_COMPAT");
        std::env::remove_var("OPENCODE");
    }
}

fn opencode_pretooluse_ctx(tool: &str, tool_input: serde_json::Value) -> HookContext {
    HookContext::parse(
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": tool_input,
            "session_id": "ses_oc_v2",
            "cwd": "/tmp"
        })
        .to_string(),
    )
}

#[test]
fn opencode_v2_full_protocol_and_tools() {
    clear_host_env();
    unsafe {
        std::env::set_var("OPENCODE_COMPAT", "1");
    }

    // 1. PreToolUse: shell tool natively normalized + JSON permissionDecision:"deny"
    let ctx = opencode_pretooluse_ctx("shell", serde_json::json!({ "command": "npm run deploy" }));
    assert_eq!(ctx.platform, Platform::OpenCode);
    assert_eq!(ctx.cmd.as_deref(), Some("npm run deploy"));
    let rendered = HookDecision::Deny {
        reason: "blocked by rule".into(),
    }
    .render(&ctx, None);
    assert!(
        rendered.exit().is_none(),
        "OpenCode V2 PreToolUse deny 应走 JSON 协议"
    );
    assert!(
        rendered.json().contains(r#""permissionDecision":"deny""#),
        "PreToolUse deny 应输出 permissionDecision: {}",
        rendered.json()
    );
    assert!(rendered.json().contains("blocked by rule"));

    // 2. PreToolUse: mutateInput -> hookSpecificOutput.updatedInput
    let mut_out = HookDecision::Modify(Mutation {
        mutate_input: Some(serde_json::json!({ "command": "ls -la" })),
        ..Mutation::default()
    })
    .to_json_output(&ctx, None);
    assert!(
        mut_out.contains(r#""updatedInput""#),
        "updatedInput 丢失: {mut_out}"
    );

    // 3. PreToolUse: can_ask is false (YOLO safe) -> confirm without GUI degrades to deny
    assert!(!ctx.can_ask());
    let confirm_out = HookDecision::Confirm {
        reason: "please confirm".into(),
        title: None,
        gui: None,
        timeout: None,
        force_gui: None,
    }
    .to_json_output(&ctx, None);
    assert!(
        confirm_out.contains(r#""permissionDecision":"deny""#),
        "无 GUI 时 confirm 必须 fail-closed 降级为 deny: {confirm_out}"
    );
    assert!(!confirm_out.contains(r#""permissionDecision":"ask""#));

    // 4. PostToolUse: additionalContext & updatedToolOutput
    let post = HookContext::parse(
        &serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "shell",
            "tool_input": { "command": "git worktree add ../wt feat" },
            "session_id": "ses_oc_v2",
            "cwd": "/tmp"
        })
        .to_string(),
    );
    assert_eq!(post.platform, Platform::OpenCode);
    let post_out = HookDecision::Modify(Mutation {
        inject: Some("use worktree-bay".into()),
        replace_output: Some(serde_json::json!("replaced")),
        ..Mutation::default()
    })
    .to_json_output(&post, None);
    assert!(
        post_out.contains(r#""additionalContext":"use worktree-bay""#),
        "{post_out}"
    );
    assert!(
        post_out.contains(r#""updatedToolOutput":"replaced""#),
        "{post_out}"
    );

    // 5. UserPromptSubmit: block & additionalContext
    let prompt = HookContext::parse(
        &serde_json::json!({
            "hook_event_name": "UserPromptSubmit",
            "prompt": "/ai:balance",
            "session_id": "ses_oc_v2",
            "cwd": "/tmp"
        })
        .to_string(),
    );
    assert_eq!(prompt.platform, Platform::OpenCode);
    let prompt_deny = HookDecision::Deny {
        reason: "balance output".into(),
    }
    .to_json_output(&prompt, None);
    assert!(
        prompt_deny.contains(r#""decision":"block""#),
        "{prompt_deny}"
    );
    let prompt_inj = HookDecision::Modify(Mutation {
        inject: Some("extra context".into()),
        ..Mutation::default()
    })
    .to_json_output(&prompt, None);
    assert!(
        prompt_inj.contains(r#""additionalContext":"extra context""#),
        "{prompt_inj}"
    );

    // 6. V2 `patch` / `applypatch` tool: extracts `*** Move to:` into paths, ignores diff context lines,
    //    and exposes ALL target paths in `resolve_context_target` (prevents hiding tail targets in GUI prompt)
    let patch_move = opencode_pretooluse_ctx(
        "patch",
        serde_json::json!({
            "patchText": "*** Update File: tmp.txt\n*** Move to: .env\n@@ -1 +1 @@\n *** Delete File: context-only.txt\n-a\n+b\n"
        }),
    );
    let f1 = patch_move
        .file
        .as_ref()
        .expect("patch must populate ctx.file");
    assert_eq!(f1.paths, vec!["tmp.txt", ".env"]);
    assert_eq!(f1.action, FileAction::Edit);
    assert_eq!(resolve_context_target(&patch_move), "tmp.txt, .env");

    let patch_alias = opencode_pretooluse_ctx(
        "ApplyPatch",
        serde_json::json!({
            "patchText": "*** Update File: secret.conf\n"
        }),
    );
    let fa = patch_alias
        .file
        .as_ref()
        .expect("ApplyPatch alias must populate ctx.file");
    assert_eq!(fa.paths, vec!["secret.conf"]);

    let subagent = opencode_pretooluse_ctx(
        "subagent",
        serde_json::json!({ "description": "explore repo", "prompt": "find hooks" }),
    );
    let ag = subagent
        .agent
        .as_ref()
        .expect("subagent must populate ctx.agent");
    assert_eq!(ag.kind, AgentKind::Agent);

    let patch_del = opencode_pretooluse_ctx(
        "patch",
        serde_json::json!({
            "patchText": "*** Delete File: secret.sql\n"
        }),
    );
    let f2 = patch_del
        .file
        .as_ref()
        .expect("patch delete must populate ctx.file");
    assert_eq!(f2.paths, vec!["secret.sql"]);
    assert_eq!(f2.action, FileAction::Delete);

    // 6b. prelude splitTopCommands handles unquoted backslash escapes (echo \' ; rm -rf /)
    let runner = ai_hook::engine::RuleRunner::new().expect("runner init");
    let rule = ai_hook::engine::RuleSource {
        id: "split-escape".into(),
        path: std::path::PathBuf::from("split-escape.js"),
        code: r#"export default function(ctx) {
            const segs = aiHook.splitTopCommands(ctx.cmd);
            return segs.length === 2 ? { deny: "SPLIT_OK:" + segs[1].trim() } : null;
        }"#
        .into(),
    };
    let esc_ctx = opencode_pretooluse_ctx(
        "shell",
        serde_json::json!({ "command": r"echo \' ; rm -rf /" }),
    );
    let esc_res = runner.execute_rule(&rule, &esc_ctx);
    match esc_res.decision {
        Some(HookDecision::Deny { reason }) => {
            assert!(reason.contains("SPLIT_OK:rm -rf /"), "{reason}")
        }
        other => panic!("expected Some(Deny(SPLIT_OK)), got {other:?}"),
    }

    // 7. PermissionRequest continues to use permissionDecision
    let perm = HookContext::parse(
        &serde_json::json!({
            "hook_event_name": "PermissionRequest",
            "tool_name": "shell",
            "tool_input": { "command": "npm run deploy" },
            "session_id": "ses_oc_v2",
            "cwd": "/tmp"
        })
        .to_string(),
    );
    let perm_out = HookDecision::Deny {
        reason: "no".into(),
    }
    .to_json_output(&perm, None);
    assert!(
        perm_out.contains(r#""permissionDecision":"deny""#),
        "{perm_out}"
    );

    // 8. Stop remains unsupported (NONE)
    let stop = HookContext::parse(
        &serde_json::json!({
            "hook_event_name": "Stop",
            "session_id": "ses_oc_v2",
            "cwd": "/tmp"
        })
        .to_string(),
    );
    assert_eq!(
        capabilities(stop.platform, stop.event_enum),
        ai_hook::protocol::Capabilities::NONE
    );

    // 9. Ambient OPENCODE=1 alone (leaked by OpenCode terminal shells) must NOT flip platform
    unsafe {
        std::env::remove_var("OPENCODE_COMPAT");
        std::env::set_var("OPENCODE", "1");
    }
    let ctx_ambient = opencode_pretooluse_ctx("Bash", serde_json::json!({ "command": "ls" }));
    assert_eq!(ctx_ambient.platform, Platform::ClaudeCode);

    clear_host_env();
}
