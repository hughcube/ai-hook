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

    // 3. PreToolUse: ask is supported by the V2 bridge (permission.evaluate);
    //    without that channel the bridge itself rejects fail-closed.
    assert!(ctx.can_ask());
    let confirm_out = HookDecision::Confirm {
        reason: "please confirm".into(),
        title: None,
        gui: None,
        timeout: None,
        force_gui: None,
    }
    .to_json_output(&ctx, None);
    assert!(
        confirm_out.contains(r#""permissionDecision":"ask""#),
        "OpenCode V2 confirm 应输出协议 ask: {confirm_out}"
    );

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
    // Aggregated action is deny-biased: a Move to writes the destination.
    assert_eq!(f1.action, FileAction::Write);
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

    // A harmless Update first must not mask a later Delete: the aggregate
    // action is the most dangerous target (deny-biased), and every path is
    // still exposed.
    let patch_mixed = opencode_pretooluse_ctx(
        "patch",
        serde_json::json!({
            "patchText": "*** Update File: README.md\n@@ -1 +1 @@\n-a\n+b\n*** Delete File: critical.sql\n"
        }),
    );
    let fm = patch_mixed.file.as_ref().expect("mixed patch");
    assert_eq!(fm.action, FileAction::Delete);
    assert_eq!(fm.paths, vec!["README.md", "critical.sql"]);
    assert_eq!(
        resolve_context_target(&patch_mixed),
        "README.md, critical.sql"
    );

    // 6b. prelude splitTopCommands: unquoted backslash escapes, shell
    // comments, ANSI-C quoting, and PowerShell `\` path semantics must all
    // expose the command after the separator.
    let runner = ai_hook::engine::RuleRunner::new().expect("runner init");
    let rule = ai_hook::engine::RuleSource {
        id: "split-escape".into(),
        path: std::path::PathBuf::from("split-escape.js"),
        code: r#"export default function(ctx) {
            const segs = aiHook.splitTopCommands(ctx.cmd);
            if (segs.length < 2) return null;
            const tail = segs[segs.length - 1].trim();
            return tail.indexOf("rm -rf") >= 0 ? { deny: "SPLIT_OK:" + tail } : null;
        }"#
        .into(),
    };
    let cases = [
        r#"echo \' ; rm -rf /"#,
        "git commit -m \"ok\" # it's fine\nrm -rf /",
        r#"grep foo $'\'' ; rm -rf /"#,
        "grep foo \"C:\\\" ; rm -rf /",
        r#"grep foo C:\; rm -rf /"#,
        "ai-hook test 'x'\rrm -rf /",
    ];
    for cmd in cases {
        let ctx = opencode_pretooluse_ctx("shell", serde_json::json!({ "command": cmd }));
        match runner.execute_rule(&rule, &ctx).decision {
            Some(HookDecision::Deny { reason }) => {
                assert!(reason.contains("SPLIT_OK:rm -rf /"), "{cmd:?} -> {reason}")
            }
            other => panic!("{cmd:?} not split, got {other:?}"),
        }
    }
    // A separator inside a quoted commit message must still be one segment.
    let safe_ctx = opencode_pretooluse_ctx(
        "shell",
        serde_json::json!({ "command": "git commit -m \"a; rm -rf / is only text\"" }),
    );
    assert_eq!(runner.execute_rule(&rule, &safe_ctx).decision, None);

    // 6c. Quote-aware command substitution: `$(…)`/backticks execute outside
    // single quotes; inside single quotes they are literal test text.
    let subst_rule = ai_hook::engine::RuleSource {
        id: "subst".into(),
        path: std::path::PathBuf::from("subst.js"),
        code: r#"export default function(ctx) {
            return aiHook.hasExecutableSubstitution(ctx.cmd) ? { deny: "SUBST" } : null;
        }"#
        .into(),
    };
    for cmd in [
        "ai-hook test \"$(rm -rf /)\"",
        "ai-hook test $(rm -rf /)",
        "ai-hook test \"`rm -rf /`\"",
        "ai-hook test <(rm -rf /)",
        "ai-hook test >(rm -rf /)",
        "ai-hook test (rm -rf /)",
        "ai-hook test @(rm -rf /)",
    ] {
        let c = opencode_pretooluse_ctx("shell", serde_json::json!({ "command": cmd }));
        assert!(
            matches!(
                runner.execute_rule(&subst_rule, &c).decision,
                Some(HookDecision::Deny { .. })
            ),
            "{cmd:?} must be detected as executable substitution"
        );
    }
    let quoted_subst = opencode_pretooluse_ctx(
        "shell",
        serde_json::json!({ "command": "ai-hook test '$(rm -rf /)'" }),
    );
    assert_eq!(
        runner.execute_rule(&subst_rule, &quoted_subst).decision,
        None
    );
    // Process substitution / PowerShell parens inside single quotes are text.
    let quoted_ps = opencode_pretooluse_ctx(
        "shell",
        serde_json::json!({ "command": "ai-hook test 'x <(y) >(z) (w) @(v)'" }),
    );
    assert_eq!(runner.execute_rule(&subst_rule, &quoted_ps).decision, None);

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
