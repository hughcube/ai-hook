//! Octop 原生支持（host="octop" / OCTOP_HOOK=1 / deepagents 工具集）集成测试。
//!
//! 平台判别部分依赖进程级环境变量，单独成文件避免与其他并发集成测试互相干扰。

use ai_hook::protocol::{FileAction, HookContext, HookDecision, Mutation, Platform, SearchKind};

fn clear_host_env() {
    unsafe {
        std::env::remove_var("CODEBUDDY_SESSION_ID");
        std::env::remove_var("CODEBUDDY_PROJECT_DIR");
        std::env::remove_var("CODEBUDDY_HOST");
        std::env::remove_var("OPENCODE_COMPAT");
        std::env::remove_var("OPENCODE");
        std::env::remove_var("OCTOP_HOOK");
        std::env::remove_var("OCTOP_HOME");
    }
}

fn octop_pretooluse_ctx(tool: &str, tool_input: serde_json::Value) -> HookContext {
    HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": tool_input,
            "session_id": "thr_octop_001",
            "cwd": "/root/.octop/agents/main"
        })
        .to_string(),
    )
}

#[test]
fn octop_full_protocol_and_tools() {
    clear_host_env();

    // 1. PreToolUse: Octop/deepagents `execute` tool normalized as command + deny
    let ctx = octop_pretooluse_ctx("execute", serde_json::json!({ "command": "rm -rf /" }));
    assert_eq!(ctx.platform, Platform::Octop);
    assert_eq!(ctx.platform.to_string(), "octop");
    assert_eq!(ctx.cmd.as_deref(), Some("rm -rf /"));
    let rendered = HookDecision::Deny {
        reason: "blocked by octop rule".into(),
    }
    .render(&ctx, None);
    assert!(rendered.exit().is_none());
    assert!(
        rendered.json().contains(r#""permissionDecision":"deny""#),
        "PreToolUse deny 应输出 permissionDecision: {}",
        rendered.json()
    );
    assert!(rendered.json().contains("blocked by octop rule"));

    // 2. PreToolUse: ask supported natively via Octop HITL interrupt
    assert!(ctx.can_ask());
    let confirm_out = HookDecision::Confirm {
        reason: "requires approval".into(),
        title: Some("Octop 安全确认".into()),
        gui: None,
        timeout: None,
        force_gui: None,
    }
    .to_json_output(&ctx, None);
    assert!(
        confirm_out.contains(r#""permissionDecision":"ask""#),
        "Octop confirm 应输出协议 ask: {confirm_out}"
    );
    assert!(confirm_out.contains("Octop 安全确认"));

    // 3. PreToolUse: mutateInput -> hookSpecificOutput.updatedInput
    let mut_out = HookDecision::Modify(Mutation {
        mutate_input: Some(serde_json::json!({ "command": "ls -la" })),
        ..Mutation::default()
    })
    .to_json_output(&ctx, None);
    assert!(
        mut_out.contains(r#""updatedInput""#),
        "updatedInput 丢失: {mut_out}"
    );

    // 4. Octop/deepagents filesystem & search tools normalization
    let read_ctx = octop_pretooluse_ctx(
        "read_file",
        serde_json::json!({ "file_path": "/etc/passwd" }),
    );
    assert_eq!(
        read_ctx.file.as_ref().map(|f| f.action),
        Some(FileAction::Read)
    );
    assert_eq!(
        read_ctx.file.as_ref().and_then(|f| f.path.as_deref()),
        Some("/etc/passwd")
    );

    let write_ctx = octop_pretooluse_ctx(
        "write_file",
        serde_json::json!({ "file_path": "/root/.octop/config.json", "content": "{}" }),
    );
    assert_eq!(
        write_ctx.file.as_ref().map(|f| f.action),
        Some(FileAction::Write)
    );

    let edit_ctx = octop_pretooluse_ctx(
        "edit_file",
        serde_json::json!({ "file_path": "/srv/wb2api/compose.yaml" }),
    );
    assert_eq!(
        edit_ctx.file.as_ref().map(|f| f.action),
        Some(FileAction::Edit)
    );

    let ls_ctx = octop_pretooluse_ctx("ls", serde_json::json!({ "path": "/srv/wb2api" }));
    assert_eq!(
        ls_ctx.file.as_ref().map(|f| f.action),
        Some(FileAction::List)
    );
    assert_eq!(
        ls_ctx.file.as_ref().and_then(|f| f.path.as_deref()),
        Some("/srv/wb2api")
    );

    let glob_ctx = octop_pretooluse_ctx(
        "glob",
        serde_json::json!({ "pattern": "*.py", "path": "/root" }),
    );
    assert_eq!(
        glob_ctx.search.as_ref().map(|s| s.kind),
        Some(SearchKind::Glob)
    );

    let grep_ctx = octop_pretooluse_ctx(
        "grep",
        serde_json::json!({ "pattern": "secret", "path": "/srv" }),
    );
    assert_eq!(
        grep_ctx.search.as_ref().map(|s| s.kind),
        Some(SearchKind::Grep)
    );

    // 5. PostToolUse: additionalContext & updatedToolOutput
    let post = HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "PostToolUse",
            "tool_name": "edit_file",
            "tool_input": { "file_path": "/srv/app/migrations/001.sql" },
            "cwd": "/srv/app"
        })
        .to_string(),
    );
    assert_eq!(post.platform, Platform::Octop);
    let post_out = HookDecision::Modify(Mutation {
        inject: Some("post-tool reminder".into()),
        replace_output: Some(serde_json::json!("sanitized output")),
        ..Mutation::default()
    })
    .to_json_output(&post, None);
    assert!(post_out.contains(r#""additionalContext":"post-tool reminder""#));
    assert!(post_out.contains(r#""updatedToolOutput":"sanitized output""#));

    // 6. UserPromptSubmit: block & additionalContext
    let prompt = HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "UserPromptSubmit",
            "prompt": "/ai:balance",
            "cwd": "/root/.octop/agents/main"
        })
        .to_string(),
    );
    assert_eq!(prompt.platform, Platform::Octop);
    let prompt_deny = HookDecision::Deny {
        reason: "zero-token output".into(),
    }
    .to_json_output(&prompt, None);
    assert!(prompt_deny.contains(r#""decision":"block""#));
    assert!(prompt_deny.contains("zero-token output"));
    let prompt_inject = HookDecision::Modify(Mutation {
        inject: Some("system guidance".into()),
        ..Mutation::default()
    })
    .to_json_output(&prompt, None);
    assert!(prompt_inject.contains(r#""additionalContext":"system guidance""#));

    // 7. Unwired events on Octop bridge stay inert (KeepGoing -> empty Allow)
    let stop = HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "Stop",
            "cwd": "/root/.octop/agents/main"
        })
        .to_string(),
    );
    assert_eq!(stop.platform, Platform::Octop);
    let stop_out = HookDecision::KeepGoing {
        reason: "finish pending checks".into(),
    }
    .to_json_output(&stop, None);
    assert!(
        stop_out.is_empty(),
        "unwired Octop Stop event must not emit fake flow decisions: {stop_out}"
    );
}

#[test]
fn octop_env_and_isolation_detection() {
    clear_host_env();

    // Ambient OCTOP_HOME must NOT misclassify Claude Code payloads as Octop
    unsafe {
        std::env::set_var("OCTOP_HOME", "/root/.octop");
    }
    let cc_ctx = HookContext::parse(
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "ls" }
        })
        .to_string(),
    );
    assert_eq!(
        cc_ctx.platform,
        Platform::ClaudeCode,
        "环境中的 OCTOP_HOME 不应污染其他宿主识别"
    );

    // Explicit OCTOP_HOOK=1 identifies Octop even without payload host field
    unsafe {
        std::env::set_var("OCTOP_HOOK", "1");
    }
    let octop_env_ctx = HookContext::parse(
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "execute",
            "tool_input": { "command": "uname -a" }
        })
        .to_string(),
    );
    assert_eq!(octop_env_ctx.platform, Platform::Octop);
    assert_eq!(octop_env_ctx.cmd.as_deref(), Some("uname -a"));

    clear_host_env();

    // transcript_path containing /.octop/ identifies Octop
    let tp_ctx = HookContext::parse(
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "execute",
            "tool_input": { "command": "pwd" },
            "transcript_path": "/root/.octop/agents/main/sessions/s1.jsonl"
        })
        .to_string(),
    );
    assert_eq!(tp_ctx.platform, Platform::Octop);
}
