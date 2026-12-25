use super::event::HookEvent;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Platform {
    Antigravity,
    Codex,
    ClaudeCode,
    CodeBuddy,
    /// WorkBuddy Desktop / CLI: same engine as CodeBuddy (the package ships no
    /// `workbuddy` binary) but a separate config dir and a distinct host id.
    WorkBuddy,
    /// Gemini CLI (`BeforeTool` / `AfterTool` / ... event names).
    Gemini,
    /// Reached through a community bridge (opencode-claude-hooks) that
    /// forwards Claude-Code-shaped envelopes to a child process.
    OpenCode,
    /// Octop self-hosted AI agent server (`kind: hook` plugin middleware
    /// forwarding envelopes to `ai-hook --no-gui` with `host: "octop"` /
    /// `OCTOP_HOOK=1` and routing `ask` into Octop's HITL approval flow).
    Octop,
    Generic,
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Platform::Antigravity => write!(f, "antigravity"),
            Platform::Codex => write!(f, "codex"),
            Platform::ClaudeCode => write!(f, "claude_code"),
            Platform::CodeBuddy => write!(f, "codebuddy"),
            Platform::WorkBuddy => write!(f, "workbuddy"),
            Platform::Gemini => write!(f, "gemini"),
            Platform::OpenCode => write!(f, "opencode"),
            Platform::Octop => write!(f, "octop"),
            Platform::Generic => write!(f, "generic"),
        }
    }
}

/// What a file-oriented tool intends to do with the target file. Normalized
/// across hosts from the tool name (see `normalize_file_operation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FileAction {
    Read,
    Write,
    Edit,
    Delete,
    List,
    #[default]
    Other,
}

impl FileAction {
    pub fn as_str(self) -> &'static str {
        match self {
            FileAction::Read => "read",
            FileAction::Write => "write",
            FileAction::Edit => "edit",
            FileAction::Delete => "delete",
            FileAction::List => "list",
            FileAction::Other => "other",
        }
    }
}

/// What a web-oriented tool intends to do: fetch a URL or run a search.
/// Normalized across hosts (Claude Code / Codex `WebFetch`/`WebSearch`,
/// Antigravity `search_web`/`read_url_content`, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum WebAction {
    Fetch,
    Search,
    #[default]
    Other,
}

impl WebAction {
    pub fn as_str(self) -> &'static str {
        match self {
            WebAction::Fetch => "fetch",
            WebAction::Search => "search",
            WebAction::Other => "other",
        }
    }
}

/// What a code-search tool does: match file paths (glob) or file contents
/// (grep).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SearchKind {
    #[default]
    Glob,
    Grep,
}

impl SearchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SearchKind::Glob => "glob",
            SearchKind::Grep => "grep",
        }
    }
}

/// What a delegation tool does: spawn a subagent, run a workflow, or create
/// a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AgentKind {
    #[default]
    Agent,
    Workflow,
    Task,
}

impl AgentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AgentKind::Agent => "agent",
            AgentKind::Workflow => "workflow",
            AgentKind::Task => "task",
        }
    }
}

/// Normalized view of an MCP tool invocation. Tool names differ per host
/// (`mcp__server__tool` on Claude Code / Codex / CodeBuddy, `mcp_server_tool`
/// on Gemini CLI), so the pair is split out host-free; the parameters are
/// server-defined and stay in `ctx.args` verbatim.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpContext {
    pub server: Option<String>,
    pub tool: Option<String>,
}

/// Normalized view of a web fetch / search invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebContext {
    pub action: WebAction,
    pub url: Option<String>,
    pub query: Option<String>,
}

/// Normalized view of a code-search (glob / grep) invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchContext {
    pub kind: SearchKind,
    pub path: Option<String>,
    pub pattern: Option<String>,
}

/// Normalized view of a delegation (subagent / workflow / task) invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentContext {
    pub kind: AgentKind,
    /// The delegated job's goal — `description` on Claude Code `Agent` /
    /// Codex `Agent`, `name` on `Workflow`.
    pub description: Option<String>,
    /// Instructions handed to the delegate, when the host provides one.
    pub prompt: Option<String>,
}

/// Session identity handed to the hook by the host (when provided).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationInfo {
    pub id: Option<String>,
    /// Absolute path of the full conversation transcript (JSONL) — rules may
    /// read it via `sys.fs.readText()` for context-aware decisions.
    pub transcript_path: Option<String>,
}

/// Normalized view of a file-touching tool invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileContext {
    pub path: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    pub action: FileAction,
}

/// Fully parsed and normalized hook context (one semantic per property —
/// no aliases). `raw` / `rawInput` always carry the complete original payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookContext {
    pub platform: Platform,
    /// Host permission mode verbatim, e.g. "default" | "plan" | "acceptEdits"
    /// | "dontAsk" | "bypassPermissions" (hosts that provide it).
    pub permission_mode: Option<String>,
    /// True when the host will not ask for confirmation
    /// (permission_mode bypassPermissions/dontAsk, WorkBuddy Desktop's
    /// fullAccess, or AGY skip flag).
    ///
    /// Antigravity has no documented way to learn this: its official common
    /// input fields (`conversationId` / `workspacePaths` / `transcriptPath` /
    /// `artifactDirectoryPath` / `modelName`) carry no permission mode, and the
    /// only official toggle is the CLI flag `--dangerously-skip-permissions`
    /// (antigravity.google/docs/cli/using). The two AGY probes below are
    /// best-effort and will normally read false, which makes `can_ask()` report
    /// "can ask" — the fail-safe direction (a confirm becomes a prompt, never
    /// a silent allow).
    pub is_yolo: bool,
    pub conversation: Option<ConversationInfo>,
    /// Working directory of the command / session.
    pub cwd: String,
    pub model: Option<String>,
    /// Canonical host tool name (e.g. "Bash", "run_command", "Write", "Edit").
    pub tool_name: String,
    /// Normalized command line — only for command tools (e.g. Bash,
    /// run_command); `None` for every other tool.
    pub cmd: Option<String>,
    /// Normalized file view — only for file tools; `None` otherwise.
    pub file: Option<FileContext>,
    /// Normalized MCP view — only for `mcp__…` / `mcp_…` tools; `None`
    /// otherwise. Parameters stay in `ctx.args` (server-defined).
    pub mcp: Option<McpContext>,
    /// Normalized web fetch/search view — only for web tools; `None` otherwise.
    pub web: Option<WebContext>,
    /// Normalized code-search view — only for glob/grep tools; `None`
    /// otherwise.
    pub search: Option<SearchContext>,
    /// Normalized delegation view — only for subagent/workflow/task tools;
    /// `None` otherwise.
    pub agent: Option<AgentContext>,
    /// Tool arguments exactly as the host provided them.
    pub args: serde_json::Value,
    /// Lifecycle event name (e.g. "PreToolUse", "PostToolUse", "UserPromptSubmit").
    pub event: Option<String>,
    /// The host's own event spelling, verbatim — `None` when the host does not
    /// send one (Antigravity). Exposed to rules as `ctx.eventRaw`; must NOT be
    /// back-filled with the inferred canonical name, or rules would mistake
    /// the inference for a host spelling.
    pub event_raw: Option<String>,
    /// Canonical event derived from `event`, or from the envelope shape when
    /// the host (Antigravity) sends no event name at all.
    pub event_enum: HookEvent,
    /// User prompt verbatim — only for prompt-oriented events (e.g. UserPromptSubmit).
    pub prompt: Option<String>,
    /// Raw payload as text and as parsed JSON (always available).
    pub raw_input: String,
    pub raw_value: serde_json::Value,
    /// True when the raw payload could not be parsed as JSON at all. No tool
    /// semantics are available in that case; callers should ask the operator
    /// instead of silently running rules against an empty view.
    pub parse_failed: bool,
}

/// Single source of truth for boolean environment flags, so CLI and env
/// detection never diverge: accepts `1`/`true` (case-insensitive), trimmed.
pub fn env_flag_true(name: &str) -> bool {
    std::env::var(name)
        .map(|v| {
            let v = v.trim();
            v == "1" || v.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

fn current_dir_string() -> String {
    std::env::current_dir()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default()
}

fn get_str<'a>(val: &'a serde_json::Value, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(v) = val.get(*k).and_then(|v| v.as_str()) {
            return Some(v);
        }
    }
    None
}

/// Resolves the canonical event, falling back to `fallback` when the host sent
/// no event name or an unmodelled one. Antigravity never sends an event name,
/// so its envelope is classified by shape instead (see
/// [`antigravity_event`]).
fn event_or(event: Option<&str>, fallback: HookEvent) -> HookEvent {
    match HookEvent::from_name(event) {
        HookEvent::Other => fallback,
        known => known,
    }
}

/// Classifies an Antigravity payload by shape.
///
/// Official stdin carries no event name — the documented common fields are
/// only `conversationId` / `workspacePaths` / `transcriptPath` /
/// `artifactDirectoryPath` / `modelName` — so the event must be inferred:
///
/// - `executionNum` / `terminationReason` / `fullyIdle` → `Stop`
///   (all three are official Stop-only stdin fields; checking the trio
///   instead of one key keeps a partially-populated Stop payload classifiable)
/// - `invocationNum` / `initialNumSteps` → `PreInvocation`
///   (the official PostInvocation schema is byte-identical to PreInvocation's
///   and both render as `injectSteps`, so Pre/Post are deliberately merged)
/// - everything else (including `toolCall`) → `PreToolUse`
///
/// `PostToolUse` is deliberately NOT inferred from the `error` key: its
/// presence is not documented for PreToolUse, and a misclassification would
/// drop the gate capability — i.e. fail **open**. AGY's PostToolUse output is
/// `{}` anyway, so nothing is lost by staying on PreToolUse.
fn antigravity_event(val: &serde_json::Value) -> HookEvent {
    if val.get("executionNum").is_some()
        || val.get("fullyIdle").is_some()
        || val.get("terminationReason").is_some()
    {
        HookEvent::Stop
    } else if val.get("invocationNum").is_some() {
        HookEvent::PreInvocation
    } else {
        HookEvent::PreToolUse
    }
}

/// Gemini CLI uses its own event vocabulary; these names are unambiguous
/// (`SessionStart` / `SessionEnd` / `Notification` are shared with the Claude
/// family, so they are deliberately not used for detection).
const GEMINI_EVENTS: &[&str] = &[
    "BeforeTool",
    "AfterTool",
    "BeforeAgent",
    "AfterAgent",
    "BeforeModel",
    "AfterModel",
    "BeforeToolSelection",
    "PreCompress",
];

/// Detects which Claude-Code-shaped host produced this payload.
///
/// Claude Code, Codex, CodeBuddy and WorkBuddy all send the same envelope
/// shape, so the product has to be told apart by side channels. Ordered by
/// reliability: payload marker > string sniffing > product-identity env.
/// Session-scoped env vars are not usable as a signal (see the note at the
/// `CODEBUDDY_HOST` check below), so the last resort is always Claude Code.
///
/// The payload sniff is deliberately limited to `transcript_path`: it is a
/// host-controlled field whose location carries the real product name
/// (`~/.claude/projects/…` vs `~/.codebuddy/…` vs `~/.workbuddy/…` vs
/// `~/.gemini/…`). Scanning the whole JSON would let attacker-controlled
/// content (e.g. a Bash command containing the word "codebuddy") flip the
/// detected platform, so it is not done.
fn detect_cc_family(val: &serde_json::Value, _raw_json: &str) -> Platform {
    let event_name = get_str(val, &["hook_event_name", "hookEventName", "event"]);

    // `turn_id` is a documented Codex-only extension. `turnId` is accepted too
    // so the platform verdict and the `is_codex` yolo check in `parse` below
    // can never disagree about the same payload.
    if val.get("turn_id").is_some() || val.get("turnId").is_some() {
        return Platform::Codex;
    }
    if let Some(name) = event_name
        && GEMINI_EVENTS.contains(&name)
    {
        return Platform::Gemini;
    }
    // Explicit host identity markers must take precedence over heuristic field
    // sniffing (`timestamp`), otherwise a bridge payload carrying an audit
    // timestamp would be misclassified as Gemini.
    // OpenCode V2 (agents-bridge) marks its hook invocations via OPENCODE_COMPAT=1.
    // Note: do NOT sniff ambient `OPENCODE=1`, because OpenCode sets `OPENCODE=1`
    // in every child terminal shell.
    if env_flag_true("OPENCODE_COMPAT") {
        return Platform::OpenCode;
    }
    // Octop `kind: hook` bridge explicitly marks invocations via payload
    // `"host": "octop"` or child-only `OCTOP_HOOK=1`. Do NOT sniff ambient
    // `OCTOP_HOME` / `OCTOP_SERVICE_MODE` because child shells spawned by
    // Octop inherit them.
    if get_str(val, &["host"]).is_some_and(|h| h.eq_ignore_ascii_case("octop"))
        || env_flag_true("OCTOP_HOOK")
    {
        return Platform::Octop;
    }
    // Gemini CLI 的 base input schema(官方 hooks/reference)带 `timestamp`
    // (ISO 8601),这是 Gemini 独有的公共字段 —— CC / Codex / CodeBuddy /
    // Antigravity 的公共输入里都没有。它补上了事件名速查覆盖不到的
    // `SessionStart` / `SessionEnd` / `Notification`。
    if event_name.is_some() && val.get("timestamp").is_some() {
        return Platform::Gemini;
    }
    // Transcript path sniff (host-controlled). Anchor on directory boundaries
    // and prefer the earliest host-config directory in the path so that a
    // project directory named "workbuddy-tools" under `~/.claude/projects/`
    // cannot hijack Claude Code detection.
    if let Some(tp) = get_str(val, &["transcript_path", "transcriptPath"]) {
        let norm = tp.replace('\\', "/").to_ascii_lowercase();
        let padded = format!("/{norm}");
        if padded.contains("/.gemini/antigravity-cli/") {
            return Platform::Antigravity;
        }
        let candidates: [(&str, Platform); 6] = [
            ("/.claude/", Platform::ClaudeCode),
            ("/.codex/", Platform::Codex),
            ("/.workbuddy/", Platform::WorkBuddy),
            ("/.codebuddy/", Platform::CodeBuddy),
            ("/.gemini/", Platform::Gemini),
            ("/.octop/", Platform::Octop),
        ];
        if let Some((_, best)) = candidates
            .iter()
            .filter_map(|(needle, plat)| padded.find(needle).map(|pos| (pos, *plat)))
            .min_by_key(|(pos, _)| *pos)
        {
            return best;
        }
        // Fallback for non-dot directory names only when no canonical dot-dir matched.
        if padded.contains("/workbuddy/") {
            return Platform::WorkBuddy;
        }
        if padded.contains("/codebuddy/") {
            return Platform::CodeBuddy;
        }
    }

    // `CODEBUDDY_HOST` carries the product identity itself
    // ("workbuddy-desktop" / "web-ui" / "cli"), so it is the only environment
    // signal strong enough to tell CodeBuddy from Claude Code.
    //
    // `CODEBUDDY_SESSION_ID` / `CODEBUDDY_PROJECT_DIR` are deliberately NOT
    // used as a signal: they are ordinary session/path variables that stay in
    // the environment of anything launched from a CodeBuddy session — including
    // a Claude Code session started from that same shell. Trusting them
    // mis-detects Claude Code as CodeBuddy, which flips Stop / UserPromptSubmit
    // rendering to `{"continue": false}`. On Claude Code `continue: false`
    // means "stop processing entirely" (official: "Takes precedence over any
    // event-specific decision fields") — the exact opposite of the `keepGoing`
    // a rule asked for. The two mistakes are not symmetric, so when the host
    // cannot be told apart the fallback is Claude Code, whose
    // `decision:"block"` degrades to a deprecated-but-honoured shape on
    // CodeBuddy instead of an inverted one on Claude Code.
    //
    // Real payloads do not need this guess: `transcript_path` is a documented
    // common input field and its location names the product
    // (`…/.claude/…`, `…/.codebuddy/…`, `…/.workbuddy/…`).
    if let Ok(host) = std::env::var("CODEBUDDY_HOST") {
        if host.eq_ignore_ascii_case("workbuddy-desktop") {
            return Platform::WorkBuddy;
        }
        if !host.trim().is_empty() {
            return Platform::CodeBuddy;
        }
    }
    Platform::ClaudeCode
}

/// YOLO = host runs without confirmation prompts.
///
/// Vocabulary actually seen on the wire (all lower-cased below):
/// - Claude Code / CodeBuddy CLI: `bypassPermissions`, `dontAsk`.
/// - WorkBuddy Desktop: `fullAccess` — its own 免确认 mode. Two independent
///   vendor sources agree on the literal: the host logs
///   `[conversation-runtime] resolveConversationConfig ... "permissionMode":
///   "fullAccess"` (~/.workbuddy/logs/daemon.log, observed 2026-10-20), and
///   the shipped CLI lists it next to `bypassPermissions` in its permission
///   modes (`["default","acceptEdits","bypassPermissions","plan","dontAsk",
///   "auto","fullAccess"]`; `isUnrestrictedPermissionMode()` treats both as
///   unrestricted). Matching only `bypass`/`dontask` therefore reported
///   `isYolo:false` inside WorkBuddy's full-access mode.
fn permission_mode_is_yolo(mode: &str) -> bool {
    let m = mode.to_ascii_lowercase();
    m.contains("bypass") || m.contains("dontask") || m.contains("fullaccess")
}

/// True for the Google Antigravity envelope.
///
/// Antigravity sends no event name, so it is recognised by its payload shape.
/// The documented common fields are `conversationId` / `workspacePaths` /
/// `transcriptPath` / `artifactDirectoryPath` / `modelName`; tool events add
/// `toolCall`, and `Stop` / `PreInvocation` / `PostInvocation` add
/// `executionNum` / `invocationNum` instead.
///
/// `conversationId` alone is only accepted when the Claude-Code-family markers
/// are absent, so a Gemini CLI or Claude Code payload (which always carries
/// `hook_event_name`) is never misclassified.
/// True for the Google Antigravity envelope.
///
/// Antigravity sends no event name, so it is recognised by its payload shape.
/// The documented common fields are `conversationId` / `workspacePaths` /
/// `transcriptPath` / `artifactDirectoryPath` / `modelName`; tool events add
/// `toolCall`, and `Stop` / `PreInvocation` / `PostInvocation` add
/// `executionNum` / `invocationNum` instead.
///
/// `conversationId` alone is only accepted when the Claude-Code-family markers
/// are absent, so a Gemini CLI or Claude Code payload (which always carries
/// `hook_event_name`) is never misclassified.
fn is_antigravity_envelope(val: &serde_json::Value) -> bool {
    // Payloads carrying explicit non-Antigravity host / CC-family markers must
    // never be hijacked into the Antigravity branch.
    //
    // IMPORTANT: Modern Antigravity CLI payloads DO include `hookEventName`
    // (e.g. `"PreToolUse"` / `"Stop"`) and legacy harnesses include `event`
    // alongside `toolCall` / `conversationId`, while Antigravity never sends
    // snake_case `hook_event_name` or `tool_input` / `tool_name` / `turn_id` /
    // `host`. Therefore `hookEventName` and `event` MUST NOT disqualify an
    // Antigravity envelope (except Gemini-only event names like `BeforeTool`).
    let has_cc_or_explicit_host_marker = val.get("host").is_some()
        || val.get("turn_id").is_some()
        || val.get("turnId").is_some()
        || val.get("hook_event_name").is_some()
        || val.get("tool_input").is_some()
        || val.get("toolInput").is_some()
        || val.get("tool_args").is_some()
        || val.get("toolArgs").is_some()
        || val.get("tool_name").is_some()
        || val.get("toolName").is_some();

    if has_cc_or_explicit_host_marker {
        return false;
    }
    if let Some(ev) = get_str(val, &["hookEventName", "event"])
        && GEMINI_EVENTS.contains(&ev)
    {
        return false;
    }
    val.get("toolCall").is_some() || val.get("conversationId").is_some()
}

/// True for hosts that mirror the Claude Code envelope
/// (`hook_event_name` + `tool_name` + `tool_input`), or provide tool arguments
/// or tool calls in standard aliases.
fn has_claude_envelope(val: &serde_json::Value) -> bool {
    val.get("tool_input").is_some()
        || val.get("toolInput").is_some()
        || val.get("tool_args").is_some()
        || val.get("toolArgs").is_some()
        || val.get("tool_name").is_some()
        || val.get("toolName").is_some()
        || val.get("toolCalls").is_some()
        || val.get("tool_calls").is_some()
}

/// Check whether `name` identifies a known shell / command execution tool.
pub fn is_supported_command_tool(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "bash"
            | "sh"
            | "zsh"
            | "execute"
            | "run_command"
            | "run_shell_command"
            | "run-shell-command"
            | "exec_command"
            | "shell"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "cmd.exe"
            | "command"
            | "terminal"
            | "launch-process"
            | "run_terminal_cmd"
            | "run_terminal_command"
            | "runterminalcommand"
            | "run_in_terminal"
            | "runinterminal"
    )
}

/// Resolves tool arguments into an object.
///
/// Handles stringified JSON arguments (e.g. from VS Code Agent Host:
/// `"args": "{\"command\":\"...\"}"`) as well as bare string commands,
/// preventing silent fail-open vulnerabilities.
pub fn resolve_args_object(
    args: Option<&serde_json::Value>,
) -> Option<std::borrow::Cow<'_, serde_json::Value>> {
    let a = args?;
    match a {
        serde_json::Value::Object(_) => Some(std::borrow::Cow::Borrowed(a)),
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(trimmed)
                && parsed.is_object()
            {
                return Some(std::borrow::Cow::Owned(parsed));
            }
            if !trimmed.is_empty() {
                // If it's a bare string command (e.g. "rm -rf /")
                return Some(std::borrow::Cow::Owned(serde_json::json!({
                    "command": trimmed,
                    "CommandLine": trimmed
                })));
            }
            None
        }
        _ => None,
    }
}

/// Extracts all target paths (and their actions) from a Codex
/// `apply_patch` patch body. Only the header lines are inspected:
///
/// ```text
/// *** Begin Patch
/// *** Update File: src/lib.rs
/// ```
///
/// `Update` maps to [`FileAction::Edit`], `Add` to Write and `Delete` to
/// Delete. Returns all targets found, preserving order without duplicates.
fn extract_patch_targets(patch: &str) -> Vec<(String, FileAction)> {
    let mut targets = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in patch.lines() {
        // Unified diff context lines start with a leading space (' '); do NOT
        // trim_start() them, otherwise editing docs/tests containing
        // ` *** Delete File: ...` would falsely register as a patch target.
        let t = line.trim_end_matches('\r');
        let (raw_target, action) = if let Some(rest) = t.strip_prefix("*** Update File:") {
            (rest.trim(), FileAction::Edit)
        } else if let Some(rest) = t.strip_prefix("*** Add File:") {
            (rest.trim(), FileAction::Write)
        } else if let Some(rest) = t.strip_prefix("*** Move to:") {
            (rest.trim(), FileAction::Write)
        } else if let Some(rest) = t.strip_prefix("*** Delete File:") {
            (rest.trim(), FileAction::Delete)
        } else {
            continue;
        };
        if !raw_target.is_empty() && seen.insert(raw_target.to_string()) {
            targets.push((raw_target.to_string(), action));
        }
    }
    targets
}

/// Classifies command/file tools and extracts the normalized payload for the
/// tool the host is about to invoke.
/// The result of normalizing one tool invocation: at most one of the six
/// semantic views is populated (command / file / mcp / web / search / agent);
/// tools we do not model leave all of them empty and stay reachable through
/// `ctx.tool` / `ctx.args` / `ctx.raw`.
#[derive(Debug, Clone, Default)]
struct Normalized {
    cmd: Option<String>,
    file: Option<FileContext>,
    mcp: Option<McpContext>,
    web: Option<WebContext>,
    search: Option<SearchContext>,
    agent: Option<AgentContext>,
}

/// Splits an MCP tool name into server and tool parts, host-agnostically.
///
/// Claude Code / Codex / CodeBuddy use `mcp__server__tool` (double
/// underscore), Gemini CLI uses `mcp_server_tool` (single underscore) — both
/// officially documented name forms. The double-underscore form is tried
/// first; both halves must be non-empty.
fn split_mcp_name(name: &str) -> Option<(String, String)> {
    if let Some(rest) = name.strip_prefix("mcp__")
        && let Some((server, tool)) = rest.split_once("__")
        && !server.is_empty()
        && !tool.is_empty()
    {
        return Some((server.to_string(), tool.to_string()));
    }
    // Single-underscore form (Gemini CLI): mcp_<server>_<tool>. Split at the
    // FIRST underscore after the prefix — the tool half may itself contain
    // underscores (official examples carry tools like search_repositories),
    // exactly as the double-underscore form splits at the first "__".
    if let Some(rest) = name.strip_prefix("mcp_")
        && let Some((server, tool)) = rest.split_once('_')
        && !server.is_empty()
        && !tool.is_empty()
    {
        return Some((server.to_string(), tool.to_string()));
    }
    None
}

/// Classifies command/file/mcp/web/search/agent tools and extracts the
/// normalized payload for the tool the host is about to invoke.
fn normalize_semantics(
    platform: Platform,
    tool_name: &str,
    args: Option<&serde_json::Value>,
) -> Normalized {
    let lower = tool_name.to_ascii_lowercase();
    let resolved = resolve_args_object(args);
    let args = match resolved.as_ref() {
        Some(a) if a.is_object() => a,
        _ => return Normalized::default(),
    };

    // 1. Command tools: a single shell command string.
    let command_keys = match platform {
        Platform::Antigravity => &["CommandLine", "commandLine", "command", "Command", "cmd"][..],
        _ => &["command", "CommandLine", "commandLine", "Command", "cmd"][..],
    };
    if is_supported_command_tool(&lower) {
        return Normalized {
            cmd: get_str(args, command_keys).map(str::to_string),
            ..Normalized::default()
        };
    }

    // 2. MCP tools: `mcp__server__tool` / `mcp_server_tool`. Matched before
    //    the file table so a server-provided file tool is never mistaken for
    //    a host-native one. The parameters are server-defined and are NOT
    //    normalized — `ctx.args` keeps them verbatim.
    if (lower.starts_with("mcp__") || lower.starts_with("mcp_"))
        && let Some((server, tool)) = split_mcp_name(&lower)
    {
        return Normalized {
            mcp: Some(McpContext {
                server: Some(server),
                tool: Some(tool),
            }),
            ..Normalized::default()
        };
    }

    // 3. Web tools: fetch a URL or search the web.
    //    Claude Code / Codex: WebFetch {url, prompt} / WebSearch {query}.
    //    Antigravity (official tool schema): search_web {query},
    //    read_url_content {Url}.
    let web_action = match lower.as_str() {
        "webfetch" | "read_url_content" | "fetch_url" | "url_content" => Some(WebAction::Fetch),
        "websearch" | "search_web" | "web_search" => Some(WebAction::Search),
        _ => None,
    };
    if let Some(action) = web_action {
        let (url, query) = if action == WebAction::Fetch {
            (
                get_str(args, &["url", "Url", "URL"]).map(str::to_string),
                None,
            )
        } else {
            (None, get_str(args, &["query", "Query"]).map(str::to_string))
        };
        return Normalized {
            web: Some(WebContext { action, url, query }),
            ..Normalized::default()
        };
    }

    // 4. Code-search tools: glob (path patterns) / grep (content search).
    //
    //    目录键与模式键随宿主差异很大,统一在这里收敛 —— 否则 `ctx.search.path`
    //    在半数宿主上恒为 null,规则只能靠 null 判断而静默放行:
    //    - Claude Code / Codex:  Glob/Grep {pattern, path}
    //    - Antigravity(官方工具表):grep_search {SearchPath, Query},
    //      find_by_name {SearchDirectory, Pattern}
    //    - Gemini CLI(官方 Tools reference 的 JSON argument keys):
    //      glob / grep_search {pattern, dir_path};`search_file_content` 是其
    //      遗留别名("Legacy alias: search_file_content")
    const SEARCH_PATH_KEYS: &[&str] = &[
        "SearchPath",
        "SearchDirectory",
        "dir_path",
        "DirPath",
        "path",
        "Path",
    ];
    const SEARCH_PATTERN_KEYS: &[&str] = &["pattern", "Pattern", "Query", "query"];

    let search_kind = match lower.as_str() {
        "glob" | "find_by_name" => Some(SearchKind::Glob),
        "grep" | "grep_search" | "search_file_content" => Some(SearchKind::Grep),
        _ => None,
    };
    if let Some(kind) = search_kind {
        return Normalized {
            search: Some(SearchContext {
                kind,
                path: get_str(args, SEARCH_PATH_KEYS).map(str::to_string),
                pattern: get_str(args, SEARCH_PATTERN_KEYS).map(str::to_string),
            }),
            ..Normalized::default()
        };
    }

    // 5. Delegation tools: subagent / workflow / task.
    //    Claude Code: Agent {description, prompt?, subagent_type?},
    //    Workflow {name?, prompt?}. Codex: Agent {description, prompt}.
    //    CodeBuddy: Task {description, prompt?}.
    //    Antigravity(官方工具表):invoke_subagent {Subagents:[{Prompt, Role,
    //    TypeName, Workspace?}]}、define_subagent / manage_subagents、
    //    manage_task {Action,…}、schedule {Prompt,…}。
    //    不建模这些名字会让 `ctx.agent` 在 Antigravity 上恒为 null,所有
    //    "禁止派发子 agent / 定时任务"的规则在该宿主上静默放行。
    let agent_kind = match lower.as_str() {
        "agent" | "spawn_agent" | "subagent" | "start_agent" | "invoke_subagent"
        | "define_subagent" | "manage_subagents" => Some(AgentKind::Agent),
        "workflow" | "run_workflow" => Some(AgentKind::Workflow),
        "task" | "create_task" | "new_task" | "manage_task" | "schedule" => Some(AgentKind::Task),
        _ => None,
    };
    if let Some(kind) = agent_kind {
        let description =
            get_str(args, &["description", "Description", "name", "Name"]).map(str::to_string);
        let mut prompt = get_str(args, &["prompt", "Prompt", "instructions"]).map(str::to_string);
        // Antigravity 的 invoke_subagent 没有顶层 prompt 键:目标写在
        // `Subagents` 数组的元素里。取第一个元素的 Prompt 作为委派目标,
        // 规则才能像在其它宿主上一样读到 `ctx.agent.prompt`。
        if prompt.is_none()
            && let Some(first) = args
                .get("Subagents")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
        {
            prompt = first
                .get("Prompt")
                .or_else(|| first.get("prompt"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
        }
        // A workflow/task without an explicit description often carries the
        // goal in `name`; keep the pair host-free either way.
        let description = description.or_else(|| prompt.clone());
        return Normalized {
            agent: Some(AgentContext {
                kind,
                description,
                prompt,
            }),
            ..Normalized::default()
        };
    }

    // 6. File tools: normalize {path, action} from the tool name.
    // Real Antigravity argument names (official tool schema): view_file /
    // view_file_outline use AbsolutePath; write/replace use TargetFile;
    // list_dir uses DirectoryPath. Gemini CLI (official Tools reference):
    // read_file / write_file / replace use file_path, list_directory uses
    // dir_path. Claude Code / Codex use file_path / path.
    let path_keys: &[&str] = &[
        "Path",
        "file_path",
        "filePath",
        "FilePath",
        "TargetFile",
        "AbsolutePath",
        "DirectoryPath",
        "path",
        "dir_path",
        "file",
        "notebook_path",
        "notebookPath",
        "NotebookPath",
        "target_file",
        "targetFile",
        "absolute_path",
        "directory_path",
    ];

    // Codex `apply_patch` & OpenCode V2 `patch` carry their targets inside the
    // patch text ("*** Update/Add/Delete File:" & "*** Move to:") instead of a
    // path argument. Extract all targets into `paths` (preserving first target's
    // path and action for cross-host contract stability).
    if matches!(lower.as_str(), "apply_patch" | "patch" | "applypatch")
        && let Some(patch) = get_str(args, &["patchText", "patch_text", "patch", "command"])
    {
        let targets = extract_patch_targets(patch);
        if !targets.is_empty() {
            let (first_path, _) = targets[0].clone();
            // A multi-file patch can mix a harmless edit with a delete/move.
            // Exposing only the first action lets a rule that checks
            // `ctx.file.action === "delete"` be bypassed by putting
            // `*** Update File:` first, so the aggregate action is
            // deny-biased: delete > write > edit.
            let aggregate = if targets.iter().any(|(_, a)| *a == FileAction::Delete) {
                FileAction::Delete
            } else if targets.iter().any(|(_, a)| *a == FileAction::Write) {
                FileAction::Write
            } else {
                FileAction::Edit
            };
            let all_paths: Vec<String> = targets.into_iter().map(|(p, _)| p).collect();
            return Normalized {
                file: Some(FileContext {
                    path: Some(first_path),
                    paths: all_paths,
                    action: aggregate,
                }),
                ..Normalized::default()
            };
        }
    }

    let action = match lower.as_str() {
        // Read ("view" is Claude Code's native file inspection tool;
        // "read_many_files" is Gemini CLI's multi-file reader — it has
        // no single path argument, so the action is set but path stays null)
        "read" | "view" | "view_file" | "read_file" | "read_many_files" => FileAction::Read,
        // Write / create.
        // `write_to_file` is Antigravity's registered name; `write_file` is
        // Gemini CLI's (official Tools reference: args `file_path` + `content`).
        // Modeling only one of them leaves `ctx.file` null on the other host and
        // silently disables every write-protection rule there.
        "write" | "write_file" | "write_to_file" | "create_file" | "overwrite_file" => {
            FileAction::Write
        }
        // Edit (in place) — "replace" is Gemini CLI's registered edit tool
        "edit"
        | "multi_edit"
        | "multiedit"
        | "notebookedit"
        | "notebook_edit"
        | "editnotebook"
        | "edit_notebook"
        | "apply_patch"
        | "patch"
        | "applypatch"
        | "replace"
        | "replace_file_content"
        | "multi_replace_file_content"
        | "edit_file"
        | "modify_file" => FileAction::Edit,
        // Delete
        "delete" | "delete_file" | "remove_file" | "rm" | "remove" | "unlink" | "unlink_file" => {
            FileAction::Delete
        }
        // List directory ("list_directory" is Gemini CLI's registered name;
        // "ls" is Octop / deepagents' filesystem tool name)
        "list_dir" | "list_directory" | "list" | "read_dir" | "ls" => FileAction::List,
        _ => return Normalized::default(), // not a tool we model
    };
    let path = get_str(args, path_keys).map(str::to_string);
    let paths = path.as_ref().map(|p| vec![p.clone()]).unwrap_or_default();
    Normalized {
        file: Some(FileContext {
            path,
            paths,
            action,
        }),
        ..Normalized::default()
    }
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
fn detect_antigravity_parent_yolo() -> bool {
    use std::ffi::c_void;

    type HANDLE = *mut c_void;
    type NTSTATUS = i32;

    #[repr(C)]
    struct ProcessBasicInformation {
        _exit_status: NTSTATUS,
        peb_base_address: usize,
        _affinity_mask: usize,
        _base_priority: i32,
        _unique_process_id: usize,
        inherited_from_unique_process_id: usize,
    }

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        _maximum_length: u16,
        buffer: *const u16,
    }

    unsafe extern "system" {
        fn GetCurrentProcess() -> HANDLE;
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32)
        -> HANDLE;
        fn CloseHandle(h_object: HANDLE) -> i32;
        fn ReadProcessMemory(
            h_process: HANDLE,
            lp_base_address: *const c_void,
            lp_buffer: *mut c_void,
            n_size: usize,
            lp_number_of_bytes_read: *mut usize,
        ) -> i32;
        fn GetModuleHandleA(lp_module_name: *const i8) -> HANDLE;
        fn GetProcAddress(h_module: HANDLE, lp_proc_name: *const i8) -> *const c_void;
    }

    type FnNtQueryInformationProcess = unsafe extern "system" fn(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> NTSTATUS;

    unsafe {
        let ntdll_name = match std::ffi::CString::new("ntdll.dll") {
            Ok(s) => s,
            Err(_) => return false,
        };
        let ntdll = GetModuleHandleA(ntdll_name.as_ptr());
        if ntdll.is_null() {
            return false;
        }

        let proc_name = match std::ffi::CString::new("NtQueryInformationProcess") {
            Ok(s) => s,
            Err(_) => return false,
        };
        let p_fn = GetProcAddress(ntdll, proc_name.as_ptr());
        if p_fn.is_null() {
            return false;
        }
        let nt_query_information_process: FnNtQueryInformationProcess = std::mem::transmute(p_fn);

        const PROCESS_BASIC_INFO_CLASS: u32 = 0;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
        const PROCESS_VM_READ: u32 = 0x0010;

        let mut current_handle = GetCurrentProcess();
        let mut is_first = true;

        for _ in 0..6 {
            let mut pbi = std::mem::zeroed::<ProcessBasicInformation>();
            let mut ret_len: u32 = 0;
            let status = nt_query_information_process(
                current_handle,
                PROCESS_BASIC_INFO_CLASS,
                &mut pbi as *mut _ as *mut c_void,
                std::mem::size_of::<ProcessBasicInformation>() as u32,
                &mut ret_len,
            );

            if !is_first && !current_handle.is_null() {
                CloseHandle(current_handle);
            }
            // Clear immediately so any `break` below never double-closes the
            // already-closed handle (which on Windows races with other threads
            // reusing the handle value and causes spurious ERROR_INVALID_HANDLE).
            current_handle = std::ptr::null_mut();
            is_first = false;

            if status != 0 || pbi.inherited_from_unique_process_id == 0 {
                break;
            }

            let ppid = pbi.inherited_from_unique_process_id as u32;
            let mut parent_handle =
                OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, ppid);
            if parent_handle.is_null() {
                parent_handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, ppid);
            }

            if parent_handle.is_null() {
                break;
            }

            let mut parent_pbi = std::mem::zeroed::<ProcessBasicInformation>();
            let p_status = nt_query_information_process(
                parent_handle,
                PROCESS_BASIC_INFO_CLASS,
                &mut parent_pbi as *mut _ as *mut c_void,
                std::mem::size_of::<ProcessBasicInformation>() as u32,
                &mut ret_len,
            );

            if p_status == 0 && parent_pbi.peb_base_address != 0 {
                let params_offset = if std::mem::size_of::<usize>() == 8 {
                    0x20
                } else {
                    0x10
                };
                let cmdline_offset = if std::mem::size_of::<usize>() == 8 {
                    0x70
                } else {
                    0x40
                };

                let mut params_ptr: usize = 0;
                let mut bytes_read: usize = 0;
                if ReadProcessMemory(
                    parent_handle,
                    (parent_pbi.peb_base_address + params_offset) as *const c_void,
                    &mut params_ptr as *mut _ as *mut c_void,
                    std::mem::size_of::<usize>(),
                    &mut bytes_read,
                ) != 0
                    && params_ptr != 0
                {
                    let mut cmdline_us = std::mem::zeroed::<UnicodeString>();
                    if ReadProcessMemory(
                        parent_handle,
                        (params_ptr + cmdline_offset) as *const c_void,
                        &mut cmdline_us as *mut _ as *mut c_void,
                        std::mem::size_of::<UnicodeString>(),
                        &mut bytes_read,
                    ) != 0
                        && cmdline_us.length > 0
                        && !cmdline_us.buffer.is_null()
                    {
                        let num_chars = (cmdline_us.length as usize) / 2;
                        let clamped_chars = num_chars.min(4096);
                        let mut buf: Vec<u16> = vec![0u16; clamped_chars];
                        if ReadProcessMemory(
                            parent_handle,
                            cmdline_us.buffer as *const c_void,
                            buf.as_mut_ptr() as *mut c_void,
                            clamped_chars * 2,
                            &mut bytes_read,
                        ) != 0
                        {
                            let cmd_str = String::from_utf16_lossy(&buf);
                            let lower = cmd_str.to_lowercase();
                            if (lower.contains("agy") || lower.contains("antigravity"))
                                && lower.contains("--dangerously-skip-permissions")
                            {
                                CloseHandle(parent_handle);
                                return true;
                            }
                        }
                    }
                }
            }

            current_handle = parent_handle;
        }

        if !is_first && !current_handle.is_null() {
            CloseHandle(current_handle);
        }

        false
    }
}

#[cfg(target_os = "linux")]
fn detect_antigravity_parent_yolo() -> bool {
    let mut pid = std::process::id();
    for _ in 0..6 {
        let stat_path = format!("/proc/{}/stat", pid);
        let stat_content = match std::fs::read_to_string(&stat_path) {
            Ok(c) => c,
            Err(_) => break,
        };
        let ppid = match stat_content.rfind(')').and_then(|idx| {
            stat_content[idx + 1..]
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u32>().ok())
        }) {
            Some(p) if p > 1 => p,
            _ => break,
        };

        let cmdline_path = format!("/proc/{}/cmdline", ppid);
        if let Ok(cmd_bytes) = std::fs::read(&cmdline_path) {
            let cmd_str = String::from_utf8_lossy(&cmd_bytes);
            let lower = cmd_str.to_lowercase();
            if (lower.contains("agy") || lower.contains("antigravity"))
                && lower.contains("--dangerously-skip-permissions")
            {
                return true;
            }
        }
        pid = ppid;
    }
    false
}

#[cfg(not(any(windows, target_os = "linux")))]
fn detect_antigravity_parent_yolo() -> bool {
    false
}

impl HookContext {
    pub fn parse(raw_json: &str) -> Self {
        let trimmed = raw_json.trim();
        let val: serde_json::Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                return Self {
                    platform: Platform::Generic,
                    permission_mode: None,
                    is_yolo: false,
                    conversation: None,
                    cwd: current_dir_string(),
                    model: None,
                    tool_name: String::new(),
                    cmd: None,
                    file: None,
                    mcp: None,
                    web: None,
                    search: None,
                    agent: None,
                    args: serde_json::Value::Null,
                    event: None,
                    event_raw: None,
                    event_enum: HookEvent::Other,
                    prompt: None,
                    raw_input: raw_json.to_string(),
                    raw_value: serde_json::Value::Null,
                    parse_failed: true,
                };
            }
        };

        let event =
            get_str(&val, &["hook_event_name", "hookEventName", "event"]).map(str::to_string);
        let prompt = get_str(&val, &["prompt", "user_prompt", "userPrompt"]).map(str::to_string);

        // ---- 1. Google Antigravity: no event name, classified by shape ----
        if is_antigravity_envelope(&val) {
            let tool_call = val.get("toolCall").or_else(|| {
                val.get("toolCalls")
                    .or_else(|| val.get("tool_calls"))
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
            });
            let tool_name = tool_call
                .and_then(|tc| get_str(tc, &["name", "toolName"]))
                .unwrap_or("")
                .to_string();
            let args = tool_call.and_then(|tc| tc.get("args").or_else(|| tc.get("parameters")));
            let resolved_args = resolve_args_object(args);
            let norm = normalize_semantics(Platform::Antigravity, &tool_name, args);

            let conversation = ConversationInfo {
                id: get_str(&val, &["conversationId", "conversation_id"]).map(str::to_string),
                transcript_path: get_str(&val, &["transcriptPath", "transcript_path"])
                    .map(str::to_string),
            };
            let conversation =
                if conversation.id.is_none() && conversation.transcript_path.is_none() {
                    None
                } else {
                    Some(conversation)
                };

            let event_enum = match HookEvent::from_name(event.as_deref()) {
                HookEvent::Other => antigravity_event(&val),
                known => known,
            };

            return Self {
                platform: Platform::Antigravity,
                permission_mode: None,
                // Best-effort only: neither probe is documented by Antigravity
                // (see the `is_yolo` field doc). Keeping them costs nothing and
                // lets an operator force yolo semantics through the environment
                // if AGY ever gains a documented signal.
                is_yolo: if let Some(flag) = val.get("is_yolo").and_then(|v| v.as_bool()) {
                    flag
                } else {
                    env_flag_true("AGY_DANGEROUSLY_SKIP_PERMISSIONS")
                        || get_str(&val, &["permissionMode", "permission_mode"])
                            .map(permission_mode_is_yolo)
                            .unwrap_or(false)
                        || detect_antigravity_parent_yolo()
                },
                conversation,
                cwd: args
                    .and_then(|a| get_str(a, &["Cwd", "cwd"]))
                    .map(str::to_string)
                    .or_else(|| {
                        val.get("workspacePaths")
                            .and_then(|v| v.as_array())
                            .and_then(|arr| arr.first())
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                    })
                    .unwrap_or_else(current_dir_string),
                model: get_str(&val, &["modelName"]).map(str::to_string),
                tool_name,
                cmd: norm.cmd,
                file: norm.file,
                mcp: norm.mcp,
                web: norm.web,
                search: norm.search,
                agent: norm.agent,
                args: resolved_args
                    .map(|c| c.into_owned())
                    .or_else(|| args.cloned())
                    .unwrap_or(serde_json::Value::Null),
                // Antigravity sends no event name; the envelope shape decides
                // which of its five events this is.
                event_enum,
                // `event` keeps the inferred canonical name so rules can
                // dispatch on it; `event_raw` stays None because Antigravity
                // genuinely sends no event name.
                event: Some(event.unwrap_or_else(|| event_enum.as_str().to_string())),
                event_raw: None,
                prompt,
                raw_input: raw_json.to_string(),
                raw_value: val,
                parse_failed: false,
            };
        }

        // ---- 2. Claude-Code-shaped hosts: Codex / Claude Code / CodeBuddy ----
        if has_claude_envelope(&val) {
            let mut tool_name = get_str(&val, &["tool_name", "toolName"])
                .unwrap_or("")
                .to_string();
            let mut tool_input = val
                .get("tool_input")
                .or_else(|| val.get("toolInput"))
                .or_else(|| val.get("tool_args"))
                .or_else(|| val.get("toolArgs"));

            // Support batched toolCalls[] (e.g. VS Code Agent Host)
            if (tool_name.is_empty() || tool_input.is_none())
                && let Some(calls) = val
                    .get("toolCalls")
                    .or_else(|| val.get("tool_calls"))
                    .and_then(|v| v.as_array())
            {
                let chosen = calls
                    .iter()
                    .find(|tc| {
                        let n = get_str(tc, &["name", "toolName", "tool_name"]).unwrap_or("");
                        is_supported_command_tool(n)
                    })
                    .or_else(|| calls.first());

                if let Some(tc) = chosen {
                    if tool_name.is_empty()
                        && let Some(n) = get_str(tc, &["name", "toolName", "tool_name"])
                    {
                        tool_name = n.to_string();
                    }
                    if tool_input.is_none() {
                        tool_input = tc
                            .get("args")
                            .or_else(|| tc.get("parameters"))
                            .or_else(|| tc.get("input"));
                    }
                }
            }

            let resolved_input = resolve_args_object(tool_input);
            let norm = normalize_semantics(
                Platform::ClaudeCode, // shape is identical for these hosts
                &tool_name,
                tool_input,
            );

            let permission_mode =
                get_str(&val, &["permission_mode", "permissionMode"]).map(str::to_string);
            let is_codex = val.get("turn_id").is_some() || val.get("turnId").is_some();
            let is_yolo = if let Some(flag) = val
                .get("is_yolo")
                .or_else(|| val.get("isYolo"))
                .and_then(|v| v.as_bool())
            {
                flag
            } else {
                (is_codex && env_flag_true("CODEX_DANGEROUSLY_SKIP_PERMISSIONS"))
                    || permission_mode
                        .as_deref()
                        .map(permission_mode_is_yolo)
                        .unwrap_or(false)
            };

            let conversation = ConversationInfo {
                id: get_str(&val, &["session_id", "sessionId"]).map(str::to_string),
                transcript_path: get_str(&val, &["transcript_path", "transcriptPath"])
                    .map(str::to_string),
            };
            let conversation =
                if conversation.id.is_none() && conversation.transcript_path.is_none() {
                    None
                } else {
                    Some(conversation)
                };

            let platform = detect_cc_family(&val, raw_json);

            return Self {
                platform,
                permission_mode,
                is_yolo,
                conversation,
                cwd: get_str(&val, &["cwd", "Cwd"])
                    .map(str::to_string)
                    .unwrap_or_else(current_dir_string),
                model: get_str(&val, &["model", "modelName"]).map(str::to_string),
                tool_name,
                cmd: norm.cmd,
                file: norm.file,
                mcp: norm.mcp,
                web: norm.web,
                search: norm.search,
                agent: norm.agent,
                args: resolved_input
                    .map(|c| c.into_owned())
                    .or_else(|| tool_input.cloned())
                    .unwrap_or(serde_json::Value::Null),
                event_enum: event_or(event.as_deref(), HookEvent::PreToolUse),
                event: event.clone().or_else(|| Some("PreToolUse".to_string())),
                event_raw: event,
                prompt,
                raw_input: raw_json.to_string(),
                raw_value: val,
                parse_failed: false,
            };
        }

        // ---- 3. UserPromptSubmit envelope ----
        if prompt.is_some() || event.as_deref() == Some("UserPromptSubmit") {
            // Same product disambiguation as the tool envelope: payload
            // markers > string sniffing > product-identity env
            // (`CODEBUDDY_HOST`; session-scoped vars such as
            // `CODEBUDDY_SESSION_ID` are not a reliable signal — see
            // `detect_cc_family`).
            let platform = detect_cc_family(&val, raw_json);

            let conversation = ConversationInfo {
                id: get_str(&val, &["session_id", "sessionId"]).map(str::to_string),
                transcript_path: get_str(&val, &["transcript_path", "transcriptPath"])
                    .map(str::to_string),
            };
            let conversation =
                if conversation.id.is_none() && conversation.transcript_path.is_none() {
                    None
                } else {
                    Some(conversation)
                };

            let permission_mode =
                get_str(&val, &["permission_mode", "permissionMode"]).map(str::to_string);
            return Self {
                platform,
                permission_mode: permission_mode.clone(),
                is_yolo: if let Some(flag) = val.get("is_yolo").and_then(|v| v.as_bool()) {
                    flag
                } else {
                    (platform == Platform::Codex
                        && env_flag_true("CODEX_DANGEROUSLY_SKIP_PERMISSIONS"))
                        || (platform == Platform::Antigravity
                            && (env_flag_true("AGY_DANGEROUSLY_SKIP_PERMISSIONS")
                                || detect_antigravity_parent_yolo()))
                        || permission_mode
                            .as_deref()
                            .map(permission_mode_is_yolo)
                            .unwrap_or(false)
                },
                conversation,
                cwd: get_str(&val, &["cwd", "Cwd"])
                    .map(str::to_string)
                    .unwrap_or_else(current_dir_string),
                model: get_str(&val, &["model", "modelName"]).map(str::to_string),
                tool_name: String::new(),
                cmd: None,
                file: None,
                mcp: None,
                web: None,
                search: None,
                agent: None,
                args: serde_json::Value::Null,
                event_enum: event_or(event.as_deref(), HookEvent::UserPromptSubmit),
                event: Some(
                    event
                        .clone()
                        .unwrap_or_else(|| "UserPromptSubmit".to_string()),
                ),
                event_raw: event,
                prompt,
                raw_input: raw_json.to_string(),
                raw_value: val,
                parse_failed: false,
            };
        }

        // ---- 4. Non-tool shapes: Stop / SessionStart / PreCompact / ... ----
        // These payloads carry no tool fields, but they still come from a
        // concrete host. When the host told us the event name we can reuse the
        // same product detection as the tool envelope — otherwise Stop /
        // SessionStart / PreCompact payloads would report platform "generic"
        // and lose the host-specific capability rows (e.g. CodeBuddy's
        // `continue:false` Stop shape, Codex's PreCompact gate). Truly
        // unknown hosts (no hook_event_name) stay Generic.
        let platform = if val.get("hook_event_name").is_some() || val.get("hookEventName").is_some()
        {
            detect_cc_family(&val, raw_json)
        } else {
            Platform::Generic
        };
        let permission_mode =
            get_str(&val, &["permission_mode", "permissionMode"]).map(str::to_string);
        let is_yolo = permission_mode
            .as_deref()
            .map(permission_mode_is_yolo)
            .unwrap_or(false);

        // Session identity and model ARE present on these payloads: the
        // Claude-family common input fields carry session_id / transcript_path
        // on every event, and SessionStart additionally carries `model`
        // (official: it "can be omitted, for example after /clear"). Earlier
        // revisions left both None here, so rules on SessionStart / Stop /
        // PreCompact could never read ctx.session / ctx.model.
        let conversation = ConversationInfo {
            id: get_str(&val, &["session_id", "sessionId"]).map(str::to_string),
            transcript_path: get_str(&val, &["transcript_path", "transcriptPath"])
                .map(str::to_string),
        };
        let conversation = if conversation.id.is_none() && conversation.transcript_path.is_none() {
            None
        } else {
            Some(conversation)
        };

        Self {
            platform,
            permission_mode,
            is_yolo,
            conversation,
            cwd: get_str(&val, &["cwd", "Cwd"])
                .map(str::to_string)
                .unwrap_or_else(current_dir_string),
            model: get_str(&val, &["model", "modelName"]).map(str::to_string),
            tool_name: String::new(),
            cmd: None,
            file: None,
            mcp: None,
            web: None,
            search: None,
            agent: None,
            args: serde_json::Value::Null,
            event_enum: event_or(event.as_deref(), HookEvent::Other),
            event_raw: event.clone(),
            event,
            prompt,
            raw_input: raw_json.to_string(),
            raw_value: val,
            parse_failed: false,
        }
    }

    /// 宿主×模式是否具备「协议 ask」能力(官网出处:
    /// - Claude Code `https://code.claude.com/docs/en/hooks`
    ///   原文(PreToolUse decision control):`"ask" prompts the user to
    ///   confirm`;免确认(bypass)模式下 ask 仍弹出亦有官网原文支撑 ——
    ///   同段紧随其后:"A hook's `\"ask\"` also forces a permission prompt in
    ///   auto mode: the classifier can still deny the tool call, but it can't
    ///   approve the call silently."(2026-09-07 curl 全文复核确认两句均在
    ///   现行页;此前一度误记为其已消失。)
    /// - Codex `https://learn.chatgpt.com/docs/hooks`
    ///   原文:"`permissionDecision: "ask"` … are parsed but not supported yet.
    ///   Codex marks the hook run as failed, reports the error, and continues
    ///   the tool call." → 协议 ask 不可用(输出即 fail open),confirm 一律
    ///   走 ai-hook GUI 弹窗,无 GUI 时 fail-closed 拒绝。
    /// - CodeBuddy `@tencent-ai/codebuddy-code` 随包文档
    ///   `dist/web-ui/docs/cn/cli/hooks.md`:`permissionDecision` 取值
    ///   `allow`/`deny`/`ask`,`permissionDecisionReason` 显示在确认对话框。
    /// - WorkBuddy 桌面端(CodeBuddy 内核)是**例外,且与权限模式无关**:
    ///   随包解析器 `parseHookOutput`(`resources/app.asar.unpacked/cli/dist/
    ///   codebuddy-lite-wb.mjs`,WorkBuddy 37.10.3-42)对
    ///   `hookSpecificOutput.permissionDecision` 只实现 `deny` / `allow`
    ///   两个分支,`allowed` 初值是 `exitCode === 0`;返回 `"ask"` 时既不改
    ///   `allowed` 也不弹窗(该值只用于抑制随附的提示消息),等价于静默放行。
    ///   故任何模式下一律视为「不能 ask」,confirm 落到 GUI 兜底,无 GUI 时
    ///   fail-closed 拒绝。
    /// - Antigravity `https://antigravity.google/docs/hooks/`:`decision` 取值含
    ///   `ask`(尊重 "Always Allow")与 `force_ask`(忽略缓存)。
    /// - Gemini CLI `https://geminicli.com/docs/hooks/reference/`:
    ///   `decision` 仅 `allow`/`deny`(别名 `block`),协议无 ask。
    /// - opencode 桥(`github.com/magarcia/opencode-claude-hooks` 0.1.0):
    ///   `src/index.ts` 的 `tool.execute.before` 与 `permission.ask` 都只处理
    ///   allow / deny,**没有 ask 分支** → 发 ask 等于静默放行。
    #[must_use]
    pub fn can_ask(&self) -> bool {
        match self.platform {
            Platform::ClaudeCode | Platform::CodeBuddy => true,
            // WorkBuddy Desktop: hard false, independent of the permission
            // mode. Its shipped hook parser (`parseHookOutput` in
            // cli/dist/codebuddy-lite-wb.mjs) implements only "deny" and
            // "allow" for `hookSpecificOutput.permissionDecision`; a returned
            // "ask" is recognized but never turns into a confirmation prompt,
            // so it behaves exactly like a silent allow. The earlier revision
            // returned `!self.is_yolo`, which assumed the normal mode still had
            // a native ask channel -- that assumption was wrong and made the
            // bug invisible in default mode. Returning false keeps this runtime
            // check consistent with the capability table in
            // protocol/capability.rs (AskShape::None), so every "confirm"
            // decision goes to the GUI popup fallback or a fail-closed deny.
            Platform::WorkBuddy => false,
            // Codex 全模式均无协议 ask(输出 ask = 静默放行),故恒 false。
            Platform::Codex => false,
            // OpenCode V2 bridge consumes `permissionDecision:"ask"` and routes
            // it to `permission.hook("evaluate")` (confirmMode="permission");
            // with no permission channel the bridge rejects fail-closed, so a
            // returned ask is never silently allowed.
            Platform::OpenCode => true,
            // Octop hook middleware routes `permissionDecision:"ask"` into
            // LangGraph `interrupt(hitl_request)` (Web dashboard / WeCom card /
            // IM text approval), and rejects fail-closed on denial/missing decision.
            Platform::Octop => true,
            Platform::Antigravity => !self.is_yolo,
            Platform::Gemini | Platform::Generic => false,
        }
    }

    /// Canonical event of this invocation (derived from `event`, or from the
    /// envelope shape when the host sends no event name at all).
    #[must_use]
    pub fn event_kind(&self) -> HookEvent {
        self.event_enum
    }

    /// Capability matrix lookup for the current (platform, event) pair.
    #[must_use]
    pub fn capabilities(&self) -> crate::protocol::Capabilities {
        crate::protocol::capabilities(self.platform, self.event_enum)
    }
}
