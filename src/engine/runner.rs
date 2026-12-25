use super::sys::create_sys_object;
use super::{RuleSource, SysContext};
use crate::errln;
use crate::i18n::{Msg, t, tf};
use crate::protocol::{HookContext, HookDecision, Mutation};
use rquickjs::context::intrinsic::{Date, Eval, Json, MapSet, Promise, RegExp, RegExpCompiler};
use rquickjs::{Array, Coerced, Context, Ctx, Function, Object, Runtime, Value};
use std::rc::Rc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Default per-rule execution budget. Rules are synchronous QuickJS scripts;
/// without this bound a buggy infinite loop would hang the whole hook.
pub const DEFAULT_RULE_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound for an explicit `--rule-timeout` override.
///
/// Same clamping spirit as the GUI dialog's `MAX_TIMEOUT`: hosts kill the
/// hook process long before this (typical host hook timeout ≤ 600 s), so a
/// larger budget is meaningless — while a unit slip (`--rule-timeout 300`
/// meaning "300000") would otherwise stall the host's key path for hours.
pub const MAX_RULE_TIMEOUT: Duration = Duration::from_secs(600);

/// Resolves the per-rule watchdog budget from a CLI override in milliseconds.
///
/// `None` (flag absent) and `0` keep [`DEFAULT_RULE_TIMEOUT`]; positive values
/// are clamped to [`MAX_RULE_TIMEOUT`]. Sub-second budgets are legal on
/// purpose — tests and tight probes rely on them.
pub fn resolve_rule_timeout(override_ms: Option<u64>) -> Duration {
    match override_ms {
        Some(ms) if ms > 0 => Duration::from_millis(ms).min(MAX_RULE_TIMEOUT),
        _ => DEFAULT_RULE_TIMEOUT,
    }
}

/// Builtins each rule context is created with.
///
/// `Context::full` registers every QuickJS intrinsic and measured 250-390 µs
/// per rule — more than half of a rule's total execution cost, paid again for
/// every rule. Rules are small synchronous scripts, so only what they can
/// realistically use is registered (measured ~40% cheaper context creation).
///
/// Kept: JSON (`ctx.args` is parsed through it; `ctx.raw` defers to a lazy
/// JS-side `JSON.parse` defined in the wrapper below), RegExp + compiler
/// (every example rule matches with a regex literal), Date, Eval, Promise
/// (async rules are rejected — but they must fail as a *detectable* thenable
/// rather than as a syntax error), MapSet (plausible in real rules).
/// Omitted: TypedArrays, Proxy, WeakRef, Performance — no rule shape needs
/// them, and each adds constructor objects to every single context.
type RuleIntrinsics = (Date, Eval, RegExpCompiler, RegExp, Json, Promise, MapSet);

/// Localized message for rules that return a Promise (async is unsupported).
fn async_rule_error() -> String {
    t(Msg::M000).to_string()
}

/// How to treat a rule that failed (syntax error, runtime exception,
/// timeout, async rule, ...). The engine is a security gate, so the
/// default is FailClosed: a broken rule must never silently allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorPolicy {
    /// Any rule error short-circuits to Deny (default).
    FailClosed,
    /// Errors are recorded and evaluation continues with the next rule.
    AllowOnError,
}

impl ErrorPolicy {
    pub fn from_flag(allow_on_error: bool) -> Self {
        if allow_on_error {
            Self::AllowOnError
        } else {
            Self::FailClosed
        }
    }
}

pub struct RuleRunner {
    runtime: Runtime,
    timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct RuleExecutionResult {
    pub rule_id: String,
    pub rule_path: std::path::PathBuf,
    pub decision: Option<HookDecision>,
    pub duration: Duration,
    pub error: Option<String>,
}

/// Current local date as `YYYYMMDD` for log file names.
///
/// Uses the machine's timezone, so the file a line lands in matches the local
/// day that line records (every line's `date` field is local time too).
pub fn local_date_ymd() -> String {
    chrono::Local::now().format("%Y%m%d").to_string()
}

/// Human-readable local time `YYYY-MM-DD HH:MM:SS` for log lines
/// (JSONL "time" field and stderr prefixes).
pub fn local_now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// Human-readable local date `YYYY-MM-DD` for log lines.
pub fn local_date_str() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

/// Records one rule `console.log` / `sys.log` line to the console sink
/// (`ai-hook-console-{date}.log`). Kept as a thin wrapper so the JS bindings
/// above stay unchanged.
fn append_rule_log(agent: &str, session_id: Option<&str>, rule_id: &str, level: &str, msg: &str) {
    crate::logging::console(agent, session_id, rule_id, level, msg);
}

impl RuleRunner {
    pub fn new() -> rquickjs::Result<Self> {
        Self::with_timeout(DEFAULT_RULE_TIMEOUT)
    }

    pub fn with_timeout(timeout: Duration) -> rquickjs::Result<Self> {
        let runtime = Runtime::new()?;
        // Memory limit 64MB, adequate for lightweight security rules
        runtime.set_memory_limit(64 * 1024 * 1024);
        // Max stack size 1MB
        runtime.set_max_stack_size(1024 * 1024);

        Ok(Self { runtime, timeout })
    }

    /// Evaluates a single rule in an isolated QuickJS context.
    pub fn execute_rule(&self, rule: &RuleSource, ctx: &HookContext) -> RuleExecutionResult {
        let start = Instant::now();

        // Temporary engine-internal profiler (AI_HOOK_ENGINE_PROFILE=1).
        // Cached in a OnceLock so the no-profile fast path never re-reads env.
        static EP: OnceLock<bool> = OnceLock::new();
        let ep = *EP.get_or_init(|| {
            std::env::var("AI_HOOK_ENGINE_PROFILE")
                .map(|v| {
                    let v = v.trim().to_ascii_lowercase();
                    v == "1" || v == "true" || v == "on"
                })
                .unwrap_or(false)
        });
        let mut marks: Vec<(&'static str, f64)> = Vec::new();
        macro_rules! emark {
            ($label:expr) => {
                if ep {
                    marks.push(($label, start.elapsed().as_secs_f64() * 1000.0));
                }
            };
        }

        let js_context = match Context::custom::<RuleIntrinsics>(&self.runtime) {
            Ok(c) => c,
            Err(e) => {
                return RuleExecutionResult {
                    rule_id: rule.id.clone(),
                    rule_path: rule.path.clone(),
                    decision: None,
                    duration: start.elapsed(),
                    error: Some(tf(Msg::M001, &[&e])),
                };
            }
        };
        emark!("context_custom");

        let sys_ctx = Rc::new(SysContext::new(&ctx.cwd));
        let mut decision = None;
        let mut error = None;

        // Interrupt handler: QuickJS invokes it periodically while running JS.
        // Returning true aborts execution (thrown as an "interrupted" error),
        // which bounds runaway/infinite rule scripts.
        let timeout = self.timeout;
        let deadline = Instant::now() + timeout;
        self.runtime
            .set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));
        emark!("setup_interrupt");

        let platform_str = ctx.platform.to_string();
        let session_id = ctx.conversation.as_ref().and_then(|c| c.id.as_deref());

        let res = js_context.with(|js_ctx| -> rquickjs::Result<()> {
            // 1. Build the ctx object in-place directly on QuickJS (zero redundant Rust serialization).
            let ctx_obj = Object::new(js_ctx.clone())?;
            ctx_obj.set("platform", platform_str.as_str())?;
            // The engine already downgrades decisions the host cannot express
            // (protocol::output::to_op), so a rule never needs to hand-write
            // that fallback — and no capability-query API is exposed.
            if let Some(ref m) = ctx.permission_mode {
                ctx_obj.set("mode", m.as_str())?;
            } else {
                ctx_obj.set("mode", Value::new_null(js_ctx.clone()))?;
            }
            ctx_obj.set("isYolo", ctx.is_yolo)?;
            if let Some(ref c) = ctx.conversation {
                let session_obj = Object::new(js_ctx.clone())?;
                if let Some(ref id) = c.id {
                    session_obj.set("id", id.as_str())?;
                } else {
                    session_obj.set("id", Value::new_null(js_ctx.clone()))?;
                }
                if let Some(ref tp) = c.transcript_path {
                    session_obj.set("transcriptPath", tp.as_str())?;
                } else {
                    session_obj.set("transcriptPath", Value::new_null(js_ctx.clone()))?;
                }
                ctx_obj.set("session", session_obj)?;
            } else {
                ctx_obj.set("session", Value::new_null(js_ctx.clone()))?;
            }
            ctx_obj.set("cwd", ctx.cwd.as_str())?;
            if let Some(ref m) = ctx.model {
                ctx_obj.set("model", m.as_str())?;
            } else {
                ctx_obj.set("model", Value::new_null(js_ctx.clone()))?;
            }
            ctx_obj.set("tool", ctx.tool_name.as_str())?;
            if let Some(ref c) = ctx.cmd {
                ctx_obj.set("cmd", c.as_str())?;
                let cmd_obj = create_command_object(&js_ctx, c.as_str(), &ctx.cwd)?;
                ctx_obj.set("command", cmd_obj.clone())?;
                ctx_obj.set("action", cmd_obj)?;
            } else {
                ctx_obj.set("cmd", Value::new_null(js_ctx.clone()))?;
                ctx_obj.set("command", Value::new_null(js_ctx.clone()))?;
                ctx_obj.set("action", Value::new_null(js_ctx.clone()))?;
            }
            if let Some(ref f) = ctx.file {
                let file_obj = Object::new(js_ctx.clone())?;
                if let Some(ref p) = f.path {
                    file_obj.set("path", p.as_str())?;
                } else {
                    file_obj.set("path", Value::new_null(js_ctx.clone()))?;
                }
                let paths_arr = Array::new(js_ctx.clone())?;
                for (i, p) in f.paths.iter().enumerate() {
                    paths_arr.set(i, p.as_str())?;
                }
                file_obj.set("paths", paths_arr)?;
                file_obj.set("action", f.action.as_str())?;
                ctx_obj.set("file", file_obj)?;
            } else {
                ctx_obj.set("file", Value::new_null(js_ctx.clone()))?;
            }
            // MCP view: {server, tool} — host spellings mcp__s__t / mcp_s_t
            // both normalize here; parameters stay in ctx.args.
            if let Some(ref m) = ctx.mcp {
                let mcp_obj = Object::new(js_ctx.clone())?;
                if let Some(ref s) = m.server {
                    mcp_obj.set("server", s.as_str())?;
                } else {
                    mcp_obj.set("server", Value::new_null(js_ctx.clone()))?;
                }
                if let Some(ref t) = m.tool {
                    mcp_obj.set("tool", t.as_str())?;
                } else {
                    mcp_obj.set("tool", Value::new_null(js_ctx.clone()))?;
                }
                ctx_obj.set("mcp", mcp_obj)?;
            } else {
                ctx_obj.set("mcp", Value::new_null(js_ctx.clone()))?;
            }
            // Web view: {action: "fetch"|"search", url, query}.
            if let Some(ref w) = ctx.web {
                let web_obj = Object::new(js_ctx.clone())?;
                web_obj.set("action", w.action.as_str())?;
                if let Some(ref u) = w.url {
                    web_obj.set("url", u.as_str())?;
                } else {
                    web_obj.set("url", Value::new_null(js_ctx.clone()))?;
                }
                if let Some(ref q) = w.query {
                    web_obj.set("query", q.as_str())?;
                } else {
                    web_obj.set("query", Value::new_null(js_ctx.clone()))?;
                }
                ctx_obj.set("web", web_obj)?;
            } else {
                ctx_obj.set("web", Value::new_null(js_ctx.clone()))?;
            }
            // Code-search view: {kind: "glob"|"grep", path, pattern}.
            if let Some(ref s) = ctx.search {
                let search_obj = Object::new(js_ctx.clone())?;
                search_obj.set("kind", s.kind.as_str())?;
                if let Some(ref p) = s.path {
                    search_obj.set("path", p.as_str())?;
                } else {
                    search_obj.set("path", Value::new_null(js_ctx.clone()))?;
                }
                if let Some(ref pat) = s.pattern {
                    search_obj.set("pattern", pat.as_str())?;
                } else {
                    search_obj.set("pattern", Value::new_null(js_ctx.clone()))?;
                }
                ctx_obj.set("search", search_obj)?;
            } else {
                ctx_obj.set("search", Value::new_null(js_ctx.clone()))?;
            }
            // Delegation view: {kind: "agent"|"workflow"|"task",
            // description, prompt}.
            if let Some(ref a) = ctx.agent {
                let agent_obj = Object::new(js_ctx.clone())?;
                agent_obj.set("kind", a.kind.as_str())?;
                if let Some(ref d) = a.description {
                    agent_obj.set("description", d.as_str())?;
                } else {
                    agent_obj.set("description", Value::new_null(js_ctx.clone()))?;
                }
                if let Some(ref p) = a.prompt {
                    agent_obj.set("prompt", p.as_str())?;
                } else {
                    agent_obj.set("prompt", Value::new_null(js_ctx.clone()))?;
                }
                ctx_obj.set("agent", agent_obj)?;
            } else {
                ctx_obj.set("agent", Value::new_null(js_ctx.clone()))?;
            }
            let args_val: Value = if !ctx.args.is_null() {
                let parsed = js_ctx
                    .json_parse(ctx.args.to_string().as_bytes())
                    .unwrap_or_else(|_| Value::new_null(js_ctx.clone()));
                if let Some(obj) = parsed.as_object() {
                    // Enrich with cross-platform canonical aliases without overriding explicit fields.
                    // 1. command aliases: command <-> CommandLine <-> cmd
                    let mut cmd_val: Option<Value> = None;
                    for k in &["command", "CommandLine", "cmd"] {
                        if let Ok(v) = obj.get::<_, Value>(*k)
                            && !v.is_undefined()
                            && !v.is_null()
                        {
                            cmd_val = Some(v);
                            break;
                        }
                    }
                    if let Some(cv) = cmd_val {
                        if obj
                            .get::<_, Value>("command")
                            .map(|v| v.is_undefined() || v.is_null())
                            .unwrap_or(true)
                        {
                            let _ = obj.set("command", cv.clone());
                        }
                        if obj
                            .get::<_, Value>("CommandLine")
                            .map(|v| v.is_undefined() || v.is_null())
                            .unwrap_or(true)
                        {
                            let _ = obj.set("CommandLine", cv.clone());
                        }
                    }

                    // 2. path aliases: file_path <-> TargetFile <-> AbsolutePath <-> path
                    let mut path_val: Option<Value> = None;
                    for k in &["file_path", "TargetFile", "AbsolutePath", "path"] {
                        if let Ok(v) = obj.get::<_, Value>(*k)
                            && !v.is_undefined()
                            && !v.is_null()
                        {
                            path_val = Some(v);
                            break;
                        }
                    }
                    if let Some(pv) = path_val {
                        if obj
                            .get::<_, Value>("file_path")
                            .map(|v| v.is_undefined() || v.is_null())
                            .unwrap_or(true)
                        {
                            let _ = obj.set("file_path", pv.clone());
                        }
                        if obj
                            .get::<_, Value>("TargetFile")
                            .map(|v| v.is_undefined() || v.is_null())
                            .unwrap_or(true)
                        {
                            let _ = obj.set("TargetFile", pv.clone());
                        }
                    }

                    // 3. content aliases: content <-> CodeContent
                    let mut content_val: Option<Value> = None;
                    for k in &["content", "CodeContent"] {
                        if let Ok(v) = obj.get::<_, Value>(*k)
                            && !v.is_undefined()
                            && !v.is_null()
                        {
                            content_val = Some(v);
                            break;
                        }
                    }
                    if let Some(cnt) = content_val {
                        if obj
                            .get::<_, Value>("content")
                            .map(|v| v.is_undefined() || v.is_null())
                            .unwrap_or(true)
                        {
                            let _ = obj.set("content", cnt.clone());
                        }
                        if obj
                            .get::<_, Value>("CodeContent")
                            .map(|v| v.is_undefined() || v.is_null())
                            .unwrap_or(true)
                        {
                            let _ = obj.set("CodeContent", cnt.clone());
                        }
                    }
                }
                parsed
            } else {
                Value::new_null(js_ctx.clone())
            };
            ctx_obj.set("args", args_val)?;
            // ctx.event is the CANONICAL, host-independent event name: Gemini
            // fires "AfterTool" and Antigravity sends nothing at all, yet a
            // rule written as `ctx.event === "PostToolUse"` must work on every
            // host — that portability is the whole point of this engine. The
            // host's own spelling stays available as ctx.eventRaw.
            let event_canonical = {
                let s = ctx.event_enum.canonical_name();
                if s.is_empty() {
                    ctx.event.clone().unwrap_or_default()
                } else {
                    s.to_string()
                }
            };
            let event_raw = ctx.event_raw.clone().unwrap_or_default();
            if event_canonical.is_empty() {
                ctx_obj.set("event", Value::new_null(js_ctx.clone()))?;
            } else {
                ctx_obj.set("event", event_canonical.as_str())?;
            }
            if event_raw.is_empty() {
                ctx_obj.set("eventRaw", Value::new_null(js_ctx.clone()))?;
            } else {
                ctx_obj.set("eventRaw", event_raw.as_str())?;
            }
            if let Some(ref pr) = ctx.prompt {
                ctx_obj.set("prompt", pr.as_str())?;
            } else {
                ctx_obj.set("prompt", Value::new_null(js_ctx.clone()))?;
            }
            // ctx.raw is intentionally NOT parsed here. It is an escape hatch
            // (rules should prefer cmd/file/args) and payloads can be megabytes
            // of transcript; since the ctx object is rebuilt for every rule,
            // the parse is deferred to first access inside the wrapper.
            ctx_obj.set("rawInput", ctx.raw_input.as_str())?;
            emark!("ctx_object");

            // 1.5 Setup console.log -> stderr (+ optional file channel)
            let console_obj = Object::new(js_ctx.clone())?;
            let agent_for_log = platform_str.clone();
            let session_for_log = session_id.map(str::to_string);
            let rule_id_for_log = rule.id.clone();
            let log_fn = Function::new(
                js_ctx.clone(),
                move |args: rquickjs::function::Rest<Coerced<String>>| {
                    // Coerced<String>: console.log(1) / console.log(null) must
                    // coerce like plain JS ("1" / "null"). A bare String param
                    // is strict (FromJs accepts only real strings) and would
                    // throw TypeError, failing the whole rule fail-closed.
                    let msg = args.0.iter().map(|s| s.0.as_str()).collect::<Vec<_>>().join(" ");
                    errln!("[{}] [rule-debug] {}", local_now_str(), msg);
                    append_rule_log(
                        &agent_for_log,
                        session_for_log.as_deref(),
                        &rule_id_for_log,
                        "log",
                        &msg,
                    );
                },
            )?;
            console_obj.set("log", log_fn.clone())?;
            console_obj.set("error", log_fn)?;
            js_ctx.globals().set("console", console_obj)?;
            emark!("console_setup");

            // 2. Build sys object (fs/git/env/cwd) + sys.log(level, ...msg)
            let sys_obj = create_sys_object(&js_ctx, sys_ctx)?;
            {
                let agent_for_log = platform_str.clone();
                let session_for_log = session_id.map(str::to_string);
                let rule_id_for_log = rule.id.clone();
                let sys_log_fn = Function::new(
                    js_ctx.clone(),
                    move |args: rquickjs::function::Rest<Coerced<String>>| {
                        // Coerced<String> for the same reason as console.log:
                        // sys.log("info", 42) / sys.log(level, null) must not
                        // throw; JS coercion mirrors console.log semantics.
                        let mut parts = args.0.iter().map(|s| s.0.as_str());
                        let first = parts.next().unwrap_or_default();
                        let rest: Vec<&str> = parts.collect();
                        let (level, msg) = if rest.is_empty() {
                            ("log".to_string(), first.to_string())
                        } else {
                            (first.to_string(), rest.join(" "))
                        };
                        errln!("[{}] [rule-debug][{}] {}", local_now_str(), level, msg);
                        append_rule_log(
                            &agent_for_log,
                            session_for_log.as_deref(),
                            &rule_id_for_log,
                            &level,
                            &msg,
                        );
                    },
                )?;
                sys_obj.set("log", sys_log_fn)?;
            }

            // Rule-file location: one pair of names (sys.rulePath / sys.ruleDir)
            // so a rule never has to guess which spelling exists.
            let rule_dir = rule
                .path
                .parent()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            sys_obj.set("rulePath", rule.path.to_string_lossy().to_string())?;
            sys_obj.set("ruleDir", rule_dir)?;
            emark!("sys_object");

            // 3. Prepare rule code: rewrite top-level `export` statements for
            //    execution inside `new Function` (comments/strings respected):
            //      export default <expr>            -> var __ai_default__ = <expr>
            //      export function NAME(...)       -> function NAME(...)
            //      export async function NAME(...) -> async function NAME(...)
            //    then append a tail returning the handler table so the wrapper
            //    can dispatch by the current event name.
            let (prepared_code, event_name) = {
                let mut s = rule.code.clone();
                let hits = find_exports(&s);
                let mut names: Vec<String> = Vec::new();
                let mut has_default = false;
                // Back to front so earlier offsets stay valid while splicing.
                for hit in hits.into_iter().rev() {
                    match hit {
                        ExportHit::Default { offset, end } => {
                            s.replace_range(offset..end, "var __ai_default__ = ");
                            has_default = true;
                        }
                        ExportHit::Handler { offset, name } => {
                            s.replace_range(offset..offset + "export ".len(), "");
                            names.push(name);
                        }
                    }
                }
                if has_default || !names.is_empty() {
                    // The leading newline terminates a trailing line comment:
                    // `... // note` + `;return {...}` would otherwise be
                    // swallowed by the comment and the rule would silently
                    // lose every handler.
                    let mut tail = String::from("\n;return { __fns__: {");
                    for name in &names {
                        tail.push_str(name);
                        tail.push_str(": typeof ");
                        tail.push_str(name);
                        tail.push_str(" !== 'undefined' ? ");
                        tail.push_str(name);
                        tail.push_str(" : undefined,");
                    }
                    tail.push_str(
                        "}, __default__: typeof __ai_default__ !== 'undefined' ? __ai_default__ : undefined };",
                    );
                    s.push_str(&tail);
                }
                // Handler dispatch must use the canonical name: a rule exports
                // `PostToolUse` because the tutorial documents canonical event
                // names, and Gemini fires "AfterTool" — dispatching by the raw
                // host name would silently never match there. The wrapper
                // still falls back to the host spelling (and ctx.eventRaw)
                // for robustness.
                let ev = ctx.event_enum.canonical_name();
                let ev = if ev.is_empty() {
                    ctx.event.as_deref().unwrap_or("")
                } else {
                    ev
                };
                (s, ev.to_string())
            };
            emark!("code_prepare");

            let wrapper = r#"
                (function(code, ctx, sys, eventName) {
                    function isThenable(v) {
                        return v != null &&
                               (typeof v === 'object' || typeof v === 'function') &&
                               typeof v.then === 'function';
                    }
                    try {
                        // Lazy ctx.raw: the raw payload can be megabytes of
                        // transcript and this context is rebuilt per rule, so
                        // parse only when a rule actually touches it. The
                        // parsed value is memoized on first access ("parsed
                        // on first access" per the docs) so repeated reads in
                        // one rule cost nothing; the cache dies with the
                        // per-rule context.
                        var __raw_cache;
                        Object.defineProperty(ctx, "raw", {
                            enumerable: true,
                            configurable: true,
                            get: function() {
                                if (__raw_cache === undefined) {
                                    try {
                                        __raw_cache = JSON.parse(ctx.rawInput);
                                    } catch (e) {
                                        // Parse failure is memoized as null
                                        // (matches the previous error
                                        // semantics and avoids re-parsing
                                        // known-bad input on every access).
                                        __raw_cache = null;
                                    }
                                }
                                return __raw_cache;
                            }
                        });
                        var factory = new Function("ctx", "sys", code);
                        var result = factory(ctx, sys);
                        var v;
                        if (result && typeof result === 'object' && result.__fns__) {
                            var handler = result.__fns__[eventName];
                            if (typeof handler !== 'function') handler = result.__fns__[ctx.event];
                            if (typeof handler !== 'function') handler = result.__fns__[ctx.eventRaw];
                            if (typeof handler !== 'function') handler = result.__default__;
                            v = (typeof handler === 'function') ? handler(ctx, sys) : undefined;
                        } else {
                            v = result;
                            if (typeof v === 'function') {
                                v = v(ctx, sys);
                            }
                        }
                        if (isThenable(v)) {
                            // Structured marker; the localized message is
                            // generated on the Rust side (language-agnostic).
                            return { __async_error: true };
                        }
                        return v;
                    } catch (err) {
                        // NOTE: the watchdog interrupt (deadline exceeded) also
                        // lands here as an opaque "Exception generated by
                        // QuickJS"; execute_rule classifies timeouts by elapsed
                        // time afterwards instead of parsing this text.
                        return { __error: String(err) };
                    }
                })
            "#;

            // Prepend the shared rule prelude (global `aiHook`) so every rule
            // sees one copy of the pure command-text helpers instead of a
            // per-file duplicate. Prepending keeps this to a single
            // compile+eval per rule (rather than a second `eval`).
            let program = format!("{}\n{}", super::prelude::PRELUDE_JS, wrapper);
            let eval_fn: Function = js_ctx.eval(program)?;
            emark!("wrapper_eval");
            let raw_val: Value = eval_fn.call((prepared_code, ctx_obj, sys_obj, event_name))?;
            emark!("rule_exec");

            if let Some(obj) = raw_val.as_object() {
                if obj.get::<_, bool>("__async_error").unwrap_or(false) {
                    error = Some(async_rule_error());
                    return Ok(());
                }

                if let Ok(err_msg) = obj.get::<_, String>("__error") {
                    error = Some(normalize_rule_error(&err_msg));
                    return Ok(());
                }

                // ---- intent syntax --------------------------------------
                // Gate (exactly one wins): deny > ask > allow.
                // Modifiers (combinable): inject / mutateInput / replaceOutput.
                // Stop events: keepGoing.
                let deny = obj.get::<_, String>("deny").ok();
                let ask = obj
                    .get::<_, String>("ask")
                    .ok()
                    .or_else(|| obj.get::<_, String>("confirm").ok());
                let allow = obj.get::<_, bool>("allow").ok();
                let keep_going = obj.get::<_, String>("keepGoing").ok();

                let mutation = Mutation {
                    inject: obj.get::<_, String>("inject").ok(),
                    // 规则侧不直接提供 notify:它是 inject 在无模型上下文通道
                    // 时的降级归宿,由能力矩阵决定。
                    notify: None,
                    mutate_input: obj
                        .get::<_, rquickjs::Value>("mutateInput")
                        .ok()
                        .and_then(|v| {
                            js_ctx
                                .json_stringify(v)
                                .ok()
                                .flatten()
                                .and_then(|s| s.to_string().ok())
                                .and_then(|s| serde_json::from_str(&s).ok())
                        }),
                    // replaceOutput accepts a string (the common case) or a
                    // structured value matching a tool's output shape — Claude
                    // Code ignores a shape-mismatched `updatedToolOutput`, so
                    // built-in tool replacement needs the object form.
                    replace_output: obj
                        .get::<_, rquickjs::Value>("replaceOutput")
                        .ok()
                        .and_then(|v| {
                            js_ctx
                                .json_stringify(v)
                                .ok()
                                .flatten()
                                .and_then(|s| s.to_string().ok())
                                .and_then(|s| serde_json::from_str(&s).ok())
                        }),
                };

                // A gate decision (deny/ask/keepGoing) shadows the modifiers
                // (inject/mutateInput/replaceOutput) below; that used to drop
                // the modifiers silently. Warn so the author sees it in the
                // stderr/log channel instead of debugging a no-op inject.
                if (deny.is_some() || ask.is_some() || keep_going.is_some())
                    && !mutation.is_empty()
                {
                    errln!("[ai-hook] {}", tf(Msg::M158, &[&rule.id]));
                }

                decision = if let Some(reason) = deny {
                    Some(HookDecision::Deny { reason })
                } else if let Some(reason) = ask {
                    Some(HookDecision::Confirm {
                        reason,
                        title: obj.get::<_, String>("title").ok(),
                        gui: obj.get::<_, bool>("gui").ok(),
                        timeout: obj.get::<_, u32>("timeout").ok(),
                        force_gui: obj.get::<_, bool>("forceGui").ok(),
                    })
                } else if let Some(reason) = keep_going {
                    Some(HookDecision::KeepGoing { reason })
                } else if !mutation.is_empty() {
                    Some(HookDecision::Modify(mutation))
                } else if allow == Some(true) {
                    Some(HookDecision::Allow)
                } else {
                    None
                };
            } else if let Some(b) = raw_val.as_bool()
                && !b
            {
                decision = Some(HookDecision::Deny {
                    reason: tf(Msg::M002, &[&rule.id]),
                });
            }

            // A rule that yielded neither a decision nor an error returned
            // something the engine cannot interpret: an unknown key, a bare
            // `true`, a number, ... Only an explicit null/undefined means
            // "no opinion". Anything else is a broken rule and MUST be
            // reported, otherwise the fail-closed check below sees
            // (decision=None, error=None) and silently lets the command
            // through.
            if decision.is_none() && error.is_none() && !is_no_opinion(&raw_val) {
                error = Some(tf(Msg::M134, &[&rule.id]));
            }

            Ok(())
        });

        // Always clear the interrupt handler so it cannot leak into later rules.
        self.runtime.set_interrupt_handler(None);
        emark!("clear_interrupt");

        let elapsed = start.elapsed();
        if ep {
            let mut prev = 0.0f64;
            errln!("[ai-hook-engine-profile] rule={}", rule.id);
            for (label, t) in &marks {
                errln!(
                    "  {:<18} cum {:7.3} ms   seg {:7.3} ms",
                    label,
                    t,
                    (t - prev).max(0.0)
                );
                prev = *t;
            }
            errln!(
                "  {:<18} cum {:7.3} ms   seg {:7.3} ms",
                "total",
                elapsed.as_secs_f64() * 1000.0,
                (elapsed.as_secs_f64() * 1000.0 - prev).max(0.0)
            );
        }

        if let Err(e) = res
            && error.is_none()
        {
            let msg = normalize_rule_error(&e.to_string());
            error = Some(explain_export_syntax_error(&rule.code, msg));
        }

        // The watchdog interrupt fires once the deadline passes, whether it
        // surfaces as a Rust error or is swallowed by the wrapper's catch.
        // Execution that outlived the deadline without producing a decision is
        // a timeout and must be reported as such (not as an opaque engine
        // error), regardless of the interrupt's textual representation.
        if elapsed >= timeout && decision.is_none() {
            error = Some(tf(Msg::M003, &[&format!("{:?}", timeout)]));
        }

        RuleExecutionResult {
            rule_id: rule.id.clone(),
            rule_path: rule.path.clone(),
            decision,
            duration: start.elapsed(),
            error,
        }
    }

    /// Evaluates a list of rules sequentially. Short-circuits on the first
    /// decisive outcome (Confirm / Deny / Modify / KeepGoing). Under
    /// `ErrorPolicy::FailClosed`, a failing rule also short-circuits to Deny
    /// so a broken gate never opens silently.
    pub fn evaluate_all(
        &self,
        rules: &[RuleSource],
        ctx: &HookContext,
        policy: ErrorPolicy,
    ) -> (HookDecision, Vec<RuleExecutionResult>) {
        let mut results = Vec::new();
        // A single process may evaluate several rules in one pass (the
        // OpenCode V2 bridge aggregates every plugin's rules per tool call).
        // Returning at the first Confirm/Modify would let an earlier,
        // weaker rule mask a later hard Deny — e.g. a `mihomo restart` rule
        // asking for confirmation would silently skip `protect-rm-root` for
        // `mihomo restart && rm -rf /`. Deny therefore wins outright; the
        // remaining outcomes are aggregated with Confirm > Modify > KeepGoing.
        let mut deferred_confirm: Option<HookDecision> = None;
        let mut merged_mutation = Mutation::default();
        let mut fallback_unexpressable_mutation: Option<Mutation> = None;
        let mut deferred_keep_going: Option<HookDecision> = None;
        let caps = ctx.capabilities();

        // Confirmation strength ranking: forced popup (gui:true / forceGui:true)
        // outranks default confirm, which outranks terminal-only (gui:false).
        let confirm_rank = |dec: &HookDecision| -> u8 {
            match dec {
                HookDecision::Confirm { gui, force_gui, .. } => {
                    if force_gui.unwrap_or(false) || *gui == Some(true) {
                        2
                    } else if *gui == Some(false) {
                        0
                    } else {
                        1
                    }
                }
                _ => 0,
            }
        };

        for rule in rules {
            // 2026-10-14：单独捕获「某条规则执行期间的 Rust panic」并把**规则名**带出来再抛出。
            //   否则顶层只能记 `rule execution panicked (fail-closed deny)`，无从定位是哪条规则崩的
            //   （历史 framework 日志里 28 条 panic 全部无法归因）。
            //   行为保持：仍 resume_unwind → 顶层照旧 fail-closed（Deny），只是日志可归因了。
            let rule_id_for_panic = rule.id.clone();
            let res = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.execute_rule(rule, ctx)
            })) {
                Ok(r) => r,
                Err(p) => {
                    crate::logging::framework(
                        "error",
                        &format!(
                            "rule execution panicked (fail-closed deny) | rule={}",
                            rule_id_for_panic
                        ),
                    );
                    std::panic::resume_unwind(p);
                }
            };

            // A rule that failed without producing a decision must not be
            // treated as "pass" when the gate is fail-closed.
            if policy == ErrorPolicy::FailClosed
                && res.decision.is_none()
                && let Some(err) = res.error.clone()
            {
                results.push(res);
                let reason = tf(Msg::M004, &[&rule.id, &err]);
                return (HookDecision::Deny { reason }, results);
            }

            let hit = res.decision.clone();
            results.push(res);

            if let Some(dec) = hit {
                match dec {
                    HookDecision::Deny { .. } => return (dec, results),
                    HookDecision::Confirm { .. } => {
                        let should_replace = match &deferred_confirm {
                            None => true,
                            Some(prev) => confirm_rank(&dec) > confirm_rank(prev),
                        };
                        if should_replace {
                            deferred_confirm = Some(dec);
                        }
                    }
                    HookDecision::Modify(mut m) => {
                        // Filter against host capabilities before merging so an
                        // unexpressable slot (e.g. inject on OpenCode PreToolUse
                        // or Antigravity Stop) never crowds out a valid modifier
                        // or a control-flow KeepGoing decision.
                        if (caps.can_inject() || caps.notify_user)
                            && let Some(text) = m.inject.take()
                        {
                            merged_mutation.inject = Some(match merged_mutation.inject.take() {
                                Some(prev) => format!("{prev}\n{text}"),
                                None => text,
                            });
                        }
                        if caps.notify_user
                            && let Some(text) = m.notify.take()
                        {
                            merged_mutation.notify = Some(match merged_mutation.notify.take() {
                                Some(prev) => format!("{prev}\n{text}"),
                                None => text,
                            });
                        }
                        if caps.can_mutate()
                            && merged_mutation.mutate_input.is_none()
                            && let Some(input) = m.mutate_input.take()
                        {
                            merged_mutation.mutate_input = Some(input);
                        }
                        if caps.can_replace()
                            && merged_mutation.replace_output.is_none()
                            && let Some(output) = m.replace_output.take()
                        {
                            merged_mutation.replace_output = Some(output);
                        }
                        // Keep the first unexpressable mutation separately ONLY
                        // so `output.rs` can emit its capability warning when
                        // no higher-priority decision won.
                        if fallback_unexpressable_mutation.is_none() && !m.is_empty() {
                            fallback_unexpressable_mutation = Some(m);
                        }
                    }
                    HookDecision::KeepGoing { .. } => {
                        if deferred_keep_going.is_none() {
                            deferred_keep_going = Some(dec);
                        }
                    }
                    HookDecision::Allow => {}
                }
            }
        }

        // Priority order: Deny (short-circuited) > Confirm > KeepGoing (control-flow
        // gate preventing early stop) > effective Modify > unexpressable Modify
        // (for warning emission) > Allow.
        let final_decision = if let Some(confirm) = deferred_confirm {
            confirm
        } else if let Some(kg) = deferred_keep_going {
            kg
        } else if !merged_mutation.is_empty() {
            HookDecision::Modify(merged_mutation)
        } else if let Some(unexp) = fallback_unexpressable_mutation {
            HookDecision::Modify(unexp)
        } else {
            HookDecision::Allow
        };

        (final_decision, results)
    }
}

/// Normalizes error text (rquickjs prefixes vary across versions).
fn normalize_rule_error(err: &str) -> String {
    err.trim().to_string()
}

/// `export` is not legal inside `new Function`, so any export form the loader
/// does not rewrite surfaces as a bare `SyntaxError`. The rule is failed closed
/// either way, but a bare "expecting ';'" gives the author nothing to act on —
/// name the supported forms when the source actually contains an `export`.
fn explain_export_syntax_error(code: &str, msg: String) -> String {
    if !msg.contains("SyntaxError") || !code.contains("export") {
        return msg;
    }
    format!("{}\n({})", msg, t(Msg::M168))
}

/// True when a rule explicitly declined to state an opinion (`return null`),
/// the documented way to hand control to the next rule. `undefined` counts as
/// "no opinion" too: with per-event named exports a handler whose
/// guard does not match simply falls off the end, and that is the normal case
/// rather than a missing return. Any other unrecognizable value is still an
/// engine error (fail-closed), see the check at the call site.
fn is_no_opinion(val: &Value) -> bool {
    val.is_null() || val.is_undefined()
}

/// A top-level `export ...` occurrence found by [`find_exports`].
enum ExportHit {
    /// `export default <expr>`.
    ///
    /// `end` is stored alongside `offset` because the two are not a fixed
    /// distance apart: `export  default` (any run of whitespace after
    /// `export`) is still a valid default export, and replacing a hard-coded
    /// 14-byte window would cut into the expression and turn the rule into a
    /// syntax error.
    Default { offset: usize, end: usize },
    /// `export [async] function NAME(...)`
    Handler { offset: usize, name: String },
}

/// Reads an ASCII identifier from the start of `s`.
fn take_ident(s: &str) -> String {
    s.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
        .collect()
}

/// Picks a regex literal vs. a division slash. Heuristic on the previous
/// significant byte: after a value (identifier/number/`)`/`]`/`}`/`.`) a slash
/// divides; anywhere else it opens a regex literal. This is the classic lexer
/// ambiguity, resolved the same pragmatic way most regex-aware scanners do.
fn is_regex_start(prev: Option<u8>) -> bool {
    match prev {
        None => true,
        Some(c) => {
            !(c.is_ascii_alphanumeric()
                || c == b'_'
                || c == b'$'
                || c == b')'
                || c == b']'
                || c == b'}'
                || c == b'.')
        }
    }
}

/// Locates every top-level `export` occurrence that is NOT inside a comment or
/// a string / regex literal, is preceded by a non-identifier boundary and is
/// the first code on its line.
///
/// Regex literals are skipped whole: a regex such as `/("[^"]+"|'[^']+')/`
/// legitimately contains quote bytes, and treating those as string delimiters
/// desynchronises the scan and silently drops the real `export` — which then
/// surfaces only as `SyntaxError: unsupported keyword: export` from
/// `new Function` (fail-closed, but the author sees no useful cause).
///
/// This is deliberately conservative: candidates we cannot prove to be real
/// module exports are skipped (the code is then passed through as-is and any
/// real `export` inside `new Function` surfaces as a syntax error reported by
/// the wrapper instead of a silent mis-replace).
fn find_exports(code: &str) -> Vec<ExportHit> {
    const EXPORT: &str = "export ";
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut hits = Vec::new();
    let mut i = 0usize;
    // Last significant byte seen outside comments/strings/regexes, used to tell
    // a regex literal apart from division.
    let mut prev: Option<u8> = None;

    while i < n {
        let b = bytes[i];
        match b {
            // Line comment
            b'/' if i + 1 < n && bytes[i + 1] == b'/' => {
                while i < n && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            // Block comment
            b'/' if i + 1 < n && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(n);
            }
            // Regex literal — must be matched after the two comment arms above,
            // so `//` and `/*` keep their meaning.
            b'/' if is_regex_start(prev) => {
                i += 1;
                let mut in_class = false;
                while i < n {
                    let c = bytes[i];
                    if c == b'\\' {
                        i += 2;
                        continue;
                    }
                    if c == b'[' {
                        in_class = true;
                        i += 1;
                        continue;
                    }
                    if c == b']' {
                        in_class = false;
                        i += 1;
                        continue;
                    }
                    if c == b'/' && !in_class {
                        break;
                    }
                    if c == b'\n' {
                        break;
                    }
                    i += 1;
                }
                i += 1;
                while i < n
                    && matches!(
                        bytes[i],
                        b'g' | b'i' | b'm' | b's' | b'u' | b'y' | b'v' | b'd'
                    )
                {
                    i += 1;
                }
                // A regex is a value: a following slash divides.
                prev = Some(b')');
            }
            // String / template literals (with escape handling)
            b'\'' | b'"' | b'`' => {
                let quote = b;
                i += 1;
                while i < n {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == quote {
                        break;
                    }
                    i += 1;
                }
                i += 1;
                // A string is a value: a following slash divides.
                prev = Some(b')');
            }
            _ => {
                if b == b'e' && bytes[i..].starts_with(EXPORT.as_bytes()) {
                    // Boundary: previous char must not be identifier-ish.
                    let prev_ok = i == 0
                        || !(bytes[i - 1].is_ascii_alphanumeric()
                            || bytes[i - 1] == b'_'
                            || bytes[i - 1] == b'$');
                    // Must be the first code on its line (only whitespace before).
                    let line_ok = code[..i]
                        .rfind('\n')
                        .map(|ls| code[ls + 1..i].chars().all(|c| c.is_whitespace()))
                        .unwrap_or_else(|| code[..i].chars().all(|c| c.is_whitespace()));

                    if prev_ok && line_ok {
                        let after = &code[i + EXPORT.len()..];
                        let after_trim = after.trim_start();
                        if after_trim.starts_with("default") {
                            // `export defaultValue = ...` is not the default export.
                            let d_end = i + EXPORT.len() + (after.len() - after_trim.len()) + 7;
                            let next_ok = d_end >= n
                                || !(bytes[d_end].is_ascii_alphanumeric()
                                    || bytes[d_end] == b'_'
                                    || bytes[d_end] == b'$');
                            if next_ok {
                                hits.push(ExportHit::Default {
                                    offset: i,
                                    end: d_end,
                                });
                            }
                        } else if let Some(rest) = after_trim.strip_prefix("function ") {
                            let name = take_ident(rest);
                            if !name.is_empty() {
                                hits.push(ExportHit::Handler { offset: i, name });
                            }
                        } else if let Some(rest) = after_trim.strip_prefix("async function ") {
                            let name = take_ident(rest);
                            if !name.is_empty() {
                                hits.push(ExportHit::Handler { offset: i, name });
                            }
                        }
                    }
                }
                if !b.is_ascii_whitespace() {
                    prev = Some(b);
                }
                i += 1;
            }
        }
    }
    hits
}

fn create_command_object<'js>(
    js_ctx: &Ctx<'js>,
    cmd_str: &str,
    initial_cwd: &str,
) -> rquickjs::Result<Object<'js>> {
    let action = crate::engine::semantic::analyze_command_with_cwd(cmd_str, initial_cwd);
    let action_obj = Object::new(js_ctx.clone())?;

    action_obj.set("command", action.command.as_str())?;
    action_obj.set("raw", action.command.as_str())?;
    action_obj.set("normalized", action.normalized.as_str())?;
    action_obj.set("executable", action.executable.as_str())?;
    if let Some(ref sub) = action.subcommand {
        action_obj.set("subcommand", sub.as_str())?;
    } else {
        action_obj.set("subcommand", Value::new_null(js_ctx.clone()))?;
    }

    let wrappers_arr = Array::new(js_ctx.clone())?;
    for (i, w) in action.stripped_wrappers.iter().enumerate() {
        wrappers_arr.set(i, w.as_str())?;
    }
    action_obj.set("strippedWrappers", wrappers_arr)?;

    let env_obj = Object::new(js_ctx.clone())?;
    for (k, v) in &action.env_vars {
        env_obj.set(k.as_str(), v.as_str())?;
    }
    action_obj.set("env", env_obj)?;

    if let Some(ref sink) = action.sink {
        action_obj.set("sink", sink.as_str())?;
    } else {
        action_obj.set("sink", Value::new_null(js_ctx.clone()))?;
    }

    action_obj.set("executableText", action.executable_text.as_str())?;
    action_obj.set("hasDangerousSubst", action.has_dangerous_subst)?;

    let flags_arr = Array::new(js_ctx.clone())?;
    for (i, f) in action.flags.iter().enumerate() {
        flags_arr.set(i, f.as_str())?;
    }
    action_obj.set("flags", flags_arr)?;

    let unwrapped_arr = Array::new(js_ctx.clone())?;
    for (i, u) in action.unwrapped.iter().enumerate() {
        let u_obj = Object::new(js_ctx.clone())?;
        u_obj.set("interpreter", u.interpreter.as_str())?;
        u_obj.set("code", u.code.as_str())?;
        unwrapped_arr.set(i, u_obj)?;
    }
    action_obj.set("unwrapped", unwrapped_arr)?;

    let spans_arr = Array::new(js_ctx.clone())?;
    for (i, s) in action.spans.iter().enumerate() {
        let s_obj = Object::new(js_ctx.clone())?;
        s_obj.set("kind", s.kind.as_str())?;
        s_obj.set("start", s.start)?;
        s_obj.set("end", s.end)?;
        s_obj.set("text", s.text.as_str())?;
        spans_arr.set(i, s_obj)?;
    }
    action_obj.set("spans", spans_arr)?;

    let executables_arr = Array::new(js_ctx.clone())?;
    for (i, e) in action.executables.iter().enumerate() {
        executables_arr.set(i, e.as_str())?;
    }
    action_obj.set("executables", executables_arr)?;

    // Segments array with fine-grained tracking
    let segments_arr = Array::new(js_ctx.clone())?;
    for (i, c) in action.segments.iter().enumerate() {
        let c_obj = Object::new(js_ctx.clone())?;
        c_obj.set("raw", c.raw.as_str())?;
        c_obj.set("command", c.command.as_str())?;
        c_obj.set("normalized", c.normalized.as_str())?;
        c_obj.set("executable", c.executable.as_str())?;
        c_obj.set("program", c.executable.as_str())?;
        if let Some(ref sub) = c.subcommand {
            c_obj.set("subcommand", sub.as_str())?;
        } else {
            c_obj.set("subcommand", Value::new_null(js_ctx.clone()))?;
        }
        let c_flags = Array::new(js_ctx.clone())?;
        for (j, f) in c.flags.iter().enumerate() {
            c_flags.set(j, f.as_str())?;
        }
        c_obj.set("flags", c_flags)?;

        let c_args = Array::new(js_ctx.clone())?;
        for (j, a) in c.args.iter().enumerate() {
            c_args.set(j, a.as_str())?;
        }
        c_obj.set("args", c_args)?;

        c_obj.set("cwd", c.cwd.as_str())?;
        c_obj.set("virtualCwd", c.cwd.as_str())?;

        let c_targets = Array::new(js_ctx.clone())?;
        for (j, t) in c.resolved_targets.iter().enumerate() {
            c_targets.set(j, t.as_str())?;
        }
        c_obj.set("resolvedTargets", c_targets)?;
        if let Some(first_target) = c.resolved_targets.first() {
            c_obj.set("operandTarget", first_target.as_str())?;
        } else {
            c_obj.set("operandTarget", Value::new_null(js_ctx.clone()))?;
        }

        let c_unwrapped = Array::new(js_ctx.clone())?;
        for (j, u) in c.unwrapped.iter().enumerate() {
            let u_obj = Object::new(js_ctx.clone())?;
            u_obj.set("interpreter", u.interpreter.as_str())?;
            u_obj.set("code", u.code.as_str())?;
            c_unwrapped.set(j, u_obj)?;
        }
        c_obj.set("unwrapped", c_unwrapped)?;
        if let Some(first_unwrapped) = c.unwrapped.first() {
            c_obj.set("code", first_unwrapped.code.as_str())?;
        } else {
            c_obj.set("code", Value::new_null(js_ctx.clone()))?;
        }

        segments_arr.set(i, c_obj)?;
    }
    action_obj.set("segments", segments_arr.clone())?;
    // commands alias for backwards compatibility
    action_obj.set("commands", segments_arr)?;
    action_obj.set("cwd", action.cwd.as_str())?;

    // Helper method: targets(...programs)
    let action_for_targets = action.clone();
    let targets_fn = Function::new(
        js_ctx.clone(),
        move |args: rquickjs::function::Rest<Value<'js>>| -> bool {
            let mut progs = Vec::new();
            for val in args.0 {
                if let Some(arr) = val.as_array() {
                    for item in arr.iter::<String>().flatten() {
                        progs.push(item);
                    }
                } else if let Some(s) = val.as_string().and_then(|s| s.to_string().ok()) {
                    progs.push(s);
                }
            }
            let prog_refs: Vec<&str> = progs.iter().map(|s| s.as_str()).collect();
            action_for_targets.targets(&prog_refs)
        },
    )?;
    action_obj.set("targets", targets_fn)?;

    // Helper method: hasFlag(...flags)
    let action_for_flags = action.clone();
    let has_flag_fn = Function::new(
        js_ctx.clone(),
        move |args: rquickjs::function::Rest<Value<'js>>| -> bool {
            let mut fls = Vec::new();
            for val in args.0 {
                if let Some(arr) = val.as_array() {
                    for item in arr.iter::<String>().flatten() {
                        fls.push(item);
                    }
                } else if let Some(s) = val.as_string().and_then(|s| s.to_string().ok()) {
                    fls.push(s);
                }
            }
            let fl_refs: Vec<&str> = fls.iter().map(|s| s.as_str()).collect();
            action_for_flags.has_flag(&fl_refs)
        },
    )?;
    action_obj.set("hasFlag", has_flag_fn)?;

    // Helper method: find(program)
    let action_for_find = action.clone();
    let find_fn = Function::new(
        js_ctx.clone(),
        move |js_ctx_call: Ctx<'js>, prog: String| -> rquickjs::Result<Array<'js>> {
            let matching = action_for_find.find(&prog);
            let res_arr = Array::new(js_ctx_call.clone())?;
            for (idx, seg) in matching.iter().enumerate() {
                let seg_obj = Object::new(js_ctx_call.clone())?;
                seg_obj.set("raw", seg.raw.as_str())?;
                seg_obj.set("command", seg.command.as_str())?;
                seg_obj.set("normalized", seg.normalized.as_str())?;
                seg_obj.set("executable", seg.executable.as_str())?;
                seg_obj.set("program", seg.executable.as_str())?;
                if let Some(ref sub) = seg.subcommand {
                    seg_obj.set("subcommand", sub.as_str())?;
                } else {
                    seg_obj.set("subcommand", Value::new_null(js_ctx_call.clone()))?;
                }
                let seg_flags = Array::new(js_ctx_call.clone())?;
                for (j, f) in seg.flags.iter().enumerate() {
                    seg_flags.set(j, f.as_str())?;
                }
                seg_obj.set("flags", seg_flags)?;
                let seg_args = Array::new(js_ctx_call.clone())?;
                for (j, a) in seg.args.iter().enumerate() {
                    seg_args.set(j, a.as_str())?;
                }
                seg_obj.set("args", seg_args)?;
                seg_obj.set("cwd", seg.cwd.as_str())?;
                seg_obj.set("virtualCwd", seg.cwd.as_str())?;
                let seg_targets = Array::new(js_ctx_call.clone())?;
                for (j, t) in seg.resolved_targets.iter().enumerate() {
                    seg_targets.set(j, t.as_str())?;
                }
                seg_obj.set("resolvedTargets", seg_targets)?;
                if let Some(first_target) = seg.resolved_targets.first() {
                    seg_obj.set("operandTarget", first_target.as_str())?;
                } else {
                    seg_obj.set("operandTarget", Value::new_null(js_ctx_call.clone()))?;
                }
                let seg_unwrapped = Array::new(js_ctx_call.clone())?;
                for (j, u) in seg.unwrapped.iter().enumerate() {
                    let u_obj = Object::new(js_ctx_call.clone())?;
                    u_obj.set("interpreter", u.interpreter.as_str())?;
                    u_obj.set("code", u.code.as_str())?;
                    seg_unwrapped.set(j, u_obj)?;
                }
                seg_obj.set("unwrapped", seg_unwrapped)?;
                if let Some(first_unwrapped) = seg.unwrapped.first() {
                    seg_obj.set("code", first_unwrapped.code.as_str())?;
                } else {
                    seg_obj.set("code", Value::new_null(js_ctx_call.clone()))?;
                }
                res_arr.set(idx, seg_obj)?;
            }
            Ok(res_arr)
        },
    )?;
    action_obj.set("find", find_fn)?;

    // Helper method: isSearch()
    let action_for_search = action.clone();
    let is_search_fn = Function::new(js_ctx.clone(), move || -> bool {
        action_for_search.is_search()
    })?;
    action_obj.set("isSearch", is_search_fn)?;

    // Helper method: isGitCommit()
    let action_for_git = action;
    let is_git_commit_fn = Function::new(js_ctx.clone(), move || -> bool {
        action_for_git.is_git_commit()
    })?;
    action_obj.set("isGitCommit", is_git_commit_fn)?;

    Ok(action_obj)
}

#[allow(dead_code)]
fn create_action_object<'js>(js_ctx: &Ctx<'js>, cmd_str: &str) -> rquickjs::Result<Object<'js>> {
    create_command_object(js_ctx, cmd_str, ".")
}
