// GUI subsystem (no console): hosts that spawn the hook without an inherited
// console skip the conhost/console-allocation cost entirely (~9 ms per process
// measured on Windows). Decision output goes to stdout/stderr pipes that the
// host redirects; interactive use still works because shells hand their
// handles over and `attach_parent_console()` below backfills real handles when
// only the parent console is missing.
#![cfg_attr(windows, windows_subsystem = "windows")]

use ai_hook::cli::{Cli, Commands, localized_command};
use ai_hook::engine::debug::{
    AskTrace, DebugCollector, DispositionTrace, InteractionTrace, UserActionTrace,
    is_decisive_decision,
};
use ai_hook::engine::{ErrorPolicy, RuleLoader, RuleRunner, resolve_rule_timeout};
use ai_hook::fast_path::{check_fast_path, is_safe_ai_hook_test_invocation};
use ai_hook::i18n::{Msg, lang, t, tf};
use ai_hook::logging;
use ai_hook::protocol::input::env_flag_true;
use ai_hook::protocol::{
    ConfirmPath, HookContext, HookDecision, confirm_path, format_ask_prompt,
    resolve_action_description, resolve_context_target,
};
use ai_hook::ui::{DialogResult, GuiDialog};
use ai_hook::{eprint_ts, errln, outln};
use clap::FromArgMatches;
use serde_json::json;
use std::ffi::OsString;
use std::io::{IsTerminal, Read};
use std::path::PathBuf;
use std::time::Instant;

/// On Windows, a GUI-subsystem process has no console and, unless the caller
/// redirected them, no standard handles. When stdout/stderr are missing,
/// attach to the parent's console (interactive shells) so ordinary CLI use
/// (`list`, `test`, `install`, help) stays visible. Must run before the first
/// `println!`/`eprintln!` because Rust caches the std handles on first use.
#[cfg(windows)]
fn attach_parent_console() {
    use std::os::windows::io::RawHandle;

    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    const INVALID_HANDLE_VALUE: RawHandle = -1isize as RawHandle;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const FILE_SHARE_READ: u32 = 0x1;
    const OPEN_EXISTING: u32 = 0x3;

    unsafe extern "system" {
        fn GetStdHandle(n: u32) -> RawHandle;
        fn AttachConsole(dw_process_id: u32) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            security: *mut core::ffi::c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            template: RawHandle,
        ) -> RawHandle;
        fn SetStdHandle(n: u32, h: RawHandle) -> i32;
    }

    unsafe {
        // A handle is "missing" when GetStdHandle reports NULL (the process
        // was created without a standard handle) or INVALID_HANDLE_VALUE.
        // Shells like Git Bash spawn GUI-subsystem children with NULL std
        // handles, so only checking for INVALID would skip the attach below
        // and silently swallow all console output / mis-detect a terminal.
        let missing = |h: RawHandle| h.is_null() || h == INVALID_HANDLE_VALUE;
        let need_input = missing(GetStdHandle(STD_INPUT_HANDLE));
        let need_output = missing(GetStdHandle(STD_OUTPUT_HANDLE));
        let need_error = missing(GetStdHandle(STD_ERROR_HANDLE));
        if !need_input && !need_output && !need_error {
            return;
        }
        // If ANY standard stream is already a valid redirected handle (typical
        // hook invocation where the host pipes stdout/stdin), do NOT backfill
        // CONIN$ — attaching the parent console's stdin would flip
        // `stdin().is_terminal()` to true and cause `handle_dispatch` to print
        // help and exit 0 (fail-open). Only attach when stdout is also missing
        // (pure interactive CLI launch).
        if !need_output {
            return;
        }
        // Only attach when there is a real interactive parent to talk to.
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            return;
        }
        // AttachConsole does not rewrite the standard-handle table; fetch the
        // console devices explicitly and backfill the handles Rust will read.
        // Only overridden handles are touched, so a redirected pipe (the hook
        // decision channel) is never replaced.
        if need_output || need_error {
            let mut con = [0u16; 8];
            for (i, c) in "CONOUT$\0".encode_utf16().enumerate() {
                con[i] = c;
            }
            let hout = CreateFileW(
                con.as_ptr(),
                GENERIC_WRITE | GENERIC_READ,
                FILE_SHARE_WRITE | FILE_SHARE_READ,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                INVALID_HANDLE_VALUE,
            );
            if hout != INVALID_HANDLE_VALUE {
                if need_output {
                    SetStdHandle(STD_OUTPUT_HANDLE, hout);
                }
                if need_error {
                    SetStdHandle(STD_ERROR_HANDLE, hout);
                }
            }
        }
        if need_input {
            let mut conin = [0u16; 7];
            for (i, c) in "CONIN$\0".encode_utf16().enumerate() {
                conin[i] = c;
            }
            let hin = CreateFileW(
                conin.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_WRITE | FILE_SHARE_READ,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                INVALID_HANDLE_VALUE,
            );
            if hin != INVALID_HANDLE_VALUE {
                SetStdHandle(STD_INPUT_HANDLE, hin);
            }
        }
    }
}

// --- Startup profiler (AI_HOOK_PROFILE=1): stage timings to stderr. ---
thread_local! {
    static PROF_T0: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
    static PROF_MARKS: std::cell::RefCell<Vec<(String, f64)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn profile_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("AI_HOOK_PROFILE")
            .map(|v| {
                let v = v.trim().to_ascii_lowercase();
                v == "1" || v == "true" || v == "on"
            })
            .unwrap_or(false)
    })
}

/// Wall-clock instant at which the OS created this process.
///
/// `Instant::now()` inside `main` cannot see anything that happened before
/// `main`: PE image mapping, DLL loading, relocations, C/Rust runtime init.
/// On Windows that invisible prefix dominates hook latency, so the profiler
/// anchors its origin at process creation instead. `GetProcessTimes` reports
/// the creation FILETIME the kernel recorded at CreateProcess time; the only
/// conversion needed is the offset to `Instant`'s monotonic clock, obtained
/// by sampling both clocks back to back.
#[cfg(windows)]
fn process_creation_instant() -> Option<Instant> {
    #[repr(C)]
    struct FileTime {
        lo: u32,
        hi: u32,
    }
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn GetProcessTimes(
            h: *mut core::ffi::c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn GetSystemTimeAsFileTime(t: *mut FileTime);
    }
    unsafe {
        let mut creation = FileTime { lo: 0, hi: 0 };
        let mut exit = FileTime { lo: 0, hi: 0 };
        let mut kernel = FileTime { lo: 0, hi: 0 };
        let mut user = FileTime { lo: 0, hi: 0 };
        if GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        ) == 0
        {
            return None;
        }
        // Sample both clocks as close together as possible.
        let mut now_ft = FileTime { lo: 0, hi: 0 };
        GetSystemTimeAsFileTime(&mut now_ft);
        let now = Instant::now();

        let ticks = |f: &FileTime| ((f.hi as u64) << 32) | f.lo as u64;
        let age_ticks = ticks(&now_ft).saturating_sub(ticks(&creation));
        Some(now - std::time::Duration::from_nanos(age_ticks.saturating_mul(100)))
    }
}

#[cfg(not(windows))]
fn process_creation_instant() -> Option<Instant> {
    None
}

/// Profiler origin: process creation when the platform can report it,
/// `main` entry otherwise (Unix has no cheap equivalent).
fn prof_origin() -> Instant {
    process_creation_instant().unwrap_or_else(Instant::now)
}

macro_rules! prof_init {
    () => {
        if profile_enabled() {
            PROF_T0.with(|c| c.set(Some(prof_origin())));
        }
    };
}

macro_rules! prof_mark {
    ($label:expr) => {
        if profile_enabled() {
            PROF_T0.with(|c| {
                if let Some(t0) = c.get() {
                    PROF_MARKS.with(|m| {
                        m.borrow_mut()
                            .push(($label.to_string(), t0.elapsed().as_secs_f64() * 1000.0))
                    });
                }
            });
        }
    };
}

macro_rules! prof_flush {
    () => {
        if profile_enabled() {
            PROF_MARKS.with(|m| {
                let marks = std::mem::take(&mut *m.borrow_mut());
                if marks.is_empty() {
                    return;
                }
                errln!("[ai-hook-profile] 进程全生命周期(原点=进程创建,含 main 之前的加载开销)");
                let mut prev = 0.0f64;
                for (label, t) in &marks {
                    errln!(
                        "  {:<38} 累计 {:7.3} ms   本段 {:7.3} ms",
                        label,
                        t,
                        (t - prev).max(0.0)
                    );
                    prev = *t;
                }
            });
        }
    };
}

fn get_binary_info_help() -> String {
    let current_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("ai-hook"));
    let exe_dir = current_exe
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| ".".to_string());
    let l = ai_hook::i18n::lang();

    format!(
        "{}\n  {}: v{}\n  {}: {}\n  {}: {}",
        l.pick("二进制信息", "Binary Information"),
        l.pick("版本", "Version"),
        env!("CARGO_PKG_VERSION"),
        t(Msg::M052),
        current_exe.display(),
        t(Msg::M053),
        exe_dir
    )
}

/// Subcommand names defined by the derive macro. When the first positional
/// argument is one of these, argument handling belongs to clap.
const SUBCOMMANDS: [&str; 15] = [
    "list", "ls", "test", "bench", "install", "update", "upgrade", "tutorial", "guide", "clean",
    "prune", "logs", "log", "version", "help",
];

/// Returns true if the token is a recognized subcommand name or alias.
fn is_valid_subcommand(name: &str) -> bool {
    SUBCOMMANDS.contains(&name)
}

/// Returns true if the token looks like a script file or filesystem path.
fn is_likely_script_or_path(s: &str) -> bool {
    if s.contains('/') || s.contains('\\') {
        return true;
    }
    if let Some((_, ext)) = s.rsplit_once('.')
        && (ext.eq_ignore_ascii_case("js")
            || ext.eq_ignore_ascii_case("mjs")
            || ext.eq_ignore_ascii_case("cjs")
            || ext.eq_ignore_ascii_case("ts")
            || ext.eq_ignore_ascii_case("json"))
    {
        return true;
    }
    std::path::Path::new(s).exists()
}

/// Checks whether a flag name (e.g. "no-gui" or "t") is a recognized option
/// for the given subcommand context, and whether it expects a separate value argument.
fn is_known_flag(flag_name: &str, subcmd: Option<&str>) -> (bool, bool) {
    // 1. Global flags
    match flag_name {
        "h" | "help" | "V" | "version" => return (true, false),
        "no-gui" | "force-gui" | "force-popup" | "dry-run" | "allow-on-error" | "no-fast-path"
        | "debug" => return (true, false),
        "r" | "rule" | "timeout" | "rule-timeout" => return (true, true),
        _ => {}
    }

    // 2. Subcommand-specific flags
    if let Some(cmd) = subcmd {
        match cmd {
            "install" => match flag_name {
                "f" | "force" => return (true, false),
                "t" | "target-dir" => return (true, true),
                _ => {}
            },
            "update" | "upgrade" => match flag_name {
                "f" | "force" => return (true, false),
                "repo" => return (true, true),
                _ => {}
            },
            "clean" | "prune" => match flag_name {
                "n" | "max-files" => return (true, true),
                "dry-run" => return (true, false),
                _ => {}
            },
            "tutorial" | "guide" => match flag_name {
                "l" | "lang" => return (true, true),
                _ => {}
            },
            "logs" | "log" => match flag_name {
                "s" | "source" | "n" | "tail" | "l" | "level" | "a" | "agent" => {
                    return (true, true);
                }
                "json" => return (true, false),
                _ => {}
            },
            "test" => match flag_name {
                "t" | "tool" | "f" | "file" | "p" | "platform" => return (true, true),
                "e" | "event" | "prompt" => return (true, true),
                _ => {}
            },
            "bench" => match flag_name {
                "i" | "iterations" | "c" | "command" | "p" | "platform" => return (true, true),
                _ => {}
            },
            _ => {}
        }
    }

    (false, false)
}

/// Pre-processes arguments:
/// 1. Intercepts unrecognized subcommands (positionals that are not commands and not scripts/paths)
/// 2. Safely ignores unrecognized flags/options so they don't break agent callers or humans
fn process_and_filter_args(args: &[OsString]) -> Result<Vec<OsString>, String> {
    if args.is_empty() {
        return Ok(Vec::new());
    }

    let mut filtered = Vec::new();
    let mut i = 0usize;
    let mut current_subcmd: Option<String> = None;
    let mut found_positional = false;

    while i < args.len() {
        let os_str = &args[i];
        let arg = match os_str.to_str() {
            Some(s) => s,
            None => {
                filtered.push(os_str.clone());
                i += 1;
                continue;
            }
        };

        // Explicit delimiter '--': everything following is verbatim
        if arg == "--" {
            filtered.push(os_str.clone());
            filtered.extend(args[i + 1..].iter().cloned());
            break;
        }

        if arg.starts_with('-') {
            let (flag_name, has_inline) = if let Some(long) = arg.strip_prefix("--") {
                let name = long.split_once('=').map(|(n, _)| n).unwrap_or(long);
                (name, long.contains('='))
            } else if let Some(short) = arg.strip_prefix('-') {
                let name = short.split_once('=').map(|(n, _)| n).unwrap_or(short);
                (name, short.contains('='))
            } else {
                (arg, false)
            };

            let (known, takes_val) = is_known_flag(flag_name, current_subcmd.as_deref());

            if known {
                filtered.push(os_str.clone());
                if takes_val && !has_inline && i + 1 < args.len() {
                    let next = &args[i + 1];
                    filtered.push(next.clone());
                    i += 1;
                }
            } else {
                // Unrecognized flag: ignore ONLY the flag token itself.
                // Never speculatively swallow the next positional token,
                // otherwise `--unknown missing_rules_dir` would drop the rule
                // path and fail-open, or `--unknown "DROP TABLE"` would corrupt
                // `ai-hook test` arguments.
            }
            i += 1;
            continue;
        }

        // Positional argument
        if !found_positional {
            found_positional = true;
            if is_valid_subcommand(arg) {
                current_subcmd = Some(arg.to_string());
                filtered.push(os_str.clone());
            } else if is_likely_script_or_path(arg) {
                filtered.push(os_str.clone());
            } else {
                // Unrecognized command!
                return Err(arg.to_string());
            }
        } else {
            filtered.push(os_str.clone());
        }

        i += 1;
    }

    Ok(filtered)
}

/// Hand-rolled parse of the argument shapes a hook configuration produces.
fn parse_simple_args(args: &[OsString]) -> Option<Cli> {
    let mut cli = Cli::default();
    let mut i = 0usize;

    while i < args.len() {
        let arg = args[i].to_str()?;

        // 1. Explicit end of options: everything after is a script path.
        if arg == "--" {
            cli.scripts.extend(args[i + 1..].iter().map(PathBuf::from));
            return Some(cli);
        }

        // 2. Long flag: --name or --name=value
        if let Some(long) = arg.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (long, None),
            };
            match name {
                "no-gui" if inline.is_none() => cli.no_gui = true,
                "force-gui" | "force-popup" if inline.is_none() => cli.force_gui = true,
                "dry-run" if inline.is_none() => cli.dry_run = true,
                "allow-on-error" if inline.is_none() => cli.allow_on_error = true,
                "no-fast-path" if inline.is_none() => cli.no_fast_path = true,
                "debug" if inline.is_none() => cli.debug = true,
                "rule" => {
                    let value = match inline {
                        Some(v) => v.to_string(),
                        None => args.get(i + 1)?.to_str()?.to_string(),
                    };
                    cli.rule.push(PathBuf::from(value));
                    if inline.is_none() {
                        i += 1;
                    }
                }
                "timeout" => {
                    let value = match inline {
                        Some(v) => v,
                        None => args.get(i + 1)?.to_str()?,
                    };
                    cli.timeout = Some(value.parse::<u32>().ok()?);
                    if inline.is_none() {
                        i += 1;
                    }
                }
                "rule-timeout" => {
                    let value = match inline {
                        Some(v) => v,
                        None => args.get(i + 1)?.to_str()?,
                    };
                    cli.rule_timeout = Some(value.parse::<u64>().ok()?);
                    if inline.is_none() {
                        i += 1;
                    }
                }
                _ => return None,
            }
            i += 1;
            continue;
        }

        // 3. Short flag.
        if arg.len() > 1 && arg.starts_with('-') {
            let (name, inline) = match arg[1..].split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (&arg[1..], None),
            };
            if name != "r" {
                return None;
            }
            let value = match inline {
                Some(v) => v.to_string(),
                None => args.get(i + 1)?.to_str()?.to_string(),
            };
            cli.rule.push(PathBuf::from(value));
            i += if inline.is_none() { 2 } else { 1 };
            continue;
        }

        // 4. First positional. A subcommand belongs to clap; unknown bare words
        // must still flow through `process_and_filter_args` to emit the
        // unrecognized-command diagnostic.
        if SUBCOMMANDS.contains(&arg) || !is_likely_script_or_path(arg) {
            return None;
        }
        cli.scripts.extend(args[i..].iter().map(PathBuf::from));
        return Some(cli);
    }

    Some(cli)
}

fn parse_args() -> Cli {
    let mut raw_args = std::env::args_os();
    let bin = raw_args.next();
    let rest: Vec<OsString> = raw_args.collect();

    if rest.is_empty() {
        return Cli::default();
    }

    // Fast path for normal hook invocations: avoid allocating filtered Vec or
    // checking unknown options unless help/version, subcommands, or unknown
    // flags/positionals require full preprocessing or clap.
    if !rest.iter().any(|a| {
        let s = a.to_string_lossy();
        s == "-h" || s == "--help" || s == "-V" || s == "--version"
    }) && let Some(cli) = parse_simple_args(&rest)
    {
        return cli;
    }

    // 1. Process and filter args: catch unrecognized subcommands & ignore unknown options
    let filtered_args = match process_and_filter_args(&rest) {
        Ok(args) => args,
        Err(unrecognized) => {
            if ai_hook::i18n::lang().is_zh() {
                errln!(
                    "[ai-hook] 错误: 未识别的命令 '{}'。请执行 'ai-hook --help' 查看可用命令。",
                    unrecognized
                );
            } else {
                errln!(
                    "[ai-hook] error: unrecognized subcommand '{}'. Run 'ai-hook --help' for usage.",
                    unrecognized
                );
            }
            std::process::exit(2);
        }
    };

    // 2. Check help / version
    let wants_help_or_version = filtered_args.iter().any(|a| {
        let s = a.to_string_lossy();
        s == "-h" || s == "--help" || s == "-V" || s == "--version"
    });

    if wants_help_or_version {
        let help_info = get_binary_info_help();
        let cmd = localized_command()
            .after_help(help_info.clone())
            .after_long_help(help_info);
        let all: Vec<OsString> = std::iter::once(bin.unwrap_or_default())
            .chain(filtered_args.iter().cloned())
            .collect();
        let matches = cmd.get_matches_from(&all);
        return Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    }

    // 3. Fast path: simple hook flags and scripts
    if let Some(cli) = parse_simple_args(&filtered_args) {
        return cli;
    }

    // 4. Clap fallback: subcommands and complex arguments
    let all_args: Vec<OsString> = std::iter::once(bin.unwrap_or_default())
        .chain(filtered_args)
        .collect();
    use clap::Parser;
    match Cli::try_parse_from(&all_args) {
        Ok(parsed) => parsed,
        Err(e) => {
            let help_info = get_binary_info_help();
            let cmd = localized_command()
                .after_help(help_info.clone())
                .after_long_help(help_info);
            let _ = cmd.get_matches_from(&all_args);
            e.exit();
        }
    }
}

fn main() {
    // Must precede every stdout/stderr write: Rust caches the standard handles
    // on first use, so attach to a parent console (interactive shells) before
    // any output happens when the GUI-subsystem binary lacks handles.
    #[cfg(windows)]
    attach_parent_console();
    prof_init!();
    // First mark = the invisible prefix: PE mapping, DLL loading, relocations,
    // C + Rust runtime init. On Windows this is most of the hook's latency.
    prof_mark!("① main 入口前(加载器/DLL/Rust 初始化)");
    let args = parse_args();
    prof_mark!("② 参数解析完成");

    // `ai-hook test` synthesizes an invocation to exercise rules, so it must
    // never land in the audit trail. The console/framework sinks are left
    // alone on purpose: a rule's own console.log output is what `test` is for.
    if matches!(args.command, Some(Commands::Test { .. })) {
        ai_hook::logging::suppress_audit();
    }

    match args.command {
        Some(Commands::List { ref scripts }) => handle_list(&args, scripts),
        Some(Commands::Test {
            ref command,
            ref tool,
            ref file,
            ref platform,
            ref event,
            ref prompt,
            ref scripts,
        }) => handle_test(&args, command, tool, file, platform, event, prompt, scripts),
        Some(Commands::Bench {
            iterations,
            ref command,
            ref platform,
            ref scripts,
        }) => handle_bench(&args, iterations, command, platform, scripts),
        Some(Commands::Install {
            ref target_dir,
            force,
        }) => ai_hook::install::handle_install(target_dir.clone(), force),
        Some(Commands::Update { force, ref repo }) => {
            if let Err(e) = ai_hook::update::handle_update(force, repo) {
                let line = format!(
                    "[{}] [ai-hook update] {}: {}",
                    ai_hook::engine::local_now_str(),
                    t(Msg::M054),
                    e
                );
                // A GUI-subsystem process can be launched without a usable
                // stderr (NULL handle, nothing to AttachConsole to). Writing
                // the failure only there makes `update` look like it did
                // nothing at all, so fall back to stdout -- the stream every
                // progress line of this command already goes to.
                use std::io::Write;
                if writeln!(std::io::stderr().lock(), "{line}").is_err() {
                    outln!("{}", line);
                }
                std::process::exit(1);
            }
        }
        Some(Commands::Tutorial { ref lang }) => {
            // Explicit --lang wins; otherwise follow the system language.
            let resolved = match lang.as_deref() {
                Some(l) => l.to_string(),
                None => {
                    if ai_hook::i18n::lang().is_zh() {
                        "zh".to_string()
                    } else {
                        "en".to_string()
                    }
                }
            };
            ai_hook::tutorial::print_tutorial(&resolved);
        }
        Some(Commands::Clean { max_files, dry_run }) => handle_clean(max_files, dry_run),
        Some(Commands::Logs {
            ref source,
            tail,
            ref level,
            ref agent,
            json,
        }) => handle_logs(source, tail, level.as_deref(), agent.as_deref(), json),
        Some(Commands::Version) => {
            outln!("ai-hook {}", env!("CARGO_PKG_VERSION"));
        }
        Some(Commands::Help { ref subcommand }) => {
            let mut cmd = localized_command();
            let help_info = get_binary_info_help();
            cmd = cmd.after_help(help_info.clone()).after_long_help(help_info);
            if let Some(sub) = subcommand
                && let Some(subcmd) = cmd.find_subcommand_mut(sub)
            {
                let _ = subcmd.print_help();
                outln!();
                return;
            }
            let _ = cmd.print_help();
            outln!();
        }
        None => {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle_dispatch(&args)))
                .is_err()
            {
                eprint_ts!("[ai-hook] {}", t(Msg::M059));
                logging::framework("error", "hook dispatch panicked (fail-closed deny)");
                let ctx = HookContext::parse("");
                let dec = HookDecision::Deny {
                    reason: t(Msg::M060).to_string(),
                };
                emit(&dec, &ctx, None);
            }
        }
    }
}

/// Gathers explicit script paths passed via positional arguments or --rule flags.
fn collect_target_rules(args: &Cli, extra_scripts: Option<&[PathBuf]>) -> Vec<PathBuf> {
    let mut targets = args.scripts.clone();
    if let Some(extra) = extra_scripts {
        targets.extend(extra.iter().cloned());
    }
    targets.extend(args.rule.iter().cloned());
    targets
}

/// Prints hook output only when non-empty (empty output = allow / no decision
/// in every host protocol, so we must never print whitespace-only noise).
fn print_output(output: &str) {
    use std::io::Write;
    let flush = if output.is_empty() {
        Ok(())
    } else {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{output}").and_then(|_| out.flush())
    };
    // Final mark is taken after flushing the decision, so it reflects the
    // whole lifecycle; everything after it is `exit()` teardown.
    prof_mark!("⑦ 输出已写出");
    prof_flush!();
    let _ = std::io::stderr().flush();
    if flush.is_err() && !output.is_empty() {
        // The decision could not be delivered: the host will read empty
        // stdout and treat it as "allow". Exit 2 so blocking hosts (Claude
        // Code / Codex) still stop the action — the one outcome code no JSON
        // can override. Non-blocking hosts lose nothing: they were going to
        // read nothing anyway.
        errln!(
            "[ai-hook] decision output could not be flushed to stdout (host pipe closed?); exiting 2 so blocking hosts still deny"
        );
        std::process::exit(2);
    }
    std::process::exit(0);
}

/// Renders a decision and delivers it in whichever channel this host reads.
///
/// Most hosts parse a JSON object on stdout; a host that never looks at hook
/// JSON (the opencode bridge only checks `exitCode === 2`) gets the reason on
/// stderr plus a non-zero exit instead. Exiting is intentional: every path in
/// `handle_dispatch` ends here, and exit 0 with empty stdout is how a host
/// reads "allow".
fn emit(decision: &HookDecision, ctx: &HookContext, gui_approved: Option<bool>) {
    let rendered = decision.render(ctx, gui_approved);
    match rendered.exit() {
        Some((code, reason)) => {
            // The bridge (`src/executor.ts`) uses `output?.stopReason ??
            // stderr` as the block reason, so the text must go to stderr.
            errln!("{}", reason);
            prof_mark!("⑦ 输出已写出");
            prof_flush!();
            use std::io::Write;
            let _ = std::io::stderr().flush();
            std::process::exit(code);
        }
        None => print_output(rendered.json()),
    }
}

/// Fail-closed policy can be relaxed explicitly via CLI flag or environment.
fn allow_on_error_requested(args: &Cli) -> bool {
    args.allow_on_error || env_flag_true("AI_HOOK_ALLOW_ON_ERROR")
}

/// The fast-path bypass can be disabled via CLI flag or environment so that
/// whitelisted read-only commands still reach the rule engine. Off values
/// follow the same convention as AI_HOOK_GUI / AI_HOOK_LOG.
fn fast_path_disabled(args: &Cli) -> bool {
    if args.no_fast_path {
        return true;
    }
    std::env::var("AI_HOOK_FAST_PATH")
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            v == "0" || v == "false" || v == "no" || v == "off"
        })
        .unwrap_or(false)
}

/// True when the operator configured rule paths (CLI or env), used to decide
/// whether a fast-path bypass is worth warning about.
fn rules_configured(explicit_paths: &[PathBuf]) -> bool {
    !explicit_paths.is_empty() || std::env::var("AI_HOOK_RULES").is_ok()
}

/// Main entry point for agent hook dispatching via stdin
fn handle_dispatch(args: &Cli) {
    if std::io::stdin().is_terminal() {
        // Invoked directly from terminal without piped input -> print help and exit
        let help_info = get_binary_info_help();
        let _ = localized_command()
            .after_help(help_info.clone())
            .after_long_help(help_info)
            .print_help();
        outln!();
        return;
    }

    // Audit sink #3: `--debug` (and the legacy AI_HOOK_DEBUG /
    // AI_HOOK_LOG_EXTERNAL switches) mean "record every invocation". The
    // collector is only built when a level other than `off` is configured, so
    // the default path keeps paying zero logging cost.
    let audit_level = logging::audit_level(args.debug);
    let mut debug_collector = if audit_level.is_off() {
        None
    } else {
        Some(DebugCollector::new(audit_level))
    };

    let mut buffer = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut buffer) {
        // Unreadable stdin (broken pipe / invalid UTF-8) yields no reliable
        // payload. Empty output means "allow" to every host protocol, so an
        // unreadable payload must deny rather than return silently.
        eprint_ts!("[ai-hook] {}: {}", t(Msg::M055), e);
        logging::framework("error", &format!("stdin read failed: {}", e));
        let ctx = HookContext::parse("");
        let reason = t(Msg::M135).to_string();
        let dec = HookDecision::Deny {
            reason: reason.clone(),
        };
        if let Some(mut col) = debug_collector {
            let out = dec.to_json_output(&ctx, None);
            let l = lang();
            col.parse_failed = true;
            col.disposition = Some(DispositionTrace {
                engine_action: "Deny".to_string(),
                final_effect: "Blocked".to_string(),
                ask: None,
                user: UserActionTrace {
                    action: "NotApplicable".to_string(),
                    duration_ms: None,
                    description: l
                        .pick(
                            "stdin 流读取失败，无需用户交互",
                            "Failed to read stdin stream, no user interaction required",
                        )
                        .to_string(),
                },
                summary: if l.is_zh() {
                    format!("stdin 流读取失败或编码异常: {}，已执行安全阻断", e)
                } else {
                    format!(
                        "Failed to read stdin stream or encoding error: {}, safety blocked",
                        e
                    )
                },
            });
            col.record("generic", Some(&ctx), &dec, &out, 0);
        }
        emit(&dec, &ctx, None);
        return;
    }

    // Strip a leading UTF-8 BOM if present. Several hosts / redirection
    // wrappers (notably PowerShell 5.1's Process.StandardInput and some file
    // save dialogs) prepend U+FEFF to the piped bytes; serde_json rejects it,
    // which would route a perfectly valid payload into the "unparseable" ask
    // path and pop a confirmation dialog on every hook call.
    if buffer.starts_with('\u{feff}') {
        buffer.drain(..'\u{feff}'.len_utf8());
    }

    if let Some(ref mut col) = debug_collector {
        col.t_read_done = Some(Instant::now());
        col.raw_input = buffer.clone();
    }

    if buffer.trim().is_empty() {
        // Same reasoning: an empty hook payload is not a verified allow.
        let ctx = HookContext::parse("");
        let reason = t(Msg::M136).to_string();
        let dec = HookDecision::Deny {
            reason: reason.clone(),
        };
        if let Some(mut col) = debug_collector {
            let out = dec.to_json_output(&ctx, None);
            let l = lang();
            col.disposition = Some(DispositionTrace {
                engine_action: "Deny".to_string(),
                final_effect: "Blocked".to_string(),
                ask: None,
                user: UserActionTrace {
                    action: "NotApplicable".to_string(),
                    duration_ms: None,
                    description: l
                        .pick(
                            "stdin 为空，无需用户交互",
                            "Empty stdin payload, no user interaction required",
                        )
                        .to_string(),
                },
                summary: l
                    .pick(
                        "接收到空 payload，未通过安全校验，已执行安全阻断",
                        "Received empty payload, security check failed, safety blocked",
                    )
                    .to_string(),
            });
            col.record("generic", Some(&ctx), &dec, &out, 0);
        }
        emit(&dec, &ctx, None);
        return;
    }

    prof_mark!("③ stdin 读取完成");
    // The raw payload is no longer written by a dedicated sink: it travels
    // inside every audit record (`raw_input`), so `AI_HOOK_LOG_EXTERNAL=1` is
    // now an alias for `AI_HOOK_LOG_AUDIT=all`.

    let ctx = HookContext::parse(&buffer);
    prof_mark!("④ payload 解析完成");

    if let Some(ref mut col) = debug_collector {
        col.t_parse_done = Some(Instant::now());
        col.parse_failed = ctx.parse_failed;
    }

    // A payload that is not valid JSON carries no tool semantics at all.
    // Failing silently (empty output would read as "allow") or running rules
    // against an empty view would almost always end in an accidental Allow,
    // so ask the operator instead: a GUI dialog when one is available, a
    // terminal "ask" otherwise.
    if ctx.parse_failed {
        let reason = t(Msg::M148).to_string();
        let gui_enabled = GuiDialog::is_enabled(args.no_gui) && !args.dry_run;
        if gui_enabled {
            let prompt_agent = ctx.platform.to_string();
            let prompt_title = t(Msg::M058);
            let timeout = GuiDialog::resolve_timeout(args.timeout);
            let t_dlg = Instant::now();
            let dlg_res =
                GuiDialog::confirm_detailed(prompt_title, &reason, "", &prompt_agent, timeout);
            let approved = dlg_res.is_approved();
            let dlg_dur = t_dlg.elapsed().as_secs_f64() * 1000.0;
            let dec = if approved {
                HookDecision::Allow
            } else {
                HookDecision::Deny {
                    reason: reason.clone(),
                }
            };
            if let Some(mut col) = debug_collector {
                let out = dec.to_json_output(&ctx, None);
                col.interaction = Some(InteractionTrace {
                    confirm_path: "Popup".to_string(),
                    gui_approved: Some(approved),
                    dialog_duration_ms: Some(dlg_dur),
                    user_action: Some(dlg_res.as_str().to_string()),
                });
                col.disposition = Some(DispositionTrace {
                    engine_action: if approved {
                        "Allow".to_string()
                    } else {
                        "Deny".to_string()
                    },
                    final_effect: if approved {
                        "Allowed".to_string()
                    } else {
                        "Blocked".to_string()
                    },
                    ask: Some(AskTrace {
                        channel: "DesktopPopup".to_string(),
                        trigger_reason: "UnparseablePayload".to_string(),
                        protocol_op: Some(if approved {
                            "allow".to_string()
                        } else {
                            "deny".to_string()
                        }),
                        title: Some(prompt_title.to_string()),
                        reason: Some(reason.clone()),
                        target: None,
                        action: Some(lang().pick("未知载荷", "Unknown Payload").to_string()),
                        tool: None,
                        prompt: Some(reason.clone()),
                        timeout_sec: Some(timeout),
                    }),
                    user: UserActionTrace {
                        action: dlg_res.as_str().to_string(),
                        duration_ms: Some(dlg_dur),
                        description: dlg_res.description().to_string(),
                    },
                    summary: {
                        let l = lang();
                        if approved {
                            if l.is_zh() {
                                format!(
                                    "非 JSON payload 触发桌面弹窗门禁: 用户在 {:.0}ms 内确认允许，已放行",
                                    dlg_dur
                                )
                            } else {
                                format!(
                                    "Unparseable payload popup: user approved in {:.0}ms, allowed",
                                    dlg_dur
                                )
                            }
                        } else {
                            if l.is_zh() {
                                format!(
                                    "非 JSON payload 触发桌面弹窗门禁: {}，已阻断",
                                    dlg_res.description()
                                )
                            } else {
                                format!(
                                    "Unparseable payload popup: {}, blocked",
                                    dlg_res.description()
                                )
                            }
                        }
                    },
                });
                col.record(&prompt_agent, Some(&ctx), &dec, &out, 0);
            }
            emit(&dec, &ctx, None);
        } else {
            // No dialog: hand the decision to the renderer as a Confirm.
            // An unparseable payload has no host identity at all
            // (`Platform::Generic` + `HookEvent::Other`), which the capability
            // matrix scores as NONE, so this degrades to `Op::Deny` rather
            // than emitting a protocol `ask`. That is the intended direction:
            // an unreadable payload is not a verified allow. Ask-capable hosts
            // would only see an `ask` here if the payload named a platform the
            // matrix actually grants `ask` to — it cannot, by construction.
            let dec = HookDecision::Confirm {
                reason: reason.clone(),
                title: None,
                gui: None,
                timeout: None,
                force_gui: None,
            };
            if let Some(mut col) = debug_collector {
                let out = dec.to_json_output(&ctx, None);
                let l = lang();
                col.interaction = Some(InteractionTrace {
                    confirm_path: "AutoDeny".to_string(),
                    gui_approved: None,
                    dialog_duration_ms: None,
                    user_action: Some("NotApplicable".to_string()),
                });
                col.disposition = Some(DispositionTrace {
                    engine_action: "Confirm".to_string(),
                    final_effect: "Blocked".to_string(),
                    ask: Some(AskTrace {
                        channel: "NoneAutoDeny".to_string(),
                        trigger_reason: "UnparseablePayload".to_string(),
                        protocol_op: Some("deny".to_string()),
                        title: None,
                        reason: Some(reason.clone()),
                        target: None,
                        action: Some(l.pick("未知载荷", "Unknown Payload").to_string()),
                        tool: None,
                        prompt: Some(reason.clone()),
                        timeout_sec: None,
                    }),
                    user: UserActionTrace {
                        action: "NotApplicable".to_string(),
                        duration_ms: None,
                        description: l
                            .pick(
                                "非 JSON payload 且无可用 GUI 弹窗，能力矩阵自动降级阻断",
                                "Unparseable payload and no GUI dialog available, auto-denied",
                            )
                            .to_string(),
                    },
                    summary: l
                        .pick(
                            "非 JSON payload 且无可用 GUI 弹窗，系统自动降级阻断",
                            "Unparseable payload without available GUI dialog, auto-denied",
                        )
                        .to_string(),
                });
                col.record(&ctx.platform.to_string(), Some(&ctx), &dec, &out, 0);
            }
            emit(&dec, &ctx, None);
        }
        return;
    }

    // 1. Fast path check (< 0.01ms)
    // Safe self-test invocations (`ai-hook test/bench` or sealed piped tests) are meta-safe
    // and bypass the rule engine — but only while the fast path is enabled.
    // `--no-fast-path` means "evaluate every command", so honouring the bypass
    // there would let `ai-hook test (…)` skip the rules the caller asked to run.
    let is_meta_test = !fast_path_disabled(args)
        && ctx
            .cmd
            .as_deref()
            .map(is_safe_ai_hook_test_invocation)
            .unwrap_or(false);
    let fast_path_decision = if is_meta_test {
        Some(HookDecision::Allow)
    } else if !fast_path_disabled(args) {
        check_fast_path(&ctx)
    } else {
        None
    };

    if let Some(decision) = fast_path_decision {
        // Rules exist but were skipped: say so, otherwise the bypass is
        // invisible and rules appear to "not work" for these commands.
        if !args.scripts.is_empty()
            || !args.rule.is_empty()
            || std::env::var_os("AI_HOOK_RULES").is_some()
        {
            eprint_ts!("[ai-hook] {}", t(Msg::M138));
        }
        if let Some(mut col) = debug_collector {
            let out = decision.to_json_output(&ctx, None);
            col.fast_path_hit = true;
            let matched = ctx
                .cmd
                .as_deref()
                .and_then(|c| c.split_whitespace().next().map(str::to_string));
            col.fast_path_prefix = matched.clone();
            let prefix_desc = matched.unwrap_or_else(|| "whitelist".to_string());
            let l = lang();
            let summary_str = if is_meta_test {
                if l.is_zh() {
                    "命中 ai-hook 自身安全测试调用（防注入隔离），跳过规则引擎与用户交互"
                        .to_string()
                } else {
                    "Hit ai-hook self-test meta-safe invocation, skipped rule engine and user interaction".to_string()
                }
            } else if l.is_zh() {
                format!("命中白名单快速路径 [{}]，无耗时直接放行", prefix_desc)
            } else {
                format!(
                    "Fast-path hit [{}], zero latency allowed directly",
                    prefix_desc
                )
            };
            col.disposition = Some(DispositionTrace {
                engine_action: "FastPath".to_string(),
                final_effect: "Allowed".to_string(),
                ask: None,
                user: UserActionTrace {
                    action: "NotApplicable".to_string(),
                    duration_ms: None,
                    description: l
                        .pick(
                            "命中白名单安全命令，跳过规则引擎与用户交互",
                            "Hit safe command whitelist, skipped rule engine and user interaction",
                        )
                        .to_string(),
                },
                summary: summary_str,
            });
            col.record(&ctx.platform.to_string(), Some(&ctx), &decision, &out, 0);
        }
        emit(&decision, &ctx, None);
        return;
    }

    // 2. Collect explicit rule paths and load rules (no full-disk auto traversal)
    let explicit_paths = collect_target_rules(args, None);
    // A rule path the caller named explicitly must actually load. `load_rules`
    // tolerates broken entries inside a directory, but silently dropping an
    // entire requested file would disable exactly the protection asked for.
    let unloadable = RuleLoader::unloadable_explicit_paths(&explicit_paths);
    if !unloadable.is_empty() {
        let paths: Vec<String> = unloadable.iter().map(|p| p.display().to_string()).collect();
        let reason = if lang().is_zh() {
            format!(
                "【规则加载失败】以下显式规则文件无法加载（缺失/不可读/被过滤），已按 fail-closed 拒绝：{}",
                paths.join(", ")
            )
        } else {
            format!(
                "[Rule load failed] Explicit rule file(s) could not be loaded (missing/unreadable/filtered); fail-closed deny: {}",
                paths.join(", ")
            )
        };
        eprint_ts!("[ai-hook] {}", reason);
        logging::framework(
            "error",
            &format!(
                "explicit rule path(s) loaded 0 rules (fail-closed deny): {:?}",
                paths
            ),
        );
        let dec = HookDecision::Deny { reason };
        if let Some(mut col) = debug_collector {
            let out = dec.to_json_output(&ctx, None);
            col.disposition = Some(DispositionTrace {
                engine_action: "Deny".to_string(),
                final_effect: "Blocked".to_string(),
                ask: None,
                user: UserActionTrace {
                    action: "NotApplicable".to_string(),
                    duration_ms: None,
                    description: "显式规则文件无法加载，Fail-closed 拒绝".to_string(),
                },
                summary: format!("规则加载失败: {}", paths.join(", ")),
            });
            col.record(&ctx.platform.to_string(), Some(&ctx), &dec, &out, 0);
        }
        emit(&dec, &ctx, None);
        return;
    }
    let rules = RuleLoader::load_rules(&explicit_paths);
    prof_mark!("⑤ 规则文件加载");

    if rules.is_empty() {
        // No gate at all. If rules were configured (explicit CLI paths or
        // AI_HOOK_RULES) but nothing loaded (typo, wrong extension, filtered
        // directory rules), the safety net is silently gone.
        // 2026-10-14：不再 fail-open —— 「静默失去全部防护」远比「响亮地误拦」危险，
        //   故改为 **fail-closed (Deny)**，并把原由一并回给模型以便自修。
        let misconfigured = rules_configured(&explicit_paths);
        if misconfigured {
            eprint_ts!("[ai-hook] {}", t(Msg::M160));
            let configured_paths: Vec<String> = explicit_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            logging::framework(
                "error",
                &format!(
                    "no rules loaded but rule paths were configured (fail-closed deny): paths={:?}, AI_HOOK_RULES={:?}",
                    configured_paths,
                    std::env::var("AI_HOOK_RULES").ok()
                ),
            );
        }
        let dec = if misconfigured {
            HookDecision::Deny {
                reason: t(Msg::M160).to_string(),
            }
        } else {
            HookDecision::Allow
        };
        if let Some(mut col) = debug_collector {
            let out = dec.to_json_output(&ctx, None);
            let l = lang();
            col.disposition = Some(DispositionTrace {
                engine_action: if misconfigured { "Deny" } else { "Bypass" }.to_string(),
                final_effect: if misconfigured { "Blocked" } else { "Allowed" }.to_string(),
                ask: None,
                user: UserActionTrace {
                    action: "NotApplicable".to_string(),
                    duration_ms: None,
                    description: l
                        .pick(
                            "未加载到任何规则文件，无需用户交互",
                            "No rules loaded, no user interaction required",
                        )
                        .to_string(),
                },
                summary: if misconfigured {
                    l.pick(
                        "已配置规则路径但加载到 0 条规则 → fail-closed 拒绝（避免安全网静默失效）",
                        "Rule paths configured but 0 rules loaded -> fail-closed deny (avoid a silent safety-net gap)",
                    )
                    .to_string()
                } else {
                    l.pick(
                        "未配置或未加载到任何规则文件，默认放行",
                        "No rules configured or loaded, default allowed",
                    )
                    .to_string()
                },
            });
            col.record(&ctx.platform.to_string(), Some(&ctx), &dec, &out, 0);
        }
        emit(&dec, &ctx, None);
        return;
    }

    let debug_col_cell = std::rc::Rc::new(std::cell::RefCell::new(debug_collector));
    let debug_col_panic = debug_col_cell.clone();

    // 3. Evaluate rules + optional GUI inside catch_unwind: an internal panic
    //    (e.g. embedded JS runtime fault) must still yield a deny decision —
    //    empty output is interpreted as "allow" by every host protocol.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let policy = ErrorPolicy::from_flag(allow_on_error_requested(args));
        let runner = match RuleRunner::with_timeout(resolve_rule_timeout(args.rule_timeout)) {
            Ok(r) => r,
            Err(e) => {
                // Gate is broken: rules cannot run, so do NOT silently allow.
                eprint_ts!("[ai-hook] {}: {}", t(Msg::M056), e);
                logging::framework("error", &format!("rule engine init failed: {}", e));
                let reason = t(Msg::M057).to_string();
                let dec = HookDecision::Deny {
                    reason: reason.clone(),
                };
                if let Some(mut col) = debug_col_cell.borrow_mut().take() {
                    let out = dec.to_json_output(&ctx, None);
                    let l = lang();
                    col.disposition = Some(DispositionTrace {
                        engine_action: "Deny".to_string(),
                        final_effect: "Blocked".to_string(),
                        ask: None,
                        user: UserActionTrace {
                            action: "NotApplicable".to_string(),
                            duration_ms: None,
                            description: l
                                .pick(
                                    "规则运行环境损坏，Fail-closed 拒绝",
                                    "Rule runtime broken, fail-closed deny",
                                )
                                .to_string(),
                        },
                        summary: if l.is_zh() {
                            format!("规则引擎初始化失败: {}，Fail-closed 强制阻断", e)
                        } else {
                            format!("Rule engine init failed: {}, fail-closed forced block", e)
                        },
                    });
                    col.record(&ctx.platform.to_string(), Some(&ctx), &dec, &out, 0);
                }
                emit(&dec, &ctx, None);
                return;
            }
        };

        let (decision, results) = runner.evaluate_all(&rules, &ctx, policy);
        prof_mark!("⑥ 规则执行完成");

        let audit_enabled = debug_col_cell.borrow().is_some();

        if let Some(ref mut col) = *debug_col_cell.borrow_mut() {
            col.t_rules_done = Some(Instant::now());
            col.record_rules(&rules, &results);
            // The rule named as "the one that fired" must be the rule whose
            // decision actually stopped the chain — an earlier rule that
            // explicitly returned `allow` decides nothing.
            col.hit_rule = results
                .iter()
                .rev()
                .find(|r| is_decisive_decision(r.decision.as_ref()))
                .or_else(|| {
                    results
                        .iter()
                        .find(|r| r.decision.is_some() || r.error.is_some())
                })
                .map(|r| r.rule_id.clone());
        }

        // 4. Handle confirmation & GUI prompt (gui 三态语义):
        //    gui:true / force_gui → 强制弹窗(穿透 --no-gui,仅 dry-run 演练除外);
        //    缺省(不配置)→ 宿主能 ask 走协议 ask;不能 ask 时 GUI 兜底(不可用则自动拒绝);
        //    gui:false → 能 ask 走 ask;不能 ask 自动拒绝(规则禁弹窗 → fail-closed)。
        let mut gui_approved = None;
        let mut auto_deny = false;
        let mut user_action_trace = None;
        let mut ask_trace: Option<AskTrace> = None;
        let mut disposition_summary = String::new();

        if let HookDecision::Confirm {
            reason,
            title,
            gui,
            timeout: rule_timeout,
            force_gui: rule_force_gui,
        } = &decision
        {
            let gui_enabled = GuiDialog::is_enabled(args.no_gui);
            // Rule-provided timeout of 0 is treated as "use the default".
            let timeout = rule_timeout
                .filter(|t| *t > 0)
                .map(GuiDialog::clamp_timeout)
                .unwrap_or_else(|| GuiDialog::resolve_timeout(args.timeout));
            let forced = args.force_gui
                || env_flag_true("AI_HOOK_FORCE_GUI")
                || rule_force_gui.unwrap_or(false);

            // The protocol-ask channel needs BOTH gates: the platform still
            // prompts in this mode (`can_ask`) AND the (platform, event) pair
            // has an ask slot (`caps.ask`). Using only `can_ask` here used to
            // pick `ConfirmPath::Ask` on events whose capability row has no
            // ask (UserPromptSubmit / PermissionRequest / PreCompact), so the
            // dialog fallback never ran and the confirm degraded to a hard
            // deny with no way to authorize. The renderer applies the same
            // conjunction, so both layers now agree.
            let ask_ok = ctx.can_ask() && ctx.capabilities().can_ask();
            let c_path = confirm_path(*gui, forced, ask_ok, gui_enabled, args.dry_run);

            let mut dialog_dur = None;
            let mut dlg_res: Option<DialogResult> = None;

            match c_path {
                ConfirmPath::Popup => {
                    let prompt_target = resolve_context_target(&ctx);
                    let prompt_title = title.as_deref().unwrap_or_else(|| t(Msg::M058));
                    let prompt_agent = ctx.platform.to_string();
                    let t_gui = Instant::now();
                    let res = GuiDialog::confirm_detailed(
                        prompt_title,
                        reason,
                        &prompt_target,
                        &prompt_agent,
                        timeout,
                    );
                    let dur = t_gui.elapsed().as_secs_f64() * 1000.0;
                    dialog_dur = Some(dur);
                    gui_approved = Some(res.is_approved());
                    dlg_res = Some(res);
                }
                ConfirmPath::Ask => {}
                ConfirmPath::AutoDeny => {
                    auto_deny = true;
                }
            }

            if let Some(ref mut col) = *debug_col_cell.borrow_mut() {
                let prompt_target = resolve_context_target(&ctx);
                let prompt_title = title.as_deref().unwrap_or_else(|| t(Msg::M058));
                let trigger_reason = if args.force_gui || env_flag_true("AI_HOOK_FORCE_GUI") {
                    "GuiForcedByCli"
                } else if rule_force_gui.unwrap_or(false) || *gui == Some(true) {
                    "GuiForcedByRule"
                } else if ctx.is_yolo {
                    "GuiFallbackYolo"
                } else if !ask_ok {
                    "GuiFallbackNoHostAsk"
                } else if c_path == ConfirmPath::Ask {
                    "HostNativeProtocol"
                } else {
                    "AutoDenyNoGuiAvailable"
                };
                let prompt_action = resolve_action_description(&ctx).to_string();
                let prompt_tool = if ctx.tool_name.is_empty() {
                    None
                } else {
                    Some(ctx.tool_name.clone())
                };
                let prompt_formatted = format_ask_prompt(Some(prompt_title), reason, &ctx);
                let l = lang();

                let (channel, protocol_op, ask_timeout) = match c_path {
                    ConfirmPath::Popup => (
                        "DesktopPopup",
                        if dlg_res.is_some_and(|r| r.is_approved()) {
                            "allow"
                        } else {
                            "deny"
                        },
                        Some(timeout),
                    ),
                    ConfirmPath::Ask => ("HostTerminalInline", "ask", Some(timeout)),
                    ConfirmPath::AutoDeny => ("NoneAutoDeny", "deny", None),
                };

                ask_trace = Some(AskTrace {
                    channel: channel.to_string(),
                    trigger_reason: trigger_reason.to_string(),
                    protocol_op: Some(protocol_op.to_string()),
                    title: Some(prompt_title.to_string()),
                    reason: Some(reason.clone()),
                    target: if prompt_target.is_empty() {
                        None
                    } else {
                        Some(prompt_target.to_string())
                    },
                    action: Some(prompt_action),
                    tool: prompt_tool,
                    prompt: Some(prompt_formatted),
                    timeout_sec: ask_timeout,
                });

                match c_path {
                    ConfirmPath::Popup => {
                        let res = dlg_res.expect("popup always records dialog result");
                        let dur = dialog_dur.unwrap_or(0.0);
                        user_action_trace = Some(UserActionTrace {
                            action: res.as_str().to_string(),
                            duration_ms: Some(dur),
                            description: res.description().to_string(),
                        });
                        disposition_summary = if res.is_approved() {
                            if l.is_zh() {
                                format!(
                                    "桌面置顶弹窗确认: 用户在 {:.0}ms 内确认允许执行，操作已放行",
                                    dur
                                )
                            } else {
                                format!(
                                    "Desktop popup confirmation: user approved in {:.0}ms, allowed",
                                    dur
                                )
                            }
                        } else if l.is_zh() {
                            format!("桌面置顶弹窗确认: {}，操作已阻断", res.description())
                        } else {
                            format!("Desktop popup confirmation: {}, blocked", res.description())
                        };
                    }
                    ConfirmPath::Ask => {
                        user_action_trace = Some(UserActionTrace {
                            action: "PendingHostPrompt".to_string(),
                            duration_ms: None,
                            description: if l.is_zh() {
                                format!(
                                    "已下发原生 ask 交互指令至 {} 控制台，等待终端用户确认",
                                    ctx.platform
                                )
                            } else {
                                format!(
                                    "Dispatched native ask prompt to {} console, pending user confirmation",
                                    ctx.platform
                                )
                            },
                        });
                        disposition_summary = if l.is_zh() {
                            format!(
                                "宿主终端交互确认: 已向 {} 下发原生交互询问指令，挂起等待用户决定",
                                ctx.platform
                            )
                        } else {
                            format!(
                                "Host terminal confirmation: dispatched native ask prompt to {}, pending user decision",
                                ctx.platform
                            )
                        };
                    }
                    ConfirmPath::AutoDeny => {
                        user_action_trace = Some(UserActionTrace {
                            action: "NotApplicable".to_string(),
                            duration_ms: None,
                            description: l
                                .pick(
                                    "当前环境无可用 GUI 弹窗且宿主不支持 ask，系统自动安全拒绝",
                                    "No GUI dialog available and host does not support ask, auto-denied",
                                )
                                .to_string(),
                        });
                        disposition_summary = l
                            .pick(
                                "安全降级阻断: 规则要求人工确认，但当前环境无 GUI 弹窗且宿主不支持 ask，已自动安全阻断",
                                "Security fallback block: confirmation required but no dialog or host ask available, auto-denied",
                            )
                            .to_string();
                    }
                }

                col.interaction = Some(InteractionTrace {
                    confirm_path: match c_path {
                        ConfirmPath::Popup => "Popup".to_string(),
                        ConfirmPath::Ask => "Ask".to_string(),
                        ConfirmPath::AutoDeny => "AutoDeny".to_string(),
                    },
                    gui_approved,
                    dialog_duration_ms: dialog_dur,
                    user_action: dlg_res.map(|r| r.as_str().to_string()).or_else(|| {
                        if c_path == ConfirmPath::Ask {
                            Some("PendingHostPrompt".to_string())
                        } else {
                            None
                        }
                    }),
                });
            }
        } else if audit_enabled {
            // Non-Confirm branch: Allow, Deny, Modify, KeepGoing
            let hit_rule = debug_col_cell
                .borrow()
                .as_ref()
                .and_then(|c| c.hit_rule.clone())
                .unwrap_or_else(|| "rule".to_string());
            let l = lang();

            match &decision {
                HookDecision::Deny { reason } => {
                    disposition_summary = if l.is_zh() {
                        format!("触发规则拦截 [{}]: {}，已直接阻断", hit_rule, reason)
                    } else {
                        format!(
                            "Triggered rule block [{}]: {}, blocked directly",
                            hit_rule, reason
                        )
                    };
                    user_action_trace = Some(UserActionTrace {
                        action: "NotApplicable".to_string(),
                        duration_ms: None,
                        description: l
                            .pick(
                                "触发规则硬拦截，无需用户交互",
                                "Triggered hard rule block, no user interaction required",
                            )
                            .to_string(),
                    });
                    ask_trace = Some(AskTrace {
                        channel: "NoneHardDeny".to_string(),
                        trigger_reason: "RuleDecision".to_string(),
                        protocol_op: Some("deny".to_string()),
                        title: None,
                        reason: Some(reason.clone()),
                        target: {
                            let target = resolve_context_target(&ctx);
                            if target.is_empty() {
                                None
                            } else {
                                Some(target)
                            }
                        },
                        action: Some(resolve_action_description(&ctx).to_string()),
                        tool: if ctx.tool_name.is_empty() {
                            None
                        } else {
                            Some(ctx.tool_name.clone())
                        },
                        prompt: None,
                        timeout_sec: None,
                    });
                }
                HookDecision::Allow => {
                    disposition_summary = l
                        .pick(
                            "所有规则评估通过，已静默允许执行",
                            "All rules passed, silently allowed",
                        )
                        .to_string();
                    user_action_trace = Some(UserActionTrace {
                        action: "NotApplicable".to_string(),
                        duration_ms: None,
                        description: l
                            .pick(
                                "规则安全检查通过，直接放行",
                                "Rule safety check passed, allowed directly",
                            )
                            .to_string(),
                    });
                }
                HookDecision::Modify(_) => {
                    disposition_summary = l
                        .pick(
                            "规则修改了输入参数或注入提示词",
                            "Rule modified input arguments or injected prompt",
                        )
                        .to_string();
                    user_action_trace = Some(UserActionTrace {
                        action: "NotApplicable".to_string(),
                        duration_ms: None,
                        description: l
                            .pick(
                                "规则改写参数，无需用户交互",
                                "Rule rewritten arguments, no user interaction required",
                            )
                            .to_string(),
                    });
                }
                HookDecision::KeepGoing { .. } => {
                    disposition_summary = l
                        .pick("规则评估忽略继续", "Rule evaluation ignored, keep going")
                        .to_string();
                }
                _ => {}
            }
        }

        // Auto-deny: turn the confirm into a hard deny with an explanation —
        // the host cannot ask and no dialog was shown, so an "ask" decision
        // would be silently ignored or unsupported by the host protocol.
        let decision = if auto_deny {
            match &decision {
                HookDecision::Confirm { reason, .. } => HookDecision::Deny {
                    reason: format!("{}\n({})", reason, t(Msg::M149)),
                },
                _ => HookDecision::Deny {
                    reason: t(Msg::M149).to_string(),
                },
            }
        } else {
            decision
        };

        if let Some(mut col) = debug_col_cell.borrow_mut().take() {
            let out = decision.to_json_output(&ctx, gui_approved);
            let final_effect = match &decision {
                HookDecision::Allow => "Allowed",
                HookDecision::Deny { .. } => "Blocked",
                HookDecision::Confirm { .. } => {
                    if gui_approved == Some(true) {
                        "Allowed"
                    } else if gui_approved == Some(false) || auto_deny {
                        "Blocked"
                    } else {
                        "Asked"
                    }
                }
                HookDecision::Modify(_) => "Mutated",
                HookDecision::KeepGoing { .. } => "Allowed",
            };
            let engine_action = match &decision {
                HookDecision::Allow => "Allow",
                HookDecision::Deny { .. } => "Deny",
                HookDecision::Confirm { .. } => "Confirm",
                HookDecision::Modify(_) => "Modify",
                HookDecision::KeepGoing { .. } => "KeepGoing",
            };
            col.disposition = Some(DispositionTrace {
                engine_action: engine_action.to_string(),
                final_effect: final_effect.to_string(),
                ask: ask_trace,
                user: user_action_trace.unwrap_or_else(|| UserActionTrace {
                    action: "NotApplicable".to_string(),
                    duration_ms: None,
                    description: "无需用户物理交互".to_string(),
                }),
                summary: disposition_summary,
            });
            col.record(&ctx.platform.to_string(), Some(&ctx), &decision, &out, 0);
        }
        emit(&decision, &ctx, gui_approved);
    }));

    if outcome.is_err() {
        eprint_ts!("[ai-hook] {}", t(Msg::M059));
        logging::framework("error", "rule execution panicked (fail-closed deny)");
        let reason = t(Msg::M060).to_string();
        let dec = HookDecision::Deny {
            reason: reason.clone(),
        };
        if let Some(mut col) = debug_col_panic.borrow_mut().take() {
            let out = dec.to_json_output(&ctx, None);
            col.disposition = Some(DispositionTrace {
                engine_action: "Deny".to_string(),
                final_effect: "Blocked".to_string(),
                ask: None,
                user: UserActionTrace {
                    action: "NotApplicable".to_string(),
                    duration_ms: None,
                    description: lang()
                        .pick(
                            "规则执行触发 panic 异常，无需用户交互",
                            "Rule execution panic exception, no user interaction required",
                        )
                        .to_string(),
                },
                summary: {
                    let l = lang();
                    if l.is_zh() {
                        format!("规则执行内部发生 Panic 异常: {}，已执行安全阻断", reason)
                    } else {
                        format!("Rule execution internal panic: {}, safety blocked", reason)
                    }
                },
            });
            col.record(&ctx.platform.to_string(), Some(&ctx), &dec, &out, 0);
        }
        emit(&dec, &ctx, None);
    }
}

fn handle_list(args: &Cli, scripts: &[PathBuf]) {
    let explicit_paths = collect_target_rules(args, Some(scripts));
    let rules = RuleLoader::load_rules(&explicit_paths);

    outln!("============================================================");
    outln!("  {} ({}: {})", t(Msg::M061), t(Msg::M062), rules.len());
    outln!("============================================================");

    if rules.is_empty() {
        outln!("  {}", t(Msg::M063));
        outln!(
            "  {}: ai-hook [选项] <script1.js> <script2.js>...",
            t(Msg::M064)
        );
        outln!(
            "  {}: ./.ai-hook/rules.js 或 ./.ai-hook/rules/",
            t(Msg::M065)
        );
        return;
    }

    for (idx, r) in rules.iter().enumerate() {
        outln!("  [{:02}] {:<30} -> {}", idx + 1, r.id, r.path.display());
    }
}

/// Hosts whose envelope `test` / `bench` knows how to synthesize.
const TEST_PLATFORMS: &[&str] = &[
    "claude_code",
    "codex",
    "codebuddy",
    "workbuddy",
    "gemini",
    "antigravity",
    "opencode",
    "octop",
];

/// Builds the envelope a host would really deliver for a command tool call.
///
/// `test` / `bench` used to hard-code one Antigravity shape, so the simulated
/// `ctx.platform` was always `antigravity` and no other host's rendering could
/// be inspected — a rule could pass `test` and still emit the wrong JSON in
/// production. The shape is host-specific in ways that matter: only
/// Antigravity nests the tool under `toolCall`, only Gemini spells the event
/// `BeforeTool`, and `transcript_path` is what carries the product name.
/// Tool-name → synthesized tool_input shape for `ai-hook test`.
/// Kept in sync with `normalize_semantics` in protocol/input.rs: command
/// tools carry a command string, file tools carry a target path
/// (apply_patch carries the target inside its patch text), anything else
/// falls back to the command key so the legacy shape keeps working.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SimToolKind {
    Command,
    File,
    ApplyPatch,
    Other,
}

fn classify_sim_tool(tool: &str) -> SimToolKind {
    let lower = tool.to_ascii_lowercase();
    // Command tools (shared with normalize_semantics §1).
    if ai_hook::protocol::input::is_supported_command_tool(&lower) {
        return SimToolKind::Command;
    }
    if matches!(lower.as_str(), "apply_patch" | "patch" | "applypatch") {
        return SimToolKind::ApplyPatch;
    }
    // File tools (normalize_semantics §6: read/write/edit/delete/list).
    if matches!(
        lower.as_str(),
        // Read.
        "read" | "view" | "view_file" | "read_file" | "read_many_files"
            // Write.
            | "write" | "write_file" | "write_to_file" | "create_file" | "overwrite_file"
            // Edit.
            | "edit" | "multi_edit" | "multiedit" | "notebookedit" | "notebook_edit"
            | "editnotebook" | "edit_notebook" | "replace"
            | "replace_file_content" | "multi_replace_file_content" | "edit_file" | "modify_file"
            // Delete.
            | "delete" | "delete_file" | "remove_file" | "rm" | "remove" | "unlink" | "unlink_file"
            // List.
            | "list_dir" | "list_directory" | "list" | "read_dir" | "ls"
    ) {
        return SimToolKind::File;
    }
    SimToolKind::Other
}

fn synthetic_payload(
    platform: &str,
    command: &str,
    tool: &str,
    file: &str,
    event: &str,
    prompt: &str,
    cwd: &str,
) -> String {
    let kind = classify_sim_tool(tool);
    // File tools need a concrete target; without one the synthesized payload
    // leaves `ctx.file` null and every file rule silently passes. Fall back
    // to the command key only for non-file kinds.
    let needs_file = matches!(kind, SimToolKind::File | SimToolKind::ApplyPatch);
    if needs_file && file.is_empty() {
        errln!(
            "⚠️  工具 {tool} 是文件类工具:未提供 -f <path>,合成的 payload 将无 ctx.file(文件规则会全部放行)。请用 -f 指定目标文件路径。"
        );
    }
    // Prompt-gate events (UserPromptSubmit & friends) carry `prompt` instead
    // of a tool envelope. The positional command doubles as the prompt text
    // unless --prompt is given explicitly — `ai-hook test "/ai:balance" r.js
    // --event UserPromptSubmit` just works.
    let ev_lower = event.to_ascii_lowercase();
    let is_prompt_event = matches!(
        ev_lower.as_str(),
        "userpromptsubmit" | "user_prompt_submit" | "beforeagent"
    );
    let effective_prompt = if prompt.is_empty() { command } else { prompt };
    match platform {
        "antigravity" => {
            if is_prompt_event {
                errln!(
                    "⚠️  Antigravity 没有 prompt 类事件(UserPromptSubmit/BeforeAgent),--event {event} 无法模拟,仍按工具信封构造。"
                );
            }
            let mut args = serde_json::Map::new();
            match kind {
                SimToolKind::Command => {
                    args.insert("CommandLine".into(), json!(command));
                    args.insert("Cwd".into(), json!(cwd));
                }
                SimToolKind::ApplyPatch => {
                    // Antigravity has no apply_patch; treat it as a plain
                    // write so the file branch stays testable.
                    args.insert("TargetFile".into(), json!(file));
                }
                SimToolKind::File => {
                    args.insert("TargetFile".into(), json!(file));
                }
                SimToolKind::Other => {
                    args.insert("CommandLine".into(), json!(command));
                    args.insert("Cwd".into(), json!(cwd));
                }
            }
            // `name` lives inside toolCall for the Antigravity envelope;
            // omitting it made `ctx.cmd` always null and silently disabled
            // every command rule.
            json!({ "toolCall": { "name": tool, "args": args }, "conversationId": "test-session" })
                .to_string()
        }
        "gemini" => {
            // Map canonical CLI event names to Gemini's native vocabulary so
            // `ai-hook test --platform gemini "cmd" rule.js` exercises real
            // Gemini capabilities instead of hitting `(Gemini, PreToolUse) => NONE`.
            let gemini_event = match event {
                "PreToolUse" => "BeforeTool",
                "PostToolUse" => "AfterTool",
                "UserPromptSubmit" => "BeforeAgent",
                "Stop" => "AfterAgent",
                "PreCompact" => "PreCompress",
                other => other,
            };
            if is_prompt_event {
                return json!({
                    "hook_event_name": gemini_event,
                    "prompt": effective_prompt,
                    "session_id": "test-session",
                    "transcript_path": format!("{cwd}/.gemini/tmp/test-session.json"),
                    "cwd": cwd,
                })
                .to_string();
            }
            let mut input = serde_json::Map::new();
            match kind {
                SimToolKind::Command => {
                    input.insert("command".into(), json!(command));
                }
                SimToolKind::ApplyPatch | SimToolKind::File => {
                    input.insert("file_path".into(), json!(file));
                }
                SimToolKind::Other => {
                    input.insert("command".into(), json!(command));
                }
            }
            json!({
                "hook_event_name": gemini_event,
                "tool_name": tool,
                "tool_input": input,
                "session_id": "test-session",
                "transcript_path": format!("{cwd}/.gemini/tmp/test-session.json"),
                "cwd": cwd,
            })
            .to_string()
        }
        // Claude-Code-shaped envelope: Claude Code, Codex, CodeBuddy,
        // WorkBuddy, Octop and the OpenCode bridge.
        _ => {
            let dir = match platform {
                "codex" => ".codex",
                "codebuddy" => ".codebuddy",
                "workbuddy" => ".workbuddy",
                "octop" => ".octop",
                _ => ".claude",
            };
            if is_prompt_event {
                let mut obj = json!({
                    "hook_event_name": event,
                    "prompt": effective_prompt,
                    "session_id": "test-session",
                    "transcript_path": format!("{cwd}/{dir}/projects/test-session.jsonl"),
                    "cwd": cwd,
                });
                if platform == "codex" {
                    obj["turn_id"] = json!("test-turn");
                }
                if platform == "octop" {
                    obj["host"] = json!("octop");
                }
                return obj.to_string();
            }
            let mut input = serde_json::Map::new();
            match kind {
                SimToolKind::Command => {
                    input.insert("command".into(), json!(command));
                }
                SimToolKind::ApplyPatch => {
                    // Codex carries apply_patch targets inside the patch
                    // text; a minimal "*** Update File" header is enough for
                    // `extract_patch_target` to yield {path, edit}.
                    let patch = format!("*** Update File: {file}\n@@ -0,0 +1 @@\n+probe\n");
                    input.insert("patchText".into(), json!(patch));
                }
                SimToolKind::File => {
                    input.insert("file_path".into(), json!(file));
                }
                SimToolKind::Other => {
                    input.insert("command".into(), json!(command));
                }
            }
            let mut obj = json!({
                "hook_event_name": event,
                "tool_name": tool,
                "tool_input": input,
                "session_id": "test-session",
                "transcript_path": format!("{cwd}/{dir}/projects/test-session.jsonl"),
                "cwd": cwd,
            });
            if platform == "codex" {
                obj["turn_id"] = json!("test-turn");
            }
            if platform == "octop" {
                obj["host"] = json!("octop");
            }
            obj.to_string()
        }
    }
}

/// Prints the JSON the host would really receive. Empty output means "allow"
/// in every host protocol, so an empty render is named rather than left blank.
fn print_rendered(decision: &HookDecision, ctx: &HookContext) {
    let rendered = decision.render(ctx, None);
    if let Some((code, reason)) = rendered.exit() {
        outln!("{}: [exit {code}] {reason}", t(Msg::M156));
    } else if rendered.json().is_empty() {
        outln!("{}: {}", t(Msg::M156), t(Msg::M077));
    } else {
        outln!("{}: {}", t(Msg::M156), rendered.json());
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_test(
    args: &Cli,
    command: &str,
    tool: &str,
    file: &str,
    platform: &str,
    event: &str,
    prompt: &str,
    scripts: &[PathBuf],
) {
    outln!("{}...", t(Msg::M066));
    outln!("{}: {}", t(Msg::M067), command);
    outln!("{}: {}", t(Msg::M068), tool);
    if !file.is_empty() {
        outln!("{}: {}", t(Msg::M069), file);
    }
    if !TEST_PLATFORMS.contains(&platform) {
        outln!("⚠️  {}: {}", t(Msg::M155), platform);
    }
    outln!("------------------------------------------------------------");

    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    // The OpenCode bridge marks its envelopes with OPENCODE_COMPAT=1; without
    // the marker the synthesized payload would be classified as claude_code
    // and `test --platform opencode` could never exercise the OpenCode
    // renderer. The env is process-local and this process exits right after,
    // so nothing leaks.
    if platform == "opencode" {
        unsafe { std::env::set_var("OPENCODE_COMPAT", "1") };
    }

    let raw_payload = synthetic_payload(platform, command, tool, file, event, prompt, &cwd);
    let ctx = HookContext::parse(&raw_payload);
    outln!("{}: {}", t(Msg::M157), ctx.platform);
    outln!("------------------------------------------------------------");

    // Fast path check. Skipped when the bypass is disabled so whitelisted
    // commands can still be traced through the rules with `test`.
    if !fast_path_disabled(args) {
        let start_fast = Instant::now();
        if let Some(decision) = check_fast_path(&ctx) {
            outln!("⚡ {} {:?}", t(Msg::M070), start_fast.elapsed());
            outln!("{}: {:?}", t(Msg::M071), decision);
            print_rendered(&decision, &ctx);
            outln!("ℹ️  {}", t(Msg::M138));
            return;
        }
    }

    let explicit_paths = collect_target_rules(args, Some(scripts));
    let rules = RuleLoader::load_rules(&explicit_paths);

    if rules.is_empty() {
        outln!("⚠️ {}", t(Msg::M072));
        outln!(
            "{}: ai-hook test <command> <script1.js> <script2.js>...",
            t(Msg::M073)
        );
        return;
    }

    let runner = match RuleRunner::with_timeout(resolve_rule_timeout(args.rule_timeout)) {
        Ok(r) => r,
        Err(e) => {
            eprint_ts!("{}: {}", t(Msg::M074), e);
            return;
        }
    };

    let start_eval = Instant::now();
    let policy = ErrorPolicy::from_flag(allow_on_error_requested(args));
    let (final_decision, results) = runner.evaluate_all(&rules, &ctx, policy);
    let total_elapsed = start_eval.elapsed();

    for res in results {
        let status = match res.decision {
            Some(HookDecision::Confirm { ref reason, .. }) => {
                format!("{} ({})", t(Msg::M075), reason)
            }
            Some(HookDecision::Deny { ref reason }) => {
                format!("{} ({})", t(Msg::M076), reason)
            }
            Some(HookDecision::Modify(ref m)) => {
                if let Some(text) = &m.inject {
                    format!("{} ({})", t(Msg::M151), text)
                } else if m.mutate_input.is_some() {
                    format!("{} (mutateInput)", t(Msg::M153))
                } else if let Some(out) = &m.replace_output {
                    match out {
                        serde_json::Value::String(s) => {
                            format!("{} ({})", t(Msg::M152), s)
                        }
                        other => format!("{} ({})", t(Msg::M152), other),
                    }
                } else {
                    t(Msg::M151).to_string()
                }
            }
            Some(HookDecision::KeepGoing { ref reason }) => {
                format!("KEEP_GOING ({})", reason)
            }
            Some(HookDecision::Allow) => t(Msg::M077).to_string(),
            None => t(Msg::M078).to_string(),
        };

        if let Some(err) = res.error {
            outln!(
                "  [{:<25}] ❌ {}: {} (in {:?})",
                res.rule_id,
                t(Msg::M079),
                err,
                res.duration
            );
            outln!("      {}", res.rule_path.display());
        } else {
            outln!(
                "  [{:<25}] {:<30} (in {:?})",
                res.rule_id,
                status,
                res.duration
            );
        }
    }

    outln!("------------------------------------------------------------");
    outln!("{}: {:?}", t(Msg::M071), final_decision);
    // The Debug form above is the rule's intent; this is what the host parses.
    print_rendered(&final_decision, &ctx);
    outln!("{}: {:?}", t(Msg::M080), total_elapsed);
}

fn handle_bench(args: &Cli, iterations: usize, command: &str, platform: &str, scripts: &[PathBuf]) {
    outln!(
        "{}: {} {} '{}'",
        t(Msg::M081),
        t(Msg::M082),
        iterations,
        t(Msg::M083),
    );

    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    if !TEST_PLATFORMS.contains(&platform) {
        outln!("⚠️  {}: {}", t(Msg::M155), platform);
    }

    // Same OpenCode marker as `test` (see handle_test): the synthesized
    // envelope only classifies as opencode when OPENCODE_COMPAT is set.
    if platform == "opencode" {
        unsafe { std::env::set_var("OPENCODE_COMPAT", "1") };
    }

    let raw_payload = synthetic_payload(platform, command, "Bash", "", "PreToolUse", "", &cwd);
    let ctx = HookContext::parse(&raw_payload);
    outln!("{}: {}", t(Msg::M157), ctx.platform);
    let explicit_paths = collect_target_rules(args, Some(scripts));
    let rules = RuleLoader::load_rules(&explicit_paths);

    if rules.is_empty() {
        outln!("⚠️ {}", t(Msg::M084));
        return;
    }

    let runner = match RuleRunner::with_timeout(resolve_rule_timeout(args.rule_timeout)) {
        Ok(r) => r,
        Err(e) => {
            eprint_ts!("{}: {}", t(Msg::M085), e);
            return;
        }
    };

    let policy = ErrorPolicy::from_flag(allow_on_error_requested(args));
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = runner.evaluate_all(&rules, &ctx, policy);
    }
    let elapsed = start.elapsed();

    let avg_us = elapsed.as_micros() as f64 / iterations as f64;
    outln!("============================================================");
    outln!("  {} : {} {}", t(Msg::M086), rules.len(), t(Msg::M087));
    outln!("  {} : {:?}", t(Msg::M088), elapsed);
    outln!("  {} : {}", t(Msg::M089), iterations);
    outln!(
        "  {} : {:.2} µs ({:.4} ms) {}",
        t(Msg::M090),
        avg_us,
        avg_us / 1000.0,
        t(Msg::M091)
    );
    outln!("============================================================");
}

/// True when `name` is a log file of the requested sink.
/// Strictly requires `.log` or `.log.<digits>` so non-log files ending with a
/// digit (e.g. `ai-hook-backup-1`) are never matched.
fn belongs_to_source(name: &str, source: &str) -> bool {
    let base = if let Some(stem) = name.strip_suffix(".log") {
        stem
    } else if let Some((stem, slot)) = name.split_once(".log.") {
        if slot.is_empty() || !slot.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        stem
    } else {
        return false;
    };
    if !base.chars().last().is_some_and(|c| c.is_ascii_digit()) {
        return false;
    }
    match source {
        "audit" => base.starts_with("ai-hook-audit-"),
        "console" => base.starts_with("ai-hook-console-"),
        "framework" => {
            base.starts_with("ai-hook-")
                && !base.starts_with("ai-hook-console-")
                && !base.starts_with("ai-hook-audit-")
        }
        _ => false,
    }
}

/// Applies `--level`. Audit records are filtered on their `outcome` class;
/// the framework/console sinks on their free-form `level` tag.
fn passes_level_filter(v: &serde_json::Value, source: &str, level: Option<&str>) -> bool {
    let Some(level) = level else {
        return true;
    };
    let want = level.trim().to_ascii_lowercase();
    let field = if source == "audit" {
        "outcome"
    } else {
        "level"
    };
    v[field]
        .as_str()
        .is_some_and(|got| got.eq_ignore_ascii_case(&want))
}

/// One-line human summary of a record.
fn format_log_summary(v: &serde_json::Value, source: &str) -> String {
    let time = v["time"].as_str().unwrap_or("");
    let agent = v["agent"].as_str().unwrap_or("-");
    if source == "audit" {
        let outcome = v["outcome"].as_str().unwrap_or("?");
        let tool = v["context"]["tool"].as_str().unwrap_or("-");
        // A multi-target patch must surface every path: showing only the first
        // one lets a harmless edit hide the sensitive file in the log.
        let target_owned = v["context"]["cmd"]
            .as_str()
            .map(str::to_string)
            .or_else(|| {
                let joined = v["context"]["file"]["paths"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|p| p.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                if !joined.is_empty() {
                    Some(joined)
                } else {
                    v["context"]["file"]["path"].as_str().map(str::to_string)
                }
            })
            .or_else(|| v["context"]["prompt"].as_str().map(str::to_string))
            .or_else(|| v["context"]["agent"]["prompt"].as_str().map(str::to_string))
            .unwrap_or_default();
        let target = target_owned.as_str();
        let rule = v["hit_rule"].as_str().unwrap_or("-");
        // Rules the engine never reached still occupy a slot in the record;
        // surface the count so a short-circuit is visible without --json.
        let skipped = v["rules"]
            .as_array()
            .map(|rules| {
                rules
                    .iter()
                    .filter(|r| r["executed"].as_bool() == Some(false))
                    .count()
            })
            .unwrap_or(0);
        let skipped = if skipped > 0 {
            format!(" (+{skipped} skipped)")
        } else {
            String::new()
        };
        let summary = v["disposition"]["summary"].as_str().unwrap_or("");
        format!("{time}  [{outcome}]  {agent}  {tool}  {target}  rule={rule}{skipped}  {summary}")
    } else {
        let level = v["level"].as_str().unwrap_or("-");
        let rule = v["rule"]
            .as_str()
            .map(|r| format!(" rule={r}"))
            .unwrap_or_default();
        let msg = v["msg"].as_str().unwrap_or("");
        format!("{time}  [{level}]{rule}  {agent}  {msg}")
    }
}

/// `ai-hook logs`: read back a log sink. Defaults to the audit sink — the one
/// that answers "why was this blocked, and by which rule file".
fn handle_logs(source: &str, tail: usize, level: Option<&str>, agent: Option<&str>, json: bool) {
    if tail == 0 {
        return;
    }
    let source = source.trim().to_ascii_lowercase();
    if !matches!(source.as_str(), "audit" | "console" | "framework") {
        eprint_ts!("[ai-hook logs] {}", tf(Msg::M177, &[&source]));
        std::process::exit(1);
    }

    let Some(dir) = ai_hook::paths::log_dir() else {
        errln!("[ai-hook] Could not determine user home directory.");
        std::process::exit(1);
    };

    // Collect matching files, newest first. When the sink has an explicit
    // path override configured, read exactly that file — it is where the
    // records actually went, wherever they are.
    let mut files: Vec<PathBuf> = match logging::override_path_for(&source) {
        Some(f) => {
            if f.is_file() {
                vec![f]
            } else {
                Vec::new()
            }
        }
        None => match std::fs::read_dir(&dir) {
            Ok(entries) => entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .filter(|p| {
                    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    belongs_to_source(name, &source)
                })
                .collect(),
            Err(_) => Vec::new(),
        },
    };
    files.sort_by(|a, b| {
        b.metadata()
            .and_then(|m| m.modified())
            .ok()
            .cmp(&a.metadata().and_then(|m| m.modified()).ok())
            .then_with(|| b.cmp(a))
    });

    // Walk newest files first, taking the most recent `tail` matching lines.
    let mut records: Vec<(String, serde_json::Value)> = Vec::new();
    'files: for path in &files {
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().rev() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            if !passes_level_filter(&v, &source, level) {
                continue;
            }
            if let Some(a) = agent
                && v["agent"].as_str() != Some(a)
            {
                continue;
            }
            records.push((line.to_string(), v));
            if records.len() >= tail {
                break 'files;
            }
        }
    }
    records.reverse(); // oldest → newest

    if records.is_empty() {
        let scope = files
            .first()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| dir.display().to_string());
        outln!(
            "{}",
            tf(Msg::M176, &[&format!("{} (source={})", scope, source)])
        );
        return;
    }

    for (raw, v) in &records {
        if json {
            outln!("{}", raw);
        } else {
            outln!("{}", format_log_summary(v, &source));
        }
    }
}

fn handle_clean(max_files: Option<usize>, dry_run: bool) {
    if !dry_run
        && let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        ai_hook::update::clean_old_temp_files(parent);
    }
    let limit = max_files.unwrap_or_else(ai_hook::engine::debug::resolve_max_log_files);

    let Some(logs_dir) = ai_hook::paths::log_dir() else {
        errln!("[ai-hook] Could not determine user home directory.");
        std::process::exit(1);
    };
    let lang = ai_hook::i18n::lang();

    if !logs_dir.is_dir() {
        match lang {
            ai_hook::i18n::Lang::Zh => {
                outln!("日志目录不存在或为空: {} (无需清理)", logs_dir.display());
            }
            ai_hook::i18n::Lang::En => {
                outln!(
                    "Log directory does not exist or is empty: {} (nothing to clean)",
                    logs_dir.display()
                );
            }
        }
        return;
    }

    let report = ai_hook::engine::debug::clean_all_logs(&logs_dir, limit, dry_run);
    let mb_freed = report.bytes_freed as f64 / (1024.0 * 1024.0);

    if dry_run {
        match lang {
            ai_hook::i18n::Lang::Zh => {
                outln!("[dry-run] 扫描日志目录: {}", logs_dir.display());
                outln!(
                    "共扫描到 {} 个日志文件 (涉及 {} 个分类)",
                    report.total_scanned,
                    report.categories.len()
                );
                outln!(
                    "拟清理超期文件: {} 个 (释放空间约 {:.2} MB)",
                    report.files_deleted,
                    mb_freed
                );
                outln!(
                    "拟保留活跃文件: {} 个 (每类上限保留最后 {} 个)",
                    report.files_retained,
                    limit
                );
                if !report.deleted_files.is_empty() {
                    outln!("\n拟删除的文件列表:");
                    for f in &report.deleted_files {
                        outln!("  - {}", f);
                    }
                }
            }
            ai_hook::i18n::Lang::En => {
                outln!("[dry-run] Scanned log directory: {}", logs_dir.display());
                outln!(
                    "Found {} log files across {} categories",
                    report.total_scanned,
                    report.categories.len()
                );
                outln!(
                    "Would delete: {} old log files (~{:.2} MB freed)",
                    report.files_deleted,
                    mb_freed
                );
                outln!(
                    "Would retain: {} active files (limit: {} per category)",
                    report.files_retained,
                    limit
                );
                if !report.deleted_files.is_empty() {
                    outln!("\nFiles that would be deleted:");
                    for f in &report.deleted_files {
                        outln!("  - {}", f);
                    }
                }
            }
        }
    } else {
        match lang {
            ai_hook::i18n::Lang::Zh => {
                outln!("✅ 日志清理完成: {}", logs_dir.display());
                outln!(
                    "共扫描到 {} 个日志文件 (涉及 {} 个分类)",
                    report.total_scanned,
                    report.categories.len()
                );
                outln!(
                    "已清理超期文件: {} 个 (共释放 {:.2} MB)",
                    report.files_deleted,
                    mb_freed
                );
                outln!(
                    "保留活跃文件: {} 个 (每类上限保留最后 {} 个)",
                    report.files_retained,
                    limit
                );
                if !report.deleted_files.is_empty() {
                    outln!("\n已清理的文件列表:");
                    for f in &report.deleted_files {
                        outln!("  - {}", f);
                    }
                }
            }
            ai_hook::i18n::Lang::En => {
                outln!("✅ Log cleanup complete: {}", logs_dir.display());
                outln!(
                    "Scanned {} log files across {} categories",
                    report.total_scanned,
                    report.categories.len()
                );
                outln!(
                    "Deleted: {} old log files ({:.2} MB freed)",
                    report.files_deleted,
                    mb_freed
                );
                outln!(
                    "Retained: {} active log files (up to {} per category)",
                    report.files_retained,
                    limit
                );
                if !report.deleted_files.is_empty() {
                    outln!("\nDeleted files:");
                    for f in &report.deleted_files {
                        outln!("  - {}", f);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    /// The hand-rolled fast path must agree with clap on every shape it
    /// claims to handle. If the two ever drift, this fails rather than
    /// silently changing how a host's hook command line is interpreted.
    #[test]
    fn fast_arg_parser_matches_clap() {
        let cases: &[&[&str]] = &[
            &[],
            &["rules/a.js"],
            &["rules/a.js", "rules/b.js"],
            &["--no-gui"],
            &["--force-gui"],
            &["--dry-run"],
            &["--allow-on-error"],
            &["--no-fast-path"],
            &["--debug"],
            &["--rule", "rules/a.js"],
            &["--rule=rules/a.js"],
            &["-r", "rules/a.js"],
            &["-r=rules/a.js"],
            &["--timeout", "30"],
            &["--timeout=30"],
            &["--rule-timeout", "280000"],
            &["--rule-timeout=280000"],
            &["--no-gui", "--rule", "rules/a.js", "extra.js"],
            &["--", "weird --name.js"],
            // trailing_var_arg: once a positional is seen, flags are scripts
            &["a.js", "--no-gui"],
        ];

        for case in cases {
            let mut with_bin = vec![OsString::from("ai-hook")];
            with_bin.extend(os(case));
            let expected = Cli::try_parse_from(&with_bin)
                .unwrap_or_else(|e| panic!("clap 拒绝了用例 {case:?}: {e}"));
            let got = parse_simple_args(&os(case))
                .unwrap_or_else(|| panic!("快速路径未覆盖应当覆盖的用例: {case:?}"));
            assert_eq!(
                format!("{got:?}"),
                format!("{expected:?}"),
                "快速路径与 clap 结果不一致: {case:?}"
            );
        }
    }

    /// Anything the fast path does not fully understand must be handed back
    /// to clap, which owns the error messages and the subcommand grammar.
    #[test]
    fn fast_arg_parser_defers_everything_else_to_clap() {
        for sub in SUBCOMMANDS {
            assert!(
                parse_simple_args(&os(&[sub])).is_none(),
                "子命令 {sub} 应交回 clap 处理"
            );
        }
        assert!(parse_simple_args(&os(&["--nope"])).is_none());
        assert!(parse_simple_args(&os(&["--rule"])).is_none());
        assert!(parse_simple_args(&os(&["--timeout", "abc"])).is_none());
        assert!(parse_simple_args(&os(&["--timeout"])).is_none());
        assert!(parse_simple_args(&os(&["--rule-timeout"])).is_none());
        assert!(parse_simple_args(&os(&["--rule-timeout", "abc"])).is_none());
        assert!(parse_simple_args(&os(&["-x"])).is_none());
        assert!(parse_simple_args(&os(&["bogus-command"])).is_none());
        assert!(!is_likely_script_or_path("bogus-command"));
        assert!(is_likely_script_or_path("RULE.JS"));
    }
}
