use crate::eprint_ts;
use crate::i18n::{Msg, t};
use crate::{NoConsoleSpawn, outln};
use std::path::{Path, PathBuf};

/// Checks whether a directory is writable by attempting a quick probe file
pub fn is_dir_writable(dir: &Path) -> bool {
    if !dir.exists() {
        return false;
    }
    let test_file = dir.join(format!(".ai_hook_perm_test_{}", std::process::id()));
    if std::fs::write(&test_file, b"").is_ok() {
        let _ = std::fs::remove_file(&test_file);
        true
    } else {
        false
    }
}

/// Parses $PATH into entries, tolerating the MSYS/Git-Bash shape that is
/// injected into native Windows children: ':'-separated entries with '/c/…'
/// drive-mount prefixes.
pub fn path_entries_from_env() -> Vec<PathBuf> {
    let Some(raw) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    parse_path_var(&raw.to_string_lossy())
}

#[cfg(windows)]
fn parse_path_var(raw: &str) -> Vec<PathBuf> {
    // A single native entry ("C:\tools\bin") also contains a ':' and no ';',
    // so the MSYS heuristic below must not claim it: splitting it on ':'
    // yields a bogus "C" plus a rooted "\tools\bin", which resolves against
    // the *current drive*. On a workspace living on D: that silently produced
    // an empty PATH and every PATH lookup (duplicate-install gate, shadow scan)
    // saw nothing.
    let trimmed = raw.trim().trim_matches('"');
    let is_native = {
        let b = trimmed.as_bytes();
        b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/')
    };

    if !raw.contains(';') && raw.contains(':') && !is_native {
        return raw
            .split(':')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let b = p.as_bytes();
                if p.starts_with('/') && b.len() >= 3 && b[1].is_ascii_alphabetic() && b[2] == b'/'
                {
                    let drive = (b[1] as char).to_ascii_uppercase();
                    PathBuf::from(format!("{}:\\{}", drive, &p[3..]).replace('/', "\\"))
                } else {
                    PathBuf::from(p)
                }
            })
            .collect();
    }

    std::env::split_paths(raw).collect()
}

#[cfg(not(windows))]
fn parse_path_var(raw: &str) -> Vec<PathBuf> {
    std::env::split_paths(raw).collect()
}

/// Drops the Windows verbatim prefix (`\\?\`, `\\?\UNC\`) that
/// `canonicalize()` adds, so a resolved path still compares and prints like
/// every other path instead of as `\\?\C:\…`.
fn strip_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

/// The directory holding the currently running executable, symlinks resolved.
///
/// Resolution matters: if ai-hook was launched through a symlink, installing
/// next to the *link* would replace the link itself with a regular file.
/// Resolving keeps the link pointing at the refreshed binary. Hard links need
/// no resolution — they are separate names for one file, and the name used to
/// launch the process is already a real path.
fn running_exe_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let resolved = strip_verbatim(&exe.canonicalize().unwrap_or(exe));
    resolved.parent().map(Path::to_path_buf)
}

/// Build outputs and package caches rather than real installations — never a
/// valid default install target.
fn is_ignored_path(p: &Path) -> bool {
    let s = p.to_string_lossy().replace('\\', "/").to_lowercase();
    (cfg!(windows) && s.contains("microsoft") && s.contains("windowsapps"))
        || s.contains("/target/")
        || s.contains("/node_modules/")
        || s.contains("/build/")
}

/// Canonical form of one PATH entry for comparison: lower-case, `/`-separated,
/// no trailing slash, with an MSYS `/c/…` drive prefix folded to `c:/…`.
///
/// A Windows PATH entry is `\`-separated while a `--target-dir` typed in Git
/// Bash is `/`-separated, and a Git-Bash-native child may hold either shape —
/// comparing them raw made a directory that IS on PATH report as missing.
fn normalize_path_entry(p: &Path) -> String {
    let cleaned = strip_verbatim(p);
    let s = cleaned.to_string_lossy().replace('\\', "/").to_lowercase();
    let folded = match s.strip_prefix('/') {
        Some(rest)
            if rest.len() >= 2
                && rest.as_bytes()[0].is_ascii_alphabetic()
                && rest.as_bytes()[1] == b'/' =>
        {
            format!("{}:/{}", &rest[..1], &rest[2..])
        }
        _ => s,
    };
    folded.trim_end_matches('/').to_string()
}

/// Resolves the directory an install should land in.
///
/// Order: an explicit `--target-dir`, then the directory the running ai-hook
/// itself lives in (so `install` refreshes that exact copy instead of an
/// unrelated PATH entry), then PATH auto-detection for putting a freshly built
/// binary on PATH without adding new environment variables.
pub fn resolve_global_install_dir(target_dir: Option<PathBuf>) -> PathBuf {
    if let Some(explicit) = target_dir {
        return explicit;
    }

    let existing_paths = path_entries_from_env();

    let norm_cmp =
        |p1: &Path, p2: &Path| -> bool { normalize_path_entry(p1) == normalize_path_entry(p2) };

    // 0. Where this ai-hook itself lives. Build outputs are skipped so that
    //    running `install` from `target/release/` still reaches the PATH
    //    fallbacks below instead of no-op'ing onto its own build artifact.
    if let Some(dir) = running_exe_dir()
        && !is_ignored_path(&dir)
        && is_dir_writable(&dir)
    {
        return dir;
    }

    // 1. Unix: standard system-wide /usr/local/bin first when writable and in PATH
    #[cfg(not(windows))]
    {
        let usr_local_bin = PathBuf::from("/usr/local/bin");
        if existing_paths.iter().any(|p| norm_cmp(p, &usr_local_bin))
            && is_dir_writable(&usr_local_bin)
        {
            return usr_local_bin;
        }
    }

    // 2. Preferred standard user bin directories in PATH: ~/.local/bin, ~/.cargo/bin
    if let Some(home) = crate::paths::home_dir() {
        let local_bin = home.join(".local").join("bin");
        if existing_paths.iter().any(|p| norm_cmp(p, &local_bin)) && is_dir_writable(&local_bin) {
            return local_bin;
        }
        let cargo_bin = home.join(".cargo").join("bin");
        if existing_paths.iter().any(|p| norm_cmp(p, &cargo_bin)) && is_dir_writable(&cargo_bin) {
            return cargo_bin;
        }
    }

    // 3. Walk PATH left-to-right, skipping special/temporary paths
    for path in &existing_paths {
        if path.as_os_str().is_empty() || is_ignored_path(path) {
            continue;
        }
        if path.exists() && is_dir_writable(path) {
            return path.clone();
        }
    }

    // 4. Fallback default: ~/.local/bin (Standard cross-platform convention)
    if let Some(home) = crate::paths::home_dir() {
        home.join(".local").join("bin")
    } else {
        PathBuf::from("/usr/local/bin")
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum InstallOutcome {
    SameFile(PathBuf),
    AlreadyExists(PathBuf),
    Installed(PathBuf),
}

/// True when `a` and `b` are the same physical file: identical after symlink
/// resolution, or two hard links onto one inode.
///
/// The inode check is Unix-only — std exposes no equivalent on Windows, where
/// the canonical-path comparison is the best available answer (and a copy onto
/// the running executable fails loudly there instead of silently corrupting it).
fn same_file(a: &Path, b: &Path) -> bool {
    fn canonical(p: &Path) -> String {
        p.canonicalize()
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_lowercase()
    }

    #[cfg(unix)]
    fn same_inode(a: &Path, b: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        matches!(
            (std::fs::metadata(a), std::fs::metadata(b)),
            (Ok(ma), Ok(mb)) if ma.dev() == mb.dev() && ma.ino() == mb.ino()
        )
    }

    #[cfg(not(unix))]
    fn same_inode(_a: &Path, _b: &Path) -> bool {
        false
    }

    canonical(a) == canonical(b) || same_inode(a, b)
}

/// File name the installer writes, and therefore the name to look for when
/// checking whether another copy wins the PATH race.
fn installed_binary_name() -> &'static str {
    if cfg!(windows) {
        "ai-hook.exe"
    } else {
        "ai-hook"
    }
}

pub fn install_binary_file(
    src_exe: &Path,
    dest_dir: &Path,
    force: bool,
) -> Result<InstallOutcome, String> {
    if !dest_dir.exists() {
        std::fs::create_dir_all(dest_dir).map_err(|e| format!("{}: {}", dest_dir.display(), e))?;
    }

    let dest_file = dest_dir.join(installed_binary_name());

    // Same physical file? Covers both "src is already the installed copy" and
    // two hard links onto one inode — copying either onto itself would clobber
    // the binary that is currently executing.
    if same_file(src_exe, &dest_file) {
        return Ok(InstallOutcome::SameFile(dest_file));
    }

    let dest_exists = dest_file.exists();
    if dest_exists && !force {
        return Ok(InstallOutcome::AlreadyExists(dest_file));
    }

    // Atomic stage-verify-swap install: copy into a PID-unique staging file in
    // `dest_dir`, verify size & `--version` before touching the live target,
    // then atomically rename into place (never truncating a live binary).
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging_path = dest_dir.join(format!(
        "{}.new-{}-{}.tmp",
        installed_binary_name(),
        std::process::id(),
        nonce
    ));

    if let Err(e) = std::fs::copy(src_exe, &staging_path) {
        let _ = std::fs::remove_file(&staging_path);
        #[cfg(windows)]
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(format!(
                "{} {}: {}\n   {}",
                t(Msg::M093),
                dest_file.display(),
                e,
                t(Msg::M094)
            ));
        }
        return Err(format!("{} {}: {}", t(Msg::M093), dest_file.display(), e));
    }

    // 校验文件体积
    let src_len = std::fs::metadata(src_exe).map(|m| m.len()).ok();
    let staged_len = std::fs::metadata(&staging_path).map(|m| m.len()).ok();
    if src_len.is_some() && src_len != staged_len {
        let _ = std::fs::remove_file(&staging_path);
        return Err(format!(
            "{} {} ({}).",
            t(Msg::M095),
            dest_file.display(),
            t(Msg::M096)
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&staging_path, std::fs::Permissions::from_mode(0o755));
    }

    // 自检验证：先验证暂存文件，通过后再替换目标路径
    let mut verify_ok = false;
    for attempt in 0..5 {
        if let Ok(o) = std::process::Command::new(&staging_path)
            .arg("--version")
            .no_console_window()
            .output()
            && o.status.success()
            && String::from_utf8_lossy(&o.stdout)
                .to_lowercase()
                .contains("ai-hook")
        {
            verify_ok = true;
            break;
        }
        if attempt < 4 {
            std::thread::sleep(std::time::Duration::from_millis(60));
        }
    }

    if !verify_ok {
        let _ = std::fs::remove_file(&staging_path);
        return Err("安装后的二进制自检验证失败，已自动回滚并保留原版本。".to_string());
    }

    // 原子就位：Unix 直接 rename 覆盖；Windows 先将旧文件移至 `.old` 再 rename 就位
    let backup_path = if dest_exists {
        Some(dest_dir.join(format!(
            "{}.old-{}-{}.tmp",
            installed_binary_name(),
            std::process::id(),
            nonce
        )))
    } else {
        None
    };

    #[cfg(windows)]
    let swap_res: std::io::Result<()> = {
        if let Some(ref bak) = backup_path {
            let _ = std::fs::remove_file(bak);
            if let Err(e) = std::fs::rename(&dest_file, bak) {
                Err(e)
            } else if let Err(e) = std::fs::rename(&staging_path, &dest_file) {
                let _ = std::fs::rename(bak, &dest_file);
                Err(e)
            } else {
                let _ = std::fs::remove_file(bak);
                Ok(())
            }
        } else {
            std::fs::rename(&staging_path, &dest_file)
        }
    };

    #[cfg(not(windows))]
    let swap_res: std::io::Result<()> = {
        let _ = &backup_path;
        std::fs::rename(&staging_path, &dest_file)
    };

    if let Err(e) = swap_res {
        let _ = std::fs::remove_file(&staging_path);
        #[cfg(windows)]
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(format!(
                "{} {}: {}\n   {}",
                t(Msg::M093),
                dest_file.display(),
                e,
                t(Msg::M094)
            ));
        }
        return Err(format!("{} {}: {}", t(Msg::M093), dest_file.display(), e));
    }

    Ok(InstallOutcome::Installed(dest_file))
}

/// Returns the first `ai-hook` executable that PATH resolves *before* the copy
/// we just installed, i.e. a stale binary that shadows the new one.
///
/// Why this check exists: `ai-hook install` writes exactly one target
/// directory. If another copy already sits earlier in PATH -- a stale manual
/// install, a package-manager copy, a leftover from an older version -- then
/// every hook invocation keeps executing that old binary, while the freshly
/// installed one only answers when it is called by absolute path. `--version`
/// then reports the new number and the operator concludes the upgrade took
/// effect. The failure is silent and extremely confusing: rules look correct,
/// the engine looks current, yet the new behaviour never happens.
///
/// Real-world case (2026-10-20): `~/.local/bin/windows/ai-hook.exe` held the
/// fixed build while `~/.local/bin/ai-hook.exe` kept an older one. Host hook
/// processes resolved the latter, so a WorkBuddy fix that routed `confirm`
/// into the GUI fallback never ran -- the rule fired, returned `ask`, and the
/// command was silently allowed.
///
/// The scan is intentionally read-only: deleting another installation could
/// destroy a package-managed file, so the caller surfaces a warning instead of
/// mutating the filesystem.
fn first_shadowing_binary(dest_file: &Path, path_entries: &[PathBuf]) -> Option<PathBuf> {
    let first = binaries_on_path(path_entries).into_iter().next()?;
    if same_file(&first, dest_file) {
        // PATH reaches the copy we just installed: nothing shadows it.
        None
    } else {
        Some(first)
    }
}

/// Every ai-hook executable the given PATH entries resolve, in resolution
/// order, de-duplicated so a directory listed twice is reported once.
///
/// `install` treats a non-empty result as "already installed somewhere" and
/// refuses to add a second copy: a duplicate install is exactly the state that
/// produces the silent "installed but never runs" failure described above, and
/// an existing installation should be upgraded in place through `update`.
fn binaries_on_path(path_entries: &[PathBuf]) -> Vec<PathBuf> {
    let exe_name = installed_binary_name();
    let mut found: Vec<PathBuf> = Vec::new();
    for dir in path_entries {
        // An empty PATH entry means "the current directory" on Unix. It is not
        // an installation location, and joining onto it would yield a relative
        // path that only matches when ai-hook happens to sit in the cwd.
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(exe_name);
        if !candidate.is_file() || found.iter().any(|f| same_file(f, &candidate)) {
            continue;
        }
        found.push(candidate);
    }
    found
}

/// Warns when an earlier PATH entry would win over the binary we just
/// installed. Kept separate from [`handle_install`] so the detection predicate
/// stays unit-testable and the install flow stays readable.
fn warn_if_shadowed(dest_file: &Path, path_entries: &[PathBuf]) {
    let Some(shadow) = first_shadowing_binary(dest_file, path_entries) else {
        return;
    };
    let l = crate::i18n::lang();
    eprint_ts!(
        "{}",
        l.pick(
            "⚠️  PATH 中存在更靠前的另一个 ai-hook 副本，刚安装的版本不会被执行！",
            "⚠️  Another ai-hook copy precedes the installed one in PATH; the new build will NOT run!"
        )
    );
    eprint_ts!(
        "{}",
        l.pick(
            &format!("    实际会被调用: {}", shadow.display()),
            &format!("    Resolved at runtime: {}", shadow.display())
        )
    );
    eprint_ts!(
        "{}",
        l.pick(
            &format!("    本次安装目标: {}", dest_file.display()),
            &format!("    Install target:       {}", dest_file.display())
        )
    );
    eprint_ts!(
        "{}",
        l.pick(
            "    处置：删除或替换旧副本，或调整 PATH 顺序，然后重新验证 `ai-hook version` 与钩子实际行为。",
            "    Fix: remove/replace the stale copy or reorder PATH, then re-verify `ai-hook version` AND the actual hook behaviour."
        )
    );
}

/// Explains why `install` did nothing and what to run instead. Printed on
/// stdout: it is the command's answer, not a diagnostic.
fn report_already_installed(existing: &[PathBuf]) {
    let l = crate::i18n::lang();
    outln!(
        "{}",
        l.pick(
            "⚠️  检测到 ai-hook 已存在于 PATH 中，本次不再重复安装：",
            "⚠️  ai-hook is already on PATH; nothing was installed this time:"
        )
    );
    for p in existing {
        outln!("     {}", p.display());
    }
    outln!(
        "{}",
        l.pick(
            "   升级请用 `ai-hook update --force`（更新当前实际生效的那一份）。",
            "   Upgrade with `ai-hook update --force` (updates the copy that actually runs)."
        )
    );
    outln!(
        "{}",
        l.pick(
            "   想用本地构建覆盖它，请加 `--force`：会原地替换上面这一份，不会新增副本。",
            "   To overwrite it with this build, add `--force`: it replaces the copy above in place."
        )
    );
}

pub fn handle_install(target_dir: Option<PathBuf>, force: bool) {
    let current_exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprint_ts!("{}: {}", t(Msg::M092), e);
            return;
        }
    };

    // `install` is first-time setup, not an upgrade path. When an ai-hook
    // already resolves through PATH -- at any position, any priority -- the
    // command refreshes *that* copy instead of writing another one: a second
    // copy is exactly the duplicate that later shadows the new build (see
    // `first_shadowing_binary`).
    let path_entries = path_entries_from_env();
    let existing = binaries_on_path(&path_entries);

    let dest_dir = match (target_dir, existing.first()) {
        // An explicit destination always wins: the caller named it.
        (Some(explicit), _) => explicit,
        (None, Some(first)) => {
            if !force {
                report_already_installed(&existing);
                return;
            }
            // --force means "replace the installation", not "add another".
            let dir = first
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| resolve_global_install_dir(None));
            outln!(
                "{}",
                crate::i18n::lang().pick(
                    &format!("♻️  原地替换 PATH 中的现有安装: {}", first.display()),
                    &format!(
                        "♻️  Replacing the existing PATH installation in place: {}",
                        first.display()
                    )
                )
            );
            dir
        }
        (None, None) => resolve_global_install_dir(None),
    };

    let (dest_file, outcome) = match install_binary_file(&current_exe, &dest_dir, force) {
        Ok(outcome) => {
            let file = match &outcome {
                InstallOutcome::SameFile(f) => {
                    outln!("{}:", t(Msg::M098));
                    outln!("   {}", f.display());
                    f.clone()
                }
                InstallOutcome::AlreadyExists(f) => {
                    if crate::i18n::lang().is_zh() {
                        outln!("✨ 目标路径已存在二进制: {}", f.display());
                        outln!(
                            "   如需强制覆盖重新安装，请使用 `ai-hook install --force` (或 `-f`)"
                        );
                    } else {
                        outln!("✨ Target binary already exists: {}", f.display());
                        outln!("   Run with `--force` (or `-f`) to overwrite.");
                    }
                    f.clone()
                }
                InstallOutcome::Installed(f) => {
                    outln!("{}:", t(Msg::M097));
                    outln!("   {}", f.display());
                    f.clone()
                }
            };
            outln!();
            (file, Some(outcome))
        }
        Err(e) => {
            eprint_ts!("[ai-hook install] 错误: {}", e);
            (dest_dir.join(installed_binary_name()), None)
        }
    };

    if outcome.is_none() {
        return;
    }

    crate::update::clean_old_temp_files(&dest_dir);

    // Check if the destination is already in PATH (no environment variables modified).
    let norm_dest = normalize_path_entry(&dest_dir);
    let in_path = path_entries
        .iter()
        .any(|p| normalize_path_entry(p) == norm_dest);

    if in_path {
        outln!("✓ {}", t(Msg::M099));
        outln!("  '{}' {}.", dest_dir.display(), t(Msg::M100));
        outln!("  {}", t(Msg::M101));

        // Upgrade correctness gate: a second copy earlier in PATH silently wins
        // over the binary we just wrote, which makes "I installed the fix" and
        // "the fix runs" two different facts. Surface it loudly. Only checked
        // when the target dir is on PATH at all -- otherwise the message above
        // ("not on PATH") already names the real problem and "an earlier copy
        // wins" would describe an ordering that does not exist.
        warn_if_shadowed(&dest_file, &path_entries);
    } else {
        outln!(
            "ℹ️  {} '{}' {}.",
            t(Msg::M102),
            dest_dir.display(),
            t(Msg::M103)
        );
        outln!("   {}:", t(Msg::M104));
        outln!("     {}", dest_file.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_target_dir_wins() {
        let dir = std::env::temp_dir().join("ai-hook-explicit-target");
        assert_eq!(resolve_global_install_dir(Some(dir.clone())), dir);
    }

    #[test]
    fn same_file_detects_identical_path() {
        let f = std::env::current_exe().expect("current exe");
        assert!(same_file(&f, &f));
    }

    #[test]
    fn same_file_rejects_distinct_files() {
        let tmp = std::env::temp_dir().join(format!("ai-hook-samefile-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let a = tmp.join("a.bin");
        let b = tmp.join("b.bin");
        std::fs::write(&a, b"a").unwrap();
        std::fs::write(&b, b"b").unwrap();
        assert!(!same_file(&a, &b));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Two hard links are one inode under two names: copying either onto the
    /// other would clobber the file, so they must resolve as the same file.
    #[cfg(unix)]
    #[test]
    fn same_file_detects_hard_link() {
        let tmp = std::env::temp_dir().join(format!("ai-hook-hardlink-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let a = tmp.join("a.bin");
        let b = tmp.join("b.bin");
        std::fs::write(&a, b"payload").unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        assert!(
            same_file(&a, &b),
            "hard links must be recognised as the same file"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A single native Windows entry has a ':' but no ';', so the MSYS
    /// heuristic must not claim it: doing so split "C:\tools\bin" into a bogus
    /// "C" plus a drive-rooted "\tools\bin", which resolved against whatever
    /// drive the process happened to sit on and left PATH effectively empty.
    #[cfg(windows)]
    #[test]
    fn single_native_path_entry_is_not_msys() {
        assert_eq!(
            parse_path_var(r"C:\tools\bin"),
            vec![PathBuf::from(r"C:\tools\bin")]
        );
        assert_eq!(
            parse_path_var(r"C:\tools\bin;D:\other"),
            vec![PathBuf::from(r"C:\tools\bin"), PathBuf::from(r"D:\other")]
        );
        assert_eq!(
            parse_path_var("/c/tools/bin:/d/other"),
            vec![PathBuf::from(r"C:\tools\bin"), PathBuf::from(r"D:\other")]
        );
    }

    /// Every copy that resolves through PATH is reported, in PATH order, and
    /// directories without a binary are skipped. This is what makes `install`
    /// refuse to create a second installation.
    #[test]
    fn binaries_on_path_lists_every_copy_in_order() {
        let tmp = std::env::temp_dir().join(format!("ai-hook-onpath-{}", std::process::id()));
        let first = tmp.join("first");
        let second = tmp.join("second");
        let empty = tmp.join("empty");
        for d in [&first, &second, &empty] {
            std::fs::create_dir_all(d).unwrap();
        }
        let a = first.join(installed_binary_name());
        let b = second.join(installed_binary_name());
        std::fs::write(&a, b"a").unwrap();
        std::fs::write(&b, b"b").unwrap();

        assert_eq!(
            binaries_on_path(&[first.clone(), empty, second.clone()]),
            vec![a, b],
            "copies are listed in PATH order, directories without one are skipped"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// PATH order decides which copy actually runs: a binary found before the
    /// install target shadows it, one found after it does not, and reaching the
    /// target itself ends the scan.
    #[test]
    fn shadow_scan_respects_path_order() {
        let tmp = std::env::temp_dir().join(format!("ai-hook-shadow-{}", std::process::id()));
        let early = tmp.join("early");
        let dest_dir = tmp.join("dest");
        std::fs::create_dir_all(&early).unwrap();
        std::fs::create_dir_all(&dest_dir).unwrap();
        let shadow = early.join(installed_binary_name());
        let dest = dest_dir.join(installed_binary_name());
        std::fs::write(&shadow, b"old build").unwrap();
        std::fs::write(&dest, b"new build").unwrap();

        assert_eq!(
            first_shadowing_binary(&dest, &[early.clone(), dest_dir.clone()]),
            Some(shadow.clone()),
            "a copy earlier in PATH must be reported"
        );
        assert_eq!(
            first_shadowing_binary(&dest, &[dest_dir.clone(), early.clone()]),
            None,
            "the target coming first means nothing shadows it"
        );
        assert_eq!(
            first_shadowing_binary(&dest, &[PathBuf::new(), dest_dir.clone()]),
            None,
            "an empty PATH entry (cwd on Unix) is never a candidate"
        );
        assert_eq!(
            first_shadowing_binary(&dest, &[tmp.join("missing"), dest_dir.clone()]),
            None,
            "directories without a binary are skipped"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// The two shapes a Git-Bash host hands over must compare equal: a
    /// `--target-dir` typed as `C:/x` against the same directory in a Windows
    /// PATH entry `C:\x`, and an MSYS `/c/x` against `C:/x`.
    #[test]
    fn path_entry_normalisation_bridges_shapes() {
        let win = normalize_path_entry(Path::new(r"C:\Users\me\.local\bin\windows"));
        assert_eq!(
            win,
            normalize_path_entry(Path::new("C:/Users/me/.local/bin/windows"))
        );
        assert_eq!(
            win,
            normalize_path_entry(Path::new("/c/Users/me/.local/bin/windows"))
        );
        // Trailing separators never change the answer.
        assert_eq!(
            normalize_path_entry(Path::new("C:/Users/me/bin/")),
            normalize_path_entry(Path::new("C:/Users/me/bin"))
        );
        // A POSIX path that is not an MSYS drive mount is left alone.
        assert_eq!(
            normalize_path_entry(Path::new("/usr/local/bin")),
            "/usr/local/bin"
        );
    }

    /// `canonicalize()` on Windows yields a verbatim path; it must be folded
    /// back so it both prints normally and compares against PATH entries.
    #[test]
    fn verbatim_prefix_is_stripped() {
        assert_eq!(
            strip_verbatim(Path::new(r"\\?\C:\Users\me\.local\bin\windows")),
            PathBuf::from(r"C:\Users\me\.local\bin\windows")
        );
        assert_eq!(
            strip_verbatim(Path::new(r"\\?\UNC\server\share\bin")),
            PathBuf::from(r"\\server\share\bin")
        );
        assert_eq!(
            strip_verbatim(Path::new("C:/Users/me/bin")),
            PathBuf::from("C:/Users/me/bin")
        );
        assert_eq!(
            normalize_path_entry(Path::new(r"\\?\C:\Users\me\.local\bin\windows")),
            normalize_path_entry(Path::new(r"C:\Users\me\.local\bin\windows"))
        );
    }

    /// The test binary lives under `target/`, a build output: the default must
    /// fall through to PATH auto-detection instead of installing onto its own
    /// build artifact.
    #[test]
    fn default_target_skips_build_outputs() {
        let exe = std::env::current_exe().expect("current exe");
        assert!(
            is_ignored_path(&exe),
            "the test binary is expected to live under target/"
        );
        assert!(
            !is_ignored_path(&resolve_global_install_dir(None)),
            "the default must not resolve to a build output"
        );
    }
}
