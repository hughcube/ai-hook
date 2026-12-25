//! Rule prelude: shared, pure helpers injected as the global `aiHook` before
//! every rule runs.
//!
//! Rules are compiled via `new Function("ctx","sys",code)` in an isolated
//! QuickJS context with **no module system** — a helper needed by several rules
//! could only be copy-pasted per file, which drifts (the same function had
//! already diverged on single-pipe handling across seven rules). This prelude
//! is evaluated once per rule context and exposes one stable namespace so the
//! helpers have a single source of truth.
//!
//! Scope discipline: only **pure, stateless, I/O-free** text analysis lives
//! here. Anything that reads the filesystem / environment / network stays in
//! `sys`, and anything that encodes a plugin's business policy (whitelists,
//! host names, account names) stays in that rule file.
//!
//! The source is plain JS and is prepended to the rule wrapper (a single
//! compile+eval per rule — no second `eval`). `globalThis.aiHook` is used
//! rather than a bare `const` because the rule body runs in a *separate*
//! compilation whose scope chain is the global object only: a lexical binding
//! from the wrapper program would be invisible to it.
//!
//! Quote handling mirrors bash: separators inside `'…'` / `"…"` never split,
//! a backslash inside `"…"` escapes the next character, and a single-quoted
//! region keeps backslashes literal.

/// JS prepended to every rule wrapper; defines the global `aiHook` namespace.
pub const PRELUDE_JS: &str = r##"
// ---- ai-hook rule prelude (injected global: aiHook) ------------------------
// Pure, stateless, I/O-free helpers for command-text analysis. Single source
// of truth shared by every rule; never redefine these inside a rule file.
globalThis.aiHook = (function () {
    var SEARCH_PREFIX = /^\s*(grep|rg|find|cat|head|tail|sed|awk|echo|printf|git\s+(?:grep|status|diff|log|branch|show|rev-parse))\b/i;
    var GIT_COMMIT = /^\s*git\s+commit\b/i;
    var CMD_SUBSTITUTION = /\$\(|`[^`]+`/;

    // Quote-aware top-level segmentation of a command line.
    //   - splits on && || ; and newlines; never splits inside quotes
    //   - single pipe '|' is NOT a separator by default (callers that judge
    //     pipe flow — e.g. `echo ... | mysql` — need both sides in one segment)
    //   - opts.splitPipe = true also splits on a single '|' (rm-root semantics)
    function splitTopCommands(cmd, opts) {
        if (typeof cmd !== "string") return [];
        var splitPipe = !!(opts && opts.splitPipe);
        var posix = splitTopCommandsOnce(cmd, splitPipe, false);
        // PowerShell treats `\` as a literal path separator, so `"C:\" ; rm`
        // is two commands there while POSIX keeps it inside the quotes. Any
        // backslash-quote pair is therefore ambiguous: run both readings and
        // union the segments (fail-closed — extra segments can only reveal
        // more dangerous commands, never hide one).
        if (/\\["']/.test(cmd)) {
            var ps = splitTopCommandsOnce(cmd, splitPipe, true);
            // If one reading did not split the command at all (1 segment = whole
            // raw string) while the other did (> 1), take the split reading so
            // the unsplit whole string is not appended as a bogus tail segment.
            // Whenever BOTH readings split into multiple segments, always take
            // their deduplicated union (never drop the shorter side, which an
            // attacker could exploit via segment-count padding).
            if (ps.length <= 1 && posix.length > 1) return posix;
            if (posix.length <= 1 && ps.length > 1) return ps;
            var seen = {};
            var merged = [];
            var all = posix.concat(ps);
            for (var k = 0; k < all.length; k++) {
                var seg = all[k].trim();
                if (!seg || seen[seg]) continue;
                seen[seg] = 1;
                merged.push(seg);
            }
            return merged;
        }
        return posix;
    }

    function splitTopCommandsOnce(cmd, splitPipe, powershell) {
        var segs = [];
        var cur = "";
        var quote = null;
        for (var i = 0; i < cmd.length; i++) {
            var c = cmd.charAt(i);
            if (quote === "$'") {
                // Bash ANSI-C quoting: `\'` is an escaped quote, not a close.
                cur += c;
                if (c === "\\" && i + 1 < cmd.length) {
                    cur += cmd.charAt(i + 1);
                    i++;
                } else if (c === "'") {
                    quote = null;
                }
                continue;
            }
            if (quote) {
                cur += c;
                if (quote === '"' && c === "\\" && !powershell && i + 1 < cmd.length) {
                    cur += cmd.charAt(i + 1);
                    i++;
                } else if (c === quote) {
                    quote = null;
                }
                continue;
            }
            // `#` starts a comment only at a word boundary. Quotes/apostrophes
            // inside the comment are prose and must never open a quote state.
            if (c === "#" && (i === 0 || /[\s;|&]/.test(cmd.charAt(i - 1)))) {
                while (i + 1 < cmd.length && cmd.charAt(i + 1) !== "\n" && cmd.charAt(i + 1) !== "\r") i++;
                continue;
            }
            if (c === "$" && cmd.charAt(i + 1) === "'") {
                quote = "$'"; cur += "$'"; i++;
                continue;
            }
            if (c === "\\" && !powershell) {
                var nxt = cmd.charAt(i + 1);
                // Outside quotes only quote/backslash escaping is portable. A
                // backslash before anything else (notably Windows paths such
                // as `C:\;`) stays literal so a following separator still
                // splits the command instead of being swallowed.
                if (nxt === "'" || nxt === '"' || nxt === "\\") {
                    cur += c + nxt; i++;
                    continue;
                }
                cur += c;
                continue;
            }
            if (c === '"' || c === "'") { quote = c; cur += c; continue; }
            var two = cmd.slice(i, i + 2);
            if (two === "&&" || two === "||") { segs.push(cur); cur = ""; i++; continue; }
            if (c === ";") { segs.push(cur); cur = ""; continue; }
            // PowerShell treats a lone CR as a statement separator too.
            if (c === "\n" || c === "\r") { segs.push(cur); cur = ""; continue; }
            // A single `&` backgrounds the left command and runs the right one.
            // `>&` / `2>&1` / `&>` are redirections, not separators.
            if (c === "&") {
                var prev = i > 0 ? cmd.charAt(i - 1) : "";
                var nxt = cmd.charAt(i + 1);
                if (prev !== ">" && nxt !== ">") { segs.push(cur); cur = ""; continue; }
            }
            if (splitPipe && c === "|") { segs.push(cur); cur = ""; continue; }
            cur += c;
        }
        segs.push(cur);
        return segs;
    }

    // Collapse a multi-line command to a single line (newlines -> spaces) so
    // downstream regexes and quote state do not straddle line boundaries.
    function flatten(cmd) {
        return typeof cmd === "string" ? cmd.replace(/[\r\n]+/g, " ") : "";
    }

    // Search-style prefix ("only talks, does not do"): grep/rg/git/find/cat/
    // sed/echo… — a keyword inside such a command is not an execution.
    function isSearchPrefix(seg) {
        return typeof seg === "string" && SEARCH_PREFIX.test(seg);
    }

    // `git commit` segment: its message is descriptive text, so SQL/Redis/file
    // keywords inside it are not executed.
    function isGitCommit(seg) {
        return typeof seg === "string" && GIT_COMMIT.test(seg);
    }

    // Contains command substitution `$(` — the executed content is not
    // statically decidable, so callers should default to asking.
    function hasCmdSubstitution(seg) {
        return typeof seg === "string" && CMD_SUBSTITUTION.test(seg);
    }

    // Quote-aware executable substitution:
    //   - `$(…)` / backticks execute outside single quotes (double quotes too)
    //   - bash process substitution `<(...)` / `>(...)` outside quotes
    //   - PowerShell sub-expressions `(...)` / `@(...)` outside quotes
    // Inside single quotes all of these are literal test text.
    function hasExecutableSubstitution(seg) {
        if (typeof seg !== "string") return false;
        var quote = null;
        for (var i = 0; i < seg.length; i++) {
            var c = seg.charAt(i);
            if (quote === "'") {
                if (c === "'") quote = null;
                continue;
            }
            if (quote === '"') {
                if (c === "\\") { i++; continue; }
                if (c === '"') { quote = null; continue; }
                if (c === "`") return true;
                if (c === "$" && seg.charAt(i + 1) === "(") return true;
                continue;
            }
            if (c === "'") { quote = "'"; continue; }
            if (c === '"') { quote = '"'; continue; }
            if (c === "`") return true;
            if (c === "$" && seg.charAt(i + 1) === "(") return true;
            // bash process substitution, PowerShell sub-expression / array
            // sub-expression. Fail-closed: any bare `(` is potentially
            // evaluated by the host shell before ai-hook sees the argument.
            if ((c === "<" || c === ">") && seg.charAt(i + 1) === "(") return true;
            if (c === "(") return true;
            if (c === "@" && seg.charAt(i + 1) === "(") return true;
        }
        return false;
    }

    // Write vector: redirect to disk (`>` / `>>`, `2>&1` / `/dev/null` / `nul` allowed)
    // or a pipe into `tee` / PowerShell file-writing cmdlets.
    function hasWriteVector(cmdStr) {
        if (typeof cmdStr !== "string") return false;
        if (/(?:>>|>)\s*(?!&|\/dev\/null|nul\b)\S/.test(cmdStr)) return true;
        if (/[>|]\s*[^;&|]*\b(tee|out-file|set-content|add-content)\b/i.test(cmdStr)) return true;
        return false;
    }

    return {
        splitTopCommands: splitTopCommands,
        flatten: flatten,
        isSearchPrefix: isSearchPrefix,
        isGitCommit: isGitCommit,
        hasCmdSubstitution: hasCmdSubstitution,
        hasExecutableSubstitution: hasExecutableSubstitution,
        hasWriteVector: hasWriteVector
    };
})();
"##;
