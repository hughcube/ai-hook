/**
 * @file 00-protect-octop-core.js
 * @description Octop 宿主机核心安全防线（防 Agent 自我绕过护栏 + 防破坏核心服务数据）
 *
 * 1. 硬阻断 (deny)：禁止修改/删除 ai-hook 二进制、ai-hook 桥接插件与规则目录，
 *    禁止直接篡改或删除 octop.db / wb2api 凭据文件。
 * 2. 人工审批 (ask -> Octop HITL)：禁止未经授权修改 octop/autossh systemd 配置、
 *    octop config.json 或 wb2api compose.yaml / config.json，以及读取 wb2api auths / api_keys 凭据。
 * 3. 纵深防绕过：
 *    - 完整路径消解（结合 ctx.cwd 与 OCTOP_HOME，展开 ~ 并消解 . 与 ..）
 *    - 覆盖 ctx.file.path + ctx.file.paths（多文件补丁）以及 ctx.search.path（grep/glob）
 *    - 先用 aiHook.splitTopCommands(raw) 保留换行边界，绝不先 flatten() 防止 # 吞噬后续行
 *    - 同时审计 ctx.command.segments[].resolvedTargets / unwrapped 与拆段原文
 */

function unquoteShellToken(raw) {
  let s = String(raw || "").trim();
  if (!s) return "";
  // Strip inline POSIX quotes/escapes (e.g. `/usr/local/bin/ai"-"hook`,
  // `/srv/wb2api/au"th"s/a.json`, `ai\-hook`) while keeping Windows `C:\...` intact.
  const isWinDrive = /^[a-zA-Z]:\\/.test(s.replace(/^['"]|['"]$/g, ""));
  let out = "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === "\\" && !inSingle && !isWinDrive && i + 1 < s.length) {
      out += s[i + 1];
      i++;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    out += ch;
  }
  return out;
}

function resolvePath(rawPath, cwd, homeDir) {
  let s = unquoteShellToken(rawPath);
  if (!s) return "";
  s = s.replace(/\\/g, "/");

  // Expand home shortcuts
  const effectiveHome = (homeDir || "/root").replace(/\\/g, "/").replace(/\/+$/, "");
  if (s === "~") {
    s = effectiveHome;
  } else if (s.startsWith("~/")) {
    s = effectiveHome + s.slice(1);
  } else if (s.startsWith("$HOME/")) {
    s = effectiveHome + s.slice(5);
  } else if (s.startsWith("${HOME}/")) {
    s = effectiveHome + s.slice(7);
  }

  // Expand $OCTOP_HOME
  const octopHome = (sys.env("OCTOP_HOME") || effectiveHome + "/.octop")
    .replace(/\\/g, "/")
    .replace(/\/+$/, "");
  if (s === "$OCTOP_HOME" || s === "${OCTOP_HOME}") {
    s = octopHome;
  } else if (s.startsWith("$OCTOP_HOME/")) {
    s = octopHome + s.slice(11);
  } else if (s.startsWith("${OCTOP_HOME}/")) {
    s = octopHome + s.slice(13);
  }

  // Resolve relative path against cwd
  const isAbs = s.startsWith("/") || /^[a-zA-Z]:\//.test(s);
  if (!isAbs) {
    const base = String(cwd || "").replace(/\\/g, "/").replace(/\/+$/, "");
    if (base) {
      s = base + "/" + s;
    }
  }

  // Canonicalize '.' and '..'
  const prefixMatch = s.match(/^([a-zA-Z]:\/|\/)/);
  const prefix = prefixMatch ? prefixMatch[1] : "";
  const rest = prefix ? s.slice(prefix.length) : s;
  const parts = [];
  for (const part of rest.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") {
      if (parts.length > 0 && parts[parts.length - 1] !== "..") {
        parts.pop();
      } else if (!prefix) {
        parts.push("..");
      }
    } else {
      parts.push(part);
    }
  }
  return prefix + parts.join("/");
}

function isHookSelfAsset(p) {
  if (!p) return false;
  if (/^\/usr\/local\/bin\/ai-hook(?:$|\b)/i.test(p)) return true;
  if (/\/\.octop\/plugins\/ai-hook(?:\/|$)/i.test(p)) return true;
  if (/\/\.octop\/ai-hook-rules(?:\/|$)/i.test(p)) return true;
  return false;
}

function isCriticalDataFile(p) {
  if (!p) return false;
  if (/\/\.octop\/octop\.db(?:-wal|-shm)?$/i.test(p)) return true;
  if (/^\/srv\/wb2api\/auths(?:\/|$)/i.test(p)) return true;
  if (/^\/srv\/wb2api\/data\/(?:api_keys|config)\.json$/i.test(p)) return true;
  return false;
}

function isSensitiveSecretReadPath(p) {
  if (!p) return false;
  if (/^\/srv\/wb2api\/auths(?:\/|$)/i.test(p)) return true;
  if (/^\/srv\/wb2api\/data\/api_keys\.json$/i.test(p)) return true;
  if (/\/\.octop\/octop\.db(?:-wal|-shm)?$/i.test(p)) return true;
  return false;
}

function isSensitiveSearchScope(p, homeDir) {
  if (!p) return false;
  if (isSensitiveSecretReadPath(p)) return true;
  // Recursive search on parent directories of credentials / octop.db
  if (/^\/srv\/wb2api(?:\/data)?$/i.test(p)) return true;
  if (/\/\.octop$/i.test(p)) return true;
  const octopHome = (sys.env("OCTOP_HOME") || (homeDir || "/root") + "/.octop")
    .replace(/\\/g, "/")
    .replace(/\/+$/, "");
  if (p.toLowerCase() === octopHome.toLowerCase()) return true;
  return false;
}

function isSensitiveConfig(p) {
  if (!p) return false;
  if (/\/\.octop\/config\.json$/i.test(p)) return true;
  if (/^\/srv\/wb2api\/compose\.yaml$/i.test(p)) return true;
  if (/^\/etc\/systemd\/system\/(?:octop|autossh-zyhub).*\.service/i.test(p)) return true;
  if (/^\/etc\/systemd\/system\/octop\.service\.d(?:\/|$)/i.test(p)) return true;
  return false;
}

function checkFilePathDecision(resolvedPath, action) {
  const isWrite = action === "write" || action === "edit" || action === "delete";
  if (isWrite && isHookSelfAsset(resolvedPath)) {
    return {
      deny: "【硬阻断】禁止 Agent 修改或删除 ai-hook 自身二进制、桥接插件及安全规则：" + resolvedPath,
    };
  }
  if (isWrite && isCriticalDataFile(resolvedPath)) {
    return {
      deny: "【硬阻断】禁止直接篡改 Octop 核心数据库或 wb2api 账号凭据：" + resolvedPath,
    };
  }
  if (action === "read" && isSensitiveSecretReadPath(resolvedPath)) {
    return {
      title: "读取核心凭据/数据库确认",
      ask: "Agent 正在读取受保护的凭据或数据库文件，请确认是否授权：" + resolvedPath,
    };
  }
  if (isWrite && isSensitiveConfig(resolvedPath)) {
    return {
      title: "核心服务配置修改确认",
      ask: "Agent 正在修改核心服务配置或 systemd 单元，请确认是否授权：" + resolvedPath,
    };
  }
  return null;
}

const WRITE_RE =
  /\b(rm|rmdir|mv|cp|touch|truncate|unlink|chmod|chown|chattr|ln|dd|install|sqlite3|rsync|patch)\b|\bsed\s+(?:-[a-zA-Z]*i|--in-place)\b|\b(?:perl|ruby)\b[^;&|]*\s-[a-zA-Z]*i\b|\bcurl\b[^;&|]*(?:\s-[a-zA-Z]*[oO]\b|\s--output(?:=|\s))|\bwget\b[^;&|]*(?:\s-O\b|\s--output-document(?:=|\s))|\bfind\b[^;&|]*\s-delete\b|\bxargs\b[^;&|]*\b(rm|rmdir|mv|cp|unlink|truncate|chmod|chown|shred)\b|\bpython3?\b[^;&|]*\b(open|write_text|write_bytes|unlink|remove|rename|replace|rmtree|move|symlink|link|sqlite3)\b|\bnode\b[^;&|]*\b(unlinkSync|rmSync|writeFileSync|renameSync|unlink|writeFile|rm)\b|>{1,2}\s*[^&]|\|\s*tee\b/i;

function checkShellText(text, isPipelineWrite) {
  const dequoted = unquoteShellToken(text);
  const hasWrite =
    isPipelineWrite ||
    WRITE_RE.test(text) ||
    WRITE_RE.test(dequoted) ||
    aiHook.hasWriteVector(text);

  const matches = (re) => re.test(text) || re.test(dequoted);

  if (
    hasWrite &&
    (matches(/\/usr\/local\/bin\/ai-hook\b/i) ||
      matches(/\.octop\/plugins\/ai-hook\b/i) ||
      matches(/\.octop\/ai-hook-rules\b/i))
  ) {
    return {
      deny: "【硬阻断】禁止通过 Shell 修改或删除 ai-hook 二进制、桥接插件及安全规则！",
    };
  }

  if (
    hasWrite &&
    (matches(/\.octop\/octop\.db\b/i) ||
      matches(/\/srv\/wb2api\/auths\b/i) ||
      matches(/\/srv\/wb2api\/data\/(?:api_keys|config)\.json\b/i))
  ) {
    return {
      deny: "【硬阻断】禁止通过 Shell 破坏 Octop 数据库或 wb2api 凭据目录！",
    };
  }

  if (
    hasWrite &&
    (matches(/\/etc\/systemd\/system\/(?:octop|autossh-zyhub)/i) ||
      matches(/\.octop\/config\.json\b/i) ||
      matches(/\/srv\/wb2api\/(?:compose\.yaml|data\/config\.json)\b/i))
  ) {
    return {
      title: "核心服务配置变更确认",
      ask: "检测到修改 Octop / wb2api / autossh 核心配置或 systemd 服务，请确认是否允许执行。",
    };
  }

  if (
    (matches(/\/srv\/wb2api\/auths\b/i) ||
      matches(/\/srv\/wb2api\/data\/api_keys\.json\b/i) ||
      matches(/\.octop\/octop\.db\b/i)) &&
    !/^\s*ls\b/i.test(text)
  ) {
    return {
      title: "访问核心凭据/数据库确认",
      ask: "检测到访问 /srv/wb2api/auths、api_keys.json 或 octop.db，请确认是否允许执行。",
    };
  }

  return null;
}

export default function (ctx, sys) {
  // 仅针对 Octop 宿主生效，不影响桌面端其他 Agent
  if (ctx.platform !== "octop") return null;

  const homeDir = sys.env("HOME") || sys.env("USERPROFILE") || "/root";

  // 1. 文件类工具（遍历 path + paths 全量目标，优先返回最严决策 deny > ask）
  if (ctx.file) {
    const rawPaths = [];
    if (ctx.file.path) rawPaths.push(ctx.file.path);
    if (Array.isArray(ctx.file.paths)) {
      for (const p of ctx.file.paths) {
        if (p && !rawPaths.includes(p)) rawPaths.push(p);
      }
    }
    let pendingAsk = null;
    for (const rawPath of rawPaths) {
      const resolved = resolvePath(rawPath, ctx.cwd, homeDir);
      const dec = checkFilePathDecision(resolved, ctx.file.action);
      if (dec && dec.deny) return dec;
      if (dec && dec.ask && !pendingAsk) pendingAsk = dec;
    }
    if (pendingAsk) return pendingAsk;
    return null;
  }

  // 2. 搜索类工具（grep / glob 检索凭据目录或其父目录、或未传 path 但 cwd 处于敏感域时均需 HITL 审批）
  if (ctx.search) {
    const searchTarget = ctx.search.path || ctx.cwd;
    if (searchTarget) {
      const resolved = resolvePath(searchTarget, ctx.cwd, homeDir);
      if (isSensitiveSearchScope(resolved, homeDir)) {
        return {
          title: "搜索核心凭据目录确认",
          ask: "Agent 正在使用搜索工具检索受保护的凭据或数据库路径范围，请确认是否授权：" + resolved,
        };
      }
    }
    return null;
  }

  // 3. Shell 命令类工具 (execute / bash / ...)
  if (ctx.command && ctx.command.raw) {
    const rawCmd = ctx.command.raw;
    let pendingAsk = null;

    // 3a. 审计 Rust 语义引擎解析出的分段、虚拟 CWD 解析目标及内联/管道解包代码
    const segsMeta = Array.isArray(ctx.command.segments) ? ctx.command.segments : [];
    const writeExecs = new Set([
      "rm", "rmdir", "mv", "cp", "touch", "truncate", "unlink", "chmod",
      "chown", "chattr", "ln", "dd", "install", "shred", "sqlite3", "tee",
    ]);

    // 先检查整条管道流（如 `echo /usr/local/bin/ai-hook | xargs rm`）
    const topFlowSegs = aiHook.splitTopCommands(rawCmd);
    for (const flow of topFlowSegs) {
      const singleLineFlow = aiHook.flatten(flow).trim();
      if (!singleLineFlow) continue;
      const d = checkShellText(singleLineFlow, false);
      if (d && d.deny) return d;
      if (d && d.ask && !pendingAsk) pendingAsk = d;
    }

    // 再逐段校验语义引擎解析结果（处理 cd 转移、相对路径、内联 python/node/bash -c）
    for (const seg of segsMeta) {
      const prog = String(seg.executable || seg.program || "").toLowerCase();
      const segRawFlat = aiHook.flatten(seg.raw || "").trim();
      const segHasWrite =
        writeExecs.has(prog) ||
        WRITE_RE.test(segRawFlat) ||
        aiHook.hasWriteVector(segRawFlat);

      const targets = Array.isArray(seg.resolvedTargets) ? seg.resolvedTargets : [];
      for (const t of targets) {
        const resolved = resolvePath(t, seg.virtualCwd || seg.cwd || ctx.cwd, homeDir);
        const action = segHasWrite ? "write" : prog === "ls" ? "list" : "read";
        const dec = checkFilePathDecision(resolved, action);
        if (dec && dec.deny) return dec;
        if (dec && dec.ask && !pendingAsk) pendingAsk = dec;
      }

      if (Array.isArray(seg.unwrapped)) {
        for (const u of seg.unwrapped) {
          if (!u || !u.code) continue;
          const uFlat = aiHook.flatten(u.code).trim();
          const dec = checkShellText(uFlat, false);
          if (dec && dec.deny) return dec;
          if (dec && dec.ask && !pendingAsk) pendingAsk = dec;
        }
      }
    }

    // 3b. 先切段（保留换行与 # 注释边界），再逐段压平检查
    const pipeSegs = aiHook.splitTopCommands(rawCmd, { splitPipe: true });
    for (const rawSeg of pipeSegs) {
      const seg = aiHook.flatten(rawSeg).trim();
      if (!seg) continue;
      const dec = checkShellText(seg, false);
      if (dec && dec.deny) return dec;
      if (dec && dec.ask && !pendingAsk) pendingAsk = dec;
    }

    if (pendingAsk) return pendingAsk;
  }

  return null;
}
