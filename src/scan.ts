import { accessSync, constants, existsSync, lstatSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

export interface ScannedHook {
  source: string; event: string; matcher: string; type: string;
  command?: string; args?: string[]; timeout?: number;
  executable?: string; exists: boolean | null; problem?: string;
}
export interface ScanResult { files: { path: string; found: boolean; error?: string }[]; hooks: ScannedHook[] }

/** Settings files Claude Code reads hooks from (user + project + local). */
export function settingsFiles(projectDir = process.cwd(), home = homedir()): string[] {
  return [join(home, ".claude", "settings.json"), join(projectDir, ".claude", "settings.json"), join(projectDir, ".claude", "settings.local.json")];
}

/**
 * Split a hook command line into tokens, the way the shell that runs it would.
 * On win32 a backslash is a path separator, never an escape (so "C:\\x\\hook.ps1" stays intact).
 * On POSIX a backslash escapes any character outside quotes, but inside double quotes
 * only before `"`, `\\`, `$`, `` ` `` or a newline; inside single quotes it is literal.
 */
export function tokenize(cmd: string, platform: NodeJS.Platform = process.platform): string[] {
  const win = platform === "win32";
  const out: string[] = []; let cur = ""; let q: string | null = null; let has = false;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (q) {
      if (ch === q) q = null;
      else if (ch === "\\" && q === '"' && !win && i + 1 < cmd.length && '"\\$`\n'.includes(cmd[i + 1])) { const n = cmd[++i]; if (n !== "\n") cur += n; }
      else cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') { q = ch; has = true; continue; }
    if (ch === "\\" && !win && i + 1 < cmd.length) { const n = cmd[++i]; if (n !== "\n") { cur += n; has = true; } continue; }
    if (/\s/.test(ch)) { if (has || cur) out.push(cur); cur = ""; has = false; continue; }
    cur += ch; has = true;
  }
  if (has || cur) out.push(cur);
  return out;
}

const INTERPRETERS = new Set(["bash", "sh", "zsh", "node", "python", "python3", "deno", "bun", "ruby", "perl", "pwsh", "powershell", "powershell.exe", "uv", "npx"]);
const INLINE_CODE_FLAGS = new Set(["-c", "-e", "-p", "--eval", "--print", "-command", "-encodedcommand", "-enc"]);

const BUNDLED_INLINE_RE: Record<string, RegExp> = {
  bash: /^-[a-z]*c[a-z]*$/, sh: /^-[a-z]*c[a-z]*$/, zsh: /^-[a-z]*c[a-z]*$/,
  python: /^-[a-z]*c[a-z]*$/, python3: /^-[a-z]*c[a-z]*$/,
  node: /^-[a-z]*[ep][a-z]*$/,
  ruby: /^-[a-z]*e[a-z]*$/, perl: /^-[a-z]*e[a-z]*$/,
};

function envLookup(env: Record<string, string | undefined>, k: string, win = process.platform === "win32"): string | undefined {
  if (k in env) return env[k];
  if (win) {
    const hit = Object.keys(env).find((x) => x.toLowerCase() === k.toLowerCase());
    if (hit) return env[hit];
  }
  return undefined;
}

export function expandVars(s: string, env: Record<string, string | undefined>): string {
  return s.replace(/\$\{(\w+)\}|\$(\w+)|%(\w+)%/g, (m, a, b, c) => envLookup(env, a ?? b ?? c) ?? m).replace(/^~(?=$|[/\\])/, homedir());
}

/**
 * Find an executable on PATH. On win32 this honors PATHEXT (a name that already carries
 * one of its extensions is tried as-is first) and accepts App Execution Aliases such as
 * `python3` in %LOCALAPPDATA%\\Microsoft\\WindowsApps: zero-byte reparse points that
 * `stat` cannot follow, so they are detected with `lstat`.
 */
export function findOnPath(name: string, env: Record<string, string | undefined> = process.env, platform: NodeJS.Platform = process.platform): string | undefined {
  const win = platform === "win32";
  // the files live on this machine, so join natively; only the PATH list syntax follows `platform`
  const delimiter = win ? ";" : ":";
  const pathVar = envLookup(env, "PATH", win) ?? "";
  const pathext = (envLookup(env, "PATHEXT", win) ?? ".COM;.EXE;.BAT;.CMD").split(";").map((e) => e.trim()).filter(Boolean);
  const hasExt = pathext.some((e) => name.toLowerCase().endsWith(e.toLowerCase()));
  const exts = win ? (hasExt ? ["", ...pathext] : [...pathext, ...pathext.map((e) => e.toLowerCase())]) : [""];
  for (const dir of pathVar.split(delimiter)) {
    const cleanDir = dir.trim().replace(/^"(.*)"$/, "$1");
    if (!cleanDir) continue;
    for (const e of exts) {
      const p = join(cleanDir, name + e);
      try {
        if (statSync(p).isFile()) {
          if (!win && process.platform !== "win32") {
            try { accessSync(p, constants.X_OK); } catch { continue; }
          }
          return p;
        }
      } catch { /* maybe an execution alias */ }
      if (win) { try { const l = lstatSync(p); if (!l.isDirectory()) return p; } catch { /* next */ } }
    }
  }
  return undefined;
}

function isExistingFile(p: string): boolean {
  try { return statSync(p).isFile(); } catch { /* maybe a WindowsApps reparse point */ }
  if (process.platform === "win32") {
    try { return !lstatSync(p).isDirectory(); } catch { /* missing */ }
  }
  return false;
}

function resolvePathExecutable(rawPath: string): string | undefined {
  if (isExistingFile(rawPath)) return rawPath;
  if (process.platform === "win32") {
    const pathext = (envLookup(process.env, "PATHEXT", true) ?? ".COM;.EXE;.BAT;.CMD").split(";").map((e) => e.trim()).filter(Boolean);
    if (!pathext.some((e) => rawPath.toLowerCase().endsWith(e.toLowerCase()))) {
      for (const e of pathext) {
        if (isExistingFile(rawPath + e)) return rawPath + e;
        if (isExistingFile(rawPath + e.toLowerCase())) return rawPath + e.toLowerCase();
      }
    }
  }
  return undefined;
}

/** Determine whether a hook's command (and its script argument, for interpreters) exists. */
export function checkCommand(command: string, args: string[] | undefined, projectDir: string): Pick<ScannedHook, "executable" | "exists" | "problem"> {
  if (args !== undefined && (!Array.isArray(args) || !args.every((x) => typeof x === "string"))) {
    return { exists: false, problem: "invalid args (must be array of strings)" };
  }
  const env = { ...process.env, CLAUDE_PROJECT_DIR: projectDir } as Record<string, string | undefined>;
  const toks = args ? [command, ...args] : tokenize(command);
  // skip leading VAR=value assignments
  while (toks.length && /^\w+=/.test(toks[0])) toks.shift();
  if (!toks.length) return { exists: false, problem: "empty command" };
  const exe = expandVars(toks[0], env);
  if (/\$|%\w+%/.test(exe)) return { executable: exe, exists: null, problem: "unresolved variable; cannot verify" };
  const isPath = /[/\\]/.test(exe);
  const candidate = isPath ? resolve(projectDir, exe) : findOnPath(exe);
  const resolved = isPath && candidate ? resolvePathExecutable(candidate) : candidate;
  // PATH hits are trusted: WindowsApps aliases exist but fail existsSync (stat)
  if (!resolved) {
    if (isPath && candidate && existsSync(candidate)) {
      try { if (statSync(candidate).isDirectory()) return { executable: candidate, exists: false, problem: `path is a directory: ${candidate}` }; } catch { /* ignore */ }
    }
    return { executable: exe, exists: false, problem: isPath ? `file not found: ${candidate}` : `not on PATH: ${exe}` };
  }
  if (isPath && process.platform !== "win32") {
    try { accessSync(resolved, constants.X_OK); } catch { return { executable: resolved, exists: true, problem: "file is not executable (chmod +x)" }; }
  }
  const base = exe.split(/[/\\]/).pop()!.replace(/\.(exe|cmd|bat)$/i, "").toLowerCase();
  if (INTERPRETERS.has(base)) {
    const rest = toks.slice(1);
    const bundledRe = BUNDLED_INLINE_RE[base];
    const hasInlineCode = rest.some((t) => {
      const low = t.toLowerCase();
      return INLINE_CODE_FLAGS.has(low) || /^(-e|--eval|-c|-p|--print|-command)=/.test(low) || (bundledRe?.test(low) ?? false);
    }) || (base === "deno" && rest[0] === "eval");
    if (!hasInlineCode) {
      const isScript = (t: string) => {
        if (t.startsWith("-")) return false;
        if (base === "npx") return /^([.~/\\]|[a-zA-Z]:)/.test(t) || /\.(sh|js|mjs|cjs|ts|py|rb|pl|ps1)$/i.test(t);
        return /[/\\]|\.(sh|js|mjs|cjs|ts|py|rb|pl|ps1)$/i.test(t);
      };
      const script = rest.find(isScript);
      if (script) {
        const expandedScript = expandVars(script, env);
        if (/\$|%\w+%/.test(expandedScript)) return { executable: resolved, exists: null, problem: "script path has unresolved variable" };
        const sp = resolve(projectDir, expandedScript);
        if (!existsSync(sp)) return { executable: resolved, exists: false, problem: `script not found: ${sp}` };
      }
    }
  }
  return { executable: resolved, exists: true };
}

export function scanSettings(opts: { projectDir?: string; home?: string; files?: string[] } = {}): ScanResult {
  const projectDir = resolve(opts.projectDir ?? process.cwd());
  const files = opts.files ?? settingsFiles(projectDir, opts.home);
  const res: ScanResult = { files: [], hooks: [] };
  for (const f of files) {
    if (!existsSync(f)) { res.files.push({ path: f, found: false }); continue; }
    let json: any;
    try { json = JSON.parse(readFileSync(f, "utf8")); } catch (e) { res.files.push({ path: f, found: true, error: (e as Error).message }); continue; }
    res.files.push({ path: f, found: true });
    const hooks = json?.hooks;
    if (!hooks || typeof hooks !== "object" || Array.isArray(hooks)) continue;
    for (const [event, groups] of Object.entries<any>(hooks)) {
      if (!Array.isArray(groups)) continue;
      for (const g of groups) {
        if (!g || !Array.isArray(g.hooks)) continue;
        for (const h of g.hooks) {
          if (!h || typeof h !== "object") continue;
          const entry: ScannedHook = { source: f, event, matcher: g.matcher ?? "*", type: h.type ?? "command", command: h.command, args: h.args, timeout: h.timeout, exists: null };
          if (entry.type === "command") {
            if (typeof h.command !== "string") Object.assign(entry, { exists: false, problem: "missing command" });
            else Object.assign(entry, checkCommand(h.command, h.args, projectDir));
          }
          res.hooks.push(entry);
        }
      }
    }
  }
  return res;
}
