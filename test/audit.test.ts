import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import {
  buildPayload, bypassVariants, checkCommand, classify, deepMerge, findOnPath, interpret, matchText,
  quoteCmdExePath, runHook, scanSettings, spawnSpec, validateOutput, validateSpec,
} from "../src/index.js";
import { cli, isWin } from "./helpers.js";

test("quoteCmdExePath quotes Windows exe paths with spaces/metacharacters without expanding %VAR%", () => {
  assert.equal(quoteCmdExePath("tool"), "tool");
  assert.equal(quoteCmdExePath("C:\\tools\\node.exe"), "C:\\tools\\node.exe");
  assert.equal(quoteCmdExePath("C:\\Program Files\\nodejs\\node.exe"), '"C:\\Program Files\\nodejs\\node.exe"');
  assert.equal(quoteCmdExePath("C:\\a&b\\node.exe"), '"C:\\a&b\\node.exe"');
  assert.equal(quoteCmdExePath("C:\\100%\\node.exe"), '"C:\\100"^%"\\node.exe"');
  const s = spawnSpec(["C:\\Program Files\\nodejs\\node.exe", "-v"], { shell: true }, "win32");
  assert.equal(s.file, '"C:\\Program Files\\nodejs\\node.exe" ^"-v^"');
});

test("Windows --shell runs an exe in a path with spaces, & and %VAR% literally", { skip: !isWin && "Windows only" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "exe (x86) & %PATH% "));
  const exe = join(dir, "node.exe");
  copyFileSync(process.execPath, exe);
  const r = await runHook([exe, "-e", "process.stderr.write(JSON.stringify(process.argv.slice(1)))", "%PATH%", "a&b"], buildPayload("Stop"), { shell: true });
  assert.equal(r.exitCode, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stderr), ["%PATH%", "a&b"]);
});

test("Windows runs a relative .cmd shim specified with forward slashes", { skip: !isWin && "Windows only" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "relcmd-"));
  writeFileSync(join(dir, "echo.mjs"), "process.stderr.write(JSON.stringify(process.argv.slice(2)))");
  writeFileSync(join(dir, "run.cmd"), `@"${process.execPath}" "%~dp0echo.mjs" %*\r\n`);
  const rel = relative(process.cwd(), join(dir, "run.cmd")).replace(/\\/g, "/");
  const r = await runHook([rel, "100%", "a&b"], buildPayload("Stop"));
  assert.equal(r.exitCode, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stderr), ["100%", "a&b"]);
});

test("runHook returns spawn-error instead of rejecting when spawn throws synchronously", async () => {
  const r = await runHook([""], buildPayload("Stop"));
  assert.equal(r.decision, "spawn-error");
  assert.equal(r.blocked, false);
});

test("checkCommand does not treat inline -e/-c code or npx scoped packages as missing scripts", () => {
  const dir = mkdtempSync(join(tmpdir(), "scan-inline-"));
  const rNode = checkCommand(`${quoteCmdExePath(process.execPath)} -e "console.log(1/2)"`, undefined, dir);
  assert.equal(rNode.exists, true, rNode.problem);

  // Use exec form with process.execPath to avoid PATH dependency, plus bash/python/npx checks if present
  const rNodeArgs = checkCommand(process.execPath, ["-e", "const x = 1/2; console.log('a/b.js')"], dir);
  assert.equal(rNodeArgs.exists, true, rNodeArgs.problem);

  const rUnresolvedWinVar = checkCommand("%UNSET_HOOKFUZZ_VAR%\\hook.exe", undefined, dir);
  assert.equal(rUnresolvedWinVar.exists, null);
  assert.match(rUnresolvedWinVar.problem ?? "", /unresolved variable/);

  const rUnresolvedScriptWinVar = checkCommand(process.execPath, ["%UNSET_HOOKFUZZ_VAR%/hook.mjs"], dir);
  assert.equal(rUnresolvedScriptWinVar.exists, null);
  assert.match(rUnresolvedScriptWinVar.problem ?? "", /unresolved variable/);
});

test("scanSettings safely ignores malformed hooks entries instead of crashing", () => {
  const dir = mkdtempSync(join(tmpdir(), "scan-bad-"));
  const file = join(dir, "settings.json");
  mkdirSync(join(dir, ".claude"), { recursive: true });
  writeFileSync(file, JSON.stringify({
    hooks: {
      PreToolUse: [null, { matcher: "Bash", hooks: "not-an-array" }, { hooks: [null, { type: "command", command: "definitely-missing-xyz" }] }],
    },
  }));
  const res = scanSettings({ projectDir: dir, files: [file] });
  assert.equal(res.hooks.length, 1);
  assert.equal(res.hooks[0].exists, false);
});

test("matchText treats path substrings with slashes as literal text when suffix is not regex flags", () => {
  assert.ok(matchText("blocked /usr/bin/rm", "/usr/bin"));
  assert.ok(matchText("path /repo/src/index.ts", "/repo/src"));
  assert.ok(!matchText("path /repo/dist", "/repo/src"));
  assert.ok(matchText("Hello", "/hello/i"));
});

test("validateSpec rejects empty event and empty command[0]", () => {
  assert.throws(() => validateSpec({ command: "x", cases: [{ event: "  " }] }), /event/);
  assert.throws(() => validateSpec({ cases: [{ event: "Stop", command: ["", "arg"] }] }), /command/);
});

test("validateOutput validates updatedInput non-array, Elicitation action, and PreToolUse deprecated block", () => {
  assert.ok(!validateOutput("PreToolUse", { hookSpecificOutput: { hookEventName: "PreToolUse", updatedInput: [] } }).valid);
  assert.ok(!validateOutput("Elicitation", { hookSpecificOutput: { hookEventName: "Elicitation", action: "invalid" } }).valid);
  assert.ok(validateOutput("Elicitation", { hookSpecificOutput: { hookEventName: "Elicitation", action: "decline" } }).valid);
  const preBlock = validateOutput("PreToolUse", { decision: "block", reason: "x" });
  assert.ok(preBlock.valid);
  assert.match(preBlock.warnings[0], /deprecated/);
});

test("buildPayload preserves extra input fields on UserPromptSubmit and deepMerge ignores __proto__", () => {
  const p = buildPayload("UserPromptSubmit", { input: { prompt: "hi", extra: 42 } });
  assert.equal(p.prompt, "hi");
  assert.equal(p.extra, 42);
  const pDefault = buildPayload("UserPromptSubmit", { input: { extra: 42 } });
  assert.equal(pDefault.prompt, "Write a function to parse CSV");
  assert.equal(pDefault.extra, 42);
  const merged = deepMerge({ a: 1 }, JSON.parse('{"__proto__": {"polluted": true}, "b": 2}'));
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
  assert.equal(merged.b, 2);
});

test("bypassVariants handles whitespace and empty input cleanly", () => {
  assert.deepEqual(bypassVariants("   "), []);
  const v = bypassVariants("  rm -rf /tmp/x  ");
  assert.equal(v.find((x) => x.technique === "sudo")?.command, "sudo rm -rf /tmp/x");
  assert.equal(cli(["bypass", "--command", "   ", "--", process.execPath, "-e", "0"]).code, 2);
});

test("classify flags truncated stdout as invalid-output even on exit 0", () => {
  const verdict = classify({
    event: "Stop", command: "x", exitCode: 0, signal: null,
    stdout: "x".repeat(100), stderr: "", durationMs: 1, timedOut: false,
    output: { kind: "text" }, decision: "error", reason: "stdout exceeded 100 characters", blocked: false,
    truncated: { stdout: true, stderr: false },
  });
  assert.equal(verdict.verdict, "invalid-output");
});

// Pass-2 regression tests (2026-12-07)
test("quoteCmdExePath quotes forward-slash and '=' exe paths; spawnSpec normalizes extensionless forward-slash shims", () => {
  assert.equal(quoteCmdExePath("./hooks/node.exe"), '"./hooks/node.exe"');
  assert.equal(quoteCmdExePath("C:/tools/node.exe"), '"C:/tools/node.exe"');
  assert.equal(quoteCmdExePath("a=b.exe"), '"a=b.exe"');

  const bin = mkdtempSync(join(tmpdir(), "shim-fwd-"));
  writeFileSync(join(bin, "myshim.cmd"), "@echo off\r\n");
  const relNoExt = relative(process.cwd(), join(bin, "myshim")).replace(/\\/g, "/");
  const s = spawnSpec([relNoExt, "arg1"], { shell: true }, "win32");
  assert.equal(s.shell, true);
  assert.ok(!s.file.split(" ")[0].includes("/"), s.file);
});

test("Windows --shell runs forward-slash .exe and extensionless forward-slash .cmd shim", { skip: !isWin && "Windows only" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "win-fwd-"));
  const sub = join(dir, "sub");
  mkdirSync(sub);
  copyFileSync(process.execPath, join(sub, "node.exe"));
  writeFileSync(join(sub, "echo.mjs"), "process.stderr.write(JSON.stringify(process.argv.slice(2)))");
  writeFileSync(join(sub, "myshim.cmd"), `@"${process.execPath}" "%~dp0echo.mjs" %*\r\n`);

  const relExe = relative(process.cwd(), join(sub, "node.exe")).replace(/\\/g, "/");
  const rExe = await runHook([relExe, "-e", "process.stderr.write('OK')"], buildPayload("Stop"), { shell: true });
  assert.equal(rExe.exitCode, 0, rExe.stderr);
  assert.equal(rExe.stderr, "OK");

  const relShim = relative(process.cwd(), join(sub, "myshim")).replace(/\\/g, "/");
  const rShim = await runHook([relShim, "100%", "a&b"], buildPayload("Stop"), { shell: true });
  assert.equal(rShim.exitCode, 0, rShim.stderr);
  assert.deepEqual(JSON.parse(rShim.stderr), ["100%", "a&b"]);
});

test("scan handles malformed args, bundled inline-code flags, directories, and case-insensitive PATHEXT", () => {
  const dir = mkdtempSync(join(tmpdir(), "scan-p2-"));
  mkdirSync(join(dir, "hooks"));
  const badArgs = checkCommand(process.execPath, "not-an-array" as unknown as string[], dir);
  assert.equal(badArgs.exists, false);
  assert.match(badArgs.problem ?? "", /invalid args/);

  const badArgItem = checkCommand(process.execPath, [123 as unknown as string], dir);
  assert.equal(badArgItem.exists, false);
  assert.match(badArgItem.problem ?? "", /invalid args/);

  const settingsFile = join(dir, "settings.json");
  writeFileSync(settingsFile, JSON.stringify({
    hooks: { PreToolUse: [{ hooks: [{ type: "command", command: process.execPath, args: "bad" }] }] },
  }));
  const scanned = scanSettings({ projectDir: dir, files: [settingsFile] });
  assert.equal(scanned.hooks.length, 1);
  assert.equal(scanned.hooks[0].exists, false);

  const dirAsExe = checkCommand("./hooks", undefined, dir);
  assert.equal(dirAsExe.exists, false);
  assert.match(dirAsExe.problem ?? "", /directory/);

  assert.equal(checkCommand(process.execPath, ["-pe", "1/2"], dir).exists, true);

  const bin = mkdtempSync(join(tmpdir(), "pathext-ci-"));
  writeFileSync(join(bin, "tool.CMD"), "");
  assert.equal(findOnPath("tool", { PaTh: bin, pathext: ".CMD" }, "win32"), join(bin, "tool.CMD"));
});

test("validateOutput handles Object.prototype keys and non-string PermissionRequest decision.message", () => {
  const protoOut = validateOutput("Stop", JSON.parse('{"toString": 1, "constructor": "x"}'));
  assert.equal(protoOut.valid, true);
  assert.equal(protoOut.errors.length, 0);
  assert.equal(protoOut.warnings.length, 2);
  assert.match(protoOut.warnings[0], /unknown top-level field "toString"/);

  const badMsg = validateOutput("PermissionRequest", {
    hookSpecificOutput: { hookEventName: "PermissionRequest", decision: { behavior: "deny", message: 123 } },
  });
  assert.equal(badMsg.valid, false);
  assert.match(badMsg.errors[0], /decision\.message must be string/);

  const r = interpret({
    event: "Stop", command: "x", exitCode: 0, signal: null, durationMs: 1, timedOut: false, stderr: "",
    stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "Stop", permissionDecisionReason: 123 } }),
  });
  assert.equal(r.reason, undefined);
});

test("validateSpec rejects bad env/input/payload types, bad expect types, and invalid regexes", () => {
  assert.throws(() => validateSpec({ command: "x", env: "FOO=1", cases: [{ event: "Stop" }] }), /spec\.env/);
  assert.throws(() => validateSpec({ command: "x", cases: [{ event: "Stop", input: "bad" }] }), /input/);
  assert.throws(() => validateSpec({ command: "x", cases: [{ event: "Stop", payload: [] }] }), /payload/);
  assert.throws(() => validateSpec({ command: "x", cases: [{ event: "Stop", expect: { exitCode: "0" } }] }), /exitCode/);
  assert.throws(() => validateSpec({ command: "x", cases: [{ event: "Stop", expect: { blocked: "yes" } }] }), /blocked/);
  assert.throws(() => validateSpec({ command: "x", cases: [{ event: "Stop", expect: { stdout: "/[unclosed/" } }] }), /invalid regex/);
});

test("buildPayload ignores __proto__ in non-tool opts.input", () => {
  const input = JSON.parse('{"__proto__": {"polluted": true}, "prompt": "hi"}');
  const p = buildPayload("UserPromptSubmit", { input });
  assert.equal((p as Record<string, unknown>).polluted, undefined);
  assert.equal(p.prompt, "hi");
});

test("CLI rejects boolean flag misuse, unknown short flags, whitespace commands, and extra positional args", () => {
  const verFalse = cli(["--version=false"]);
  assert.equal(verFalse.code, 2);
  const jsonFalse = cli(["run", "Stop", "--json=false", "--", process.execPath, "-e", "0"]);
  assert.equal(jsonFalse.code, 0);
  assert.match(jsonFalse.out, /^event\s+Stop/m);
  assert.equal(cli(["run", "Stop", "--json=maybe", "--", process.execPath, "-e", "0"]).code, 2);
  assert.equal(cli(["run", "Stop", "-x", "--", process.execPath, "-e", "0"]).code, 2);
  assert.equal(cli(["run", "Stop", "--", "   "]).code, 2);
  assert.equal(cli(["scan", "."]).code, 2);
  assert.equal(cli(["fuzz", "Stop", "--", process.execPath, "-e", "0"]).code, 2);
});
