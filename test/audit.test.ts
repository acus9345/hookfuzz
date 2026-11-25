import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import {
  buildPayload, bypassVariants, checkCommand, classify, deepMerge, matchText,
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
