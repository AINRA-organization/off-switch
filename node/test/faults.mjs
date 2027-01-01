// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Is every rule really tested? This takes one rule out at a time, in a copy, and wants the test for it to fail.
import { spawn } from "node:child_process";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const DIR = path.join(import.meta.dirname, "..");
const CORE = "off-switch.mjs";
// [the rule that is taken out, the file, what is replaced, by what, the test that must fail]
const FAULTS = [
  ["off stops", CORE, "if (it.off) return", "if (false) return", "off stops it"],
  ["the signature is checked", CORE, "if (verify(null, ", "if (true || verify(null, ", "a wrong signature"],
  ["it is checked with the owner's key", CORE, "if (verify(null, ", "if (true || verify(null, ", "another key"],
  ["the file must be for this switch", CORE, "if (sub !== nameOf(cfg.source, cfg.key))", "if (false)", "other switch"],
  ["an older file stops", CORE, "if (rank(it) < rank(before)) {", "if (false) {", "an old on"],
  ["what was seen is remembered", CORE, "  remember(home, it);\n", "", "an old on"],
  ["off beats on in its round", CORE, "2 * round + (off ? 1 : 0)", "2 * round", "an old on"],
  ["a new on starts a new round", CORE, "seen.round) + 1", "seen.round)", "a new on does"],
  ["no clock decides which file is newer", CORE, "return { round: c.round,", "return { round: c.iat,", "ten years"],
  ["an old off isn't kept for ever", CORE, "2 * round + (off ? 1 : 0)", "(off ? Infinity : 2 * round)",
    "the phone's old off"],
  ["five minutes", CORE, "now - last.at <= GRACE", "true", "unreadable for five"],
  ["a clock set back is not trusted", CORE, "if (!(last.at <= now && ", "if (!(last.at && ", "never read even once"],
  ["a copy is used for 30 seconds", CORE, "young(last.at, MAX_AGE) ||", "false ||", "one fetch in 30"],
  ["a copy is not used longer", CORE, "young(last.at, MAX_AGE) ||", "last.at ||", "one fetch in 30"],
  ["an address that is down isn't asked each time", CORE, "|| young(last.tried, RETRY)", "", "ten seconds at most"],
  ["the owner's own off counts at once", CORE, "  touch(heldFile(home));\n  makeFolder(home);\n  hold(home);\n",
    "  makeFolder(home);\n", "before the upload"],
  ["the switched off on is old after the next on", CORE,
    "{ round: Math.max(cfg.round, lastSeen(home).round), off: true }", "{ round: 1, off: false }", "before the upload"],
  ["no other computer lifts an off", CORE, "if (here) return",
    "if (here && !(await decide(home, now, true)).go) return", "an off typed here"],
  ["on lifts the off typed here", CORE, "  lift({ home });\n  return next;", "  return next;", "off stops it"],
  ["only the address says that it says off", CORE, "fresh: true, far: true", "fresh: true", "doesn't say off yet"],
  ["no variable names another folder", CORE, "=> path.join(homedir()",
    "=> process.env.OFF_SWITCH_HOME || path.join(homedir()", "no variable"],
  ["others can read the shared file", CORE, "fs.fchmodSync(fd, mode);", "", "are on the disk"],
  ["a file is on the disk first", CORE, "if (sure) {", "if (false) {", "are on the disk"],
  ["a name is on the disk", CORE, "if (sure) syncFolder(", "if (false) syncFolder(", "are on the disk"],
  ["a whole fetch has one deadline", CORE, "AbortSignal.timeout(wait * 1000)", "undefined", "one line at a time"],
  ["a hanging connection is closed", CORE, "AbortSignal.timeout(wait * 1000)", "undefined", "a hanging connection"],
  ["a second owner is refused", CORE, "if (!isSwitch(text)) return;", "return;", "a second owner"],
  ["a second owner is refused at a web address too", CORE, "isWeb(source) ? await readWeb(source, TIMEOUT) :", "",
    "a second owner"],
  ["on doesn't fight another owner", CORE, "if (where || !isWeb(source)) await", "if (where) await", "a second owner"],
  ["off without a key stops this computer", CORE,
    "  touch(heldFile(home));\n  makeFolder(home);\n  hold(home);\n", "  makeFolder(home);\n", "off works without"],
  ["a tool with 0.1 stops too", CORE, "remember(home, { round: NO_ROUND, off: true });", ";", "with version 0.1"],
  ["a new file is new", CORE, 'fs.openSync(tmp, "wx", mode)', 'fs.openSync(tmp, "w", mode)', "a planted link"],
  ["a name can't be guessed", CORE, '${randomBytes(8).toString("hex")}', "${process.pid}-1", "a planted link"],
  ["a link to another file isn't followed", CORE, "if (mode !== SHARED) return there;", "return there;",
    "a planted link"],
  ["nothing is written behind the phone's back", CORE, "if (mode !== SHARED) return there;", "return there;",
    "behind a link stays"],
  ["a refused on has changed nothing", CORE, "if (!isWeb(source)) behind(source, SHARED);", "", "behind a link stays"],
  ["init doesn't lift an off", CORE, "if (held(home)) {", "if (false) {", "init doesn't lift"],
  ["an upload that waits isn't done", CORE, "to ${cfg.source}`);\n        process.exitCode = 1;", "to ${cfg.source}`);",
    "with a web address off"],
  ["a damaged file says what to do", CORE, "if (good(data)) return", "if (true) return", "damaged and missing"],
  ["two switches are named", CORE, "if (elsewhere(home)) console", "if (false) console", "damaged and missing"],
  ["off says who goes on", CORE, `onlyHere: 'the "off" file`, `x: 'the "off" file`, "off works without"],
  ["off is signed again", CORE, "    if (!fs.existsSync(p.off)) {\n", "    if (false) {\n", "whatever is missing"],
  ["after an off nobody waits", CORE, "lastSeen(home).off ? OFF_WAIT : TIMEOUT", "TIMEOUT", "holds nobody up"],
  ["a file has an end", CORE, "if ((length += part.length) > LIMIT)", "if (false)", "without end"],
  ["a file on a disk has an end", CORE, "if (length > LIMIT) throw new Wrong(TOO_LONG);", "", "giant file"],
  ["a pipe isn't read", CORE, "if (!stat.isFile())", "if (false)", "giant file"],
  ["something wrong isn't something unread", CORE, "e instanceof Wrong ?", "false ?", "giant file"],
  ["no http", CORE, "if (!isWeb(where) || !mayFetch(where))", "if (!isWeb(where))", "http is refused"],
  ["a redirect isn't followed", CORE, 'redirect: "manual"', 'redirect: "follow"', "http is refused"],
  ["only base64url in one spelling", CORE, "if (b64(bytes) !== part)", "if (false)", "there is one answer"],
  ["only three parts and blanks", CORE, "[ \\t\\r\\n]*$/", "[^]*$/", "there is one answer"],
  ["exp is a number", CORE, "|| Number.isFinite(c.exp)", "|| true", "there is one answer"],
  ["claims are UTF-8", CORE, "fatal: true, ignoreBOM: true", "fatal: false, ignoreBOM: false", "there is one answer"],
  ["a link stays", CORE, "const file = behind(name, mode);", "const file = name;", "stays a link"],
  ["another file is kept", CORE, 'if (text !== "" && !isSwitch(text)) throw', "if (false) throw", "costs nobody"],
  ["three words with dots are no switch", CORE, "!isSwitch(text)) throw", "!SHAPE.test(text)) throw", "costs nobody"],
  ["the own files are kept", CORE, 'if (!outside && inside !== "switch.jwt")', "if (false)", "costs nobody"],
  ["a second try gets more time", CORE, "!last.tried && lastSeen", "lastSeen", "from a slow address"],
  ["the folder is closed", CORE, "fs.chmodSync(dir, 0o700)", "dir", "closed to others"],
  ["the old place gets an off", CORE, "if (source !== cfg.source && !forgetOld)", "if (false)", "moves leaves"],
  ["an old address must say off", CORE, '.code === "off") return undefined', ".code) return undefined",
    "leaves a web address"],
  ["an on with an end runs out", CORE, "!(now < exp)", "false", "runs out"],
  ["a follower starts from the round it was told", CORE, "if (round > lastSeen(home).round)", "if (false)",
    "that follows"],
  ["no switch stops", CORE, 'return stop("no-switch",', 'return ((code) => ({ go: true, code }))("no-switch",',
    "no switch"],
  ["a check that fails stops", CORE, 'return stop("error",', 'return ((code) => ({ go: true, code }))("error",',
    "taken away"],
  ["the key file is private", CORE, "put(p.key, JSON.stringify(key))", "put(p.key, JSON.stringify(key), 0o644)",
    "the key stays"],
  ["the key isn't printed", CORE,
    "${cfg.source} ${cfg.key} ${cfg.round}`", "${cfg.source} ${fs.readFileSync(p.key)} ${cfg.round}`",
    "the key stays"],
  ["nothing of the key is sent", CORE,
    '"user-agent": "off-switch"',
    '"user-agent": JSON.parse(fs.readFileSync(path.join(defaultHome(), "key.json"))).d',
    "the key stays"],
  ["the command's exit code", CORE, "process.exitCode = verdict.go ? 0 : 1", "process.exitCode = 0", "exit code 0"],
  ["opencode 2 is refused", "opencode.js", "if (!verdict.go) throw", "if (false) throw", "opencode 2"],
  ["opencode 1 is refused", "opencode.js", '"tool.execute.before": gate', '"tool.execute.before": async () => {}',
    "opencode 1"],
];

/** Did the named test fail, and did it run at all? */
const failed = (dir, name) => new Promise((done) => {
  const file = path.join(DIR, "test", "off-switch.test.mjs");
  const args = ["--test", "--test-reporter=tap", `--test-name-pattern=${name}`, file];
  const env = { ...process.env, OFF_SWITCH_DIR: dir };
  delete env.NODE_TEST_CONTEXT;
  const p = spawn(process.execPath, args, { env });
  let out = "";
  p.stdout.on("data", (d) => (out += d));
  p.on("close", () => {
    const count = (word) => Number(new RegExp(`^# ${word} (\\d+)`, "m").exec(out)?.[1] ?? 0);
    const why = /ERR_ASSERTION|testTimeoutFailure/.test(out); // and not because the planted fault can't even run
    done({ failed: why ? count("fail") + count("cancelled") : 0, passed: count("pass") });
  });
});

function plant([rule, file, from, to, , inTest]) {
  const dir = fs.mkdtempSync(path.join(tmpdir(), "off-switch-fault-"));
  for (const f of [CORE, "opencode.js", "package.json"]) {
    fs.cpSync(path.join(DIR, f), path.join(dir, f), { recursive: true });
  }
  const change = (name, a, b) => {
    const whole = fs.readFileSync(path.join(dir, name), "utf8");
    if (whole.replace(a, () => b) === whole) throw new Error(`"${rule}": the line to break isn't there any more`);
    fs.writeFileSync(path.join(dir, name), whole.replace(a, () => b));
  };
  change(file, from, to);
  if (inTest) change("test/off-switch.test.mjs", ...inTest);
  return dir;
}

let bad = 0;
const queue = [...FAULTS];
await Promise.all([1, 2, 3].map(async () => {
  for (let f; (f = queue.shift()); ) {
    const [rule, , , , name] = f;
    const sound = await failed(DIR, name);
    const dir = plant(f);
    const broken = await failed(dir, name);
    fs.rmSync(dir, { recursive: true, force: true });
    const good = sound.failed === 0 && sound.passed > 0 && broken.failed > 0;
    if (!good) bad++;
    const found = broken.failed ? "the test fails" : "NOTHING FAILS";
    console.log(`${good ? "  ok    " : "  WRONG "}without "${rule}": ${found}`);
  }
}));
console.log(bad ? `\n${bad} of ${FAULTS.length} rules are not held by a test` :
  `\nAll ${FAULTS.length} planted faults were found.`);
process.exitCode = bad ? 1 : 0;
