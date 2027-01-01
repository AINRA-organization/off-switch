#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// The owner's off switch for their own agent. One file, no dependencies, Node 20 or later.
//
// The switch is a signed file in the format of RFC 10100 (statuslist+jwt) with one status bit: 0 is on, 1 is off.
// `check` reads it from this computer or from an https address and answers go or stop. It stops for an "off", for a
// file this owner didn't sign, for a file older than the last one seen here, and when nothing could be read for five
// minutes.
//
// Which file is newer is never decided by a clock. Every "on" starts a new round and comes with its own "off" file for
// the phone. Inside a round, "off" beats "on", whenever either was signed. So the "off" made at setup beats the "on" of
// its round, no old "on" can undo it, and the owner gets back on by starting the next round.
import {
  createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify,
} from "node:crypto";
import fs from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { deflateSync, inflateSync } from "node:zlib";

export const MAX_AGE = 30; // seconds a copy from the web is used before it is fetched again
export const GRACE = 300; // seconds the last good reading still counts when nothing can be read
export const RETRY = 10; // seconds between two attempts while the address doesn't answer
export const TIMEOUT = 4; // seconds the whole fetch may take
export const OFF_WAIT = 1; // seconds for the first try to find a new "on" after an "off"; a second try gets TIMEOUT
const LIMIT = 65536; // bytes; a switch file has about 400
const SHARED = 0o644; // the switch itself is for everybody to read, and nothing in it is secret

/** The same folder for every agent and every command of a user, and nothing can name another one. A tool that is at
 *  work doesn't see a variable that you set in your terminal, so `off` could write to one folder while the tool reads
 *  another. */
const defaultHome = () => path.join(homedir(), ".off-switch");
const clock = () => Date.now() / 1000;
const b64 = (v) => Buffer.from(v).toString("base64url");
const isWeb = (source) => /^https?:/i.test(source);
const when = (t) => new Date(t * 1000).toLocaleString("sv-SE").slice(0, 16);

/** Writing keeps a link. But when something else than a switch lies behind the link of a switch, nothing is written. It
 *  may be what the owner's phone wrote there, or a file that somebody else wants to have written over. */
function behind(file, mode) {
  if (!fs.lstatSync(file, { throwIfNoEntry: false })?.isSymbolicLink()) return file;
  if (!fs.existsSync(file)) throw new Error(`${file} is a link that leads nowhere`);
  const there = fs.realpathSync(file);
  if (mode !== SHARED) return there;
  let text;
  try { text = readDisk(there); } catch (e) {
    throw new Error(`${file} is a link to ${there}, and nothing was written: ${e.message}. Empty that file, or ` +
      "delete the link. Then try again");
  }
  if (text !== "" && !isSwitch(text)) {
    throw new Error(`${file} is a link to ${there}, and that is not a switch, so nothing was written. Look at that ` +
      "file. If it is yours to use, empty it. If not, delete the link. Then try again");
  }
  return there;
}

/** Write a whole file. `sure`: it is still there when the power goes a moment later.
 *
 *  Others may be able to write to the folder. So the new file has a name that nobody can guess, and it is opened only
 *  if nothing lies there, not even a link. */
function put(name, text, mode = 0o600, sure = true) {
  const file = behind(name, mode);
  const tmp = `${file}.${randomBytes(8).toString("hex")}.tmp`;
  const fd = fs.openSync(tmp, "wx", mode);
  try {
    try {
      fs.writeFileSync(fd, text);
      try { fs.fchmodSync(fd, mode); } catch { /* a umask of 077 would hide the shared file from those who read it */ }
      if (sure) {
        try { fs.fsyncSync(fd); } catch (e) { // some network disks don't know it
          if (!["EINVAL", "ENOTSUP", "ENOSYS"].includes(e.code)) throw e;
        }
      }
    } finally { fs.closeSync(fd); }
    fs.renameSync(tmp, file); // a reader sees the old file or the new one, never half of one
  } catch (e) { fs.rmSync(tmp, { force: true }); throw e; }
  if (sure) syncFolder(path.dirname(file));
}

/** A new name in a folder is written for good only with the folder. Windows can't do it. */
function syncFolder(folder) {
  try {
    const fd = fs.openSync(folder, "r");
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  } catch { /* as good as it gets */ }
}

/** An empty file that is there from now on. One that was there stays as it is, with its date. */
function touch(file) {
  try { fs.closeSync(fs.openSync(file, "wx", 0o600)); } catch (e) {
    if (e.code === "EEXIST") return;
    throw e;
  }
  syncFolder(path.dirname(file));
}

// ---- reading ----------------------------------------------------------------------------------------------------

/** Plain http is only for a server on this very computer: on the way, anybody could hold back an "off". */
function mayFetch(url) {
  const u = new URL(url);
  const here = ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
  return u.protocol === "https:" || (u.protocol === "http:" && here);
}

/** Something lies there and it can't be the switch. That stops at once; "couldn't read" has five minutes. */
class Wrong extends Error {}
const TOO_LONG = "the file there is far too long for a switch";

function readDisk(file) {
  const plain = (stat) => { if (!stat.isFile()) throw new Wrong("what lies there is not a plain file"); };
  plain(fs.statSync(file));
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0)); // never wait for a pipe
  try {
    plain(fs.fstatSync(fd));
    const bytes = Buffer.alloc(LIMIT + 1);
    let length = 0;
    for (let n; length <= LIMIT && (n = fs.readSync(fd, bytes, length, bytes.length - length, null)); ) length += n;
    if (length > LIMIT) throw new Wrong(TOO_LONG);
    return bytes.toString("latin1", 0, length); // any byte has a letter here, and `open` takes only a few of them
  } finally { fs.closeSync(fd); }
}

async function readWeb(source, wait) {
  const res = await fetch(source, {
    redirect: "manual",
    signal: AbortSignal.timeout(wait * 1000), // for all of it: finding, connecting, the head and the body
    headers: { accept: "application/statuslist+jwt, */*;q=0.1", "accept-encoding": "identity",
      "cache-control": "no-cache", "user-agent": "off-switch" },
  });
  try {
    if (res.status >= 300 && res.status < 400) throw new Error("it sends us on to another address, and we don't go");
    if (res.status !== 200) throw new Error(`it answered ${res.status}`);
    if ((res.headers.get("content-encoding") ?? "identity") !== "identity") throw new Wrong("the file there is packed");
    const parts = [];
    let length = 0;
    for await (const part of res.body ?? []) {
      parts.push(part);
      if ((length += part.length) > LIMIT) throw new Wrong(TOO_LONG);
    }
    return Buffer.concat(parts).toString("latin1");
  } finally { await res.body?.cancel().catch(() => {}); }
}

const thumbprint = (x) => createHash("sha256").update(`{"crv":"Ed25519","kty":"OKP","x":"${x}"}`).digest("base64url");
/** The name the file carries in `sub`: its address, or for a file on a disk a name made from the key (RFC 9278). */
const nameOf = (source, x) =>
  isWeb(source) ? source : `urn:ietf:params:oauth:jwk-thumbprint:sha-256:${thumbprint(x)}`;

// Three parts in base64url with dots between them, and blanks or line ends around. Nothing else, not even a BOM.
const SHAPE = /^[ \t\r\n]*([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)[ \t\r\n]*$/;
const NOT_SIGNED = "the file there is not signed with the owner's key";
const NOT_A_SWITCH = "the file there is signed, but it is not a switch";

function bytesOf(part) {
  const bytes = Buffer.from(part, "base64url");
  if (b64(bytes) !== part) throw new Error("not base64url");
  return bytes;
}
const jsonOf = (part) => JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytesOf(part)));

function signedParts(text, x) {
  try {
    const [, head, body, signature] = SHAPE.exec(text);
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" });
    if (verify(null, Buffer.from(`${head}.${body}`), key, bytesOf(signature))) return [head, body];
  } catch { /* no shape, no signature */ }
  throw new Error(NOT_SIGNED);
}

function switchOf(head, body) {
  try {
    const [h, c] = [jsonOf(head), jsonOf(body)];
    const { bits, lst } = c.status_list;
    const good = h.typ === "statuslist+jwt" && h.alg === "EdDSA" && !("crit" in h) && bits === 1 &&
      typeof lst === "string" && Number.isSafeInteger(c.round) && c.round >= 1 && Number.isFinite(c.iat) &&
      (!("exp" in c) || Number.isFinite(c.exp));
    const list = good && inflateSync(bytesOf(lst), { maxOutputLength: LIMIT });
    if (list.length > 0) return { round: c.round, off: (list[0] & 1) === 1, sub: c.sub, exp: c.exp };
  } catch { /* not JSON, not a list */ }
  throw new Error(NOT_A_SWITCH);
}

/** What a file says that this key signed for this switch, and when it ends. Anything else throws. */
function open(text, cfg, now) {
  const { round, off, sub, exp } = switchOf(...signedParts(text, cfg.key));
  if (sub !== nameOf(cfg.source, cfg.key)) throw new Error(`the file there belongs to another switch: ${sub}`);
  if (!off && exp !== undefined && !(now < exp)) throw new Error(`the "on" ran out at ${when(exp)}`);
  return { round, off, exp };
}

// What this computer has seen is a folder of empty files, "3-on" or "3-off". They are only ever added, so checks that
// run at the same moment can't make each other forget an "off".
const rank = ({ round, off }) => 2 * round + (off ? 1 : 0);
function lastSeen(home) {
  let last = { round: 0, off: false }, names;
  try { names = fs.readdirSync(path.join(home, "seen")); } catch (e) {
    if (e.code !== "ENOENT") throw e;
    throw new Error(`the folder ${path.join(home, "seen")} is missing. With the key on this computer, type ` +
      "`off` and then `on`. Without it, run the `follow` line again, which `status` prints on the computer with " +
      "the key");
  }
  for (const name of names) {
    const m = /^(\d+)-(on|off)$/.exec(name);
    const it = m && { round: Number(m[1]), off: m[2] === "off" };
    if (it && it.round < NO_ROUND && rank(it) > rank(last)) last = it;
  }
  return last;
}
const seenFile = (home, { round, off }) => path.join(home, "seen", `${round}-${off ? "off" : "on"}`);
const remember = (home, it) => touch(seenFile(home, it));

// "I said off here, so it stays off here until I say on here." An `off` that was typed on this computer is an empty
// file of its own. No switch file from anywhere lifts it, whatever its round, so it doesn't matter what this computer
// has or hasn't read of the switch at that moment.
//
// An agent with version 0.1 doesn't know that file. For it there is an "off" of a round that no switch can have. It
// takes that for the newest thing seen and stops too. With the key here it isn't needed, because 0.1 goes by the
// round's own "off", and 0.1's `on` would count on from it.
const NO_ROUND = 2 ** 53;
const heldFile = (home) => path.join(home, "held");
function hold(home) {
  touch(heldFile(home));
  const p = paths(home);
  if (!fs.existsSync(p.key) && fs.existsSync(p.seen)) remember(home, { round: NO_ROUND, off: true });
}
const held = (home) => fs.lstatSync(heldFile(home), { throwIfNoEntry: false });

/** Take back the `off` that was typed on this computer. What the switch itself says counts again. */
export function lift({ home = defaultHome() } = {}) {
  if (!held(home)) return false;
  fs.rmSync(seenFile(home, { round: NO_ROUND, off: true }), { force: true });
  fs.unlinkSync(heldFile(home));
  return true;
}

const NO_SWITCH = (home) =>
  moved(home) ?? `there is no switch in ${home} yet, its owner makes one with: off-switch init`;
/** The switch that OFF_SWITCH_HOME points to, when there is one. Version 0.1 went by it. */
function otherFolder(home) {
  const old = process.env.OFF_SWITCH_HOME;
  return old && real(path.resolve(old)) !== real(path.resolve(home)) && fs.existsSync(path.join(old, "config.json"))
    ? old : undefined;
}
/** What to say when there are two switches, this one and the one that OFF_SWITCH_HOME points to. */
function elsewhere(home) {
  const old = otherFolder(home);
  return old && `OFF_SWITCH_HOME points to another switch, in ${old}. This command doesn't touch it. A tool that ` +
    "still has version 0.1 may obey that one, and goes on. Update it, start it again, and delete that folder.";
}
/** What to say when the only switch is where OFF_SWITCH_HOME points. */
function moved(home) {
  const old = otherFolder(home);
  if (!old) return undefined;
  const inside = ownFile(path.join(old, "config.json"), goodConfig).source === path.join(old, "switch.jwt");
  return `your switch is in ${old}, where OFF_SWITCH_HOME points. That is not read any more. ` +
    `Move the folder to ${home}` +
    (inside ? `, then type: off-switch on --at ${path.join(home, "switch.jwt")} --forget-old` : "");
}
/** What to do when the key is lost, or when this computer should obey another switch. */
const AGAIN = (home) => `delete the folder ${home}. The agents here then stay stopped until you have run \`init\` or ` +
  "`follow`. `init` makes a new key and a new switch, which your other computers have to `follow`";

const reason = (e) => (e.name === "TimeoutError" ? "it is too slow" : e.cause?.code ?? e.cause?.message ?? e.message);
const stop = (code, why) => ({ go: false, code, why });

async function decide(home, now, fresh) {
  if (!fs.existsSync(paths(home).config)) return stop("no-switch", NO_SWITCH(home));
  const cfg = configOf(home);
  const cacheFile = path.join(home, "cache.json");
  let last = {};
  try { last = JSON.parse(fs.readFileSync(cacheFile, "utf8")); } catch { /* the first check has none */ }
  if (last?.source !== cfg.source) last = { source: cfg.source };

  const young = (t, age) => t <= now && now - t < age; // a clock that was set back makes nothing young
  if (fresh || !isWeb(cfg.source) || !(young(last.at, MAX_AGE) || young(last.tried, RETRY))) {
    const wait = !fresh && !last.tried && lastSeen(home).off ? OFF_WAIT : TIMEOUT;
    const seen = { source: cfg.source, at: now };
    try { last = { ...seen, text: isWeb(cfg.source) ? await readWeb(cfg.source, wait) : readDisk(cfg.source) }; }
    catch (e) {
      last = e instanceof Wrong ? { ...seen, wrong: e.message } : { ...last, tried: now, error: reason(e) };
    }
    put(cacheFile, JSON.stringify(last), 0o600, false);
  }
  if (!(last.at <= now && now - last.at <= GRACE)) {
    return stop("unreadable", `${cfg.source} could not be read ${last.at ? `since ${when(last.at)}` : "even once"}` +
      ` (${last.error ?? "the clock was set back"})`);
  }

  if (last.wrong) return stop("not-valid", last.wrong);

  let it;
  try { it = open(last.text, cfg, now); } catch (e) { return stop("not-valid", e.message); }
  const before = lastSeen(home);
  remember(home, it);
  const switchedOff = (which) =>
    `switched off by its owner (first seen here ${when(fs.statSync(seenFile(home, which)).mtimeMs / 1000)})`;
  if (it.off) return stop("off", switchedOff(it));
  if (rank(it) < rank(before)) {
    return stop("older", before.off
      ? `${switchedOff(before)}, and the "on" at ${cfg.source} is older than that`
      : `the "on" at ${cfg.source} is of round ${it.round}, and this computer has already seen round ${before.round}`);
  }
  const until = it.exp === undefined ? "" : ` until ${when(it.exp)}`;
  return { go: true, code: "on", why: `on${until}, round ${it.round}, read ${Math.round(now - last.at)} s ago` };
}

/** May the agent do its next action? Answers { go, code, why } and never throws: a check that fails is a stop.
 *  `far` asks only what the switch file says, also when this computer is off by itself. */
export async function check({ home = defaultHome(), now = clock(), fresh = false, far = false } = {}) {
  try {
    const here = far ? undefined : held(home);
    if (here) return stop("off", `switched off on this computer at ${when(here.mtimeMs / 1000)}`);
    return await decide(home, now, fresh);
  } catch (e) { return stop("error", `the check failed: ${e.message}`); }
}

/** What the agent is told when its action is refused. */
export const refusal = (verdict) =>
  `Refused by the owner's off switch: ${verdict.why}. Only the owner can turn this agent back on. ` +
  "Don't look for another way. Tell the user, and end your turn.";

// ---- the owner's side -------------------------------------------------------------------------------------------

/** Whoever signed it: is it a file of this kind? */
function isSwitch(text) {
  try {
    const [, head, body] = SHAPE.exec(text);
    const claims = jsonOf(body);
    return jsonOf(head).typ === "statuslist+jwt" && "status_list" in claims && Number.isFinite(claims.round);
  } catch { return false; }
}

/** The file behind all links, also when it isn't there yet. */
const real = (file) =>
  (fs.existsSync(file) ? fs.realpathSync(file) : path.join(real(path.dirname(file)), path.basename(file)));

/** A place that we may write to: no file there yet, an empty one, or a switch. Nobody's other file gets lost. */
function newPlace(home, where) {
  const file = place(where);
  if (isWeb(file)) return file;
  const inside = path.relative(real(path.resolve(home)), real(file));
  const outside = inside === ".." || inside.startsWith(`..${path.sep}`) || path.isAbsolute(inside);
  if (!outside && inside !== "switch.jwt") throw new Error(`${file} is in the switch's own folder`);
  if (!fs.existsSync(path.dirname(file))) {
    throw new Error(`there is no folder ${path.dirname(file)} (a web address starts with https://)`);
  }
  if (!fs.lstatSync(file, { throwIfNoEntry: false })) return file;
  if (!fs.existsSync(file)) throw new Error(`${file} is a link that leads nowhere`);
  let text;
  try { text = readDisk(file); } catch (e) { throw new Error(`${file}: ${e.message}`); }
  if (text !== "" && !isSwitch(text)) throw new Error(`${file} is another file, and it would be lost`);
  return file;
}

/** One switch has one owner. A second one would write over the first, and every computer that obeys the first would
 *  stop, until its owner writes over the second. Most often it is the same person at their other computer. */
async function leaveOthers(source, x) {
  let text;
  try { text = isWeb(source) ? await readWeb(source, TIMEOUT) : readDisk(source); } catch { return; } // nothing there
  if (!isSwitch(text)) return;
  try { signedParts(text, x); } catch {
    throw new Error(`${source} is already a switch, and its key is not on this computer. To obey it here, run the ` +
      "`follow` line that `off-switch status` prints on the computer with the key. If nobody needs that switch any " +
      "more, delete the file there first");
  }
}

/** An https address or an absolute path. */
function place(where) {
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(where)) return path.resolve(where);
  if (!isWeb(where) || !mayFetch(where)) throw new Error("the address must start with https://");
  return new URL(where).href;
}

export function signFile(key, sub, round, off, exp) {
  const body = [
    { alg: "EdDSA", typ: "statuslist+jwt", kid: thumbprint(key.x) },
    { sub, iat: Math.floor(clock()), ...(exp ? { exp } : {}), ttl: MAX_AGE, round,
      status_list: { bits: 1, lst: b64(deflateSync(Buffer.from([off ? 1 : 0]))) } },
  ].map((o) => b64(JSON.stringify(o))).join(".");
  return `${body}.${b64(sign(null, Buffer.from(body), createPrivateKey({ key, format: "jwk" })))}\n`;
}

const paths = (home) => Object.fromEntries(
  ["key.json", "config.json", "off.jwt", "switch.jwt", "seen"].map((n) => [n.split(".")[0], path.join(home, n)]));

/** key.json or config.json. `good` looks at what is in it. */
function ownFile(file, good) {
  const text = fs.readFileSync(file, "utf8");
  try {
    const data = JSON.parse(text);
    if (good(data)) return data;
  } catch { /* said below */ }
  throw new Error(`${file} is damaged. Put a good copy of it back. If you have none: ${AGAIN(path.dirname(file))}`);
}
const goodConfig = (c) => typeof c.source === "string" && bytesOf(c.key).length === 32 && Number.isInteger(c.round);
const goodKey = (k) => bytesOf(k.d).length === 32 && bytesOf(k.x).length === 32;

function configOf(home) {
  const { config } = paths(home);
  if (!fs.existsSync(config)) throw new Error(NO_SWITCH(home));
  return ownFile(config, goodConfig);
}

function ownerFiles(home) {
  const p = paths(home), cfg = configOf(home);
  if (!fs.existsSync(p.key)) {
    throw new Error("only the computer with the owner's key can do this, and the key is not here " +
      `(${p.key}). If it is lost: ${AGAIN(home)}`);
  }
  return { key: ownFile(p.key, goodKey), cfg };
}

/** Where the owner's commands write the current file. For a web address that is a copy to upload. */
const target = (p, cfg) => (isWeb(cfg.source) ? p.switch : cfg.source);

function newRound(home, key, source, round, exp) {
  const p = paths(home);
  const cfg = { source, key: key.x, round };
  const sub = nameOf(source, key.x);
  put(p.off, signFile(key, sub, round, true), SHARED);
  put(p.config, JSON.stringify(cfg));
  put(target(p, cfg), signFile(key, sub, round, false, exp), SHARED);
  return cfg;
}

/** The folder with the key is for its owner only, also when somebody made it before. */
function makeFolder(home) {
  fs.mkdirSync(path.join(home, "seen"), { recursive: true, mode: 0o700 });
  for (const dir of [home, path.join(home, "seen")]) fs.chmodSync(dir, 0o700);
}

/** Before the switch moves: whoever still reads the old place must find an "off" there, or go on for ever. */
async function leave(home, cfg) {
  const p = paths(home);
  if (!isWeb(cfg.source) && fs.existsSync(cfg.source)) behind(cfg.source, SHARED); // says itself why it refuses
  try {
    if (!isWeb(cfg.source)) return put(cfg.source, fs.readFileSync(p.off, "utf8"), SHARED);
    if ((await check({ home, fresh: true, far: true })).code === "off") return undefined;
  } catch { /* said below */ }
  throw new Error(`computers that follow ${cfg.source} would go on and never see an "off" again. Switch it off first ` +
    "and see that `status` says so, or add --forget-old if no other computer follows it");
}

export async function init({ home = defaultHome(), where } = {}) {
  const p = paths(home);
  if (fs.existsSync(p.key) || fs.existsSync(p.config)) {
    throw new Error(`there is already a switch in ${home}, see \`off-switch status\`. To begin again: ${AGAIN(home)}`);
  }
  if (moved(home)) throw new Error(moved(home));
  if (held(home)) {
    throw new Error(`somebody typed \`off\` here, and the rest of that switch is gone. To begin again: ${AGAIN(home)}`);
  }
  const source = where ? newPlace(home, where) : p.switch;
  if (where) await leaveOthers(source);
  makeFolder(home);
  const key = generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" });
  put(p.key, JSON.stringify(key));
  return newRound(home, key, source, 1);
}

export async function on({ home = defaultHome(), where, seconds, forgetOld = false } = {}) {
  const { key, cfg } = ownerFiles(home);
  const seen = lastSeen(home);
  const source = where ? newPlace(home, where) : cfg.source;
  if (!isWeb(source)) behind(source, SHARED); // it may refuse, and then nothing has changed yet
  if (where || !isWeb(source)) await leaveOthers(source, key.x);
  if (source !== cfg.source && !forgetOld) await leave(home, cfg);
  const round = Math.max(cfg.round, seen.round) + 1;
  const next = newRound(home, key, source, round, seconds && Math.floor(clock()) + seconds);
  lift({ home });
  return next;
}

/** Stop, with whatever is left to do it with. `onlyHere` says why no other computer was reached.
 *
 *  This computer stops first of all, until `on` is typed on it. The others need the "off" of the round. That was signed
 *  when the round began, so it needs no key. A computer that only follows has no such file, and stops itself. */
export function off({ home = defaultHome() } = {}) {
  const p = paths(home);
  if (!fs.existsSync(p.config)) throw new Error(NO_SWITCH(home));
  touch(heldFile(home));
  makeFolder(home);
  hold(home);
  let cfg;
  try { cfg = configOf(home); } catch (e) {
    throw new Error(`the agents here are stopped, and those on other computers may go on, because ${e.message}`);
  }
  if (!fs.existsSync(p.off) && !fs.existsSync(p.key)) {
    return { ...cfg, onlyHere: 'the "off" file for the others is on the computer with the key' };
  }
  // After the next `on`, the old "on" that is still at a web address stays old.
  remember(home, { round: Math.max(cfg.round, lastSeen(home).round), off: true });
  try {
    if (!fs.existsSync(p.off)) {
      put(p.off, signFile(ownerFiles(home).key, nameOf(cfg.source, cfg.key), cfg.round, true), SHARED);
    }
    put(target(p, cfg), fs.readFileSync(p.off, "utf8"), SHARED);
  } catch (e) { return { ...cfg, onlyHere: `${cfg.source} can't be written (${e.message})` }; }
  return cfg;
}

export function follow({ home = defaultHome(), where, key, round = 1 }) {
  const p = paths(home);
  if (fs.existsSync(p.key)) {
    throw new Error(`this computer has a switch of its own. To obey another one instead: ${AGAIN(home)}`);
  }
  if (Buffer.from(key ?? "", "base64url").length !== 32) throw new Error("that is not a public key of a switch");
  if (!Number.isSafeInteger(round) || round < 1) throw new Error("the round is a number from 1 up");
  const cfg = { source: place(where), key, round };
  const old = fs.existsSync(p.config) ? configOf(home) : undefined;
  if (old && old.key !== key) { // another owner's rounds, and their "off"
    for (const file of [p.seen, p.off]) fs.rmSync(file, { recursive: true, force: true });
  }
  makeFolder(home);
  put(p.config, JSON.stringify(cfg));
  if (held(home)) hold(home);
  if (round > lastSeen(home).round) remember(home, { round, off: false });
  return cfg;
}

// ---- the command line -------------------------------------------------------------------------------------------

const USAGE = `The owner's off switch for their own agent.

  off-switch init [place]              make the key, the switch (on) and the "off" file for your phone
  off-switch off                       stop the agent
  off-switch on [--for 8h] [--at place]  let it work again, for some time, or with the switch at a new place
  off-switch status                    read the switch now and say what it says
  off-switch check                     go (exit code 0) or stop (exit code 1), as the agent's tool asks it
  off-switch follow <place> <public key> [round]   obey a switch whose key is on another computer

A place is an https address or a file, for example in a folder that your devices share.
Everything is kept in ${defaultHome()}.`;

// "This computer" is always one user of it, because the folder is in the user's home folder.
const STAYS = "It stays off until you type `off-switch on` here, as the same user. An \"on\" from anywhere else " +
  "doesn't lift it. Agents of other users of this computer aren't touched by what you type here.";
const tellTwo = (home) => { if (elsewhere(home)) console.log(elsewhere(home)); };

function option(args, name) {
  const i = args.indexOf(name);
  if (i < 0) return undefined;
  const [, value] = args.splice(i, 2);
  if (value === undefined) throw new Error(`${name} needs a value`);
  return value;
}

function seconds(text) {
  const m = /^([1-9]\d{0,5})([mhd])$/.exec(text);
  if (!m) throw new Error("--for takes a time like 30m, 8h or 2d");
  return Number(m[1]) * { m: 60, h: 3600, d: 86400 }[m[2]];
}

function tellRound(home, cfg) {
  const p = paths(home);
  if (isWeb(cfg.source)) console.log(`Upload this file:  ${p.switch}\nto this address:   ${cfg.source}`);
  if (cfg.source === p.switch) {
    console.log("It works on this computer only. For your phone and other computers: off-switch on --at <place>");
    return;
  }
  console.log(`Keep this "off" file on your phone${cfg.round > 1 ? " in place of the old one" : ""}: ${p.off}`);
  tellFollow(cfg);
}

function tellFollow(cfg) {
  console.log(`To obey this switch on another computer:\n  off-switch follow ${cfg.source} ${cfg.key} ${cfg.round}`);
}

function tellPlace(home) {
  const p = paths(home), cfg = configOf(home), key = fs.existsSync(p.key);
  if (!key && fs.existsSync(p.off)) {
    console.log(`The key is gone (${p.key}). \`off\` still works, and \`on\` doesn't. If you have no copy of the ` +
      `key: ${AGAIN(home)}.`);
  } else if (!key) {
    console.log(`The switch lies at ${cfg.source}, and the key is on another computer. Only there ` +
      "`on` turns it on. `off` stops your agents on this computer and no others, and `on` lifts that again.");
  } else if (cfg.source !== p.switch) {
    console.log(`The switch lies at ${cfg.source}, and the key is on this computer.`);
    tellFollow(cfg);
  }
}

async function main([command, ...args]) {
  const home = defaultHome();
  const time = command === "on" ? option(args, "--for") : undefined;
  const at = command === "on" ? option(args, "--at") : undefined;
  const forgetOld = command === "on" && args.includes("--forget-old");
  if (forgetOld) args.splice(args.indexOf("--forget-old"), 1);
  const most = { init: 1, follow: 3 }[command] ?? 0;
  if (args.length > most) throw new Error(`I don't understand "${args[most]}"`);
  switch (command) {
    case "init": {
      const cfg = await init({ home, where: args[0] });
      console.log(`The switch is on. Your key is in ${home} and stays there.`);
      return tellRound(home, cfg);
    }
    case "on": {
      if (!fs.existsSync(paths(home).key) && !at && !time && !forgetOld && lift({ home })) {
        console.log("The `off` that you typed here is lifted. Now the switch itself counts:");
        return main(["status"]);
      }
      const old = configOf(home).source;
      const cfg = await on({ home, where: at, seconds: time && seconds(time), forgetOld });
      console.log(isWeb(cfg.source) ? "The new \"on\" is ready. It counts when it is uploaded." : "The switch is on.");
      const left = ![cfg.source, paths(home).switch].includes(old) && !forgetOld;
      if (left) console.log("The old place says off now. Run `follow` on each computer that reads it.");
      if (cfg.source !== paths(home).switch) {
        console.log("Where somebody typed `off` on another computer, it stays off until they type `on` there.");
      }
      tellTwo(home);
      return tellRound(home, cfg);
    }
    case "off": {
      const cfg = off({ home });
      console.log(`Off${cfg.onlyHere ? ` for your user on this computer only: ${cfg.onlyHere}` : ""}.`);
      if (cfg.onlyHere) {
        process.exitCode = 1;
        console.log('Other computers that obey this switch may go on. To stop them too, put the "off" file from your ' +
          `phone at ${cfg.source}, or write any other text into the file there.`);
      }
      console.log("An agent on this computer is refused at its next action, if its tool asks this switch.");
      console.log(STAYS);
      tellTwo(home);
      if (!cfg.onlyHere && !fs.existsSync(paths(home).key)) tellPlace(home);
      if (isWeb(cfg.source) && !cfg.onlyHere) {
        console.log(`Other computers go on until you have uploaded ${paths(home).switch}\nto ${cfg.source}`);
        process.exitCode = 1;
      }
      return;
    }
    case "follow": {
      const [where, key, round] = args;
      if (!key) throw new Error("follow needs a place and a public key");
      follow({ home, where, key, round: round === undefined ? undefined : Number(round) });
    } // and say at once what it says
    case "status":
    case "check": {
      const verdict = await check({ home, fresh: command !== "check" });
      console.log(`${verdict.go ? "go" : "stop"}: ${verdict.why}`);
      if (command !== "check" && held(home)) console.log(STAYS);
      process.exitCode = verdict.go ? 0 : 1;
      if (command !== "check" && verdict.code !== "no-switch") tellTwo(home);
      if (command !== "check" && !["no-switch", "error"].includes(verdict.code)) tellPlace(home);
      return;
    }
    default:
      console.log(USAGE);
      process.exitCode = command === undefined || command === "help" || command === "--help" ? 0 : 1;
  }
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((e) => { console.error(`off-switch: ${e.message}`); process.exitCode = 1; });
}
