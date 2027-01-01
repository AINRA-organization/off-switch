// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// The rules of the switch, one test each. test/faults.mjs breaks each rule once and wants its test to fail.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";
import { inflateSync } from "node:zlib";

const DIR = process.env.OFF_SWITCH_DIR ?? path.join(import.meta.dirname, "..");
const { check, follow, init, lift, off, on, signFile, MAX_AGE, GRACE, RETRY } =
  await import(pathToFileURL(path.join(DIR, "off-switch.mjs")).href);

const T = 1_800_000_000;
const folder = (t) => {
  const dir = fs.mkdtempSync(path.join(tmpdir(), "off-switch-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
};
const home = (t) => path.join(folder(t), ".off-switch");
/** What a program sees whose user has this folder. */
const envOf = (h) => ({ HOME: path.dirname(h), USERPROFILE: path.dirname(h) });
const keyOf = (h) => JSON.parse(fs.readFileSync(path.join(h, "key.json"), "utf8"));
const stops = (verdict, code) => assert.deepEqual([verdict.go, verdict.code], [false, code]);
const text = (h, name) => fs.readFileSync(path.join(h, name), "utf8");
const claims = (jwt) => JSON.parse(Buffer.from(jwt.split(".")[1], "base64url"));

/** A server that answers with bytes of its own choice, which need not be HTTP. */
async function raw(t, answer) {
  const open = new Set();
  const server = net.createServer((socket) => {
    open.add(socket);
    socket.on("error", () => {});
    socket.once("data", () => answer(socket));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => { for (const s of open) s.destroy(); server.close(); });
  return `http://127.0.0.1:${server.address().port}/switch.jwt`;
}
const drip = (socket) => {
  socket.write("HTTP/1.1 200 OK\r\n");
  const timer = setInterval(() => socket.write("X-A: a\r\n"), 300);
  socket.on("close", () => clearInterval(timer));
};
const timed = async (f) => { const start = performance.now(); return [await f(), performance.now() - start]; };

/** A web address somebody else could control: `site.body` is what it answers, `site.asked` who asked. */
async function web(t, host = "127.0.0.1") {
  const site = { body: "", status: 200, headers: {}, asked: [] };
  const server = http.createServer((req, res) => {
    site.asked.push(req);
    if (site.silent) return;
    res.writeHead(site.status, site.headers).end(site.body);
  });
  await new Promise((r) => server.listen(0, host, r));
  t.after(() => { server.closeAllConnections(); server.close(); });
  site.url = `http://${host}:${server.address().port}/switch.jwt`;
  return site;
}

const run = (args, { env = {}, stdin = "" } = {}) => new Promise((done) => {
  const p = spawn(process.execPath, args, { env: { ...process.env, ...env } });
  let stdout = "", stderr = "";
  p.stdout.on("data", (d) => (stdout += d));
  p.stderr.on("data", (d) => (stderr += d));
  p.on("close", (code) => done({ code, stdout, stderr }));
  p.stdin.on("error", () => {});
  p.stdin.end(stdin);
});

test("a new switch says go, and off stops it", async (t) => {
  const h = home(t);
  await init({ home: h });
  assert.equal((await check({ home: h })).code, "on");
  fs.copyFileSync(path.join(h, "off.jwt"), path.join(h, "switch.jwt"));
  const v = await check({ home: h });
  assert.equal(v.go, false);
  assert.match(v.why, /switched off by its owner \(first seen here \d{4}-/);
  await on({ home: h });
  off({ home: h });
  assert.match((await check({ home: h })).why, /switched off on this computer at \d{4}-/);
  await on({ home: h });
  assert.equal((await check({ home: h })).go, true);
});

test("the file has the shape of RFC 10100", async (t) => {
  const h = home(t);
  await init({ home: h, where: "https://example.org/switch.jwt" });
  const jwt = text(h, "switch.jwt").trim();
  const head = JSON.parse(Buffer.from(jwt.split(".")[0], "base64url"));
  assert.equal(head.typ, "statuslist+jwt");
  assert.equal(head.alg, "EdDSA");
  const c = claims(jwt);
  assert.equal(c.sub, "https://example.org/switch.jwt");
  assert.ok(Math.abs(c.iat - Date.now() / 1000) < 5 && c.ttl > 0);
  assert.equal(c.status_list.bits, 1);
  assert.deepEqual([...inflateSync(Buffer.from(c.status_list.lst, "base64url"))], [0]);
  const o = claims(text(h, "off.jwt"));
  assert.deepEqual([...inflateSync(Buffer.from(o.status_list.lst, "base64url"))], [1]);
});

test("a wrong signature stops at once", async (t) => {
  const h = home(t);
  await init({ home: h });
  const file = path.join(h, "switch.jwt");
  assert.equal((await check({ home: h, now: T })).go, true);
  const [a, , c] = fs.readFileSync(file, "utf8").split(".");
  const claimed = { ...claims(fs.readFileSync(file, "utf8")), round: 9 };
  const edited = Buffer.from(JSON.stringify(claimed)).toString("base64url");
  fs.writeFileSync(file, `${a}.${edited}.${c}`);
  stops(await check({ home: h, now: T + 1 }), "not-valid");
  fs.writeFileSync(file, "off, please!");
  stops(await check({ home: h, now: T + 2 }), "not-valid");
});

test("another key stops at once", async (t) => {
  const mine = home(t), other = home(t);
  const { source, key } = await init({ home: mine });
  await init({ home: other });
  const jwk = keyOf(other);
  assert.equal((await check({ home: mine })).go, true);
  // The stranger signs a perfect file for my switch, with their own key.
  const sub = claims(text(mine, "switch.jwt")).sub;
  fs.writeFileSync(source, signFile(jwk, sub, 1, false));
  assert.notEqual(jwk.x, key);
  stops(await check({ home: mine }), "not-valid");
});

test("a file of the owner's other switch stops", async (t) => {
  const h = home(t);
  const { source } = await init({ home: h });
  fs.writeFileSync(source, signFile(keyOf(h), "https://example.org/my-other-agent.jwt", 1, false));
  assert.match((await check({ home: h })).why, /another switch/);
});

test("an old on doesn't undo an off, and a new on does", async (t) => {
  const h = home(t);
  const { source } = await init({ home: h });
  const old = fs.readFileSync(source);
  assert.equal((await check({ home: h })).go, true);
  fs.copyFileSync(path.join(h, "off.jwt"), source); // from the phone
  stops(await check({ home: h }), "off");
  fs.writeFileSync(source, old);
  stops(await check({ home: h }), "older");
  await on({ home: h });
  assert.equal((await check({ home: h })).go, true);
  fs.writeFileSync(source, old);
  stops(await check({ home: h }), "older");
});

test("the off made at setup beats an on signed ten years later", async (t) => {
  const h = home(t);
  const { source } = await init({ home: h });
  const setup = claims(text(h, "off.jwt"));
  const real = Date.now;
  Date.now = () => real() + 10 * 365 * 86400_000; // or a computer whose clock is wrong
  try { fs.writeFileSync(source, signFile(keyOf(h), setup.sub, setup.round, false)); } finally { Date.now = real; }
  const later = fs.readFileSync(source);
  assert.equal((await check({ home: h })).go, true);
  fs.copyFileSync(path.join(h, "off.jwt"), source);
  stops(await check({ home: h }), "off");
  fs.writeFileSync(source, later);
  stops(await check({ home: h }), "older");
});

test("the phone's old off still stops after a new on, for as long as it lies there", async (t) => {
  const h = home(t);
  const { source } = await init({ home: h });
  const phone = text(h, "off.jwt");
  await on({ home: h });
  const current = fs.readFileSync(source);
  assert.equal((await check({ home: h })).go, true);
  fs.writeFileSync(source, phone);
  stops(await check({ home: h }), "off");
  fs.writeFileSync(source, current);
  assert.equal((await check({ home: h })).go, true);
});

test("unreadable for five minutes stops", async (t) => {
  const h = home(t);
  const { source } = await init({ home: h });
  assert.equal((await check({ home: h, now: T })).go, true);
  fs.rmSync(source);
  assert.equal((await check({ home: h, now: T + GRACE - 1 })).go, true);
  stops(await check({ home: h, now: T + GRACE + 1 }), "unreadable");
  assert.equal(GRACE, 300);
});

test("never read even once stops, and so does a clock that was set back", async (t) => {
  const h = home(t);
  const { source } = await init({ home: h });
  const file = fs.readFileSync(source);
  fs.rmSync(source);
  stops(await check({ home: h, now: T }), "unreadable");
  fs.writeFileSync(source, file);
  assert.equal((await check({ home: h, now: T })).go, true);
  fs.rmSync(source);
  stops(await check({ home: h, now: T - 3600 }), "unreadable");
});

test("from the web: one fetch in 30 seconds, and an off arrives with the next", async (t) => {
  const h = home(t), site = await web(t);
  await init({ home: h, where: site.url });
  site.asked.length = 0; // init has looked whether another switch lies there
  site.body = text(h, "switch.jwt");
  for (const s of [0, 1, 29]) assert.equal((await check({ home: h, now: T + s })).go, true);
  assert.equal(site.asked.length, 1);
  site.body = text(h, "off.jwt");
  stops(await check({ home: h, now: T + MAX_AGE }), "off");
  assert.equal(site.asked.length, 2);
  assert.equal(MAX_AGE, 30);
  assert.equal((await check({ home: h, now: T - 3600 })).go, false); // clock set back: ask again, don't trust the copy
  assert.equal(site.asked.length, 3);
});

test("while the address is down it is asked every ten seconds at most", async (t) => {
  const h = home(t), site = await web(t);
  await init({ home: h, where: site.url });
  site.asked.length = 0;
  site.body = text(h, "switch.jwt");
  await check({ home: h, now: T });
  site.status = 503;
  for (const s of [40, 41, 49]) assert.equal((await check({ home: h, now: T + s })).go, true);
  assert.equal(site.asked.length, 2);
  await check({ home: h, now: T + 40 + RETRY });
  assert.equal(site.asked.length, 3);
  stops(await check({ home: h, now: T + 301 }), "unreadable");
});

test("off on the owner's computer counts there before the upload", async (t) => {
  const h = home(t), site = await web(t);
  await init({ home: h, where: site.url });
  site.body = text(h, "switch.jwt");
  assert.equal((await check({ home: h, now: T })).go, true);
  off({ home: h });
  stops(await check({ home: h, now: T + 1 }), "off");
  await on({ home: h });
  stops(await check({ home: h, now: T + 32 }), "older"); // the address still has the "on" that was switched off
});

test("an address that never answers holds an action up for seconds, not for ever", { timeout: 8000 }, async (t) => {
  const h = home(t), site = await web(t);
  await init({ home: h, where: site.url });
  site.silent = true;
  stops(await check({ home: h }), "unreadable");
});

test("an address that sends one line at a time has one deadline for all of it", { timeout: 14000 }, async (t) => {
  const h = home(t);
  await init({ home: h, where: await raw(t, drip) });
  const [v, ms] = await timed(() => check({ home: h }));
  stops(v, "unreadable");
  assert.ok(ms < 5500, `${ms} ms`);
});

test("after an off, a slow address holds nobody up", { timeout: 14000 }, async (t) => {
  const h = home(t);
  await init({ home: h, where: await raw(t, drip) });
  fs.writeFileSync(path.join(h, "seen", "1-off"), ""); // it came from the address
  const [v, ms] = await timed(() => check({ home: h }));
  assert.equal(v.go, false);
  assert.ok(ms < 2000, `${ms} ms`);
});

test("a new on arrives from a slow address after an off", { timeout: 14000 }, async (t) => {
  const h = home(t);
  let body = "", wait = 0;
  const where = await raw(t, (socket) => setTimeout(() =>
    socket.end(`HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n${body}`), wait));
  await init({ home: h, where });
  body = text(h, "off.jwt");
  stops(await check({ home: h, now: T }), "off");
  await on({ home: h });
  [body, wait] = [text(h, "switch.jwt"), 1500];
  assert.equal((await check({ home: h, now: T + 31 })).go, false);
  assert.equal((await check({ home: h, now: T + 42 })).go, true);
});

test("a new place costs nobody a file", async (t) => {
  const h = home(t), dir = folder(t), file = path.join(dir, "file");
  await init({ home: h });
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtZSJ9.c2ln";
  for (const other of ["1.2.3\n", "www.example.com\n", jwt, "\n", "a.b.c"]) {
    fs.writeFileSync(file, other);
    await assert.rejects(init({ home: home(t), where: file }), /another file/);
    await assert.rejects(on({ home: h, where: file }), /another file/);
    assert.equal(fs.readFileSync(file, "utf8"), other);
  }
  const own = ["off.jwt", "key.json", "new", "seen/x"].map((n) => path.join(h, n));
  if (process.platform !== "win32") {
    fs.symlinkSync(own[0], path.join(dir, "link"));
    own.push(path.join(dir, "link"));
  }
  for (const where of own) await assert.rejects(on({ home: h, where }), /own folder/);
  await assert.rejects(on({ home: h, where: path.join(dir, "nowhere", "s.jwt") }), /no folder/);
  assert.equal((await check({ home: h })).go, true); // and nothing has changed
  await on({ home: h, where: path.join(dir, "s.jwt") });
});

test("an answer that isn't HTTP counts as no answer", async (t) => {
  const h = home(t);
  let good = true, body = "";
  const head = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
  await init({ home: h, where: await raw(t, (socket) => socket.end(good ? head + body : "no http here\r\n\r\n")) });
  body = text(h, "switch.jwt");
  assert.equal((await check({ home: h, now: T })).go, true);
  good = false;
  assert.equal((await check({ home: h, now: T + 31 })).go, true);
  stops(await check({ home: h, now: T + 301 }), "unreadable");
});

test("a file without end is not read to the end, and stops at once", async (t) => {
  const h = home(t), site = await web(t);
  await init({ home: h, where: site.url });
  site.body = text(h, "switch.jwt");
  assert.equal((await check({ home: h, now: T })).go, true);
  site.body += " ".repeat(200_000);
  stops(await check({ home: h, now: T + 31 }), "not-valid");
});

test("http is refused, and a redirect isn't followed", async (t) => {
  await assert.rejects(init({ home: home(t), where: "http://example.org/switch.jwt" }), /https/);
  const h = home(t), site = await web(t), elsewhere = await web(t);
  await init({ home: h, where: site.url });
  elsewhere.body = text(h, "switch.jwt");
  for (const status of [301, 302, 303, 307, 308]) {
    Object.assign(site, { status, headers: { location: elsewhere.url } });
    assert.match((await check({ home: h, fresh: true })).why, /sends us on/);
  }
  assert.equal(elsewhere.asked.length, 0);
});

test("whatever lies at the place, there is one answer, and Python gives the same", async (t) => {
  const shared = path.join(import.meta.dirname, "../../tests/cases.json");
  const { now, key, round, cases } = JSON.parse(fs.readFileSync(shared));
  const wrong = [];
  for (const { name, hex, answer } of cases) {
    const h = home(t), place = path.join(path.dirname(h), "switch.jwt");
    fs.writeFileSync(place, "");
    follow({ home: h, where: place, key, round });
    fs.writeFileSync(place, Buffer.from(cases[0].hex, "hex"));
    assert.equal((await check({ home: h, now })).go, true);
    fs.writeFileSync(place, Buffer.from(hex, "hex"));
    const v = await check({ home: h, now });
    const said = `${v.go ? "go" : "stop"}/${v.code}`;
    if (said !== answer) wrong.push(`${name}: ${said}, not ${answer}`);
  }
  assert.deepEqual(wrong, []);
});

test("a folder, a pipe, a device or a giant file at the place stops at once", { timeout: 5000 }, async (t) => {
  const kinds = {
    folder: (f) => fs.mkdirSync(f),
    giant: (f) => { fs.writeFileSync(f, ""); fs.truncateSync(f, 200_000_000); },
  };
  if (process.platform !== "win32") {
    kinds.pipe = (f) => execFileSync("mkfifo", [f]);
    kinds.device = (f) => fs.symlinkSync("/dev/zero", f);
  }
  for (const [kind, make] of Object.entries(kinds)) {
    const h = home(t), place = path.join(folder(t), "s.jwt");
    await init({ home: h, where: place });
    assert.equal((await check({ home: h, now: T })).go, true);
    fs.rmSync(place);
    make(place);
    assert.deepEqual([kind, (await check({ home: h, now: T + 1 })).code], [kind, "not-valid"]);
    await assert.rejects(init({ home: home(t), where: place }), /plain file|too long/);
  }
});

test("a hanging connection is closed after four seconds", { timeout: 14000 }, async (t) => {
  const h = home(t);
  let closed;
  const lasted = new Promise((r) => (closed = r));
  const where = await raw(t, (socket) => {
    const began = performance.now();
    socket.on("close", () => closed(performance.now() - began));
    drip(socket);
  });
  follow({ home: h, where, key: "A".repeat(43) });
  stops(await check({ home: h }), "unreadable");
  const ms = await lasted;
  assert.ok(ms > 2000 && ms < 5200, `${ms} ms`);
});

test("a second owner doesn't write over the first", async (t) => {
  const h = home(t), second = home(t), third = home(t), site = await web(t), place = path.join(folder(t), "s.jwt");
  await init({ home: h, where: place });
  const first = fs.readFileSync(place, "utf8");
  await assert.rejects(init({ home: second, where: place }), /already a switch.*`follow`/);
  assert.equal(fs.existsSync(second), false); // nothing half done, so that `follow` works there
  await init({ home: second });
  await assert.rejects(on({ home: second, where: place }), /already a switch/);
  assert.equal((await check({ home: second })).go, true);
  assert.equal(fs.readFileSync(place, "utf8"), first);
  await init({ home: third, where: site.url });
  site.body = text(third, "switch.jwt");
  await assert.rejects(init({ home: home(t), where: site.url }), /already a switch/);
  await assert.rejects(on({ home: second, where: site.url }), /already a switch/);
  fs.copyFileSync(path.join(second, "switch.jwt"), place); // two at the same moment, or an old version
  stops(await check({ home: h }), "not-valid");
  await assert.rejects(on({ home: h }), /already a switch/);
  fs.rmSync(place); // what the sentence says
  await on({ home: h });
  await on({ home: h, where: path.join(path.dirname(place), "new.jwt") });
  await on({ home: h, where: place }); // one's own old place is no other owner's
  assert.equal((await check({ home: h })).go, true);
});

test("off works without the key, and where the key never was it stops that computer", async (t) => {
  const h = home(t), far = home(t), also = home(t), place = path.join(folder(t), "s.jwt");
  assert.throws(() => off({ home: h }), /no switch in .* yet.*off-switch init/);
  const { source, key, round } = await init({ home: h, where: place });
  for (const one of [far, also]) {
    follow({ home: one, where: source, key, round });
    assert.equal((await check({ home: one })).go, true);
  }
  assert.match(off({ home: far }).onlyHere, /computer with the key/);
  assert.equal((await check({ home: far })).go, false);
  assert.equal((await check({ home: also })).go, true);
  assert.equal(lift({ home: far }), true);
  assert.equal((await check({ home: far })).go, true);
  fs.rmSync(path.join(h, "key.json"));
  assert.equal(off({ home: h }).onlyHere, undefined);
  for (const one of [h, far, also]) stops(await check({ home: one }), "off");
  await assert.rejects(on({ home: h }), /If it is lost/);
});

test("off stops this computer, whatever is missing", async (t) => {
  const h = home(t), dir = folder(t);
  await init({ home: h, where: path.join(dir, "s.jwt") });
  for (const gone of ["off.jwt", "seen"]) {
    assert.equal((await check({ home: h })).go, true);
    fs.rmSync(path.join(h, gone), { recursive: true });
    assert.equal(off({ home: h }).onlyHere, undefined);
    stops(await check({ home: h }), "off");
    await on({ home: h });
  }
  assert.equal((await check({ home: h })).go, true);
  fs.rmSync(dir, { recursive: true });
  assert.match(off({ home: h }).onlyHere, /can't be written/);
  stops(await check({ home: h }), "off");
});

test("an off typed here stays until on is typed here", async (t) => {
  // The computer that follows has read nothing of what the owner did in between.
  const cli = path.join(DIR, "off-switch.mjs"), acts = { on, off };
  for (const web_ of [false, true]) {
    for (const between of [[], ["on"], ["off", "on"]]) {
      const owner = home(t), far = home(t), site = await web(t);
      const where = web_ ? site.url : path.join(folder(t), "s.jwt");
      const upload = () => { if (web_) site.body = text(owner, "switch.jwt"); };
      const { source, key, round } = await init({ home: owner, where });
      upload();
      follow({ home: far, where: source, key, round });
      assert.equal((await check({ home: far, now: T })).go, true);
      for (const act of between) { await acts[act]({ home: owner }); upload(); }
      const said = await run([cli, "off"], { env: envOf(far) });
      assert.equal(said.code, 1);
      assert.match(said.stdout, /for your user on this computer only.*[^]*go on[^]*stays off until you[^]*other users/);
      for (const later of [1, 31, 400]) stops(await check({ home: far, now: T + later }), "off");
      off({ home: owner });
      await on({ home: owner });
      upload();
      follow({ home: far, where: source, key, round }); // and this isn't an on either
      stops(await check({ home: far, now: T + 800 }), "off");
      assert.equal((await run([cli, "on", "--for", "8h"], { env: envOf(far) })).code, 1); // that needs the key
      stops(await check({ home: far, now: T + 801 }), "off");
      assert.match((await run([cli, "on"], { env: envOf(far) })).stdout, /is lifted[^]*go: on/);
      assert.equal((await check({ home: far, now: Date.now() / 1000 })).go, true);
    }
  }
});

test("a tool with version 0.1 stops too", async (t) => {
  let source;
  try {
    source = execFileSync("git", ["-C", import.meta.dirname, "show",
      "d2c94aebb4b53a6b6f372e0b1bd41fd47a2baf4c:node/off-switch.mjs"], { stdio: ["ignore", "pipe", "ignore"] });
  } catch { return t.skip("needs the history of the repository"); }
  const file = path.join(folder(t), "old.mjs");
  fs.writeFileSync(file, source);
  const old = await import(pathToFileURL(file).href);
  const owner = home(t), far = home(t), site = await web(t);
  const cfg = await init({ home: owner, where: site.url });
  site.body = text(owner, "switch.jwt");
  follow({ home: far, where: cfg.source, key: cfg.key, round: cfg.round });
  assert.equal((await old.check({ home: far, now: T })).go, true);
  off({ home: far }); // no key here
  for (const later of [1, 31, 200]) {
    assert.match((await old.check({ home: far, now: T + later })).why, /switched off by its owner/);
  }
  lift({ home: far });
  assert.equal((await old.check({ home: far, now: T + 202 })).go, true);
  assert.equal((await check({ home: far, now: T + 202 })).go, true);
});

test("a planted link costs nobody a file", async (t) => {
  if (process.platform === "win32") return;
  const h = home(t), dir = folder(t), secret = path.join(folder(t), "secret"), place = path.join(dir, "s.jwt");
  fs.writeFileSync(secret, "my secret", { mode: 0o600 });
  await init({ home: h, where: place });
  const untouched = () =>
    assert.deepEqual([fs.readFileSync(secret, "utf8"), fs.statSync(secret).mode & 0o777], ["my secret", 0o600]);
  for (let n = 0; n < 300; n++) fs.symlinkSync(secret, `${place}.${process.pid}-${n}.tmp`); // the names of version 0.1
  const { openSync } = fs, flags = new Set();
  fs.openSync = (f, how, ...more) => {
    if (String(f).endsWith(".tmp")) flags.add(how);
    return openSync(f, how, ...more);
  };
  t.after(() => { fs.openSync = openSync; });
  assert.equal(off({ home: h }).onlyHere, undefined);
  untouched();
  assert.deepEqual([...flags], ["wx"]); // only if nothing lies there, not even a link
  fs.rmSync(place);
  fs.symlinkSync(secret, place); // and in the place of the switch itself
  assert.match(off({ home: h }).onlyHere, /nothing was written/);
  await assert.rejects(on({ home: h }), /nothing was written/);
  untouched();
  assert.equal(fs.lstatSync(place).isSymbolicLink(), true);
  stops(await check({ home: h }), "off");
});

test("what a phone wrote behind a link stays", async (t) => {
  if (process.platform === "win32") return;
  const h = home(t), real = path.join(folder(t), "s.jwt"), link = path.join(folder(t), "link.jwt");
  fs.writeFileSync(real, "");
  fs.symlinkSync(real, link); // the owner's place is a link into the folder that the phone writes to
  await init({ home: h, where: link });
  const config = text(h, "config.json"), { key, round } = JSON.parse(config);
  const same = (before) => {
    assert.ok(fs.lstatSync(link).isSymbolicLink());
    assert.deepEqual(fs.readFileSync(real), before);
  };
  for (const phone of ["off, please!", Buffer.from("ffd8ffe000", "hex"), "x".repeat(70_000)]) {
    fs.writeFileSync(real, phone);
    const before = fs.readFileSync(real);
    for (const act of [() => on({ home: h }), () => on({ home: h, where: link }), () => on({ home: h, seconds: 60 }),
      () => on({ home: h, where: path.join(folder(t), "new.jwt") }), () => init({ home: home(t), where: link })]) {
      await assert.rejects(act, /nothing was written.* [Ee]mpty |would be lost|too long/);
      assert.equal((await check({ home: h })).go, false);
    }
    same(before);
    assert.equal(text(h, "config.json"), config); // and nothing has changed here
  }
  const before = fs.readFileSync(real);
  await assert.rejects(on({ home: h }), /too long for a switch. Empty that file/);
  assert.match(off({ home: h }).onlyHere, /nothing was written/);
  follow({ home: home(t), where: link, key, round });
  same(before);
  fs.writeFileSync(real, ""); // what the sentence says
  await on({ home: h });
  assert.equal((await check({ home: h })).go, true);
  fs.copyFileSync(path.join(h, "off.jwt"), real); // the phone's next off arrives
  stops(await check({ home: h }), "off");
  fs.rmSync(real);
  await assert.rejects(on({ home: h }), /leads nowhere/);
  assert.match(off({ home: h }).onlyHere, /leads nowhere/);
});

test("init doesn't lift an off", async (t) => {
  const h = home(t);
  await init({ home: h });
  off({ home: h });
  for (const name of ["key.json", "config.json"]) fs.rmSync(path.join(h, name));
  await assert.rejects(init({ home: h }), /somebody typed `off` here.*delete the folder/);
  stops(await check({ home: h }), "off");
});

test("damaged and missing files, and two switches: the command says what to do", async (t) => {
  const cli = path.join(DIR, "off-switch.mjs");
  for (const name of ["config.json", "key.json"]) {
    for (const bad of ["", "{", "[]", "null", '{"x":1}']) {
      const h = home(t);
      await init({ home: h });
      fs.writeFileSync(path.join(h, name), bad);
      await assert.rejects(on({ home: h }), new RegExp(`${name} is damaged. Put a good copy.*delete the folder`));
      if (name === "config.json") assert.throws(() => off({ home: h }), /agents here are stopped.*is damaged/);
      else assert.equal(off({ home: h }).onlyHere, undefined);
      assert.equal((await check({ home: h })).go, false);
      if (name === "key.json") continue;
      fs.rmSync(path.join(h, "key.json"));
      assert.throws(() => follow({ home: h, where: "/s.jwt", key: "A".repeat(43) }), /config.json is damaged/);
    }
  }
  const h = home(t), far = home(t), other = home(t), where = path.join(folder(t), "s.jwt");
  let cfg = await init({ home: h, where });
  follow({ home: far, where, key: cfg.key, round: cfg.round });
  for (const one of [h, far]) {
    fs.rmSync(path.join(one, "seen"), { recursive: true });
    assert.match((await check({ home: one })).why, /seen is missing.*type `off` and then `on`.*`follow` line again/);
  }
  await assert.rejects(on({ home: h }), /seen is missing/);
  off({ home: h });
  cfg = await on({ home: h });
  follow({ home: far, where, key: cfg.key, round: cfg.round });
  for (const one of [h, far]) assert.equal((await check({ home: one })).go, true);
  await init({ home: other });
  for (const command of ["status", "off", "on"]) {
    const said = await run([cli, command], { env: { ...envOf(h), OFF_SWITCH_HOME: other } });
    assert.ok(said.stdout.includes(`points to another switch, in ${other}`), said.stdout + said.stderr);
  }
});

test("a web address that doesn't say off yet isn't left", async (t) => {
  const h = home(t), site = await web(t);
  await init({ home: h, where: site.url });
  site.body = text(h, "switch.jwt");
  assert.equal((await check({ home: h })).go, true);
  off({ home: h }); // not uploaded
  await assert.rejects(on({ home: h, where: path.join(folder(t), "b.jwt") }), /--forget-old/);
  stops(await check({ home: h }), "off");
});

test("with a web address off ends with 1, because the others go on until the upload", async (t) => {
  const h = home(t), site = await web(t), cli = path.join(DIR, "off-switch.mjs");
  await init({ home: h, where: site.url });
  const said = await run([cli, "off"], { env: envOf(h) });
  assert.match(said.stdout, /go on until you have uploaded/);
  assert.equal(said.code, 1);
});

test("no variable names another folder", async (t) => {
  const h = home(t), old = home(t), cli = path.join(DIR, "off-switch.mjs");
  await init({ home: old });
  const env = { ...envOf(h), OFF_SWITCH_HOME: old };
  for (const command of ["init", "off", "on", "check"]) {
    const r = await run([cli, command], { env });
    assert.equal(r.code, 1);
    assert.match(r.stdout + r.stderr, /Move the folder/);
  }
  fs.renameSync(old, h); // what the sentence says
  await on({ home: h, where: path.join(h, "switch.jwt"), forgetOld: true });
  assert.equal((await run([cli, "check"], { env })).code, 0);
  assert.equal((await run([cli, "off"], { env })).code, 0);
  stops(await check({ home: h }), "off");
});

test("the files are on the disk before they have their names, and others can read the shared one", async (t) => {
  const h = home(t), place = path.join(folder(t), "s.jwt"), synced = new Set(), renamed = [];
  const { fsyncSync, renameSync } = fs, before = process.umask(0o077);
  fs.fsyncSync = (fd) => { synced.add(fs.fstatSync(fd).ino); fsyncSync(fd); };
  fs.renameSync = (a, b) => { renamed.push([path.basename(b), synced.has(fs.statSync(a).ino)]); renameSync(a, b); };
  t.after(() => { Object.assign(fs, { fsyncSync, renameSync }); process.umask(before); });
  await init({ home: h, where: place });
  off({ home: h });
  assert.deepEqual(new Set(renamed.map(([n]) => n)), new Set(["key.json", "config.json", "off.jwt", "s.jwt"]));
  assert.ok(renamed.every(([, ok]) => ok), JSON.stringify(renamed));
  if (process.platform === "win32") return;
  for (const dir of [h, path.join(h, "seen"), path.dirname(place)]) assert.ok(synced.has(fs.statSync(dir).ino), dir);
  assert.equal(fs.statSync(place).mode & 0o777, 0o644);
  assert.equal(fs.statSync(path.join(h, "key.json")).mode & 0o777, 0o600);
});

test("a link at the place stays a link, and another file isn't overwritten", async (t) => {
  if (process.platform === "win32") return;
  const h = home(t), dir = folder(t), real = path.join(dir, "real.jwt"), link = path.join(dir, "link.jwt");
  fs.writeFileSync(real, "");
  fs.symlinkSync("real.jwt", link);
  await init({ home: h, where: link });
  off({ home: h });
  assert.ok(fs.lstatSync(link).isSymbolicLink());
  assert.equal(fs.readFileSync(real, "utf8"), text(h, "off.jwt"));
  const notes = path.join(dir, "notes.txt");
  fs.writeFileSync(notes, "my notes");
  await assert.rejects(init({ home: home(t), where: notes }), /another file/);
  fs.symlinkSync("nowhere", path.join(dir, "dead"));
  await assert.rejects(init({ home: home(t), where: path.join(dir, "dead") }), /leads nowhere/);
});

test("the folder with the key is closed to others, also when it was there before", async (t) => {
  if (process.platform === "win32") return;
  const h = home(t);
  fs.mkdirSync(h, { mode: 0o755 });
  fs.chmodSync(h, 0o755);
  await init({ home: h });
  assert.equal(fs.statSync(h).mode & 0o777, 0o700);
});

test("a switch that moves leaves an off behind", async (t) => {
  const h = home(t), far = home(t), dir = folder(t), a = path.join(dir, "a.jwt"), b = path.join(dir, "b.jwt");
  const { key } = await init({ home: h, where: a });
  follow({ home: far, where: a, key });
  assert.equal((await check({ home: far })).go, true);
  await on({ home: h, where: b });
  assert.equal((await check({ home: h })).go, true);
  stops(await check({ home: far }), "off");
  fs.rmSync(dir, { recursive: true }); // the old place can't be written any more
  const c = path.join(folder(t), "c.jwt");
  await assert.rejects(on({ home: h, where: c }), /--forget-old/);
  await on({ home: h, where: c, forgetOld: true });
  assert.equal((await check({ home: h })).go, true);
});

test("a switch leaves a web address only when that says off", async (t) => {
  const h = home(t), site = await web(t), b = path.join(folder(t), "b.jwt");
  await init({ home: h, where: site.url });
  site.body = text(h, "switch.jwt");
  await assert.rejects(on({ home: h, where: b }), /--forget-old/);
  site.body = text(h, "off.jwt");
  await on({ home: h, where: b });
  assert.equal((await check({ home: h })).go, true);
});

test("an on with an end runs out", async (t) => {
  const h = home(t);
  await init({ home: h });
  await on({ home: h, seconds: 3600 });
  const now = Date.now() / 1000;
  assert.match((await check({ home: h, now })).why, /^on until \d{4}-\d\d-\d\d \d\d:\d\d, round 2/);
  assert.match((await check({ home: h, now: now + 3601 })).why, /ran out/);
});

test("another computer that follows doesn't take an on from before it was told", async (t) => {
  const h = home(t), far = home(t), place = path.join(folder(t), "shared.jwt");
  await init({ home: h, where: place });
  const old = fs.readFileSync(place);
  const { source, key, round } = await on({ home: h });
  const current = fs.readFileSync(place);
  fs.writeFileSync(place, old);
  follow({ home: far, where: source, key, round });
  stops(await check({ home: far }), "older");
  fs.writeFileSync(place, current);
  assert.equal((await check({ home: far })).go, true);
  assert.equal(fs.existsSync(path.join(far, "key.json")), false);
});

test("no switch, or a memory that was taken away, stops", async (t) => {
  const h = home(t);
  stops(await check({ home: h }), "no-switch");
  await init({ home: h });
  await assert.rejects(init({ home: h }), /already/);
  fs.rmSync(path.join(h, "seen"), { recursive: true });
  stops(await check({ home: h }), "error");
});

test("the key stays: private file, never printed, never sent", async (t) => {
  const h = home(t), site = await web(t), env = envOf(h);
  const cli = path.join(DIR, "off-switch.mjs");
  let said = "";
  for (const args of [["init", site.url], ["status"], ["off"], ["on", "--for", "8h"], ["check"]]) {
    const r = await run([cli, ...args], { env });
    said += r.stdout + r.stderr;
    site.body = text(h, "switch.jwt");
  }
  const { d, x } = keyOf(h);
  if (process.platform !== "win32") assert.equal(fs.statSync(path.join(h, "key.json")).mode & 0o777, 0o600);
  assert.ok(said.includes(x) && !said.includes(d));
  assert.ok(site.asked.length > 0);
  for (const r of site.asked) {
    assert.equal(r.method, "GET");
    const sent = r.url + JSON.stringify(r.rawHeaders);
    assert.ok(!sent.includes(d) && !sent.includes(x) && !("content-length" in r.headers));
  }
  for (const name of ["switch.jwt", "off.jwt", "config.json", "cache.json"]) assert.ok(!text(h, name).includes(d));
});

test("the command answers go with exit code 0 and stop with 1", async (t) => {
  const h = home(t), env = envOf(h), cli = path.join(DIR, "off-switch.mjs");
  await run([cli, "init"], { env });
  const go = await run([cli, "check"], { env });
  assert.deepEqual([go.code, go.stdout.slice(0, 3)], [0, "go:"]);
  await run([cli, "off"], { env });
  const no = await run([cli, "check"], { env });
  assert.deepEqual([no.code, no.stdout.slice(0, 5)], [1, "stop:"]);
  assert.equal((await run([cli, "on", "--for", "tomorrow"], { env })).code, 1);
  assert.equal((await run([cli, "check"], { env })).code, 1);
});

// opencode, a stand-in made from https://opencode.ai/docs/build/plugins/server.md and its page on version 1: the hook
// is awaited before the tool runs, and an error thrown in it refuses the call.
for (const version of [2, 1]) {
  test(`opencode ${version}: the tool doesn't run when off`, async (t) => {
    const h = home(t);
    await init({ home: h });
    const was = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
    Object.assign(process.env, envOf(h));
    t.after(() => {
      for (const [k, v] of Object.entries(was)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
    });
    const plugin = (await import(pathToFileURL(path.join(DIR, "opencode.js")).href)).default;
    assert.equal(typeof plugin.id, "string");
    let before;
    if (version === 2) {
      await plugin.setup({ tool: { hook: async (name, f) => { if (name === "execute.before") before = f; } } });
    } else {
      const f = (await plugin.server({}))["tool.execute.before"];
      before = (e) => f({ tool: e.tool, sessionID: e.sessionID, callID: e.id }, { args: e.input });
    }
    const ran = [];
    const call = async () => {
      const event = { tool: "bash", codemode: false, sessionID: "s", agent: "build", messageID: "m", id: "c",
        input: { command: "ls" } };
      await before(event);
      ran.push(event.input);
    };
    await call();
    assert.deepEqual(ran, [{ command: "ls" }]);
    off({ home: h });
    await assert.rejects(call, /switched off on this computer/);
    assert.equal(ran.length, 1);
  });
}
