// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// How long does one check hold an action up? Prints the fastest, the middle and the slowest of
// 40 runs, in milliseconds.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { check, init } from "../off-switch.mjs";

const dir = fs.mkdtempSync(path.join(tmpdir(), "off-switch-time-"));
const home = path.join(dir, ".off-switch");
await init({ home });
const env = { ...process.env, HOME: dir, USERPROFILE: dir };
const cli = path.join(import.meta.dirname, "..", "off-switch.mjs");

async function measure(what, once) {
  const ms = [];
  for (let i = 0; i < 40; i++) {
    const t = performance.now();
    await once();
    ms.push(performance.now() - t);
  }
  ms.sort((a, b) => a - b);
  console.log(`${what.padEnd(46)} ${[0, 20, 39].map((i) => ms[i].toFixed(1).padStart(6)).join(" ")}`);
}
const node = (...args) => execFileSync(process.execPath, args, { env });
await measure("node that does nothing", () => node("-e", "0"));
await measure("off-switch check, a new process each time", () => node(cli, "check"));
await measure("opencode: the check inside its own process", () => check({ home }));
fs.rmSync(dir, { recursive: true, force: true });
