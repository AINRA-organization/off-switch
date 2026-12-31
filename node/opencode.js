// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// The plugin for opencode. An error thrown in the hook before a tool runs refuses that call. Version 2 reads `id` and
// `setup`; version 1 (from 1.18.29) reads `server`.
import { check, refusal } from "./off-switch.mjs";

async function gate() {
  const verdict = await check();
  if (!verdict.go) throw new Error(refusal(verdict));
}

export default {
  id: "off-switch",
  async setup(ctx) { await ctx.tool.hook("execute.before", gate); },
  async server() { return { "tool.execute.before": gate }; },
};
