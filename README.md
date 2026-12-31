<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Off switch for Hermes

You are at dinner. Hermes writes to you that it is cleaning up the repository, and it has misunderstood which one. You
type `/stop`, and the chat goes quiet. At home a board worker and last night's timer job are still going, with your
files and your accounts. You type `hermes pause` over a remote shell, and they still go on, because pause lets running
work finish.

This plugin stops **your own Hermes**, nobody else's. Before every action, each agent reads a small file that you
signed. When the file says "off", the action is refused, in the middle of its work. Once you have set up a place that
your phone can write to, the phone can switch it off. Switching it on again takes the computer with your key.

```sh
hermes plugins install AINRA-organization/off-switch --enable    # then restart the gateway
hermes off-switch init    # makes your key and the switch, which starts as "on"
hermes off-switch off     # the next action of each agent that has the plugin is refused
hermes off-switch on      # they may work again
```

**Until you have run `init`, the plugin refuses everything and tells you so.** A switch that can't be read stops.

## What it can't do

- An agent that has a terminal under your own user can change its settings, take the plugin out, or use your key. This
  is for an agent that went wrong, and it won't hold one that works against you. It helps to keep the key on another
  computer (`follow`, below).
- A command that is already running goes on, also one that the agent started in the background.
- A timer job that only runs a script (`--no-agent`) has no agent in it, so nothing asks the switch.
- Hermes loads plugins for each agent separately. **An agent without this plugin doesn't stop.** `off` and `status`
  list all agents of this Hermes, and say for each one whether its config has the plugin and when it last asked the
  switch. Where it is missing: `hermes -p <agent> plugins install AINRA-organization/off-switch --enable`. An agent
  that you make with `--clone` gets it by itself.
- A refused agent may ask the model again, and again, until its turn ends, and that costs money. Only the next turn is
  refused before it asks a model. `/stop` ends a turn.
- On the optional Codex runtime, Codex runs commands and edits files by itself, and Hermes' plugins aren't asked about
  those. `--safe-mode` loads no plugins at all.

## What Hermes already has

| | running work | new work | from the phone |
|---|---|---|---|
| `/stop` | ends the turn of that chat and what it started | goes on | in that chat |
| `hermes pause` or `/pause` | goes on to its end | timers, board and new turns are held | in a chat |
| this plugin | each agent's next action is refused | each new turn is refused | on several computers at once |

Use `hermes pause` as well. With our switch off, the timers and the board still start new runs, and each one is
refused before it asks a model. Pause keeps them from starting.

## What we tried

In Hermes 1.1.2 on Linux, in a closed box, with a small program in place of the model that keeps asking for the next
action:

- We had a session with a sub-agent, a timer job, and two board workers (one of them another agent) at work at the same
  time, and typed `hermes off-switch off`. The command took about 5 seconds on a busy computer, most of it Hermes
  starting. All five were refused at their next action, the last one 1.3 seconds after the command was done. A second
  later the model was asked for the last time.
- A script that an agent had started with `execute_code` was refused in the middle, at its next call of a tool.
- With `hermes pause` in the same place, the sub-agent went on: four more actions in five seconds.
- With the switch at a web address, the sub-agent was refused 22 seconds after the new file was there.
- A photo in the place of the file stopped a session at its next action. An address that sends one line a second held a
  new turn up for a second, and then the turn was refused.

We haven't tried it on a Mac or on Windows, and not with a real model.

## From your phone

You need a place that your phone can write to and Hermes can read: a web address of your own, or a file in a folder
that your devices share.

```sh
hermes off-switch on --at https://example.org/my-switch.jwt
```

The address must answer by itself with the file. When it sends us on to another address, we don't go there, and the
switch counts as not read. Many share links do that.

The command tells you where it put two files. Upload `switch.jwt` to the address and keep `off.jwt` on your phone. On
the bad evening you put `off.jwt` in the place of the other one. If you can't find it, write anything else into the
file at the address. That stops Hermes just as fast, only it isn't remembered.

A web address is asked at most every 30 seconds, or every ten while it doesn't answer, so an "off" takes up to 30
seconds, plus the time your web host shows an old copy. For files on GitHub that can be five minutes more. When the
address can't be reached, the last answer counts for five minutes, and then the agents stop. After an "off", an agent
asks for a new "on" every 30 seconds and gives a slow address one second. If that wasn't enough, it asks again ten
seconds later and waits up to four. Until the new "on" is there, every action is refused.

To let Hermes work again, run `on` at the computer with the key, upload the new `switch.jwt`, and take the new
`off.jwt` onto your phone. The old one still stops Hermes, but whoever runs the address could undo it.

**On other computers**, `on --at` prints a line that starts with `hermes off-switch follow`. Install the plugin there
and run that line. The key isn't copied, so those computers can obey the switch and can't turn it on.

**When you move the switch** with `on --at`, the old place gets an "off", so that no computer goes on obeying a file
that nobody changes any more. Run the new `follow` line on each of them. We can't write to an old web address, so
there the command wants to see your "off" first, or `--forget-old` if nobody else reads it.

`hermes off-switch on --for 8h` turns it on for eight hours. After that it is off by itself.

## When it stops an agent

- The file says "off", or the "on" had an end and the time is over.
- What lies there isn't signed with your key, or it is for another switch. A photo, a folder or a file that is far too
  long is such a case. This stops at once.
- The file is an "on" from before the last file this computer saw. An old "on" can't undo an "off".
- Nothing could be read for five minutes, or never.
- The check itself fails or hangs. Hermes refuses the action then too.

Whoever runs the web address can stop your agents, and can hide your "off" from you by showing the old file. They
can't turn anything on. So use an address you trust.

## What it touches

- It reads the one file or address that you name. The request goes to that address only, never on to another one, and
  carries nothing about you or your work. Plain http is allowed only for a server on the same computer, and no proxy
  is asked for that. For https it uses the proxy that your system names, if there is one.
- `off` and `status` read which plugins are switched on in the `config.yaml` of each agent of this Hermes. They show
  nothing else from it and change nothing.
- `init` and `on` write to the place you name, and `on --at` writes an "off" to the old place. They refuse a new place
  where another file lies, and every place in `~/.off-switch` but the switch itself.
- It keeps the key, the switch and what it has seen in `~/.off-switch`, one folder for all agents of your user. This
  is outside Hermes' own folder. The key file can be read by your user only and is never sent.
- It has no account, no telemetry and no server of ours. It doesn't update itself and adds no packages.
- It hooks in before each tool call (`pre_tool_call`) and before each turn (`pre_llm_call`). It never approves
  anything: when the switch is on, Hermes' own approvals go on as before.

## Take it out

`hermes plugins remove off-switch`, for each agent that has it. Then delete `~/.off-switch`. If you delete the folder
first, the agents stay stopped.

## The rest of this repository

- `node/` has the same switch for tools that run on Node, and a connection for opencode. That connection has not been
  run in the real opencode. The Hermes plugin doesn't use this folder.
- `tests/` has the tests. `python3 -m unittest tests/hermes_switch_test.py` runs the rules, and `python3
  tests/hermes_faults.py` takes each rule out once and checks that a test notices. `tests/cases.json` lists what may
  lie at the place of a switch, with the one answer that Python and Node must both give. `tests/hermes_plugin_test.py`
  and four of the faults need a Hermes installation, so the CI skips them.
- Security reports: see [SECURITY.md](SECURITY.md). The licence is Apache-2.0 or MIT, as you prefer.

The file has the format of RFC 10100 (Token Status List). AINRA, the project this comes from, gives AI agents a
passport that says who stands behind them and can be withdrawn; the switch works without it.
