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
hermes plugins install AINRA-organization/off-switch --enable && hermes off-switch init
hermes off-switch off     # the next action of each agent that has the plugin is refused
hermes off-switch on      # they may work again
```

The first line installs the plugin and makes your key and the switch, which starts as "on". A gateway that is running
loads the plugin by itself, also into chats that are open. If Hermes prints that the gateway has to be restarted, do
that. **Between `install` and `init` everything is refused**, and the refusal says why.

**To see it stop an agent**, give one a job that takes a while, and type `hermes off-switch off` in a second terminal:

```sh
hermes chat -q "Run the command date twenty times, one call at a time, and wait five seconds after each."
```

`hermes off-switch status` then says that the agent was refused. Type `hermes off-switch on` afterwards. Until an agent
has had its first chat with the plugin, `off` calls it UNKNOWN and ends with the code 1, because it can't know yet
whether that agent has loaded it.

## What it can't do

- An agent that has a terminal under your own user can change its settings, take the plugin out, or use your key. This
  is for an agent that went wrong, and it won't hold one that works against you. It helps to keep the key on another
  computer (`follow`, below).
- A command that is already running goes on, also one that the agent started in the background.
- A timer job that only runs a script (`--no-agent`) has no agent in it, so nothing asks the switch.
- Hermes loads plugins for each agent separately. **An agent without this plugin doesn't stop.** `off` and `status` list
  all agents of this Hermes, and say for each one whether its config has the plugin and when it last asked the switch.
  Where it is missing: `hermes -p <agent> plugins install AINRA-organization/off-switch --enable`. An agent that you
  make with `--clone` gets it by itself. `off` ends with the code 0 only when each agent has asked the switch since its
  plugin and config last changed, and no other computer waits for an upload. It can't tell two chats of one agent apart:
  a chat that was open before the plugin, and hasn't loaded it, goes on unseen when a newer one has asked. It doesn't
  know the agents of other computers either.
- **Don't count on an agent that still has plugin 0.1.** It goes on when Hermes was started with `OFF_SWITCH_HOME`, or
  after an "on" from another computer that has a copy of your key. `off` and `status` name it. To update it:
  `hermes -p <agent> plugins update off-switch`.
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
  time, and typed `hermes off-switch off`. We did this twice. The command took 3 and 5 seconds on a busy computer, most
  of it Hermes starting. All five were refused at their next action, the last one at most 1.3 seconds after the command
  was done. Within another second or so the model was asked for the last time.
- From the line with `install` and `init` to a chat that had stopped, it took 39 seconds. The plugin came from a copy on
  the same computer, so the time for the download isn't in there. A chat that was open before had the plugin at once.
- We typed `off` in the middle of a command. The command ran to its end, and the next one was refused.
- A script that an agent had started with `execute_code` was refused in the middle, at its next call of a tool.
- With `hermes pause` in the same place, the sub-agent went on: four more actions in five seconds.
- With the switch at a web address, the sub-agent was refused 19 seconds after the new file was there, and 22 in another
  try.
- A photo in the place of the file stopped a session at its next action. An address that sends one line a second held a
  new turn up for a second, and then the turn was refused.
- With an address that never ended its answer, a chat went on working for the five minutes, with a wait of about four
  seconds every ten, and then it was refused. The server saw each connection closed after four to five seconds.
- Two closed boxes shared one folder, in place of two computers. `init` was refused in the second one, `follow` worked,
  and an `off` in the first one stopped a chat in the second one. An `off` in the second one stopped only that one.
- An agent with plugin 0.1 and one with 0.2 worked on a computer without the key. After an `off` there, both were
  refused. When Hermes had been started with `OFF_SWITCH_HOME`, the one with 0.1 went on, and `off` said so.
- On a computer without the key we typed `off`, after the owner had switched off and on without this computer reading
  it. Each new chat there was refused, also after the owner's next `off` and `on`, until we typed `on` there.

We haven't tried it on a Mac or on Windows, and not with a real model.

## From your phone

You need a place that your phone can write to and Hermes can read: a web address of your own, or a file in a folder
that your devices share. **Share the folder, never the single file.** We put a new file in the place of the old one. A
hard link, or a Docker mount of that one file, keeps the old "on" for ever.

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

To let Hermes work again, run `on` at the computer with the key, upload the new `switch.jwt`, and take the new `off.jwt`
onto your phone. When the place is a link and your phone wrote something else than a switch behind it, `on` refuses
until you have emptied that file. The old one still stops Hermes, but whoever runs the address could undo it.

**On other computers**, install the plugin and run `follow`, not `init`. `hermes off-switch status`, on the computer
with the key, prints the whole line. The key isn't copied, so those computers can obey the switch and can't turn it on.

**An `off` stays until the same user types `on` on the same computer.** An "on" from anywhere else doesn't lift it. On a
computer without the key, `off` stops only the agents of your user there, and the command says that the others may go
on. `on` lifts it there again, and then the switch itself counts: when that says "off", the agents stay stopped. Agents
of another user on the same computer count as another computer: they need `follow` too, and an `off` typed as you
doesn't stop them if the key isn't there.

**If you type `init` there by mistake**, with the same file or address, the command refuses and tells you about
`follow`. A second key would write over your switch, and all your computers would stop. It can only refuse what it can
read at that moment, so upload your `switch.jwt` first.

**When you move the switch** with `on --at`, the old place gets an "off", so that no computer goes on obeying a file
that nobody changes any more. Run the new `follow` line on each of them. We can't write to an old web address, so
there the command wants to see your "off" first, or `--forget-old` if nobody else reads it.

`hermes off-switch on --for 8h` turns it on for eight hours. After that it is off by itself.

**If you lose the key**, `off` still works on the computer that had it, and `on` doesn't. You then delete
`~/.off-switch` and the file at the shared place, run `init` again, and run the new `follow` line on the others.

## When it stops an agent

- The file says "off", or the "on" had an end and the time is over.
- Your user typed `off` on this computer, and hasn't typed `on` there since.
- What lies there isn't signed with your key, or it is for another switch. A photo, a folder or a file that is far too
  long is such a case. This stops at once.
- The file is an "on" from before the last file this computer saw. An old "on" can't undo an "off".
- Nothing could be read for five minutes, or never.
- The check itself fails or hangs. Hermes refuses the action then too.

An address that hangs, or sends its answer drop by drop, holds an action up for four seconds. Then we close the
connection, and it counts as not read. A file on a network disk that hangs is treated the same way, but there the
attempt itself can't be ended. No more than about eight of them are left hanging.

A wrong clock can't turn an "off" into an "on". It can make the time of `on --for` longer or shorter. When the clock is
set back, the last answer doesn't count any more and the switch is read again.

Whoever runs the web address can stop your agents, and can hide your "off" from you by showing the old file. They
can't turn anything on. So use an address you trust.

## What it touches

- It reads the one file or address that you name, and once more for `init`, `on --at`, `status`, `follow`, and an `on`
  that lifts the `off` of one computer. The request goes to that address only, never on to another one, and carries
  nothing about you or your work. Plain http is allowed only for a server on the same computer, and no proxy is asked
  for that. For https it uses the proxy that your system names, if there is one.
- `off`, `status` and `follow`, and an `on` that lifts the `off` of one computer, read which plugins are switched on in
  the `config.yaml` of each agent of this Hermes, and the version of this one in its `plugin.yaml`. They show nothing
  else from them and change nothing.
- `init` and `on` write to the place you name, and `on --at` writes an "off" to the old place. They refuse a place where
  somebody else's switch lies, a new place where another file lies, and every place in `~/.off-switch` but the switch
  itself. Behind a link they write only when a switch or an empty file lies there, and so does `off`.
- It keeps the key, the switch and what it has seen in `.off-switch` in your user's home folder, one folder for all
  agents of your user. This is outside Hermes' own folder. `OFF_SWITCH_HOME` no longer moves it. The commands read it
  only to warn you about a switch there. The key file can be read by your user only and is never sent. The switch at a
  shared place can be read by every user of the computer.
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
  and ten of the faults need a Hermes installation, so the CI skips them.
- Security reports: see [SECURITY.md](SECURITY.md). The licence is Apache-2.0 or MIT, as you prefer.

The file has the format of RFC 10100 (Token Status List). AINRA, the project this comes from, gives AI agents a
passport that says who stands behind them and can be withdrawn; the switch works without it.
