<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# The owner's off switch for tools that run on Node

It is Saturday evening and you are at dinner. On the computer at home your coding agent has misunderstood you and is
deleting the wrong folder. You have a phone in your hand, and the only way to stop the agent is to drive home.

This is a switch for that evening. It stops **your own agent**, nobody else's. Before each action the agent's tool
reads a small file that you signed. When the file says "off", the action is refused.

```sh
node off-switch.mjs init     # makes your key and the switch, which starts as "on"
node off-switch.mjs off      # the agent's next action is refused
node off-switch.mjs on       # it may work again
```

This is the same switch as the Hermes plugin in the folder above, for tools that run on Node 20 or later. Write the
commands in this folder.

**What it can't do**

- An agent that may change its own settings can take the switch out, and one that can read your files can use your key.
  Keep the key on a computer where the agent doesn't run (`follow`, below), or run the agent as another user.
- An action that has already started runs to its end. A refused agent may ask the model again until its turn ends, and
  that costs money.
- A phone can switch it off, once you have set up a place for it (below). Switching on takes the computer with the key.
- A file on a network disk that hangs holds the tool up for as long as the disk hangs. The action doesn't run.
- It guards the actions your tool asks it about, and no tool asks about all of them, see below.

Nothing is sent to us. There is no account and no server of ours, and your key stays in `~/.off-switch`.

## Connect your agent

> **The connection for opencode has not been run in the real opencode.** Its tests use the input that opencode
> documents. Try it once yourself: type `off`, ask the agent to list a folder, and see that it is refused.

For Hermes Agent, use the plugin [in the folder above](../README.md). It needs no Node.

**opencode** (version 2, or 1.18.29 and later). Add this folder to `opencode.json`, then restart opencode:

```json
{ "plugins": ["/full/path/to/off-switch/node"] }
```

In version 1 the line is `"plugin": ["file:///full/path/to/off-switch/node"]`. opencode asks the switch before every
tool it runs itself, and an error in the switch refuses the call. Some things get past it: a search that the model's
own provider runs, a command that you type yourself, and in version 2 a waiting script that opencode takes up again
after a restart. If the plugin doesn't load, opencode carries on without it and nothing is refused.

## Stop it from your phone

You need a place that your phone can write to and the agent's computer can read: a web address of your own, or a file
in a folder that your devices share. Share the folder, never the single file: we put a new file in the place of the old
one, and a hard link, or a Docker mount of that one file, keeps the old "on" for ever.

```sh
node off-switch.mjs on --at https://example.org/my-switch.jwt
```

The command makes two files and tells you where they are. The address must answer by itself: we don't follow a
redirect to another one. Upload `switch.jwt` to the address and keep `off.jwt` on your phone. On the bad evening you
put `off.jwt` in the place of the other one. If you can't find it, write anything else into the file at the address.
That stops the agent just as fast, only it isn't remembered. Deleting the file works too, but it takes five minutes.

To let the agent work again, run `on` at the computer with the key, upload the new `switch.jwt`, and take the new
`off.jwt` onto your phone.

**When you move the switch** with `on --at`, the old place gets an "off", so that no computer goes on obeying a file
that nobody changes any more. We can't write to an old web address, so there the command wants to see your "off"
first, or `--forget-old` if nobody else reads it.

**On other computers**, run `follow`, not `init`. `status`, on the computer with the key, prints the whole line. The key
isn't copied, so those computers can obey the switch and can't turn it on. If you type `init` there by mistake, with the
same file or address, it is refused.

**An `off` stays until the same user types `on` on the same computer.** An "on" from anywhere else doesn't lift it. On a
computer without the key, `off` stops only the agents of your user there, and says so. `on` lifts it there again, and
then the switch counts. Another user on the same computer counts as another computer.

The code 0 of `off` means that the switch says off. It can't tell whether your tool asks the switch. With a web address
it is 1, because other computers go on until you have uploaded the file.

**If you lose the key**, `off` still works on the computer that had it, and `on` doesn't. Delete `~/.off-switch` and the
file at the shared place, then start again with `init`.

**How fast it is.** A file on the same computer counts for the very next action. A web address is asked at most every
30 seconds, so an "off" takes up to 30 seconds, plus the time your web host shows an old copy. For files on GitHub
that can be five minutes more. A check takes less than a millisecond inside opencode or Hermes. The command
`off-switch check` takes about 50, most of it Node starting. `node test/time.mjs` measures it on your computer.

## When it stops the agent

- The file says "off".
- Your user typed `off` on this computer, and hasn't typed `on` there since.
- What lies there isn't signed with your key, or it is for another switch. A photo or a folder is such a case. This
  stops at once.
- The file is an "on" from before the last file this computer saw.
- Nothing could be read for five minutes, or never. An address that hangs is given up after four seconds, and that
  counts as not read.
- The "on" had an end (`on --for 8h`) and the time is over.
- The check itself fails, for example because its folder is gone.

## What we thought about

**Somebody puts an old "on" back.** Each `on` starts a new round with a number, and the round is signed. A computer
that has seen the "off" of round 3 needs an "on" of round 4. Only your key can make one.

**The "off" on your phone is older than the "on".** Within a round "off" always wins, whichever was signed first. No
date is compared, so a wrong clock can't mix them up. An "off" from an earlier round still stops the agent, but only
while it lies there: whoever runs the address could put the current "on" back. That's why each `on` gives you a new
one.

**Somebody else runs the web address.** They can stop your agent whenever they like. They can't make an "on". They can
keep showing the old "on" and hide your "off" from you, and no signature helps against that. Use an address you trust,
and check with `status` from another computer. With `on --for 8h` such a trick ends after eight hours at the latest.

**A wrong clock.** The clock is used for the 30 seconds, the five minutes and `--for`. If it was set back, the copy on
this computer doesn't count and the file is read again. A clock that is behind makes `--for` last longer.

**A computer that has never seen the switch** has no memory of earlier rounds. The number at the end of the `follow`
line gives it one.

The file has the format of RFC 10100 (Token Status List) with one status bit, so other programs that know the format
can read your switch. The round number is our own addition, and they won't check it.

## Take it out

Remove the line from `opencode.json` first, then delete `~/.off-switch`. If you delete the folder first, the agent
stays stopped.

## Tests

`npm test` runs the rules, and `npm run faults` takes each rule out once and checks that a test notices.

AINRA, the project this comes from, gives AI agents a passport that says who stands behind them and can be withdrawn;
the switch works without it.
