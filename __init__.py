# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The owner's off switch for their own Hermes: a gate before every tool call and before every turn."""

from __future__ import annotations

from contextlib import suppress
from pathlib import Path

from ruamel.yaml import YAML

from hermes_sdk import CliArgument, CliContext, CliResult, HookContext, Plugin, tool, turn
from hermes_sdk.hooks import BlockTurn, ToolBlock, ToolProposed, TurnInput
from hermes_sdk.services import Services

from . import switch

plugin = Plugin()


def _ask(services: Services) -> switch.Verdict:
    verdict = switch.check(switch.default_home())
    with suppress(OSError):  # only `status` reads it
        switch.asked(switch.default_home(), Path(services.profile_home), verdict)
    return verdict


@plugin.on(tool.before_call)
def before_action(ctx: HookContext, event: ToolProposed) -> ToolBlock | None:
    verdict = _ask(ctx.services)
    if verdict.go:
        return None  # no opinion: Hermes' own approvals go on as before
    return ToolBlock(
        f"Refused by the owner's off switch: {verdict.why}. Only the owner can turn this agent back on. "
        "Don't look for another way. Tell the user, and end your turn.")


@plugin.on(turn.before_start)
def before_turn(ctx: HookContext, event: TurnInput) -> BlockTurn | None:
    verdict = _ask(ctx.services)
    return None if verdict.go else BlockTurn(f"This agent is stopped by the owner's off switch: {verdict.why}.")


# ---- hermes off-switch ... -------------------------------------------------------------------------------------------


def _agents(ctx: CliContext) -> dict[str, Path]:
    """Every agent of this Hermes with its folder. The first one lives in the root, the others in profiles/."""
    active, home = ctx.services.profiles.active, Path(ctx.services.profile_home)
    root = home if active == "default" else home.parent.parent
    return {n: root if n == "default" else root / "profiles" / n for n in ctx.services.profiles.names}


def _has_plugin(agent_home: Path, plugin_id: str) -> bool | None:
    """Does the agent's config switch this plugin on, and is it there? None when the config can't be read."""
    try:
        config = YAML(typ="safe").load((agent_home / "config.yaml").read_text(encoding="utf-8-sig")) or {}
        plugins = config.get("plugins") or {}
        named = plugin_id in (plugins.get("enabled") or []) and plugin_id not in (plugins.get("disabled") or [])
        return named and (agent_home / "plugins" / plugin_id / "plugin.yaml").exists()
    except FileNotFoundError:
        return False  # without a config no plugin is switched on
    except Exception:
        return None


def _version(agent_home: Path, plugin_id: str) -> str:
    try:
        text = (agent_home / "plugins" / plugin_id / "plugin.yaml").read_text(encoding="utf-8-sig")
        return str(YAML(typ="safe").load(text)["version"])
    except Exception:
        return "unknown"


def _changed(agent_home: Path, plugin_id: str) -> float:
    """When the agent's config or its copy of this plugin changed last. A copied file may keep an old date, but the
    system's own date for it (ctime) is new."""
    files = [agent_home / "config.yaml", *(agent_home / "plugins" / plugin_id / name for name in
                                           ("plugin.yaml", "__init__.py", "switch.py"))]
    return max((max(f.stat().st_mtime, f.stat().st_ctime) for f in files if f.exists()), default=0)


def _tell_agents(ctx: CliContext, home: Path) -> tuple[list[str], bool]:
    """A line for each agent, and whether all of them stop."""
    off, agents = switch.is_off(home), _agents(ctx)
    has = {name: _has_plugin(folder, ctx.plugin_id) for name, folder in agents.items()}
    lines = ["The agents of this Hermes:"]
    two = switch.elsewhere(home)
    known = [switch.describe(n, has[n], *switch.last_asked(home, folder), off, _version(folder, ctx.plugin_id),
                             _changed(folder, ctx.plugin_id)) for n, folder in agents.items()]
    lines += [line for line, _ in known]
    if False in has.values():
        lines.append("To give an agent the switch: "
                     "hermes -p <agent> plugins install AINRA-organization/off-switch --enable")
    return lines + ([two] if two else []), bool(known) and not two and all(stops for _, stops in known)


def _answer(act) -> CliResult:
    try:
        lines, status = act(switch.default_home())
    except (OSError, ValueError) as e:
        return CliResult(f"off-switch: {e}", 1)
    return CliResult("\n".join(lines), status)


def _tell_round(home: Path, cfg: dict) -> list[str]:
    if cfg["source"] == str(home / "switch.jwt"):
        return ["It works on this computer only. For your phone: hermes off-switch on --at <place>"]
    lines = []
    if switch.is_web(cfg["source"]):
        lines += [f"Upload this file:  {home / 'switch.jwt'}", f"to this address:   {cfg['source']}"]
    instead = " in place of the old one" if cfg["round"] > 1 else ""
    return [*lines, f'Keep this "off" file on your phone{instead}: {home / "off.jwt"}', *_tell_follow(cfg)]


# "This computer" is always one user of it, because the folder is in the user's home folder.
STAYS = ("It stays off until you type `hermes off-switch on` here, as the same user. An \"on\" from anywhere else "
         "doesn't lift it. Agents of other users of this computer aren't touched by what you type here.")


def _tell_state(ctx: CliContext, home: Path) -> tuple[list[str], int]:
    verdict = switch.check(home, fresh=True)
    lines = [f"{'go' if verdict.go else 'stop'}: {verdict.why}"]
    if switch.is_held(home):
        lines.append(STAYS)
    if verdict.code in ("no-switch", "error"):
        return lines, 1
    return lines + _tell_agents(ctx, home)[0] + _tell_place(home), 0 if verdict.go else 1


def _tell_place(home: Path) -> list[str]:
    cfg = switch.config(home)
    if not switch.has_key(home):
        if (home / "off.jwt").exists():
            return [f"The key is gone ({home / 'key.json'}). `off` still works, and `on` doesn't. If you have no copy "
                    f"of the key: {switch.AGAIN.format(home)}."]
        return [f"The switch lies at {cfg['source']}, and the key is on another computer. Only there `on` "
                "turns it on. `off` stops your agents on this computer and no others, and `on` lifts that again."]
    if cfg["source"] == str(home / "switch.jwt"):
        return []
    return [f"The switch lies at {cfg['source']}, and the key is on this computer.", *_tell_follow(cfg)]


def _tell_follow(cfg: dict) -> list[str]:
    return ["To obey this switch on another computer:",
            f"  hermes off-switch follow {cfg['source']} {cfg['key']} {cfg['round']}"]


@plugin.cli_command("off-switch", "The owner's off switch for this Hermes")
def show(ctx: CliContext, args) -> CliResult:
    return _answer(lambda home: _tell_state(ctx, home))


@plugin.cli_command("off-switch status", "Read the switch now, and say which agents it works in")
def status(ctx: CliContext, args) -> CliResult:
    return show(ctx, args)


@plugin.cli_command("off-switch init", "Make the key and the switch, which starts as on", arguments=(
    CliArgument("place", optional=True, help="an https address of yours, or a file in a folder your devices share"),))
def init(ctx: CliContext, args) -> CliResult:
    def act(home):
        cfg = switch.init(home, args["place"])
        return [f"The switch is on. Your key is in {home} and stays there.", *_tell_round(home, cfg)], 0
    return _answer(act)


@plugin.cli_command("off-switch off", "Refuse the next action of each agent that has this plugin")
def off(ctx: CliContext, args) -> CliResult:
    def act(home):
        cfg, only_here = switch.off(home)
        lines = ["Off. An agent that asks this switch is refused at its next action."]
        if only_here:
            lines = [f"Off for your user on this computer only: {only_here}.",
                     'Other computers that obey this switch may go on. To stop them too, put the "off" file from your '
                     f"phone at {cfg['source']}, or write any other text into the file there."]
        agents, all_stop = _tell_agents(ctx, home)
        lines += [STAYS, *agents,
                  "A command that is already running goes on. `hermes pause` also holds the timers and the board."]
        if not only_here and not switch.has_key(home):
            lines += _tell_place(home)
        if switch.is_web(cfg["source"]) and not only_here:
            lines.append(f"Other computers go on until you have uploaded {home / 'switch.jwt'} to {cfg['source']}")
        if not all_stop:
            lines.insert(1, "NOT EVERY AGENT STOPS FOR SURE, see below.")
        # 0 only when it is known that everybody stops
        return lines, 1 if only_here or switch.is_web(cfg["source"]) or not all_stop else 0
    return _answer(act)


@plugin.cli_command("off-switch on", "Let the agents work again", arguments=(
    CliArgument("--for", help="only for this time, like 30m, 8h or 2d"),
    CliArgument("--at", help="move the switch to this https address or file"),
    CliArgument("--forget-old", flag=True, help="move it although other computers may still follow the old place")))
def on(ctx: CliContext, args) -> CliResult:
    def act(home):
        if not (switch.has_key(home) or args["at"] or args["for"] or args["forget_old"]) and switch.lift(home):
            lines, status = _tell_state(ctx, home)
            return ["The `off` that you typed here is lifted. Now the switch itself counts:", *lines], status
        old = switch.config(home)["source"]
        cfg = switch.on(home, args["at"], switch.seconds(args["for"]) if args["for"] else None, args["forget_old"])
        first = 'The new "on" is ready. It counts when it is uploaded.' if switch.is_web(cfg["source"]) else \
            "The switch is on."
        moved = ["The old place says off now. Run `follow` on each computer that reads it."] \
            if old not in (cfg["source"], str(home / "switch.jwt")) and not args["forget_old"] else []
        there = [] if cfg["source"] == str(home / "switch.jwt") else \
            ["Where somebody typed `off` on another computer, it stays off until they type `on` there."]
        there += [two] if (two := switch.elsewhere(home)) else []
        return [first, *moved, *there, *_tell_round(home, cfg)], 0
    return _answer(act)


@plugin.cli_command("off-switch follow", "Obey a switch whose key is on another computer", arguments=(
    CliArgument("place"), CliArgument("key"), CliArgument("round", kind=int, optional=True)))
def follow(ctx: CliContext, args) -> CliResult:
    def act(home):
        switch.follow(home, args["place"], args["key"], 1 if args["round"] is None else args["round"])
        return _tell_state(ctx, home)
    return _answer(act)
