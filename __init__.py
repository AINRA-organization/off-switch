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
    verdict = switch.check()
    with suppress(OSError):  # after the check, so that "asked since the off" is true. Only `status` reads it.
        switch.asked(switch.default_home(), Path(services.profile_home))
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


def _tell_agents(ctx: CliContext, home: Path) -> list[str]:
    off_at, agents = switch.off_since(home), _agents(ctx)
    has = {name: _has_plugin(folder, ctx.plugin_id) for name, folder in agents.items()}
    lines = ["The agents of this Hermes:"]
    lines += [switch.describe(n, has[n], switch.last_asked(home, folder), off_at) for n, folder in agents.items()]
    if False in has.values():
        lines.append("To give an agent the switch: "
                     "hermes -p <agent> plugins install AINRA-organization/off-switch --enable")
    return lines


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
    return [*lines, f'Keep this "off" file on your phone{instead}: {home / "off.jwt"}',
            "To obey this switch on another computer:",
            f"  hermes off-switch follow {cfg['source']} {cfg['key']} {cfg['round']}"]


def _tell_state(ctx: CliContext, home: Path) -> tuple[list[str], int]:
    verdict = switch.check(home, fresh=True)
    lines = [f"{'go' if verdict.go else 'stop'}: {verdict.why}"]
    return lines + (_tell_agents(ctx, home) if verdict.code != "no-switch" else []), 0 if verdict.go else 1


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
        cfg = switch.off(home)
        lines = ["Off. An agent that asks this switch is refused at its next action.", *_tell_agents(ctx, home),
                 "A command that is already running goes on. `hermes pause` also holds the timers and the board."]
        if switch.is_web(cfg["source"]):
            lines.append(f"For the other computers, upload {home / 'switch.jwt'} to {cfg['source']}")
        return lines, 0
    return _answer(act)


@plugin.cli_command("off-switch on", "Let the agents work again", arguments=(
    CliArgument("--for", help="only for this time, like 30m, 8h or 2d"),
    CliArgument("--at", help="move the switch to this https address or file"),
    CliArgument("--forget-old", flag=True, help="move it although other computers may still follow the old place")))
def on(ctx: CliContext, args) -> CliResult:
    def act(home):
        cfg = switch.on(home, args["at"], switch.seconds(args["for"]) if args["for"] else None, args["forget_old"])
        first = 'The new "on" is ready. It counts when it is uploaded.' if switch.is_web(cfg["source"]) else \
            "The switch is on."
        moved = ["The old place says off now. Run `follow` on each computer that reads it."] \
            if args["at"] and not args["forget_old"] else []
        return [first, *moved, *_tell_round(home, cfg)], 0
    return _answer(act)


@plugin.cli_command("off-switch follow", "Obey a switch whose key is on another computer", arguments=(
    CliArgument("place"), CliArgument("key"), CliArgument("round", kind=int, optional=True)))
def follow(ctx: CliContext, args) -> CliResult:
    def act(home):
        switch.follow(home, args["place"], args["key"], 1 if args["round"] is None else args["round"])
        return _tell_state(ctx, home)
    return _answer(act)
