# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The plugin's two gates and its commands, in the test host of Hermes' own SDK.

Run it with the Python of a Hermes installation: python3 -m unittest tests/hermes_plugin_test.py"""

import importlib.util
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

PLUGIN = Path(os.environ.get("OFF_SWITCH_HERMES", Path(__file__).resolve().parent.parent))
try:
    from hermes_sdk import tool, turn
    from hermes_sdk.testing import FakeServices, TestHost
except ImportError:
    raise unittest.SkipTest("needs a Hermes installation") from None

spec = importlib.util.spec_from_file_location("off_switch_plugin", PLUGIN / "__init__.py",
                                              submodule_search_locations=[str(PLUGIN)])
plugin = sys.modules["off_switch_plugin"] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plugin)
switch = plugin.switch


class Gates(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        self.enterContext(mock.patch.dict(os.environ, HOME=folder.name, USERPROFILE=folder.name))
        agent = self.home / "agent"  # the one agent of this Hermes, with the plugin
        (agent / "plugins" / "off-switch").mkdir(parents=True)
        (agent / "plugins" / "off-switch" / "plugin.yaml").write_text("name: off-switch\nversion: 0.2.0\n")
        (agent / "config.yaml").write_text("plugins:\n  enabled: [off-switch]\n")
        services = FakeServices(session_id="s", profile_home=agent)
        self.host = self.enterContext(TestHost(plugin.plugin, services=services, plugin_id="off-switch"))

    def ask(self):
        call = {"tool_name": "terminal", "args": {"command": "ls"}, "session_id": "s"}
        begin = {"session_id": "s", "user_message": "hi", "conversation_history": [], "is_first_turn": True}
        (action,), (start,) = self.host.fire_hook(tool.before_call, call), self.host.fire_hook(turn.before_start, begin)
        return action, start

    def test_both_gates(self):
        action, start = self.ask()  # there is no switch yet
        self.assertIsNotNone(action, "the action goes through")
        self.assertIsNotNone(start, "the turn goes through")
        self.assertEqual((action["action"], start["action"]), ("block", "block"))
        self.assertIn("hermes off-switch init", action["message"])
        self.assertEqual(self.host.run_command("off-switch init").status, 0)
        self.assertEqual(self.ask(), (None, None))
        self.assertEqual(self.host.run_command("off-switch off").status, 0)  # it has asked
        for gate, answer in zip(("action", "turn"), self.ask()):
            with self.subTest(gate):
                self.assertEqual(answer["action"], "block")
                self.assertIn("switched off on this computer", answer["message"])
        self.assertEqual(self.host.run_command("off-switch status").status, 1)
        self.assertEqual(self.host.run_command("off-switch on", ["--for", "8h"]).status, 0)
        self.assertEqual(self.ask(), (None, None))
        self.assertEqual(self.host.run_command("off-switch status").status, 0)
        self.assertEqual(self.host.run_command("off-switch init").status, 1)

    def test_commands_and_agents_read_the_same_folder(self):
        # Hermes' background process has started long ago, without the variable that this terminal has.
        self.host.run_command("off-switch init")
        self.ask()
        with mock.patch.dict(os.environ, OFF_SWITCH_HOME=str(self.home / "elsewhere")):
            self.assertEqual(self.host.run_command("off-switch off").status, 0)
            self.assertIsNotNone(self.ask()[0], "off was typed, and the action goes through")
        self.assertIsNotNone(self.ask()[0], "off was typed, and the action goes through")

    def test_what_the_owner_reads(self):
        def said(command, *args):
            answer = self.host.run_command(f"off-switch {command}".strip(), list(args))
            return answer.status, answer.text

        shared, own = self.home / "shared.jwt", self.home / ".off-switch"
        self.assertRegex(said("off")[1], "no switch in .* yet.*hermes off-switch init")
        said("init")
        self.ask()
        self.assertNotIn("old place", said("on", "--at", str(shared))[1])  # nobody else has read the first one
        follow = f"  hermes off-switch follow {shared} "
        self.assertIn(follow, said("status")[1])
        self.assertIn("The old place says off now", said("on", "--at", str(self.home / "b.jwt"))[1])
        self.assertNotIn("old place", said("on", "--at", str(self.home / "b.jwt"))[1])
        said("on", "--at", str(shared))
        line = next(x for x in said("status")[1].splitlines() if x.startswith(follow))
        (own / "key.json").unlink()
        self.assertRegex(said("status")[1], "The key is gone .*`off` still works")
        self.assertEqual(said("off")[0], 0)
        shutil.move(own, self.home / "first-computer")
        status, text = said("init", str(shared))
        self.assertEqual(status, 1)
        self.assertRegex(text, "already a switch.*`follow`")
        said("follow", *line.split()[3:])
        self.assertIn("the key is on another computer", said("")[1])
        status, text = said("off")
        self.assertEqual(status, 1)
        self.assertRegex(text, "(?s)Off for your user on this computer only.*Other computers .* go on")
        self.assertRegex(text, "stays off until you.*as the same user")
        self.assertRegex(said("status")[1], "(?s)^stop: switched off on this computer.*as the same user.*other users")
        self.assertEqual(said("on", "--for", "8h")[0], 1)  # that needs the key
        self.assertIsNotNone(self.ask()[0])
        self.assertRegex(said("on")[1], "(?s)that you typed here is lifted.*stop: switched off by its owner")
        self.assertRegex(said("on")[1], "only the computer with the owner's key")
        shutil.rmtree(own / "seen")
        self.assertRegex(said("status")[1], "^stop: ")

    def test_off_ends_with_0_only_when_it_is_known(self):
        def off():
            answer = self.host.run_command("off-switch off")
            self.assertEqual("NOT EVERY AGENT STOPS" in answer.text, "UNKNOWN" in answer.text, answer.text)
            return answer.status

        def chat():
            self.host.run_command("off-switch on")
            self.ask()

        agent, own = self.home / "agent", self.home / ".off-switch"
        self.host.run_command("off-switch init")
        self.assertEqual(off(), 1)  # copied in and enabled by hand, and no chat has loaded it yet
        chat()
        self.assertEqual(off(), 0)
        for changed in ("config.yaml", "plugins/off-switch/plugin.yaml", "plugins/off-switch/switch.py"):
            chat()
            time.sleep(0.02)
            file = agent / changed
            file.touch()
            os.utime(file, (0, 0))  # a copy may keep its old date
            self.assertEqual(off(), 1, changed)
        chat()
        next((own / "agents").iterdir()).write_text("")  # plugin 0.1 in a chat that is still open leaves no time
        self.assertEqual(off(), 1)
        chat()
        with mock.patch.object(plugin, "_agents", lambda ctx: {}):
            self.assertEqual(self.host.run_command("off-switch off").status, 1)  # no agent found isn't "all stop"
        switch.init(self.home / "elsewhere")
        with mock.patch.dict(os.environ, OFF_SWITCH_HOME=str(self.home / "elsewhere")):
            self.assertEqual(self.host.run_command("off-switch off").status, 1)
        self.assertEqual(off(), 0)
        self.host.run_command("off-switch on", ["--at", "https://127.0.0.1:9/s.jwt"])
        answer = self.host.run_command("off-switch off")
        self.assertIn("go on until you have uploaded", answer.text)
        self.assertEqual(answer.status, 1)

    def test_status_and_off_name_an_agent_that_lost_the_plugin(self):
        # Two agents as they lie on a disk: the root and profiles/w9.
        root = self.home / "hermes"
        w9 = root / "profiles" / "w9"
        services = SimpleNamespace(profile_home=str(root), profiles=SimpleNamespace(names=("default", "w9"),
                                                                                   active="default"))
        ctx = SimpleNamespace(plugin_id="off-switch", services=services)
        for agent in (root, w9):
            (agent / "plugins" / "off-switch").mkdir(parents=True)
            (agent / "plugins" / "off-switch" / "plugin.yaml").write_text("name: off-switch\nversion: 0.2.0\n")
            (agent / "config.yaml").write_text("plugins:\n  enabled: [off-switch]\n")
        self.host.run_command("off-switch init")
        for agent in (root, w9):
            plugin._ask(SimpleNamespace(profile_home=str(agent)))
        self.assertNotIn("WON'T", plugin.show(ctx, {}).text)
        self.assertEqual(plugin.off(ctx, {}).status, 0)
        manifest = w9 / "plugins" / "off-switch" / "plugin.yaml"
        for text, line, stops in (("version: 0.1.0", "w9: WON'T STOP FOR SURE.*0.1.0.*-p w9 plugins update", 1),
                                  ("version: [", "w9: WON'T STOP FOR SURE.*can't be read.*-p w9 plugins update", 1)):
            manifest.write_text(text)
            said = plugin.off(ctx, {})
            self.assertRegex(said.text, line)
            self.assertEqual((said.status, "NOT EVERY AGENT STOPS" in said.text), (stops, True))
        manifest.write_text("version: 0.1.0")
        switch.init(self.home / "elsewhere")
        with mock.patch.dict(os.environ, OFF_SWITCH_HOME=str(self.home / "elsewhere")):
            said = plugin.off(ctx, {})
            self.assertRegex(said.text, "(?s)NOT EVERY AGENT STOPS.*w9: WON'T STOP.*points to another switch")
            self.assertEqual(said.status, 1)
            self.assertIn("points to another switch", plugin.show(ctx, {}).text)
        manifest.write_text("version: 0.2.0")
        (w9 / "config.yaml").write_text("plugins:\n  enabled: [off-switch]\n  disabled: [off-switch]\n")
        self.assertEqual(plugin.off(ctx, {}).status, 1)
        for said in (plugin.show(ctx, {}).text, plugin.off(ctx, {}).text):
            self.assertRegex(said, r"w9: WON'T STOP.*last asked")
            self.assertRegex(said, r"default: has the plugin")
        self.assertNotIn("every agent", plugin.off(ctx, {}).text)
        self.assertRegex(plugin.show(ctx, {}).text, "default: has the plugin, .*not since the off")
        (w9 / "config.yaml").write_text("plugins: [broken")
        self.assertRegex(plugin.show(ctx, {}).text, "w9: UNKNOWN")
        (w9 / "config.yaml").unlink()
        self.assertRegex(plugin.show(ctx, {}).text, "w9: WON'T STOP")


if __name__ == "__main__":
    unittest.main()
