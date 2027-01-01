# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Is every rule of the Hermes plugin really tested? Takes one out at a time, in a copy, and wants its test to fail.

Run: python3 tests/hermes_faults.py
The last ten need the Python of a Hermes installation and are skipped without it."""

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
RULES, PLUGIN = "hermes_switch_test.Rules.", "hermes_plugin_test.Gates."
HOLDS = '        _touch(home / "held")\n        _make_folder(home)\n        _hold(home)\n'
# (the rule that is taken out, the file, what is replaced, by what, the test that must fail)
FAULTS = [
    ("off stops", "switch.py", "    if it.off:\n", "    if False:\n", RULES + "test_off_stops"),
    ("the signature is checked", "switch.py", "    except (InvalidSignature, ValueError, AttributeError):\n",
     "    except InvalidSignature:\n        return head, body\n    except (ValueError, AttributeError):\n",
     RULES + "test_wrong_signature_stops_at_once"),
    ("it is checked with the owner's key", "switch.py", "    except (InvalidSignature, ValueError, AttributeError):\n",
     "    except InvalidSignature:\n        return head, body\n    except (ValueError, AttributeError):\n",
     RULES + "test_another_key_stops"),
    ("the file must be for this switch", "switch.py", 'if sub != _name_of(cfg["source"], cfg["key"]):', "if False:",
     RULES + "test_another_switch_stops"),
    ("an older file stops", "switch.py", "if it < before:", "if False:", RULES + "test_old_on_does_not_undo_an_off"),
    ("what was seen is remembered", "switch.py", "    _remember(home, it)\n", "",
     RULES + "test_old_on_does_not_undo_an_off"),
    ("a new on starts a new round", "switch.py", "seen.round) + 1", "seen.round)",
     RULES + "test_old_on_does_not_undo_an_off"),
    ("no clock decides which file is newer", "switch.py", "return Seen(int(rnd), ", 'return Seen(int(c["iat"]), ',
     RULES + "test_off_from_setup_beats_an_on_signed_ten_years_later"),
    ("an old off isn't kept for ever", "switch.py", 'Seen(int(m[1]), m[2] == "off")',
     'Seen(int(m[1]) + 99 * (m[2] == "off"), False)', RULES + "test_old_off_stops_only_while_it_lies_there"),
    ("five minutes", "switch.py", "now - at <= GRACE", "True", RULES + "test_unreadable_for_five_minutes_stops"),
    ("a clock set back is not trusted", "switch.py", "not (at <= now and ", "not (True and ",
     RULES + "test_never_read_and_a_clock_set_back"),
    ("a copy is used for 30 seconds", "switch.py", 'young(last.get("at"), MAX_AGE)', "False",
     RULES + "test_web_copy_is_used_for_thirty_seconds"),
    ("a copy is not used longer", "switch.py", 'young(last.get("at"), MAX_AGE)', 'last.get("at")',
     RULES + "test_web_copy_is_used_for_thirty_seconds"),
    ("an address that is down isn't asked each time", "switch.py", 'young(last.get("tried"), RETRY)', "False",
     RULES + "test_address_that_is_down_is_asked_every_ten_seconds"),
    ("the owner's own off counts at once", "switch.py", HOLDS, "        _make_folder(home)\n",
     RULES + "test_own_off_counts_before_the_upload"),
    ("nobody waits longer than they should", "switch.py", "return answer.result(wait)", "return answer.result(30)",
     RULES + "test_after_an_off_a_slow_address_holds_nobody_up"),
    ("after an off nobody waits", "switch.py", "OFF_WAIT if not fresh", "TIMEOUT if not fresh",
     RULES + "test_after_an_off_a_slow_address_holds_nobody_up"),
    ("a second try gets more time", "switch.py", '"tried" not in last and ', "",
     RULES + "test_a_new_on_arrives_from_a_slow_address"),
    ("a stuck attempt is given up", "switch.py", " or time.monotonic() - start > TIMEOUT:", ":",
     RULES + "test_only_some_attempts_may_hang"),
    ("a hanging connection is closed", "switch.py", "        self.clock.start()\n", "",
     RULES + "test_a_hanging_connection_is_closed_after_four_seconds"),
    ("all of TLS is closed too", "switch.py", "self.ends.append(sock.dup())", "self.ends.append(sock)",
     RULES + "test_a_hanging_connection_is_closed_after_four_seconds"),
    ("all addresses share one deadline", "switch.py", "max(self.end - time.monotonic(), 0.001)", "TIMEOUT",
     RULES + "test_all_addresses_behind_a_name_share_the_four_seconds"),
    ("hanging ends in a stop", "switch.py", "now - at <= GRACE", "True",
     RULES + "test_a_connection_that_goes_on_hanging_ends_in_a_stop"),
    ("only some may hang", "switch.py", "for t in _open_questions.values()) >= HANGING:", "for t in ()) >= HANGING:",
     RULES + "test_only_some_attempts_may_hang"),
    ("a second owner is refused", "switch.py", "    if not _is_switch(text):\n        return\n", "    return\n",
     RULES + "test_a_second_owner_does_not_write_over_the_first"),
    ("on doesn't fight another owner", "switch.py", "if where or not is_web(source):", "if where:",
     RULES + "test_a_second_owner_does_not_write_over_the_first"),
    ("off without a key stops this computer", "switch.py", HOLDS, "        _make_folder(home)\n",
     RULES + "test_off_works_without_the_key"),
    ("no other computer lifts an off", "switch.py", "if since is not None:",
     "if since is not None and not _decide(home, now, True).go:",
     RULES + "test_off_typed_here_stays_until_on_is_typed_here"),
    ("an agent with 0.1 stops too", "switch.py", "        _touch(home / \"seen\" / Seen(NO_ROUND, True).name)\n",
     "        pass\n", RULES + "test_an_agent_with_version_01_stops_too"),
    ("and goes on after an on", "switch.py", "Seen(NO_ROUND, True).name).unlink(missing_ok=True)",
     '"x").unlink(missing_ok=True)', RULES + "test_an_agent_with_version_01_stops_too"),
    ("a follow keeps the off for 0.1", "switch.py", "    if is_held(home):\n        _hold(home)\n", "",
     RULES + "test_an_agent_with_version_01_stops_too"),
    ("an old plugin is named", "switch.py", "< (0, 2) if m", "< (0, 0) if m",
     RULES + "test_status_names_an_old_plugin"),
    ("a new file is new", "switch.py", "os.O_CREAT | os.O_EXCL, mode)", "os.O_CREAT, mode)",
     RULES + "test_a_planted_link_costs_nobody_a_file"),
    ("a name can't be guessed", "switch.py", "{secrets.token_hex(8)}", "{os.getpid()}-1",
     RULES + "test_a_planted_link_costs_nobody_a_file"),
    ("a link to another file isn't followed", "switch.py", "    if mode == SHARED:\n", "    if False:\n",
     RULES + "test_a_planted_link_costs_nobody_a_file"),
    ("nothing is written behind the phone's back", "switch.py", "    if mode == SHARED:\n", "    if False:\n",
     RULES + "test_what_a_phone_wrote_behind_a_link_stays"),
    ("a refused on has changed nothing", "switch.py", "        _behind(Path(source), SHARED)  #", "        pass  #",
     RULES + "test_what_a_phone_wrote_behind_a_link_stays"),
    ("init doesn't lift an off", "switch.py", "    if is_held(home):\n        raise", "    if False:\n        raise",
     RULES + "test_init_does_not_lift_an_off"),
    ("only who has asked stops for sure", "switch.py", "bool(has_plugin) and asked_at is not None", "bool(has_plugin)",
     RULES + "test_only_an_agent_that_is_known_to_ask_stops_for_sure"),
    ("asking before a change proves nothing", "switch.py", "not changed <= asked_at <= time.time()", "False",
     RULES + "test_only_an_agent_that_is_known_to_ask_stops_for_sure"),
    ("the way out is named", "switch.py", "    except (OSError, ValueError):\n        pass  # said",
     "    except OSError:\n        pass  # said", RULES + "test_an_old_place_that_is_gone_is_named_with_the_way_out"),
    ("two switches are named", "switch.py", "    return old and (f", "    return None and (f",
     RULES + "test_two_switches_are_named"),
    ("a damaged file says what to do", "switch.py", "{file} is damaged. Put", "{file} is bad. Put",
     RULES + "test_a_damaged_file_says_what_to_do"),
    ("a lost memory says what to do", "switch.py", "    seen = _last_seen(home)\n",
     "    _make_folder(home)\n    seen = _last_seen(home)\n", RULES + "test_a_lost_memory_says_what_to_do"),
    ("on lifts the off typed here", "switch.py", "    lift(home)\n    return cfg", "    return cfg",
     RULES + "test_off_stops"),
    ("the switched off on is old after the next on", "switch.py",
     'Seen(max(cfg["round"], _last_seen(home).round), True)', "Seen(1, False)",
     RULES + "test_own_off_counts_before_the_upload"),
    ("only the address says that it says off", "switch.py", "fresh=True, far=True", "fresh=True",
     RULES + "test_a_web_address_that_does_not_say_off_yet_is_not_left"),
    ("no variable names another folder", "switch.py", '    return Path.home() / ".off-switch"',
     '    return Path(os.environ.get("OFF_SWITCH_HOME") or Path.home() / ".off-switch")',
     RULES + "test_no_variable_names_another_folder"),
    ("others can read the shared file", "switch.py", "                os.fchmod(fd, mode)", "                pass",
     RULES + "test_others_can_read_the_shared_file_whatever_the_umask"),
    ("a file is on the disk first", "switch.py", "                _sync(fd)", "                pass",
     RULES + "test_what_the_owner_did_is_on_the_disk_before_it_has_its_name"),
    ("a name is on the disk", "switch.py", "    _sync_folder(file.parent)\n\n\n# ----", "\n\n# ----",
     RULES + "test_what_the_owner_did_is_on_the_disk_before_it_has_its_name"),
    ("off says who goes on", "switch.py", "return cfg, 'the", "return cfg, '' and 'the",
     RULES + "test_off_works_without_the_key"),
    ("off is signed again", "switch.py", 'if has_key(home) and not (home / "off.jwt").exists():', "if False:",
     RULES + "test_off_stops_this_computer_whatever_is_missing"),
    ("the old switch's off is forgotten", "switch.py", '        (home / "off.jwt").unlink(missing_ok=True)\n', "",
     RULES + "test_a_follower_forgets_the_files_of_its_own_old_switch"),
    ("no clock says who was refused", "switch.py", "name != \"\" and name == _off_name(home)",
     "float(at) >= (_held(home) or 0)",
     RULES + "test_no_clock_says_whether_an_agent_was_refused"),
    ("no proxy for this computer", "switch.py", "[urllib.request.ProxyHandler({})] if local", "[] if local",
     RULES + "test_no_proxy_for_this_computer"),
    ("agents share a fetch", "switch.py", "_asking.get(source, (None, 0)) if web else (None, 0)", "None, 0",
     RULES + "test_many_agents_share_one_slow_fetch"),
    ("an answer that broke off isn't a file", "switch.py", "        if answer.length:", "        if False:",
     RULES + "test_an_answer_that_is_not_http_is_no_answer"),
    ("a file has an end", "switch.py", "            if len(data) > LIMIT:", "            if False:",
     RULES + "test_endless_file_stops_at_once"),
    ("a file on a disk has an end", "switch.py", "    if len(data) > LIMIT:\n        raise Wrong(TOO_LONG)\n    return",
     "    return", RULES + "test_not_a_plain_file_stops_at_once"),
    ("a pipe isn't read", "switch.py", "if not stat.S_ISREG(st.st_mode):", "if False:",
     RULES + "test_not_a_plain_file_stops_at_once"),
    ("something wrong isn't something unread", "switch.py", "        except Wrong as e:\n            last",
     "        except ZeroDivisionError as e:\n            last", RULES + "test_not_a_plain_file_stops_at_once"),
    ("no http", "switch.py", "if not _may_fetch(where) or", "if", RULES + "test_no_http"),
    ("a redirect isn't followed", "switch.py", "build_opener(_Stay, ", "build_opener(",
     RULES + "test_a_redirect_is_not_followed"),
    ("only base64url in one spelling", "switch.py", "    if _b64(data) != text:", "    if False:",
     RULES + "test_one_answer_for_whatever_lies_there"),
    ("a list is unpacked to its end", "switch.py", " and unpack.eof and ", " and ",
     RULES + "test_one_answer_for_whatever_lies_there"),
    ("a list has a size", "switch.py", "0 < len(listed) <= LIMIT", "0 < len(listed)",
     RULES + "test_one_answer_for_whatever_lies_there"),
    ("a round has a size", "switch.py", "1 <= rnd < 2**53", "1 <= rnd",
     RULES + "test_one_answer_for_whatever_lies_there"),
    ("yes is not a number", "switch.py", "type(v) in (int, float)", "isinstance(v, (int, float))",
     RULES + "test_one_answer_for_whatever_lies_there"),
    ("a link stays", "switch.py", "    return Path(real)\n", "    return file\n",
     RULES + "test_a_link_stays_and_another_file_is_kept"),
    ("another file is kept", "switch.py", "if text and not _is_switch(text):\n        raise",
     "if False:\n        raise", RULES + "test_a_new_place_costs_nobody_a_file"),
    ("three words with dots are no switch", "switch.py", "text and not _is_switch(text):\n        raise",
     "text and not SHAPE.fullmatch(text):\n        raise",
     RULES + "test_a_new_place_costs_nobody_a_file"),
    ("the own files are kept", "switch.py", 'if own in real.parents and real != own / "switch.jwt":', "if False:",
     RULES + "test_a_new_place_costs_nobody_a_file"),
    ("the folder is closed", "switch.py", "    home.chmod(0o700)\n", "", RULES + "test_the_folder_is_closed_to_others"),
    ("the old place gets an off", "switch.py", 'if source != cfg["source"] and not forget_old:', "if False:",
     RULES + "test_a_switch_that_moves_leaves_an_off_behind"),
    ("an old address must say off", "switch.py", '.code == "off":\n            return None',
     ".code:\n            return None", RULES + "test_a_switch_leaves_a_web_address_only_when_that_says_off"),
    ("an on with an end runs out", "switch.py", "not now < exp", "False", RULES + "test_on_with_an_end"),
    ("a follower starts from the round it was told", "switch.py", "if rnd > _last_seen(home).round:", "if False:",
     RULES + "test_follower_starts_from_the_round_it_was_told"),
    ("no switch stops", "switch.py", 'Verdict(False, "no-switch"', 'Verdict(True, "no-switch"',
     RULES + "test_no_switch_stops"),
    ("a check that fails stops", "switch.py", 'Verdict(False, "error"', 'Verdict(True, "error"',
     RULES + "test_a_check_that_fails_stops"),
    ("the key file is private", "switch.py", '_put(home / "key.json", json.dumps(key))',
     '_put(home / "key.json", json.dumps(key), 0o644)', RULES + "test_key_stays"),
    ("nothing of the key is sent", "switch.py", '"User-Agent": "off-switch"',
     '"User-Agent": json.loads((default_home() / "key.json").read_text())["x"]', RULES + "test_key_stays"),
    ("an agent without the plugin is named", "switch.py", "if has_plugin is False:", "if False:",
     RULES + "test_status_says_what_it_knows_of_an_agent"),
    ("an action is refused", "__init__.py", "    if verdict.go:\n        return None",
     "    if True:\n        return None", PLUGIN + "test_both_gates"),
    ("a turn is refused", "__init__.py", "return None if verdict.go else BlockTurn",
     "return None if True else BlockTurn", PLUGIN + "test_both_gates"),
    ("status reads the agent's config", "__init__.py", "        named = plugin_id in",
     "        return True\n        named = plugin_id in",
     PLUGIN + "test_status_and_off_name_an_agent_that_lost_the_plugin"),
    ("commands and agents read one folder", "switch.py", '    return Path.home() / ".off-switch"',
     '    return Path(os.environ.get("OFF_SWITCH_HOME") or Path.home() / ".off-switch")',
     PLUGIN + "test_commands_and_agents_read_the_same_folder"),
    ("a changed plugin is seen", "__init__.py", "max(f.stat().st_mtime, f.stat().st_ctime)", "f.stat().st_mtime",
     PLUGIN + "test_off_ends_with_0_only_when_it_is_known"),
    ("no agent isn't all agents", "__init__.py", "bool(known) and not two", "not two",
     PLUGIN + "test_off_ends_with_0_only_when_it_is_known"),
    ("two switches aren't known to stop", "__init__.py", "bool(known) and not two", "bool(known)",
     PLUGIN + "test_off_ends_with_0_only_when_it_is_known"),
    ("an upload that waits isn't done", "__init__.py", 'switch.is_web(cfg["source"]) or not all_stop', "not all_stop",
     PLUGIN + "test_off_ends_with_0_only_when_it_is_known"),
    ("off ends with 1 when one goes on", "__init__.py", 'or not all_stop else 0', "else 0",
     PLUGIN + "test_status_and_off_name_an_agent_that_lost_the_plugin"),
    ("off says who won't stop", "__init__.py", 'lines += [STAYS, *agents,', 'lines += [STAYS,',
     PLUGIN + "test_status_and_off_name_an_agent_that_lost_the_plugin"),
]


def fails(folder: Path, test: str) -> bool:
    env = os.environ | {"OFF_SWITCH_HERMES": str(folder), "PYTHONDONTWRITEBYTECODE": "1"}
    run = subprocess.run([sys.executable, "-m", "unittest", test], cwd=KIT / "tests", env=env, capture_output=True,
                         text=True)
    if "Ran 1 test" not in run.stderr:
        raise RuntimeError(f"{test} did not run:\n{run.stderr[-600:]}")
    return run.returncode != 0 and ("AssertionError" in run.stderr or "FAIL:" in run.stderr)


def plant(fault) -> tuple[str, bool]:
    rule, name, old, new, test = fault
    with tempfile.TemporaryDirectory(prefix="off-switch-fault-") as folder:
        copy = Path(folder)
        for file in ("switch.py", "__init__.py", "plugin.yaml"):
            shutil.copy(KIT / file, copy)
        source = (copy / name).read_text()
        if source.count(old) != 1:
            raise RuntimeError(f'"{rule}": the line to break is there {source.count(old)} times')
        (copy / name).write_text(source.replace(old, new))
        return rule, not fails(KIT, test) and fails(copy, test)


in_hermes = importlib.util.find_spec("hermes_sdk") is not None
todo = [f for f in FAULTS if in_hermes or not f[4].startswith(PLUGIN)]
with ThreadPoolExecutor(3) as pool:
    results = list(pool.map(plant, todo))
for rule, found in results:
    print(f"  {'ok   ' if found else 'WRONG'} without \"{rule}\": {'the test fails' if found else 'NOTHING FAILS'}")
missed = sum(not found for _, found in results)
print(f"\n{len(todo) - missed} of {len(todo)} planted faults were found, {len(FAULTS) - len(todo)} skipped, "
      "because they need a Hermes installation.")
sys.exit(1 if missed else 0)
