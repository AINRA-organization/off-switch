# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The rules of the switch in Python, one test each, and that both programs read each other's files.

Run: python3 -m unittest tests/hermes_switch_test.py (needs `cryptography`, which Hermes brings, and Node for one test).
OFF_SWITCH_HERMES points at another copy of the plugin folder; tests/hermes_faults.py uses it."""

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

KIT = Path(__file__).resolve().parent.parent
PLUGIN = Path(os.environ.get("OFF_SWITCH_HERMES", KIT))
spec = importlib.util.spec_from_file_location("off_switch_core", PLUGIN / "switch.py")
sw = sys.modules["off_switch_core"] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sw)

T = 1_800_000_000


class Site:
    """A web address somebody else could control: `body` is what it answers, `asked` who asked."""

    def __init__(self, host="127.0.0.1"):
        self.body, self.status, self.headers, self.asked, self.wait = "", 200, {}, [], 0
        site = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def do_GET(self):
                site.asked.append(dict(self.headers) | {"path": self.path})
                time.sleep(site.wait)
                body = site.body.encode()
                self.send_response(site.status)
                for k, v in ({"Content-Length": str(len(body))} | site.headers).items():
                    self.send_header(k, v)
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

        self.server = ThreadingHTTPServer((host, 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://{host}:{self.server.server_address[1]}/switch.jwt"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def raw(answer) -> str:
    """A server that answers with bytes of its own choice, which need not be HTTP."""
    listen = socket.create_server(("127.0.0.1", 0))

    def one(c):
        try:
            c.recv(4096)
            answer(c)
        except OSError:
            pass
        finally:
            c.close()

    def serve():
        while True:
            threading.Thread(target=one, args=(listen.accept()[0],), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return f"http://127.0.0.1:{listen.getsockname()[1]}/switch.jwt"


def drip(c):
    c.sendall(b"HTTP/1.1 200 OK\r\n")
    for _ in range(90):
        c.sendall(b"X-A: a\r\n")
        time.sleep(0.3)


class Rules(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="off-switch-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.h = self.dir / "home"

    def site(self, host="127.0.0.1"):
        s = Site(host)
        self.addCleanup(s.server.server_close)
        self.addCleanup(s.server.shutdown)
        return s

    def goes(self, **kw):
        v = sw.check(self.h, **kw)
        self.assertTrue(v.go, v)

    def stops(self, code, **kw):
        v = sw.check(self.h, **kw)
        self.assertEqual((v.go, v.code), (False, code), v)
        return v.why

    def text(self, name):
        return (self.h / name).read_text()

    def key(self):
        return json.loads(self.text("key.json"))

    def sub(self):
        return json.loads(sw._unb64(self.text("switch.jwt").split(".")[1]))["sub"]

    def test_off_stops(self):
        sw.init(self.h)
        self.goes()
        sw.off(self.h)
        self.assertRegex(self.stops("off"), r"switched off by its owner \(first seen here \d{4}-")

    def test_wrong_signature_stops_at_once(self):
        sw.init(self.h)
        file = self.h / "switch.jwt"
        self.goes(now=T)
        head, body, sig = file.read_text().split(".")
        claims = json.loads(sw._unb64(body)) | {"round": 9}
        file.write_text(f"{head}.{sw._b64(json.dumps(claims).encode())}.{sig}")
        self.stops("not-valid", now=T + 1)
        file.write_text("off, please!")
        self.stops("not-valid", now=T + 2)

    def test_another_key_stops(self):
        sw.init(self.h)
        stranger = self.dir / "stranger"
        sw.init(stranger)
        key = json.loads((stranger / "key.json").read_text())
        (self.h / "switch.jwt").write_text(sw.sign_file(key, self.sub(), 1, False))
        self.stops("not-valid")

    def test_another_switch_stops(self):
        sw.init(self.h)
        (self.h / "switch.jwt").write_text(sw.sign_file(self.key(), "https://example.org/other.jwt", 1, False))
        self.assertIn("another switch", self.stops("not-valid"))

    def test_old_on_does_not_undo_an_off(self):
        sw.init(self.h)
        file = self.h / "switch.jwt"
        old = file.read_text()
        self.goes()
        file.write_text(self.text("off.jwt"))  # from the phone
        self.stops("off")
        file.write_text(old)
        self.stops("older")
        sw.on(self.h)
        self.goes()
        file.write_text(old)
        self.stops("older")

    def test_off_from_setup_beats_an_on_signed_ten_years_later(self):
        sw.init(self.h)
        with mock.patch.object(sw.time, "time", return_value=time.time() + 10 * 365 * 86400):
            later = sw.sign_file(self.key(), self.sub(), 1, False)
        file = self.h / "switch.jwt"
        file.write_text(later)
        self.goes()
        file.write_text(self.text("off.jwt"))
        self.stops("off")
        file.write_text(later)
        self.stops("older")

    def test_old_off_stops_only_while_it_lies_there(self):
        sw.init(self.h)
        phone = self.text("off.jwt")
        sw.on(self.h)
        file = self.h / "switch.jwt"
        current = file.read_text()
        self.goes()
        file.write_text(phone)
        self.stops("off")
        file.write_text(current)
        self.goes()

    def test_unreadable_for_five_minutes_stops(self):
        sw.init(self.h)
        self.goes(now=T)
        (self.h / "switch.jwt").unlink()
        self.goes(now=T + 299)
        self.stops("unreadable", now=T + 301)

    def test_never_read_and_a_clock_set_back(self):
        sw.init(self.h)
        file = self.h / "switch.jwt"
        text = file.read_text()
        file.unlink()
        self.stops("unreadable", now=T)
        file.write_text(text)
        self.goes(now=T)
        file.unlink()
        self.stops("unreadable", now=T - 3600)

    def test_web_copy_is_used_for_thirty_seconds(self):
        s = self.site()
        sw.init(self.h, s.url)
        s.body = self.text("switch.jwt")
        for later in (0, 1, 29):
            self.goes(now=T + later)
        self.assertEqual(len(s.asked), 1)
        s.body = self.text("off.jwt")
        self.stops("off", now=T + 30)
        self.assertEqual(len(s.asked), 2)

    def test_address_that_is_down_is_asked_every_ten_seconds(self):
        s = self.site()
        sw.init(self.h, s.url)
        s.body = self.text("switch.jwt")
        self.goes(now=T)
        s.status = 503
        for later in (40, 41, 49):
            self.goes(now=T + later)
        self.assertEqual(len(s.asked), 2)
        self.goes(now=T + 50)
        self.assertEqual(len(s.asked), 3)
        self.assertIn("503", self.stops("unreadable", now=T + 301))

    def test_own_off_counts_before_the_upload(self):
        s = self.site()
        sw.init(self.h, s.url)
        s.body = self.text("switch.jwt")
        self.goes(now=T)
        sw.off(self.h)
        self.stops("older", now=T + 1)

    def test_silent_address_ends(self):
        s = self.site()
        s.wait = 7
        sw.init(self.h, s.url)
        start = time.monotonic()
        self.stops("unreadable")
        self.assertLess(time.monotonic() - start, 6)

    def test_one_deadline_for_the_whole_fetch(self):
        sw.init(self.h, raw(drip))
        start = time.monotonic()
        self.stops("unreadable")
        self.assertLess(time.monotonic() - start, 5.5)

    def test_after_an_off_a_slow_address_holds_nobody_up(self):
        sw.init(self.h, raw(drip))
        sw.off(self.h)
        start = time.monotonic()
        self.assertFalse(sw.check(self.h).go)
        self.assertLess(time.monotonic() - start, 2)

    def test_many_agents_share_one_slow_fetch(self):
        sw.init(self.h, raw(drip))
        others = set(threading.enumerate())
        checks = [threading.Thread(target=sw.check, args=(self.h,)) for _ in range(8)]
        for c in checks:
            c.start()
        time.sleep(0.5)
        self.assertEqual(sum(t.name == "off-switch" for t in set(threading.enumerate()) - others), 1)
        for c in checks:
            c.join()

    def test_a_stuck_connection_does_not_hide_an_off(self):
        said = [b""]

        def answer(c):
            if said[0] is None:
                said[0] = off
                drip(c)
            c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + said[0])

        sw.init(self.h, raw(answer))
        said[0], off = self.text("switch.jwt").encode(), self.text("off.jwt").encode()
        self.goes(now=T)
        said[0] = None  # the next connection drips for 27 seconds, the ones after it say off
        self.goes(now=T + 31)
        time.sleep(0.2)
        self.stops("off", now=T + 45)

    def test_only_some_connections_may_hang(self):
        sw.init(self.h, raw(drip))
        with mock.patch.multiple(sw, TIMEOUT=0.4, HANGING=3), mock.patch.object(sw, "_open_questions", set()):
            for i in range(5):
                time.sleep(0.1)
                why = self.stops("unreadable", now=T + 11 * i)
        self.assertIn("too many connections hang", why)

    def test_a_new_on_arrives_from_a_slow_address(self):
        s = self.site()
        sw.init(self.h, s.url)
        s.body = self.text("off.jwt")
        self.stops("off", now=T)
        sw.on(self.h)
        s.body, s.wait = self.text("switch.jwt"), 1.5
        self.assertFalse(sw.check(self.h, now=T + 31).go)
        time.sleep(1)  # that question is over, and the next check has to ask again
        self.goes(now=T + 42)

    def test_no_proxy_for_this_computer(self):
        s, proxy = self.site(), self.site()
        sw.init(self.h, s.url)
        s.body = self.text("switch.jwt")
        with mock.patch.dict(os.environ, http_proxy=proxy.url):
            self.goes()
        self.assertEqual(proxy.asked, [])

    def test_an_answer_that_is_not_http_is_no_answer(self):
        said = []
        sw.init(self.h, raw(lambda c: c.sendall(said[0])))
        said.append(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + self.text("switch.jwt").encode())
        self.goes(now=T)
        for bad in (b"no http here\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nhalf"):
            said[0] = bad
            self.goes(now=T + 31)
            self.stops("unreadable", now=T + 301)
            (self.h / "cache.json").write_text(json.dumps(
                {"source": json.loads(self.text("config.json"))["source"], "at": T, "text": self.text("switch.jwt")}))

    def test_endless_file_stops_at_once(self):
        s = self.site()
        sw.init(self.h, s.url)
        s.body = self.text("switch.jwt")
        self.goes(now=T)
        s.body += " " * 200_000
        self.stops("not-valid", now=T + 31)

    def test_no_http(self):
        with self.assertRaisesRegex(ValueError, "https"):
            sw.init(self.h, "http://example.org/switch.jwt")

    def test_a_redirect_is_not_followed(self):
        s, elsewhere = self.site(), self.site()
        sw.init(self.h, s.url)
        elsewhere.body = self.text("switch.jwt")
        for status in (301, 302, 303, 307, 308):
            s.status, s.headers = status, {"Location": elsewhere.url}
            self.assertIn("sends us on", self.stops("unreadable", fresh=True))
        self.assertEqual(elsewhere.asked, [])

    def test_one_answer_for_whatever_lies_there(self):
        shared = json.loads((Path(__file__).parent / "cases.json").read_text())
        for i, case in enumerate(shared["cases"]):
            with self.subTest(case["name"]):
                self.h, place = self.dir / f"h{i}", self.dir / f"{i}.jwt"
                sw.follow(self.h, str(place), shared["key"], shared["round"])
                place.write_bytes(bytes.fromhex(shared["cases"][0]["hex"]))
                self.goes(now=shared["now"])
                place.write_bytes(bytes.fromhex(case["hex"]))
                v = sw.check(self.h, now=shared["now"])
                self.assertEqual(f"{'go' if v.go else 'stop'}/{v.code}", case["answer"], v.why)

    @unittest.skipIf(os.name == "nt", "Windows has no such things")
    def test_not_a_plain_file_stops_at_once(self):
        def giant(f):
            f.touch()
            os.truncate(f, 200_000_000)

        kinds = {"folder": Path.mkdir, "pipe": os.mkfifo, "device": lambda f: f.symlink_to("/dev/zero"), "giant": giant}
        for kind, make in kinds.items():
            with self.subTest(kind):
                self.h, place = self.dir / f"{kind}-home", self.dir / kind
                sw.init(self.h, str(place))
                self.goes(now=T)
                place.unlink()
                make(place)
                start = time.monotonic()
                self.stops("not-valid", now=T + 1)
                self.assertLess(time.monotonic() - start, 1)
                with self.assertRaisesRegex(ValueError, "plain file|too long"):
                    sw.init(self.dir / f"{kind}-other", str(place))

    @unittest.skipIf(os.name == "nt", "links need rights on Windows")
    def test_a_link_stays_and_another_file_is_kept(self):
        real, link, notes, dead = (self.dir / n for n in ("real.jwt", "link.jwt", "notes.txt", "dead"))
        real.touch()
        link.symlink_to("real.jwt")
        sw.init(self.h, str(link))
        sw.off(self.h)
        self.assertTrue(link.is_symlink())
        self.assertEqual(real.read_text(), self.text("off.jwt"))
        notes.write_text("my notes")
        dead.symlink_to("nowhere")
        for place, said in ((notes, "another file"), (dead, "leads nowhere")):
            with self.assertRaisesRegex(ValueError, said):
                sw.init(self.dir / "other", str(place))

    def test_a_new_place_costs_nobody_a_file(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtZSJ9.c2ln"
        sw.init(self.h)
        for i, text in enumerate(("1.2.3\n", "www.example.com\n", jwt, "\n", "a.b.c")):
            file = self.dir / f"file{i}"
            file.write_text(text)
            for act in (lambda: sw.init(self.dir / "other", str(file)), lambda: sw.on(self.h, str(file))):
                with self.assertRaisesRegex(ValueError, "another file"):
                    act()
            self.assertEqual(file.read_text(), text)
        (self.dir / "link").symlink_to(self.h / "off.jwt")
        for own in (self.h / "off.jwt", self.h / "key.json", self.h / "new", self.h / "seen" / "x", self.dir / "link"):
            with self.assertRaisesRegex(ValueError, "own folder"):
                sw.on(self.h, str(own))
        with self.assertRaisesRegex(ValueError, "no folder"):
            sw.on(self.h, str(self.dir / "nowhere" / "s.jwt"))
        self.goes()  # and nothing has changed
        sw.on(self.h, str(self.dir / "s.jwt"))
        sw.init(self.dir / "third", str(self.dir / "s.jwt"))  # an old switch may be replaced

    def test_the_folder_is_closed_to_others(self):
        self.h.mkdir()
        self.h.chmod(0o755)
        sw.init(self.h)
        self.assertEqual(self.h.stat().st_mode & 0o777, 0o700)

    def test_a_switch_that_moves_leaves_an_off_behind(self):
        old, new, owner, far = self.dir / "old", self.dir / "new", self.h, self.dir / "far"
        old.mkdir()
        cfg = sw.init(owner, str(old / "a.jwt"))
        sw.follow(far, cfg["source"], cfg["key"])
        self.assertTrue(sw.check(far).go)
        sw.on(owner, str(new))
        self.goes()
        self.assertEqual(sw.check(far).code, "off")
        sw.on(owner, str(old / "b.jwt"))
        shutil.rmtree(old)  # the old place can't be written any more
        with self.assertRaisesRegex(ValueError, "--forget-old"):
            sw.on(owner, str(self.dir / "c.jwt"))
        sw.on(owner, str(self.dir / "c.jwt"), forget_old=True)
        self.goes()

    def test_a_switch_leaves_a_web_address_only_when_that_says_off(self):
        s = self.site()
        sw.init(self.h, s.url)
        s.body = self.text("switch.jwt")
        with self.assertRaisesRegex(ValueError, "--forget-old"):
            sw.on(self.h, str(self.dir / "b.jwt"))
        s.body = self.text("off.jwt")
        sw.on(self.h, str(self.dir / "b.jwt"))
        self.goes()

    def test_on_with_an_end(self):
        sw.init(self.h)
        sw.on(self.h, seconds=3600)
        self.goes()
        self.assertIn("ran out", self.stops("not-valid", now=time.time() + 3601))

    def test_follower_starts_from_the_round_it_was_told(self):
        place = str(self.dir / "shared.jwt")
        sw.init(self.h, place)
        old = Path(place).read_text()
        cfg = sw.on(self.h)
        current = Path(place).read_text()
        Path(place).write_text(old)
        self.h = self.dir / "far"
        sw.follow(self.h, cfg["source"], cfg["key"], cfg["round"])
        self.stops("older")
        Path(place).write_text(current)
        self.goes()
        self.assertFalse((self.h / "key.json").exists())

    def test_no_switch_stops(self):
        self.assertIn("hermes off-switch init", self.stops("no-switch"))

    def test_a_check_that_fails_stops(self):
        sw.init(self.h)
        shutil.rmtree(self.h / "seen")
        self.stops("error")

    def test_key_stays(self):
        s = self.site()
        sw.init(self.h, s.url)
        with mock.patch.dict(os.environ, OFF_SWITCH_HOME=str(self.h)):
            sw.check()
        self.assertEqual((self.h / "key.json").stat().st_mode & 0o777, 0o600)
        key = self.key()
        self.assertTrue(s.asked)
        self.assertNotIn(key["d"], json.dumps(s.asked))
        self.assertNotIn(key["x"], json.dumps(s.asked))
        for name in ("switch.jwt", "off.jwt", "config.json"):
            self.assertNotIn(key["d"], self.text(name))

    def test_status_says_what_it_knows_of_an_agent(self):
        sw.init(self.h)
        agent = self.dir / "agent"
        self.assertIsNone(sw.last_asked(self.h, agent))
        self.assertIsNone(sw.off_since(self.h))
        sw.asked(self.h, agent)
        asked = sw.last_asked(self.h, agent)
        self.assertLess(abs(asked - time.time()), 5)
        sw.off(self.h)
        off_at = sw.off_since(self.h)
        for has_plugin, asked_at, off_since, said in (
                (False, asked, None, "WON'T STOP"), (None, asked, None, "UNKNOWN"), (True, None, None, "never asked"),
                (True, asked, None, "last asked"), (True, off_at - 9, off_at, "not since the off"),
                (True, off_at + 9, off_at, "was refused")):
            self.assertIn(said, sw.describe("w", has_plugin, asked_at, off_since))

    @unittest.skipUnless(shutil.which("node"), "needs Node")
    def test_both_programs_read_each_others_files(self):
        def node(*args):
            env = os.environ | {"OFF_SWITCH_HOME": str(self.h)}
            command = ["node", KIT / "node/off-switch.mjs", *args]
            return subprocess.run(command, env=env, capture_output=True, text=True)

        node("init")
        self.goes()
        sw.off(self.h)  # Python's off with Node's key and file
        self.assertIn("switched off by its owner", node("check").stdout)
        sw.on(self.h)
        self.assertEqual(node("check").returncode, 0)
        node("off")
        self.stops("off")
        node("on")
        self.goes()


if __name__ == "__main__":
    unittest.main()
