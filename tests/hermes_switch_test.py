# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The rules of the switch in Python, one test each, and that both programs read each other's files.

Run: python3 -m unittest tests/hermes_switch_test.py (needs `cryptography`, which Hermes brings, and Node for one test).
OFF_SWITCH_HERMES points at another copy of the plugin folder; tests/hermes_faults.py uses it."""

import datetime
import importlib.util
import ipaddress
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

KIT = Path(__file__).resolve().parent.parent
PLUGIN = Path(os.environ.get("OFF_SWITCH_HERMES", KIT))
spec = importlib.util.spec_from_file_location("off_switch_core", PLUGIN / "switch.py")
sw = sys.modules["off_switch_core"] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sw)

T = 1_800_000_000
V01 = "d2c94aebb4b53a6b6f372e0b1bd41fd47a2baf4c"  # the version 0.1.0 that people have installed


def version_01(name: str) -> bytes:
    """A file of version 0.1, from the history of this repository."""
    show = ["git", "-C", KIT, "show", f"{V01}:{name}"]
    run = subprocess.run(show, capture_output=True) if shutil.which("git") else None
    if run is None or run.returncode:
        raise unittest.SkipTest("needs the history of the repository")
    return run.stdout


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


def raw(answer, hear=lambda c: c.recv(4096)) -> str:
    """A server that answers with bytes of its own choice, which need not be HTTP."""
    listen = socket.create_server(("127.0.0.1", 0))

    def one(c):
        try:
            hear(c)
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


def certificate(file: Path) -> ssl.SSLContext:
    """A TLS server for 127.0.0.1, and in the file the certificate to trust."""
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .sign(key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    both = file.with_suffix(".both")
    both.write_bytes(cert.public_bytes(pem) + key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    file.write_bytes(cert.public_bytes(pem))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(both)
    return server


def drip(c):
    c.sendall(b"HTTP/1.1 200 OK\r\n")
    for _ in range(90):
        c.sendall(b"X-A: a\r\n")
        time.sleep(0.3)


class Rules(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="off-switch-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.h = self.dir / ".off-switch"
        env = os.environ | {"HOME": str(self.dir), "USERPROFILE": str(self.dir)}
        env.pop("OFF_SWITCH_HOME", None)
        self.enterContext(mock.patch.dict(os.environ, env, clear=True))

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
        shutil.copy(self.h / "off.jwt", self.h / "switch.jwt")
        self.assertRegex(self.stops("off"), r"switched off by its owner \(first seen here \d{4}-")
        sw.on(self.h)
        self.goes()
        sw.off(self.h)
        self.assertRegex(self.stops("off"), r"switched off on this computer at \d{4}-")
        sw.on(self.h)
        self.goes()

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
        s.asked.clear()  # init has looked whether another switch lies there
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
        s.asked.clear()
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
        self.stops("off", now=T + 1)
        sw.on(self.h)
        self.stops("older", now=T + 32)  # the address still has the "on" of the round that was switched off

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
        sw._remember(self.h, sw.Seen(1, True))  # it came from the address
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

    def test_a_hanging_connection_is_closed_after_four_seconds(self):
        def tls(c):  # begins a long answer of the handshake, and never ends it
            c.sendall(b"\x16\x03\x03\x40\x00\x02\x00\x3f\xfc")
            for _ in range(90):
                c.sendall(b"a")
                time.sleep(0.3)

        def body(c):
            c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            for _ in range(90):
                c.sendall(b" ")
                time.sleep(0.3)

        def silent(c):
            c.recv(1)

        def inside_tls(c):
            with server.wrap_socket(c, server_side=True) as safe:
                safe.recv(4096)
                drip(safe)

        server = certificate(self.dir / "cert.pem")
        self.enterContext(mock.patch.dict(os.environ, SSL_CERT_FILE=str(self.dir / "cert.pem")))

        def case(i, kind, web, answer):
            began, lasted = time.monotonic(), []

            def timed(c):
                try:
                    answer(c)
                finally:
                    lasted.append(time.monotonic() - began)

            hear = {"hear": lambda c: None} if answer is inside_tls else {}
            place, home = raw(timed, **hear).replace("http:", web), self.dir / f"hang{i}"
            sw.follow(home, place, "A" * 43)
            began = time.monotonic()
            v = sw.check(home)
            back = time.monotonic() - began
            time.sleep(1.2)
            found[kind] = v.code, back < 4.8, len(lasted) == 1 and 3.5 < lasted[0] < 5.2

        found, kinds = {}, {"head": ("http:", drip), "body": ("http:", body), "silent": ("http:", silent),
                            "handshake": ("https:", tls), "inside TLS": ("https:", inside_tls)}
        cases = [threading.Thread(target=case, args=(i, k, *how)) for i, (k, how) in enumerate(kinds.items())]
        for c in cases:
            c.start()
        for c in cases:
            c.join()
        self.assertEqual(found, dict.fromkeys(kinds, ("unreadable", True, True)))

    def test_https_reads_the_switch_and_wants_a_good_certificate(self):
        said = [b""]

        def answer(c):
            with server.wrap_socket(c, server_side=True) as safe:
                safe.recv(4096)
                safe.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + said[0])

        server = certificate(self.dir / "cert.pem")
        with mock.patch.dict(os.environ, SSL_CERT_FILE=str(self.dir / "cert.pem")):
            sw.init(self.h, raw(answer, hear=lambda c: None).replace("http:", "https:"))
            said[0] = self.text("switch.jwt").encode()
            self.goes(now=T)
        self.assertIn("CERTIFICATE_VERIFY_FAILED", self.stops("unreadable", now=T + 301))

    def test_a_connection_that_goes_on_hanging_ends_in_a_stop(self):
        s = self.site()
        sw.init(self.h, s.url)
        s.body = self.text("switch.jwt")
        self.goes(now=T)
        s.wait = 30
        with mock.patch.object(sw, "TIMEOUT", 0.3):
            for later in range(31, 301, 11):
                self.goes(now=T + later)
                time.sleep(0.02)
            start = time.monotonic()
            self.assertIn("too slow", self.stops("unreadable", now=T + 311))
        self.assertLess(time.monotonic() - start, 1)

    def test_all_addresses_behind_a_name_share_the_four_seconds(self):
        class Dead:
            def __init__(self, *a): pass
            def settimeout(self, t): self.t = t
            def close(self): pass

            def connect(self, place):
                time.sleep(self.t)
                raise TimeoutError("timed out")

        found = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"192.0.2.{i}", 443)) for i in range(5)]
        with (mock.patch.object(sw, "TIMEOUT", 0.4), mock.patch.object(sw.socket, "getaddrinfo", lambda *a, **k: found),
              mock.patch.object(sw.socket, "socket", Dead)):
            start = time.monotonic()
            with self.assertRaises(OSError):
                sw._Line().dial(("example.org", 443))
        self.assertLess(time.monotonic() - start, 0.7)

    def test_only_some_attempts_may_hang(self):
        # A name lookup or a dead network disk can't be ended from here, so no more than a few are begun.
        end = threading.Event()
        self.addCleanup(end.set)
        for i, (hangs, place) in enumerate((("_fetch", "http://127.0.0.1:9/s.jwt"), ("_read_disk", "/gone/s.jwt"))):
            begun = []
            with (self.subTest(hangs), mock.patch.multiple(sw, TIMEOUT=0.2, HANGING=3, _open_questions={}),
                  mock.patch.object(sw, hangs, lambda *a: (begun.append(1), end.wait()))):
                self.h = self.dir / f"h{i}"
                sw.follow(self.h, place, "A" * 43)
                for n in range(6):
                    time.sleep(0.05)
                    why = self.stops("unreadable", now=T + 11 * n)
                self.assertIn("too many attempts to read it hang", why)
                self.assertLessEqual(len(begun), 4)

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
        said = [b""]
        sw.init(self.h, raw(lambda c: c.sendall(said[0])))
        said[0] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + self.text("switch.jwt").encode()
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

    def test_a_second_owner_does_not_write_over_the_first(self):
        place, site, second = self.dir / "shared.jwt", self.site(), self.dir / "second"
        sw.init(self.h, str(place))
        first = place.read_text()
        with self.assertRaisesRegex(ValueError, "already a switch.*`follow`"):
            sw.init(second, str(place))
        self.assertFalse(second.exists())  # nothing half done, so that `follow` works there
        sw.init(second)
        with self.assertRaisesRegex(ValueError, "already a switch"):
            sw.on(second, str(place))
        self.assertTrue(sw.check(second).go)
        self.assertEqual(place.read_text(), first)
        self.goes()
        # The same at a web address, where the first owner has uploaded their file.
        third, fourth = self.dir / "third", self.dir / "fourth"
        sw.init(third, site.url)
        site.body = (third / "switch.jwt").read_text()
        for act in (lambda: sw.init(fourth, site.url), lambda: sw.on(second, site.url)):
            with self.assertRaisesRegex(ValueError, "already a switch"):
                act()
        # Two at the same moment, or an old version: the one that lost doesn't fight back.
        place.write_text((second / "switch.jwt").read_text())
        self.stops("not-valid")
        with self.assertRaisesRegex(ValueError, "already a switch"):
            sw.on(self.h)
        place.unlink()  # what the sentence says
        sw.on(self.h)
        self.goes()
        sw.on(self.h, str(self.dir / "new.jwt"))
        sw.on(self.h, str(place))  # one's own old place is no other owner's
        self.goes()

    def test_off_works_without_the_key(self):
        place = self.dir / "shared.jwt"
        cfg = sw.init(self.h, str(place))
        far, also = self.dir / "far", self.dir / "also"
        for home in (far, also):
            sw.follow(home, cfg["source"], cfg["key"], cfg["round"])
            self.assertTrue(sw.check(home).go)
        self.assertIn("computer with the key", sw.off(far)[1])  # it stops itself, and says that the others go on
        self.assertFalse(sw.check(far).go)
        self.assertTrue(sw.check(also).go)
        self.assertTrue(sw.lift(far))
        self.assertTrue(sw.check(far).go)
        (self.h / "key.json").unlink()
        self.assertIsNone(sw.off(self.h)[1])
        for home in (self.h, far, also):
            self.assertEqual(sw.check(home).code, "off")
        with self.assertRaisesRegex(ValueError, "If it is lost"):
            sw.on(self.h)

    def test_off_typed_here_stays_until_on_is_typed_here(self):
        # The computer that follows has read nothing of what the owner did in between.
        s, place = self.site(), self.dir / "shared.jwt"
        cases = [(w, b) for w in (str(place), s.url) for b in ((), ("on",), ("off", "on"))]
        for i, (where, between) in enumerate(cases):
            with self.subTest(where=where, between=between):
                owner, far = self.dir / f"owner{i}", self.dir / f"far{i}"
                s.body = ""
                place.unlink(missing_ok=True)

                def upload():
                    s.body = (owner / "switch.jwt").read_text() if sw.is_web(where) else ""

                cfg = sw.init(owner, where)
                upload()
                sw.follow(far, cfg["source"], cfg["key"], cfg["round"])
                self.assertTrue(sw.check(far, now=T).go)
                for act in between:
                    getattr(sw, act)(owner)
                    upload()
                sw.off(far)
                for later in (1, 31, 400):
                    self.assertEqual(sw.check(far, now=T + later).code, "off")
                sw.off(owner)
                sw.on(owner)
                upload()
                sw.follow(far, cfg["source"], cfg["key"], cfg["round"])  # and this isn't an on either
                self.assertEqual(sw.check(far, now=T + 800).code, "off")
                self.assertTrue(sw.lift(far))
                self.assertTrue(sw.check(far, now=T + 900).go)
                self.assertFalse(sw.lift(far))

    def test_an_agent_with_version_01_stops_too(self):
        (self.dir / "old_switch.py").write_bytes(version_01("switch.py"))
        spec = importlib.util.spec_from_file_location("old_switch", self.dir / "old_switch.py")
        old = sys.modules["old_switch"] = importlib.util.module_from_spec(spec)
        self.addCleanup(sys.modules.pop, "old_switch")
        spec.loader.exec_module(old)
        s = self.site()
        for i, where in enumerate((str(self.dir / "shared.jwt"), s.url)):
            with self.subTest(where=where):
                owner, far = self.dir / f"owner{i}", self.dir / f"far{i}"
                s.body = ""
                cfg = sw.init(owner, where)
                s.body = (owner / "switch.jwt").read_text() if sw.is_web(where) else ""
                sw.follow(far, cfg["source"], cfg["key"], cfg["round"])
                self.assertTrue(old.check(far, now=T).go)
                sw.off(far)  # no key here
                for later in (1, 31, 200):
                    self.assertIn("switched off by its owner", old.check(far, now=T + later).why)
                other = sw.init(self.dir / f"another{i}", str(self.dir / f"another{i}.jwt"))
                sw.follow(far, other["source"], other["key"], other["round"])  # forgets the first owner's rounds
                self.assertFalse(old.check(far, now=T + 201).go)
                sw.lift(far)
                self.assertTrue(old.check(far, now=T + 202).go)
                sw.off(owner)
                self.assertFalse(old.check(owner, now=T + 203).go)
                self.assertEqual(sw.on(owner)["round"], 2)

    def test_status_names_an_old_plugin(self):
        for version, said, stops in (("0.1.0", "WON'T STOP FOR SURE", False), ("unknown", "WON'T STOP", False),
                                     ("0.2.0", "last asked", True), ("0.10.0", "last asked", True),
                                     ("1.0", "last asked", True)):
            line, stop = sw.describe("w", True, T - 10**8, False, False, version)
            self.assertIn(said, line)
            self.assertEqual((stop, "plugins update off-switch" in line), (stops, "asked" not in line))

    def test_a_planted_link_costs_nobody_a_file(self):
        shared, secret = self.dir / "shared", self.dir / "secret"
        shared.mkdir()
        secret.write_text("my secret")
        secret.chmod(0o600)
        place = shared / "s.jwt"
        sw.init(self.h, str(place))

        def untouched():
            self.assertEqual((secret.read_text(), secret.stat().st_mode & 0o777), ("my secret", 0o600))

        for n in range(300):  # the names that version 0.1 would have taken
            (shared / f"s.jwt.{os.getpid()}-{n}.tmp").symlink_to(secret)
        self.assertIsNone(sw.off(self.h)[1])
        untouched()
        with mock.patch.object(sw.secrets, "token_hex", lambda n: "guessed"):
            (shared / "s.jwt.guessed.tmp").symlink_to(secret)
            self.assertIn("can't be written", str(sw.off(self.h)[1]))
        untouched()
        place.unlink()
        place.symlink_to(secret)  # and in the place of the switch itself
        self.assertIn("nothing was written", str(sw.off(self.h)[1]))
        with self.assertRaisesRegex(ValueError, "nothing was written"):
            sw.on(self.h)
        untouched()
        self.assertTrue(place.is_symlink())
        self.stops("off")
        self.assertEqual([f.name for f in shared.glob("*.tmp") if not f.is_symlink()], [])

    def test_what_a_phone_wrote_behind_a_link_stays(self):
        # The owner's place is a link into the folder that the phone writes to.
        cloud, link = self.dir / "cloud", self.dir / "link.jwt"
        cloud.mkdir()
        real = cloud / "s.jwt"
        real.touch()
        link.symlink_to(real)
        sw.init(self.h, str(link))
        cfg = json.loads(self.text("config.json"))
        for phone in ("off, please!", b"\xff\xd8\xff\xe0 a photo", "x" * 70_000):
            real.write_bytes(phone if isinstance(phone, bytes) else phone.encode())
            before = real.read_bytes()
            for act in (lambda: sw.on(self.h), lambda: sw.on(self.h, str(link)), lambda: sw.on(self.h, seconds=60),
                        lambda: sw.on(self.h, str(self.dir / "new.jwt")), lambda: sw.init(self.dir / "x", str(link))):
                with self.assertRaisesRegex(ValueError, "nothing was written.* [Ee]mpty |would be lost|too long for a"):
                    act()
                self.assertFalse(sw.check(self.h).go)
            self.assertEqual((link.is_symlink(), real.read_bytes()), (True, before))
            self.assertEqual(json.loads(self.text("config.json")), cfg)  # and nothing has changed here
        with self.assertRaisesRegex(ValueError, "too long for a switch. Empty that file"):
            sw.on(self.h)
        self.assertIn("nothing was written", str(sw.off(self.h)[1]))
        self.assertEqual((link.is_symlink(), real.read_bytes()), (True, before))
        sw.follow(self.dir / "far", str(link), cfg["key"], cfg["round"])
        self.assertEqual((link.is_symlink(), real.read_bytes()), (True, before))
        real.write_text("")  # what the sentence says
        sw.on(self.h)
        self.goes()
        real.write_text(self.text("off.jwt"))  # the phone's next off arrives
        self.stops("off")
        self.assertTrue(link.is_symlink())
        real.unlink()
        with self.assertRaisesRegex(ValueError, "leads nowhere"):
            sw.on(self.h)
        self.assertIn("leads nowhere", str(sw.off(self.h)[1]))

    def test_two_switches_are_named(self):
        other = self.dir / "elsewhere"
        for home in (self.h, other):
            sw.init(home)
        self.assertIsNone(sw.elsewhere(self.h))
        with mock.patch.dict(os.environ, OFF_SWITCH_HOME=str(other)):
            self.assertIn(str(other), str(sw.elsewhere(self.h)))
        with mock.patch.dict(os.environ, OFF_SWITCH_HOME=str(self.h)):
            self.assertIsNone(sw.elsewhere(self.h))

    def test_a_damaged_file_says_what_to_do(self):
        what = "is damaged. Put a good copy of it back.*delete the folder"
        for name, bad in ((n, b) for n in ("config.json", "key.json") for b in ("", "{", "[]", "null", '{"x": 1}')):
            with self.subTest(name=name, bad=bad):
                shutil.rmtree(self.h, ignore_errors=True)
                sw.init(self.h)
                (self.h / name).write_text(bad)
                with self.assertRaisesRegex(ValueError, f"{name} {what}"):
                    sw.on(self.h)
                if name == "config.json":
                    self.assertRegex(self.stops("error"), what)
                    (self.h / "key.json").rename(self.dir / "key")
                    with self.assertRaisesRegex(ValueError, f"{name} {what}"):
                        sw.follow(self.h, str(self.dir / "s.jwt"), "A" * 43)
                    (self.dir / "key").rename(self.h / "key.json")
                    with self.assertRaisesRegex(ValueError, f"agents here are stopped.*{what}"):
                        sw.off(self.h)
                else:
                    self.assertIsNone(sw.off(self.h)[1])
                self.assertFalse(sw.check(self.h).go)

    def test_init_does_not_lift_an_off(self):
        sw.init(self.h)
        sw.off(self.h)
        for name in ("key.json", "config.json"):
            (self.h / name).unlink()
        with self.assertRaisesRegex(ValueError, "somebody typed `off` here.*delete the folder"):
            sw.init(self.h)
        self.stops("off")

    def test_a_lost_memory_says_what_to_do(self):
        place = self.dir / "shared.jwt"
        cfg = sw.init(self.h, str(place))
        far = self.dir / "far"
        sw.follow(far, cfg["source"], cfg["key"], cfg["round"])
        for home in (self.h, far):
            shutil.rmtree(home / "seen")
            self.assertRegex(sw.check(home).why, "seen is missing.*type `off` and then `on`.*`follow` line again")
        with self.assertRaisesRegex(ValueError, "seen is missing"):
            sw.on(self.h)
        self.stops("error")
        sw.off(self.h)
        cfg = sw.on(self.h)
        self.goes()
        sw.follow(far, cfg["source"], cfg["key"], cfg["round"])
        self.assertTrue(sw.check(far).go)

    def test_a_web_address_that_does_not_say_off_yet_is_not_left(self):
        s = self.site()
        sw.init(self.h, s.url)
        s.body = self.text("switch.jwt")
        self.goes()
        sw.off(self.h)  # not uploaded
        with self.assertRaisesRegex(ValueError, "--forget-old"):
            sw.on(self.h, str(self.dir / "b.jwt"))
        self.stops("off")

    def test_no_variable_names_another_folder(self):
        old = self.dir / "elsewhere"
        sw.init(old)
        with mock.patch.dict(os.environ, OFF_SWITCH_HOME=str(old)):
            self.assertEqual(sw.default_home(), self.h)
            why = self.stops("no-switch")
            for act in (sw.init, sw.off, sw.on):
                with self.assertRaisesRegex(ValueError, "Move the folder"):
                    act(self.h)
        self.assertIn(f"Move the folder to {self.h}, then type: ", why)
        shutil.move(old, self.h)  # what the sentence says
        sw.on(self.h, why.split("--at ")[1].split(" ")[0], forget_old=True)
        self.goes()

    @unittest.skipIf(os.name == "nt", "Windows has no umask")
    def test_others_can_read_the_shared_file_whatever_the_umask(self):
        before = os.umask(0o077)
        self.addCleanup(os.umask, before)
        place = self.dir / "shared.jwt"
        sw.init(self.h, str(place))
        self.assertEqual((place.stat().st_mode & 0o777, (self.h / "key.json").stat().st_mode & 0o777), (0o644, 0o600))

    def test_what_the_owner_did_is_on_the_disk_before_it_has_its_name(self):
        synced, renamed, real = set(), [], (os.fsync, os.replace)

        def fsync(fd):
            synced.add(os.fstat(fd).st_ino)
            real[0](fd)

        def replace(a, b):
            renamed.append((Path(b).name, os.stat(a).st_ino in synced))
            real[1](a, b)

        with mock.patch.object(sw.os, "fsync", fsync), mock.patch.object(sw.os, "replace", replace):
            sw.init(self.h, str(self.dir / "s.jwt"))
            sw.off(self.h)
        self.assertEqual({n for n, _ in renamed}, {"key.json", "config.json", "off.jwt", "s.jwt"})
        self.assertTrue(all(ok for _, ok in renamed), renamed)
        if os.name != "nt":
            for folder in (self.h, self.h / "seen", self.dir):  # the names too, with "held" in the first
                self.assertIn(folder.stat().st_ino, synced)

    def test_off_stops_this_computer_whatever_is_missing(self):
        folder = self.dir / "folder"
        folder.mkdir()
        sw.init(self.h, str(folder / "s.jwt"))
        self.goes()
        (self.h / "off.jwt").unlink()
        self.assertIsNone(sw.off(self.h)[1])  # signed again
        self.stops("off")
        sw.on(self.h)
        shutil.rmtree(self.h / "seen")
        sw.off(self.h)
        self.stops("off")
        sw.on(self.h)
        self.goes()
        shutil.rmtree(folder)
        self.assertIn("can't be written", sw.off(self.h)[1])
        self.stops("off")

    def test_off_before_init_says_what_to_do(self):
        for act in (sw.off, sw.on):
            with self.assertRaisesRegex(ValueError, "no switch in .* yet.*hermes off-switch init"):
                act(self.h)

    def test_a_follower_forgets_the_files_of_its_own_old_switch(self):
        place = self.dir / "shared.jwt"
        cfg = sw.init(self.dir / "owner", str(place))
        sw.init(self.h)
        (self.h / "key.json").unlink()
        sw.follow(self.h, cfg["source"], cfg["key"])
        before = place.read_text()
        self.assertIsNotNone(sw.off(self.h)[1])
        self.assertEqual(place.read_text(), before)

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
        self.assertRegex(sw.check(self.h).why, r"on until \d{4}-\d\d-\d\d \d\d:\d\d, round 2")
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
        sw.check()
        self.assertEqual((self.h / "key.json").stat().st_mode & 0o777, 0o600)
        key = self.key()
        self.assertTrue(s.asked)
        self.assertNotIn(key["d"], json.dumps(s.asked))
        self.assertNotIn(key["x"], json.dumps(s.asked))
        for name in ("switch.jwt", "off.jwt", "config.json"):
            self.assertNotIn(key["d"], self.text(name))

    def test_status_says_what_it_knows_of_an_agent(self):
        then = time.time() - 60
        for has_plugin, asked_at, refused, off, said in (
                (False, then, False, False, "WON'T STOP"), (None, then, False, False, "UNKNOWN"),
                (True, None, False, False, "never asked"), (True, then, False, False, "last asked"),
                (True, then, False, True, "not since the off"), (True, then, True, True, "was refused")):
            line, stops = sw.describe("w", has_plugin, asked_at, refused, off)
            self.assertIn(said, line)
            self.assertEqual(stops, bool(has_plugin and asked_at))

    def test_only_an_agent_that_is_known_to_ask_stops_for_sure(self):
        now = time.time()
        for asked_at, changed, said, stops in ((None, 0, "never asked", False), (now - 9, now - 20, "last asked", True),
                                               (now - 20, now - 9, "has changed since", False),
                                               (now + 999, now - 9, "has changed since", False)):
            line, stop = sw.describe("w", True, asked_at, False, True, "0.2.0", changed)
            self.assertIn(said, line)
            self.assertEqual(stop, stops)
        sw.init(self.h)
        agent = self.dir / "agent"
        (self.h / "agents").mkdir()
        sw._note(self.h, agent).touch()  # that is how plugin 0.1 asks
        self.assertEqual(sw.last_asked(self.h, agent), (None, False))

    def test_an_old_place_that_is_gone_is_named_with_the_way_out(self):
        real, link = self.dir / "real.jwt", self.dir / "link.jwt"
        real.touch()
        link.symlink_to(real)
        sw.init(self.h, str(link))
        real.unlink()
        new = str(self.dir / "new.jwt")
        with self.assertRaisesRegex(ValueError, "--forget-old"):
            sw.on(self.h, new)
        sw.on(self.h, new, forget_old=True)
        self.goes()

    def test_no_clock_says_whether_an_agent_was_refused(self):
        sw.init(self.h)
        agent = self.dir / "agent"
        self.assertEqual((sw.last_asked(self.h, agent), sw.is_off(self.h)), ((None, False), False))
        with mock.patch.object(sw.time, "time", return_value=T + 10**9):  # the clock was far ahead when it asked
            sw.asked(self.h, agent, sw.Verdict(True, "on", ""))
        sw.off(self.h)
        self.assertTrue(sw.is_off(self.h))
        self.assertFalse(sw.last_asked(self.h, agent)[1])
        with mock.patch.object(sw.time, "time", return_value=T - 10**9):  # and now it is years behind
            sw.asked(self.h, agent, sw.check(self.h))
        self.assertEqual(sw.last_asked(self.h, agent), (T - 10**9, True))
        sw.on(self.h)
        self.goes()
        self.assertFalse(sw.last_asked(self.h, agent)[1])

    @unittest.skipUnless(shutil.which("node"), "needs Node")
    def test_both_programs_read_each_others_files(self):
        def node(*args):
            command = ["node", KIT / "node/off-switch.mjs", *args]
            return subprocess.run(command, capture_output=True, text=True)

        node("init")
        self.goes()
        sw.off(self.h)  # Python's off with Node's key and file
        self.assertIn("switched off on this computer", node("check").stdout)
        sw.on(self.h)
        self.assertEqual(node("check").returncode, 0)
        node("off")
        self.stops("off")
        node("on")
        self.goes()


if __name__ == "__main__":
    unittest.main()
