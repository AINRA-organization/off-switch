# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The owner's off switch for their own agent, in Python. The same files and rules as node/off-switch.mjs.

The switch is a signed file in the format of RFC 10100 (statuslist+jwt) with one status bit: 0 is on, 1 is off.
``check`` reads it from this computer or from an https address and answers go or stop. It stops for an "off", for a file
this owner didn't sign, for a file older than the last one seen here, and when nothing could be read for five minutes.

Which file is newer is never decided by a clock. Every "on" starts a new round and comes with its own "off" file for the
phone. Inside a round, "off" beats "on", whenever either was signed.
"""

from __future__ import annotations

import base64
import contextlib
import errno
import hashlib
import http.client
import json
import math
import os
import re
import secrets
import shutil
import socket
import stat
import threading
import time
import urllib.error
import urllib.request
import zlib
from concurrent.futures import Future
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MAX_AGE = 30  # seconds a copy from the web is used before it is fetched again
GRACE = 300  # seconds the last good reading still counts when nothing can be read
RETRY = 10  # seconds between two attempts while the address doesn't answer
TIMEOUT = 4  # seconds the whole fetch may take, then its connection is closed
OFF_WAIT = 1  # seconds for the first try to find a new "on" after an "off"; a second try gets the whole TIMEOUT
HANGING = 8  # attempts to read that may hang where nothing can end them: in a name lookup, or on a dead network disk
LIMIT = 65536  # bytes; a switch file has about 400
SHARED = 0o644  # the switch itself is for everybody to read, and nothing in it is secret


@dataclass(frozen=True)
class Verdict:
    go: bool
    code: str
    why: str


@dataclass(frozen=True, order=True)
class Seen:
    """A file's place in the order: a later round is newer, and in one round "off" comes after "on"."""

    round: int
    off: bool

    @property
    def name(self) -> str:
        return f"{self.round}-{'off' if self.off else 'on'}"


def default_home() -> Path:
    """The same folder for every agent and every command of a user, and nothing can name another one.

    Hermes works in a process in the background, which doesn't see a variable that you set in your terminal. When the
    commands went by OFF_SWITCH_HOME, `off` could write to one folder while the agents read another."""
    return Path.home() / ".off-switch"


class Broken(ValueError):
    """Something in the switch's own folder is damaged or gone. The text says what to do."""


def _own_file(file: Path, good) -> dict:
    """key.json or config.json. ``good`` looks at what is in it."""
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
        if good(data):
            return data
    except (ValueError, KeyError, TypeError, AttributeError):
        pass
    raise Broken(f"{file} is damaged. Put a good copy of it back. If you have none: {AGAIN.format(file.parent)}")


def _good_config(c) -> bool:
    return isinstance(c["source"], str) and len(_unb64(c["key"])) == 32 and type(c["round"]) is int


def _good_key(k) -> bool:
    return len(_unb64(k["d"])) == 32 and len(_unb64(k["x"])) == 32


def _other_folder(home: Path) -> Path | None:
    """The switch that OFF_SWITCH_HOME points to, when there is one. Version 0.1 went by it."""
    old = Path(os.environ.get("OFF_SWITCH_HOME") or home)
    return old if os.path.realpath(old) != os.path.realpath(home) and (old / "config.json").exists() else None


def elsewhere(home: Path) -> str | None:
    """What to say when there are two switches, this one and the one that OFF_SWITCH_HOME points to."""
    old = _other_folder(home)
    return old and (f"OFF_SWITCH_HOME points to another switch, in {old}. This command doesn't touch it. An agent that "
                    "still has plugin 0.1 may obey that one, and goes on. Update the plugin of each agent, restart "
                    "Hermes, and delete that folder.")


def _moved(home: Path) -> str | None:
    """What to say when the only switch is where OFF_SWITCH_HOME points."""
    old = _other_folder(home)
    if old is None:
        return None
    say = f"your switch is in {old}, where OFF_SWITCH_HOME points. That is not read any more. Move the folder to {home}"
    if _own_file(old / "config.json", _good_config)["source"] == str(old / "switch.jwt"):
        say += f", then type: hermes off-switch on --at {home / 'switch.jwt'} --forget-old"
    return say


def _no_switch(home: Path) -> str:
    return _moved(home) or f"there is no switch in {home} yet, its owner makes one with: hermes off-switch init"


def is_web(source: str) -> bool:
    return re.match(r"https?:", source, re.I) is not None


def _when(t: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64(data) != text:
        raise ValueError("not base64url")
    return data


def _put(file: Path, text: str, mode: int = 0o600, sure: bool = True) -> None:
    """Write a whole file. ``sure``: it is still there when the power goes a moment later.

    Others may be able to write to the folder. So the new file has a name that nobody can guess, and it is opened only
    if nothing lies there, not even a link."""
    file = _behind(file, mode)
    tmp = file.with_name(f"{file.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with open(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            with contextlib.suppress(OSError, AttributeError):  # Windows has none
                os.fchmod(fd, mode)  # a umask of 077 would hide the shared file from the others who have to read it
            if sure:
                _sync(fd)
        os.replace(tmp, file)  # a reader sees the old file or the new one, never half of one
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    if sure:
        _sync_folder(file.parent)


def _behind(file: Path, mode: int) -> Path:
    """Writing keeps a link. But when something else than a switch lies behind the link of a switch, nothing is written.
    It may be what the owner's phone wrote there, or a file that somebody else wants to have written over."""
    if not file.is_symlink():
        return file
    try:
        real = os.path.realpath(file, strict=True)
    except FileNotFoundError:
        raise ValueError(f"{file} is a link that leads nowhere") from None
    if mode == SHARED:
        try:
            text = _read_disk(real)
        except Wrong as e:
            raise ValueError(f"{file} is a link to {real}, and nothing was written: {e}. Empty that file, or delete "
                             "the link. Then try again") from None
        if text and not _is_switch(text):
            raise ValueError(f"{file} is a link to {real}, and that is not a switch, so nothing was written. Look at "
                             "that file. If it is yours to use, empty it. If not, delete the link. Then try again")
    return Path(real)


def _sync(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError as e:
        if e.errno not in (errno.EINVAL, errno.ENOTSUP, errno.ENOSYS):  # some network disks don't know it
            raise


def _sync_folder(folder: Path) -> None:
    """A new name in a folder is written for good only with the folder. Windows can't do it."""
    with contextlib.suppress(OSError):
        fd = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _touch(file: Path) -> None:
    """An empty file that is there from now on. One that was there stays as it is, with its date."""
    try:
        os.close(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        return
    _sync_folder(file.parent)


# ---- reading ---------------------------------------------------------------------------------------------------------


def _may_fetch(url: str) -> bool:
    """Plain http is only for a server on this very computer: on the way, anybody could hold back an "off"."""
    u = urlsplit(url)
    return u.scheme == "https" or (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1"))


class Wrong(Exception):
    """Something lies there and it can't be the switch. That stops at once; "couldn't read" has five minutes."""


TOO_LONG = "the file there is far too long for a switch"


def _read_disk(file: str) -> str:
    def plain(st: os.stat_result) -> None:
        if not stat.S_ISREG(st.st_mode):
            raise Wrong("what lies there is not a plain file")

    plain(os.stat(file))
    # never wait for a pipe, and never let Windows change a byte
    fd = os.open(file, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with open(fd, "rb") as f:
        plain(os.fstat(fd))
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise Wrong(TOO_LONG)
    return data.decode("latin-1")  # any byte has a letter here, and `_open` takes only a few of them


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        raise OSError("it sends us on to another address, and we don't go")


class _Line:
    """The connection of one fetch. It is closed when the time is over, whatever the other side still sends.

    A socket's own timeout is for one byte, so an address that sends a little every second would hold it for ever."""

    def __init__(self):
        self.end = time.monotonic() + TIMEOUT
        self.ends: list[socket.socket] = []
        self.lock = threading.Lock()
        self.clock = threading.Timer(TIMEOUT, self.close)
        self.clock.daemon = True

    def __enter__(self):
        self.clock.start()
        return self

    def __exit__(self, *a):
        self.clock.cancel()
        self.close()

    def dial(self, address, *a) -> socket.socket:
        """In place of socket.create_connection, which would give every address behind a name the whole time."""
        error: OSError = TimeoutError("it is too slow")
        for family, kind, proto, _, place in socket.getaddrinfo(*address, type=socket.SOCK_STREAM):
            sock = socket.socket(family, kind, proto)
            try:
                sock.settimeout(max(self.end - time.monotonic(), 0.001))
                sock.connect(place)
                with self.lock:
                    if time.monotonic() >= self.end:
                        raise TimeoutError("it is too slow")
                    self.ends.append(sock.dup())  # TLS takes the first one over, and this one still ends both
                return sock
            except OSError as e:
                sock.close()
                error = e
        raise error

    def close(self) -> None:
        with self.lock:
            while self.ends:
                with self.ends.pop() as sock, contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)


class _Timed:
    line: _Line

    def do_open(self, http_class, req, **more):
        def make(*a, **kw) -> http.client.HTTPConnection:
            connection = http_class(*a, **kw)
            connection._create_connection = self.line.dial
            return connection

        return super().do_open(make, req, **more)


class _Http(_Timed, urllib.request.HTTPHandler):
    pass


class _Https(_Timed, urllib.request.HTTPSHandler):
    pass


def _read_web(source: str) -> str:
    with _Line() as line:
        return _fetch(source, line)


def _fetch(source: str, line: _Line) -> str:
    ask = urllib.request.Request(source, headers={
        "Accept": "application/statuslist+jwt, */*;q=0.1", "Accept-Encoding": "identity", "Cache-Control": "no-cache",
        "User-Agent": "off-switch"})
    local = urlsplit(source).scheme == "http"  # only this computer, see _may_fetch: no proxy has to know
    ways = _Http(), _Https()
    for way in ways:
        way.line = line
    opener = urllib.request.build_opener(_Stay, *ways, *([urllib.request.ProxyHandler({})] if local else []))
    try:
        answer = opener.open(ask, timeout=TIMEOUT)
    except urllib.error.HTTPError as e:
        e.close()
        raise OSError(f"it answered {e.code}") from None
    with answer:
        if answer.status != 200:
            raise OSError(f"it answered {answer.status}")
        if answer.headers.get("Content-Encoding", "identity") != "identity":
            raise Wrong("the file there is packed")
        data = b""
        while part := answer.read1(LIMIT):
            data += part
            if len(data) > LIMIT:
                raise Wrong(TOO_LONG)
        if answer.length:
            raise OSError("the answer broke off")
    return data.decode("latin-1")


# Agents share the question that is open for an address. One that hangs is left alone, and the next check asks again.
_asking: dict[str, tuple[Future, float]] = {}
_open_questions: dict[Future, float] = {}
_lock = threading.Lock()


def _read(source: str, wait: float) -> str:
    """Read the place, and be back after ``wait`` seconds whatever it does."""
    web = is_web(source)
    with _lock:
        answer, start = _asking.get(source, (None, 0)) if web else (None, 0)
        if answer is None or time.monotonic() - start > TIMEOUT:
            answer, start = Future(), time.monotonic()
            if sum(start - t > TIMEOUT for t in _open_questions.values()) >= HANGING:
                raise OSError("too many attempts to read it hang")
            threading.Thread(target=_work, args=(source, web, answer, start), name="off-switch", daemon=True).start()
            _open_questions[answer] = start
            if web:
                _asking[source] = answer, start
    try:
        return answer.result(wait)
    except TimeoutError as e:
        raise OSError("it is too slow" if not answer.done() else str(e)) from None


def _work(source: str, web: bool, answer: Future, start: float) -> None:
    error, text = None, ""
    try:
        text = _read_web(source) if web else _read_disk(source)
    except Exception as e:
        error = e
    with _lock:
        _open_questions.pop(answer, None)
        if _asking.get(source) == (answer, start):
            del _asking[source]
    if web and time.monotonic() - start > TIMEOUT:
        error = OSError("it is too slow")  # what it said is old by now, or only half of it
    if error:
        answer.set_exception(error)
    else:
        answer.set_result(text)


def _thumbprint(x: str) -> str:
    return _b64(hashlib.sha256(f'{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}'.encode()).digest())


def _name_of(source: str, x: str) -> str:
    """The name in ``sub``: the file's address, or for a file on a disk a name made from the key (RFC 9278)."""
    return source if is_web(source) else f"urn:ietf:params:oauth:jwk-thumbprint:sha-256:{_thumbprint(x)}"


# Three parts in base64url with dots between them, and blanks or line ends around. Nothing else, not even a BOM.
SHAPE = re.compile(r"[ \t\r\n]*([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)[ \t\r\n]*")


def _json(part: str):
    def no(word: str):
        raise ValueError(f"{word} is not JSON")

    return json.loads(_unb64(part).decode("utf-8"), parse_constant=no)


def _number(v) -> bool:
    return type(v) in (int, float) and math.isfinite(v)


def _signed_parts(text: str, x: str) -> tuple[str, str]:
    try:
        head, body, signature = SHAPE.fullmatch(text).groups()
        Ed25519PublicKey.from_public_bytes(_unb64(x)).verify(_unb64(signature), f"{head}.{body}".encode())
        return head, body
    except (InvalidSignature, ValueError, AttributeError):
        raise ValueError("the file there is not signed with the owner's key") from None


def _switch_of(head: str, body: str) -> tuple[Seen, object, float | None]:
    try:
        h, c = _json(head), _json(body)
        bits, lst, rnd = c["status_list"]["bits"], c["status_list"]["lst"], c["round"]
        unpack = zlib.decompressobj()
        listed = unpack.decompress(_unb64(lst), LIMIT + 1)
        if (h["typ"] == "statuslist+jwt" and h["alg"] == "EdDSA" and "crit" not in h and _number(bits) and bits == 1
                and _number(rnd) and rnd == int(rnd) and 1 <= rnd < 2**53 and _number(c["iat"])
                and ("exp" not in c or _number(c["exp"])) and unpack.eof and 0 < len(listed) <= LIMIT):
            return Seen(int(rnd), listed[0] & 1 == 1), c.get("sub"), c.get("exp")
    except Exception:  # not JSON, not a list
        pass
    raise ValueError("the file there is signed, but it is not a switch")


def _open(text: str, cfg: dict, now: float) -> tuple[Seen, float | None]:
    """What a file says that this key signed for this switch, and when it ends. Anything else raises."""
    it, sub, exp = _switch_of(*_signed_parts(text, cfg["key"]))
    if sub != _name_of(cfg["source"], cfg["key"]):
        raise ValueError(f"the file there belongs to another switch: {sub}")
    if not it.off and exp is not None and not now < exp:
        raise ValueError(f'the "on" ran out at {_when(exp)}')
    return it, exp


# What this computer has seen is a folder of empty files, "3-on" or "3-off". They are only ever added, so checks that
# run at the same moment can't make each other forget an "off".
def _last_seen(home: Path) -> Seen:
    try:
        found = [re.fullmatch(r"(\d+)-(on|off)", n) for n in os.listdir(home / "seen")]
    except FileNotFoundError:
        raise Broken(f"the folder {home / 'seen'} is missing. With the key on this computer, type `off` and then `on`. "
                     "Without it, run the `follow` line again, which `status` prints on the computer with the key"
                     ) from None
    return max((Seen(int(m[1]), m[2] == "off") for m in found if m and int(m[1]) < NO_ROUND), default=Seen(0, False))


def _remember(home: Path, it: Seen) -> None:
    _touch(home / "seen" / it.name)


# "I said off here, so it stays off here until I say on here." An `off` that was typed on this computer is an empty file
# of its own. No switch file from anywhere lifts it, whatever its round, so it doesn't matter what this computer has
# or hasn't read of the switch at that moment.
#
# An agent with plugin 0.1 doesn't know that file. For it there is an "off" of a round that no switch can have. It takes
# that for the newest thing seen and stops too. With the key here it isn't needed, because 0.1 goes by the round's own
# "off", and 0.1's `on` would count on from it.
NO_ROUND = 2**53


def _hold(home: Path) -> None:
    _touch(home / "held")
    if not has_key(home) and (home / "seen").is_dir():
        _touch(home / "seen" / Seen(NO_ROUND, True).name)


def _held(home: Path) -> float | None:
    """Since when is it off here because somebody typed `off` here?"""
    try:
        return os.lstat(home / "held").st_mtime
    except FileNotFoundError:
        return None


def lift(home: Path) -> bool:
    """Take back the `off` that was typed on this computer. What the switch itself says counts again."""
    if _held(home) is None:
        return False
    (home / "seen" / Seen(NO_ROUND, True).name).unlink(missing_ok=True)
    os.unlink(home / "held")
    return True


def _decide(home: Path, now: float, fresh: bool) -> Verdict:
    try:
        cfg = _own_file(home / "config.json", _good_config)
    except FileNotFoundError:
        return Verdict(False, "no-switch", _no_switch(home))
    source = cfg["source"]
    try:
        last = json.loads((home / "cache.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        last = {}  # the first check has none
    if not isinstance(last, dict) or last.get("source") != source:
        last = {"source": source}

    def young(t: float | None, age: float) -> bool:  # a clock that was set back makes nothing young
        return t is not None and t <= now and now - t < age

    if fresh or not is_web(source) or not (young(last.get("at"), MAX_AGE) or young(last.get("tried"), RETRY)):
        wait = OFF_WAIT if not fresh and "tried" not in last and _last_seen(home).off else TIMEOUT
        try:
            last = {"source": source, "at": now, "text": _read(source, wait)}
        except Wrong as e:
            last = {"source": source, "at": now, "wrong": str(e)}
        except Exception as e:  # no such file, no connection, an answer that isn't HTTP
            last = {**last, "tried": now, "error": str(e)}
        _put(home / "cache.json", json.dumps(last), sure=False)
    at = last.get("at")
    if at is None or not (at <= now and now - at <= GRACE):
        since = "even once" if at is None else f"since {_when(at)}"
        error = last.get("error", "the clock was set back")
        return Verdict(False, "unreadable", f"{source} could not be read {since} ({error})")

    if "wrong" in last:
        return Verdict(False, "not-valid", last["wrong"])
    try:
        it, end = _open(last["text"], cfg, now)
    except ValueError as e:
        return Verdict(False, "not-valid", str(e))
    before = _last_seen(home)
    _remember(home, it)

    def switched_off(which: Seen) -> str:
        return f"switched off by its owner (first seen here {_when((home / 'seen' / which.name).stat().st_mtime)})"

    if it.off:
        return Verdict(False, "off", switched_off(it))
    if it < before:
        return Verdict(False, "older", f'{switched_off(before)}, and the "on" at {source} is older than that'
                       if before.off else f'the "on" at {source} is of round {it.round}, and this computer has already '
                       f"seen round {before.round}")
    until = f" until {_when(end)}" if end else ""
    return Verdict(True, "on", f"on{until}, round {it.round}, read {round(now - at)} s ago")


def check(home: Path | None = None, now: float | None = None, fresh: bool = False, far: bool = False) -> Verdict:
    """May the agent do its next action? Never raises: a check that fails is a stop.

    ``far`` asks only what the switch file says, also when this computer is off by itself."""
    try:
        home = home or default_home()
        since = None if far else _held(home)
        if since is not None:
            return Verdict(False, "off", f"switched off on this computer at {_when(since)}")
        return _decide(home, time.time() if now is None else now, fresh)
    except Exception as e:
        return Verdict(False, "error", f"the check failed: {e}")


# ---- the owner's side ------------------------------------------------------------------------------------------------


def _is_switch(text: str) -> bool:
    """Whoever signed it: is it a file of this kind?"""
    try:
        head, body, _ = SHAPE.fullmatch(text).groups()
        claims = _json(body)
        return _json(head)["typ"] == "statuslist+jwt" and "status_list" in claims and _number(claims["round"])
    except Exception:
        return False


def _new_place(home: Path, where: str) -> str:
    """A place that we may write to: no file there yet, an empty one, or a switch. Nobody's other file gets lost.

    Whose switch it is, `_leave_others` asks."""
    file = _place(where)
    if is_web(file):
        return file
    real, own = Path(os.path.realpath(file)), Path(os.path.realpath(home))
    if own in real.parents and real != own / "switch.jwt":
        raise ValueError(f"{file} is in the switch's own folder")
    if not os.path.isdir(os.path.dirname(file)):
        raise ValueError(f"there is no folder {os.path.dirname(file)} (a web address starts with https://)")
    if not os.path.lexists(file):
        return file
    if not os.path.exists(file):
        raise ValueError(f"{file} is a link that leads nowhere")
    try:
        text = _read_disk(file)
    except Wrong as e:
        raise ValueError(f"{file}: {e}") from None
    if text and not _is_switch(text):
        raise ValueError(f"{file} is another file, and it would be lost")
    return file


def _leave_others(source: str, x: str | None = None) -> None:
    """One switch has one owner. A second one would write over the first, and every computer that obeys the first would
    stop, until its owner writes over the second. Most often it is the same person at their other computer."""
    try:
        text = _read(source, TIMEOUT)
    except Exception:  # nothing lies there yet, or nothing that can be read
        return
    if not _is_switch(text):
        return
    try:
        _signed_parts(text, x or "")
    except ValueError:
        raise ValueError(
            f"{source} is already a switch, and its key is not on this computer. To obey it here, run the `follow` "
            "line that `hermes off-switch status` prints on the computer with the key. If nobody needs that switch any "
            "more, delete the file there first") from None


def _place(where: str) -> str:
    """An https address or an absolute path."""
    if not re.match(r"[a-z][a-z0-9+.-]*://", where, re.I):
        return os.path.abspath(os.path.expanduser(where))
    u = urlsplit(where)
    if not _may_fetch(where) or not where.isascii():
        raise ValueError("the address must start with https://")
    return urlunsplit((u.scheme, u.netloc.lower(), u.path or "/", u.query, ""))


def sign_file(key: dict, sub: str, rnd: int, off: bool, exp: int | None = None) -> str:
    head = {"alg": "EdDSA", "typ": "statuslist+jwt", "kid": _thumbprint(key["x"])}
    claims = {"sub": sub, "iat": int(time.time()), **({"exp": exp} if exp else {}), "ttl": MAX_AGE, "round": rnd,
              "status_list": {"bits": 1, "lst": _b64(zlib.compress(bytes([off])))}}
    body = ".".join(_b64(json.dumps(o, separators=(",", ":")).encode()) for o in (head, claims))
    signature = Ed25519PrivateKey.from_private_bytes(_unb64(key["d"])).sign(body.encode())
    return f"{body}.{_b64(signature)}\n"


def config(home: Path) -> dict:
    try:
        return _own_file(home / "config.json", _good_config)
    except FileNotFoundError:
        raise ValueError(_no_switch(home)) from None


def has_key(home: Path) -> bool:
    return (home / "key.json").exists()


def _owner_files(home: Path) -> tuple[dict, dict]:
    cfg = config(home)
    if not has_key(home):
        raise ValueError("only the computer with the owner's key can do this, and the key is not here "
                         f"({home / 'key.json'}). If it is lost: {AGAIN.format(home)}")
    return _own_file(home / "key.json", _good_key), cfg


AGAIN = ("delete the folder {}. The agents here then stay stopped until you have run `init` or `follow`. `init` makes "
         "a new key and a new switch, which your other computers have to `follow`")


def target(home: Path, cfg: dict) -> Path:
    """Where the owner's commands write the current file. For a web address that is a copy to upload."""
    return home / "switch.jwt" if is_web(cfg["source"]) else Path(cfg["source"])


def _new_round(home: Path, key: dict, source: str, rnd: int, exp: int | None = None) -> dict:
    cfg = {"source": source, "key": key["x"], "round": rnd}
    sub = _name_of(source, key["x"])
    _put(home / "off.jwt", sign_file(key, sub, rnd, True), SHARED)
    _put(home / "config.json", json.dumps(cfg))
    _put(target(home, cfg), sign_file(key, sub, rnd, False, exp), SHARED)
    return cfg


def _make_folder(home: Path) -> None:
    """The folder with the key is for its owner only, also when somebody made it before."""
    (home / "seen").mkdir(mode=0o700, parents=True, exist_ok=True)
    home.chmod(0o700)
    (home / "seen").chmod(0o700)


def _leave(home: Path, cfg: dict) -> None:
    """Before the switch moves: whoever still reads the old place must find an "off" there, or go on for ever."""
    if not is_web(cfg["source"]) and os.path.exists(cfg["source"]):
        _behind(Path(cfg["source"]), SHARED)  # says itself why it refuses
    try:
        if not is_web(cfg["source"]):
            return _put(Path(cfg["source"]), (home / "off.jwt").read_text(encoding="utf-8"), SHARED)
        if check(home, fresh=True, far=True).code == "off":
            return None
    except (OSError, ValueError):
        pass  # said below
    raise ValueError(
        f'computers that follow {cfg["source"]} would go on and never see an "off" again. Switch it off first and see '
        "that `status` says so, or add --forget-old if no other computer follows it")


def init(home: Path, where: str | None = None) -> dict:
    if has_key(home) or (home / "config.json").exists():
        raise ValueError(f"there is already a switch in {home}, see `hermes off-switch status`. "
                         f"To begin again: {AGAIN.format(home)}")
    if moved := _moved(home):
        raise ValueError(moved)
    if is_held(home):
        raise ValueError("somebody typed `off` here, and the rest of that switch is gone. To begin again: "
                         f"{AGAIN.format(home)}")
    source = _new_place(home, where) if where else str(home / "switch.jwt")
    if where:
        _leave_others(source)
    _make_folder(home)
    private = Ed25519PrivateKey.generate()
    key = {"crv": "Ed25519", "d": _b64(private.private_bytes_raw()),
           "x": _b64(private.public_key().public_bytes_raw()), "kty": "OKP"}
    _put(home / "key.json", json.dumps(key))
    return _new_round(home, key, source, 1)


def on(home: Path, where: str | None = None, seconds: int | None = None, forget_old: bool = False) -> dict:
    key, cfg = _owner_files(home)
    seen = _last_seen(home)
    source = _new_place(home, where) if where else cfg["source"]
    if not is_web(source):
        _behind(Path(source), SHARED)  # it may refuse, and then nothing has changed yet
    if where or not is_web(source):
        _leave_others(source, key["x"])
    if source != cfg["source"] and not forget_old:
        _leave(home, cfg)
    rnd = max(cfg["round"], seen.round) + 1
    exp = int(time.time()) + seconds if seconds else None
    cfg = _new_round(home, key, source, rnd, exp)
    lift(home)
    return cfg


def off(home: Path) -> tuple[dict, str | None]:
    """Stop, with whatever is left to do it with. The answer's second part says why only this computer was reached.

    This computer stops first of all, until `on` is typed on it. The others need the "off" of the round. That was signed
    when the round began, so it needs no key. A computer that only follows has no such file, and stops itself."""
    if (home / "config.json").exists():
        _touch(home / "held")
        _make_folder(home)
        _hold(home)
    try:
        cfg = config(home)
    except Broken as e:
        raise ValueError(f"the agents here are stopped, and those on other computers may go on, because {e}") from None
    if has_key(home) or (home / "off.jwt").exists():
        # After the next `on`, the old "on" that is still at a web address stays old.
        _remember(home, Seen(max(cfg["round"], _last_seen(home).round), True))
    try:
        if has_key(home) and not (home / "off.jwt").exists():
            key, _ = _owner_files(home)
            _put(home / "off.jwt", sign_file(key, _name_of(cfg["source"], key["x"]), cfg["round"], True), SHARED)
        _put(target(home, cfg), (home / "off.jwt").read_text(encoding="utf-8"), SHARED)
    except FileNotFoundError as e:
        if not (home / "off.jwt").exists():
            return cfg, 'the "off" file for the others is on the computer with the key'
        return cfg, f"{cfg['source']} can't be written ({e.strerror})"
    except (OSError, ValueError) as e:
        return cfg, f"{cfg['source']} can't be written ({e})"
    return cfg, None


def follow(home: Path, where: str, key: str, rnd: int = 1) -> dict:
    if has_key(home):
        raise ValueError(f"this computer has a switch of its own. To obey another one instead: {AGAIN.format(home)}")
    try:
        good = len(_unb64(key)) == 32
    except ValueError:
        good = False
    if not good:
        raise ValueError("that is not a public key of a switch")
    if rnd < 1:
        raise ValueError("the round is a number from 1 up")
    cfg = {"source": _place(where), "key": key, "round": rnd}
    if (home / "config.json").exists() and config(home)["key"] != key:
        shutil.rmtree(home / "seen", ignore_errors=True)  # another owner's rounds, and their "off"
        (home / "off.jwt").unlink(missing_ok=True)
    _make_folder(home)
    _put(home / "config.json", json.dumps(cfg))
    if is_held(home):
        _hold(home)
    if rnd > _last_seen(home).round:
        _remember(home, Seen(rnd, False))
    return cfg


def seconds(text: str) -> int:
    m = re.fullmatch(r"([1-9]\d{0,5})([mhd])", text)
    if not m:
        raise ValueError("--for takes a time like 30m, 8h or 2d")
    return int(m[1]) * {"m": 60, "h": 3600, "d": 86400}[m[2]]


# ---- which agents ask ------------------------------------------------------------------------------------------------


def _note(home: Path, agent_home: Path) -> Path:
    """One small file for each agent, named after the agent's own folder. Its date says when the agent asked last."""
    return home / "agents" / hashlib.sha256(os.path.realpath(agent_home).encode()).hexdigest()[:16]


def asked(home: Path, agent_home: Path, verdict: Verdict) -> None:
    """Note when this agent asked, and which "off" it was refused for. No clock says whether that was after the off.

    The time is in the text, because plugin 0.1 only changes the file's date, and its asking proves nothing."""
    if (home / "config.json").exists():
        (home / "agents").mkdir(mode=0o700, exist_ok=True)
        name = "" if verdict.go else _off_name(home) or ""
        _put(_note(home, agent_home), f"{time.time()} {name}", sure=False)


def last_asked(home: Path, agent_home: Path) -> tuple[float | None, bool]:
    """When this agent asked last, and whether it was refused for the "off" that counts now."""
    try:
        at, name = _note(home, agent_home).read_text(encoding="utf-8").split(" ")
        return float(at), name != "" and name == _off_name(home)
    except (OSError, ValueError):  # none, a damaged one, or one from plugin 0.1
        return None, False


def _off_name(home: Path) -> str | None:
    """The "off" that counts here now: the one typed on this computer, or else the newest thing that it has seen."""
    if (since := _held(home)) is not None:
        return f"held-{since}"
    it = _last_seen(home)
    return it.name if it.off else None


def is_off(home: Path) -> bool:
    try:
        return _off_name(home) is not None
    except Broken:
        return False


def is_held(home: Path) -> bool:
    return _held(home) is not None


def is_old(version: str) -> bool | None:
    """Is this a plugin from before 0.2? None when that can't be said."""
    m = re.match(r"(\d+)\.(\d+)", version)
    return (int(m[1]), int(m[2])) < (0, 2) if m else None


def describe(name: str, has_plugin: bool | None, asked_at: float | None, refused: bool, off: bool,
             version: str = "0.2", changed: float = 0) -> tuple[str, bool]:
    """What is known of one agent, in one line, and whether it stops for sure.

    What lies on the disk doesn't say what a running Hermes has loaded. Only an agent that has asked the switch has the
    plugin, and only if that was after the last change of its plugin or config. Plugin 0.1 doesn't stop for sure. It
    goes by the OFF_SWITCH_HOME that Hermes was started with, which can't be seen from here."""
    line, old = _describe(name, has_plugin, asked_at, refused, off), is_old(version)
    if has_plugin and old is False and asked_at is not None and not changed <= asked_at <= time.time():
        return (f"  {name}: UNKNOWN, its plugin, its config or the clock has changed since it last asked the switch "
                f"({_when(asked_at)}). If it is at work, restart it"), False
    if not has_plugin or old is False:
        return line, bool(has_plugin) and asked_at is not None
    update = f"Update it: hermes -p {name} plugins update off-switch"
    if old is None:
        return f"  {name}: WON'T STOP FOR SURE, the version of its plugin can't be read. {update}", False
    return f"  {name}: WON'T STOP FOR SURE, it has plugin {version}, which is too old. {update}", False


def _describe(name: str, has_plugin: bool | None, asked_at: float | None, refused: bool, off: bool) -> str:
    last = "it has never asked the switch" if asked_at is None else f"it last asked the switch {_when(asked_at)}"
    if has_plugin is False:
        return f"  {name}: WON'T STOP, the plugin is not switched on in its config ({last})"
    if has_plugin is None:
        return f"  {name}: UNKNOWN, its config can't be read ({last})"
    if asked_at is None:
        return f"  {name}: UNKNOWN, it has the plugin but {last}. If it is at work and this stays, restart it"
    if refused:
        return f"  {name}: has the plugin, it has asked since the off and was refused"
    return f"  {name}: has the plugin, {last}" + (", not since the off" if off else "")
