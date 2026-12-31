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
import hashlib
import itertools
import json
import math
import os
import re
import shutil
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
TIMEOUT = 4  # seconds the whole fetch may take
OFF_WAIT = 1  # seconds for the first try to find a new "on" after an "off"; a second try gets the whole TIMEOUT
HANGING = 8  # connections that may hang at the same time
LIMIT = 65536  # bytes; a switch file has about 400

_writes = itertools.count()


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
    return Path(os.environ.get("OFF_SWITCH_HOME") or Path.home() / ".off-switch")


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


def _put(file: Path, text: str, mode: int = 0o600) -> None:
    file = Path(os.path.realpath(file, strict=True)) if file.is_symlink() else file  # writing keeps a link
    tmp = file.with_name(f"{file.name}.{os.getpid()}-{next(_writes)}.tmp")
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, file)  # a reader sees the old file or the new one, never half of one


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


def _read_web(source: str) -> str:
    ask = urllib.request.Request(source, headers={
        "Accept": "application/statuslist+jwt, */*;q=0.1", "Accept-Encoding": "identity", "Cache-Control": "no-cache",
        "User-Agent": "off-switch"})
    local = urlsplit(source).scheme == "http"  # only this computer, see _may_fetch: no proxy has to know
    opener = urllib.request.build_opener(_Stay, *([urllib.request.ProxyHandler({})] if local else []))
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
_open_questions: set[Future] = set()
_lock = threading.Lock()


def _read(source: str, wait: float) -> str:
    """Read the place, and be back after ``wait`` seconds whatever it does. A socket's own timeout is for one byte."""
    web = is_web(source)
    with _lock:
        answer, start = _asking.get(source, (None, 0)) if web else (None, 0)
        if answer is None or time.monotonic() - start > TIMEOUT:
            if len(_open_questions) >= HANGING:
                raise OSError("too many connections hang")
            answer, start = Future(), time.monotonic()
            threading.Thread(target=_work, args=(source, web, answer, start), name="off-switch", daemon=True).start()
            if web:
                _asking[source] = answer, start
                _open_questions.add(answer)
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
    if web:
        with _lock:
            _open_questions.discard(answer)
            if _asking.get(source) == (answer, start):
                del _asking[source]
        if time.monotonic() - start > TIMEOUT:
            error = OSError("it is too slow")  # what it said is old by now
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


def _open(text: str, cfg: dict, now: float) -> Seen:
    """What a file says that this key signed for this switch. Anything else raises."""
    it, sub, exp = _switch_of(*_signed_parts(text, cfg["key"]))
    if sub != _name_of(cfg["source"], cfg["key"]):
        raise ValueError(f"the file there belongs to another switch: {sub}")
    if not it.off and exp is not None and not now < exp:
        raise ValueError(f'the "on" ran out at {_when(exp)}')
    return it


# What this computer has seen is a folder of empty files, "3-on" or "3-off". They are only ever added, so checks that
# run at the same moment can't make each other forget an "off".
def _last_seen(home: Path) -> Seen:
    found = (re.fullmatch(r"(\d+)-(on|off)", n) for n in os.listdir(home / "seen"))
    return max((Seen(int(m[1]), m[2] == "off") for m in found if m), default=Seen(0, False))


def _remember(home: Path, it: Seen) -> None:
    os.close(os.open(home / "seen" / it.name, os.O_WRONLY | os.O_CREAT, 0o600))


def _decide(home: Path, now: float, fresh: bool) -> Verdict:
    try:
        cfg = json.loads((home / "config.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return Verdict(False, "no-switch", f"there is no switch in {home} yet, its owner makes one with: "
                       "hermes off-switch init")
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
        _put(home / "cache.json", json.dumps(last))
    at = last.get("at")
    if at is None or not (at <= now and now - at <= GRACE):
        since = "even once" if at is None else f"since {_when(at)}"
        error = last.get("error", "the clock was set back")
        return Verdict(False, "unreadable", f"{source} could not be read {since} ({error})")

    if "wrong" in last:
        return Verdict(False, "not-valid", last["wrong"])
    try:
        it = _open(last["text"], cfg, now)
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
    return Verdict(True, "on", f"on, round {it.round}, read {round(now - at)} s ago")


def check(home: Path | None = None, now: float | None = None, fresh: bool = False) -> Verdict:
    """May the agent do its next action? Never raises: a check that fails is a stop."""
    try:
        return _decide(home or default_home(), time.time() if now is None else now, fresh)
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
    """A place that we may write to: no file there yet, an empty one, or a switch. Nobody's other file gets lost."""
    file = _place(where)
    if is_web(file):
        return file
    real, own = Path(os.path.realpath(file)), Path(os.path.realpath(home))
    if own in real.parents and real != own / "switch.jwt":
        raise ValueError(f"{file} is in the switch's own folder")
    if not os.path.isdir(os.path.dirname(file)):
        raise ValueError(f"there is no folder {os.path.dirname(file)}")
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


def _owner_files(home: Path) -> tuple[dict, dict]:
    if not (home / "key.json").exists():
        raise ValueError(f"the owner's key is not on this computer ({home / 'key.json'})")
    return tuple(json.loads((home / n).read_text(encoding="utf-8")) for n in ("key.json", "config.json"))


def target(home: Path, cfg: dict) -> Path:
    """Where the owner's commands write the current file. For a web address that is a copy to upload."""
    return home / "switch.jwt" if is_web(cfg["source"]) else Path(cfg["source"])


def _new_round(home: Path, key: dict, source: str, rnd: int, exp: int | None = None) -> dict:
    cfg = {"source": source, "key": key["x"], "round": rnd}
    sub = _name_of(source, key["x"])
    _put(home / "off.jwt", sign_file(key, sub, rnd, True), 0o644)
    _put(home / "config.json", json.dumps(cfg))
    _put(target(home, cfg), sign_file(key, sub, rnd, False, exp), 0o644)
    return cfg


def _make_folder(home: Path) -> None:
    """The folder with the key is for its owner only, also when somebody made it before."""
    (home / "seen").mkdir(mode=0o700, parents=True, exist_ok=True)
    home.chmod(0o700)
    (home / "seen").chmod(0o700)


def _leave(home: Path, cfg: dict) -> None:
    """Before the switch moves: whoever still reads the old place must find an "off" there, or go on for ever."""
    try:
        if not is_web(cfg["source"]):
            return _put(Path(cfg["source"]), (home / "off.jwt").read_text(encoding="utf-8"), 0o644)
        if check(home, fresh=True).code == "off":
            return None
    except OSError:
        pass  # said below
    raise ValueError(
        f'computers that follow {cfg["source"]} would go on and never see an "off" again. Switch it off first and see '
        "that `status` says so, or add --forget-old if no other computer follows it")


def init(home: Path, where: str | None = None) -> dict:
    if (home / "key.json").exists() or (home / "config.json").exists():
        raise ValueError(f"there is already a switch in {home}")
    source = _new_place(home, where) if where else str(home / "switch.jwt")
    _make_folder(home)
    private = Ed25519PrivateKey.generate()
    key = {"crv": "Ed25519", "d": _b64(private.private_bytes_raw()),
           "x": _b64(private.public_key().public_bytes_raw()), "kty": "OKP"}
    _put(home / "key.json", json.dumps(key))
    return _new_round(home, key, source, 1)


def on(home: Path, where: str | None = None, seconds: int | None = None, forget_old: bool = False) -> dict:
    key, cfg = _owner_files(home)
    source = _new_place(home, where) if where else cfg["source"]
    if source != cfg["source"] and not forget_old:
        _leave(home, cfg)
    rnd = max(cfg["round"], _last_seen(home).round) + 1
    exp = int(time.time()) + seconds if seconds else None
    return _new_round(home, key, source, rnd, exp)


def off(home: Path) -> dict:
    _, cfg = _owner_files(home)
    _remember(home, Seen(cfg["round"], True))  # this computer stops now, also before the file is uploaded
    _put(target(home, cfg), (home / "off.jwt").read_text(encoding="utf-8"), 0o644)
    return cfg


def follow(home: Path, where: str, key: str, rnd: int = 1) -> dict:
    if (home / "key.json").exists():
        raise ValueError("this computer has the owner's key, it doesn't need to follow")
    try:
        good = len(_unb64(key)) == 32
    except ValueError:
        good = False
    if not good:
        raise ValueError("that is not a public key of a switch")
    if rnd < 1:
        raise ValueError("the round is a number from 1 up")
    cfg = {"source": _place(where), "key": key, "round": rnd}
    try:
        same = json.loads((home / "config.json").read_text(encoding="utf-8")).get("key") == key
    except OSError:
        same = True
    if not same:
        shutil.rmtree(home / "seen", ignore_errors=True)  # another owner's rounds
    _make_folder(home)
    _put(home / "config.json", json.dumps(cfg))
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


def asked(home: Path, agent_home: Path) -> None:
    if (home / "config.json").exists():
        (home / "agents").mkdir(mode=0o700, exist_ok=True)
        _note(home, agent_home).touch(mode=0o600)


def last_asked(home: Path, agent_home: Path) -> float | None:
    try:
        return _note(home, agent_home).stat().st_mtime
    except OSError:
        return None


def off_since(home: Path) -> float | None:
    """When this computer first saw the "off" that counts now."""
    it = _last_seen(home)
    return (home / "seen" / it.name).stat().st_mtime if it.off else None


def describe(name: str, has_plugin: bool | None, asked_at: float | None, off_at: float | None) -> str:
    """What is known of one agent, in one line."""
    last = "it has never asked the switch" if asked_at is None else f"it last asked the switch {_when(asked_at)}"
    if has_plugin is False:
        return f"  {name}: WON'T STOP, the plugin is not switched on in its config ({last})"
    if has_plugin is None:
        return f"  {name}: UNKNOWN, its config can't be read ({last})"
    if asked_at is None:
        return f"  {name}: UNKNOWN, it has the plugin but {last}. Restart it if it was running before"
    if off_at is not None and asked_at >= off_at:
        return f"  {name}: has the plugin, it has asked since the off and was refused"
    return f"  {name}: has the plugin, {last}" + (", not since the off" if off_at is not None else "")
