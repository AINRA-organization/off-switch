# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Writes cases.json: what may lie at the place of a switch, and the one answer that both programs must give.

The key is made here and thrown away, so the file holds a public key only. Run it again only to add a case."""

import base64
import hashlib
import json
import zlib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

NOW = 1_800_000_000
key = Ed25519PrivateKey.generate()


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


X = b64(key.public_key().public_bytes_raw())
THUMB = b64(hashlib.sha256(f'{{"crv":"Ed25519","kty":"OKP","x":"{X}"}}'.encode()).digest())
SUB = f"urn:ietf:params:oauth:jwk-thumbprint:sha-256:{THUMB}"


def status(bit: int, pack=zlib.compress, **more) -> dict:
    return {"bits": 1, "lst": b64(pack(bytes([bit])))} | more


def file(bit: int = 0, head: dict | None = None, body: str | None = None, signer=key, **claims) -> str:
    h = {"alg": "EdDSA", "typ": "statuslist+jwt", "kid": THUMB} | (head or {})
    c = {"sub": SUB, "iat": NOW - 60, "ttl": 30, "round": 5, "status_list": status(bit)} | claims
    body = json.dumps({k: v for k, v in c.items() if v != "GONE"}) if body is None else body
    signed = f"{b64(json.dumps(h).encode())}.{b64(body.encode('utf-8', 'surrogatepass'))}"
    return f"{signed}.{b64(signer.sign(signed.encode()))}"


on, off = file(), file(1)
head, claims, signature = on.split(".")
plain = json.dumps({"sub": SUB, "iat": NOW, "round": 5, "status_list": status(0)})
L = 2**252 + 27742317777372353535851937790883648493
raw = base64.urlsafe_b64decode(signature + "==")
malleable = raw[:32] + (int.from_bytes(raw[32:], "little") + L).to_bytes(32, "little")
last = signature[-1]
twin = signature[:-1] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".index(last) ^ 1]

BAD = "stop/not-valid"
CASES = {
    "the current on": (on, "go/on"),
    "the off": (off, "stop/off"),
    "the off with a Windows line end": (off + "\r\n", "stop/off"),
    "the on with blanks around it": (f" \t\n{on}\n\n", "go/on"),
    "a photo": (b"\xff\xd8\xff\xe0\x00\x10JFIF" + bytes(range(256)), BAD),
    "the word off in UTF-16": ("off".encode("utf-16"), BAD),
    "a word in Latin-1": ("arr\u00eat".encode("latin-1"), BAD),
    "the word off": ("off", BAD),
    "an empty file": ("", BAD),
    "a BOM before the on": ("\ufeff" + on, BAD),
    "a BOM before the off": ("\ufeff" + off, BAD),
    "a no-break space before the on": ("\u00a0" + on, BAD),
    "a zero byte after the on": (on + "\0", BAD),
    "the off with a word after it": (off + "\n\noff", BAD),
    "half of the on": (on[:200], BAD),
    "signs after the signature": (on + "!!", BAD),
    "filled up with =": (on + "==", BAD),
    "more letters after the signature": (on + "AAAA", BAD),
    "the signature in another spelling": (f"{head}.{claims}.{twin}", BAD),
    "the signature with S + L": (f"{head}.{claims}.{b64(malleable)}", BAD),
    "a signature of zeros": (f"{head}.{claims}.{b64(bytes([1]) + bytes(63))}", BAD),
    "no signature": (f"{head}.{claims}.", BAD),
    "signed by somebody else": (file(signer=Ed25519PrivateKey.generate()), BAD),
    "alg none": (file(head={"alg": "none"}), BAD),
    "alg Ed25519": (file(head={"alg": "Ed25519"}), BAD),
    "another typ": (file(head={"typ": "JWT"}), BAD),
    "a critical header": (file(head={"crit": ["b64"]}), BAD),
    "claims that are a list": (file(body="[]"), BAD),
    "claims that are null": (file(body="null"), BAD),
    "claims with a BOM": (file(body="\ufeff" + plain), BAD),
    "claims that are not UTF-8": (file(body=plain[:-1] + ',"x":"\ud800"}'), BAD),
    "the round twice, the last one counts": (file(body=plain[:-1] + ',"round":7}'), "go/on"),
    "round 5.0 is round 5": (file(round=5.0), "go/on"),
    "round 5.5": (file(round=5.5), BAD),
    "round true": (file(round=True), BAD),
    "round as text": (file(round="5"), BAD),
    "round 0": (file(round=0), BAD),
    "round 2^53": (file(round=2**53), BAD),
    "round 2^60": (file(round=2**60), BAD),
    "no round": (file(round="GONE"), BAD),
    "an earlier round": (file(round=4), "stop/older"),
    "no iat": (file(iat="GONE"), BAD),
    "iat as text": (file(iat="1"), BAD),
    "no sub": (file(sub="GONE"), BAD),
    "another switch": (file(sub="https://example.org/other.jwt"), BAD),
    "exp in the future": (file(exp=NOW + 60), "go/on"),
    "exp is now": (file(exp=NOW), BAD),
    "exp null": (file(exp=None), BAD),
    "exp as text, far away": (file(exp="99999999999"), BAD),
    "exp NaN": (file(body=plain[:-1] + ',"exp":NaN}'), BAD),
    "exp 1e999": (file(body=plain[:-1] + ',"exp":1e999}'), BAD),
    "an off whose exp has passed": (file(1, exp=NOW - 9), "stop/off"),
    "no status list": (file(status_list="GONE"), BAD),
    "bits 1.0 is 1": (file(status_list=status(0, bits=1.0)), "go/on"),
    "bits true": (file(status_list=status(0, bits=True)), BAD),
    "bits 2": (file(status_list=status(0, bits=2)), BAD),
    "a list that is a number": (file(status_list=status(0, lst=7)), BAD),
    "a list that is a list": (file(status_list=status(0, lst=[120, 156])), BAD),
    "a list with = at the end": (file(status_list=status(0, lst=b64(zlib.compress(b"\0")) + "=")), BAD),
    "an empty list": (file(status_list=status(0, lambda _: zlib.compress(b""))), BAD),
    "a list cut off": (file(status_list=status(0, lambda b: zlib.compress(b)[:-4])), BAD),
    "a list that isn't packed": (file(status_list=status(0, bytes)), BAD),
    "a list of 65536 bytes": (file(status_list=status(0, lambda _: zlib.compress(bytes(65536)))), "go/on"),
    "a list of 65537 bytes": (file(status_list=status(0, lambda _: zlib.compress(bytes(65537)))), BAD),
    "a list that unpacks to ten megabytes": (file(status_list=status(0, lambda _: zlib.compress(bytes(10**7)))), BAD),
}

if __name__ == "__main__":
    out = {"now": NOW, "key": X, "round": 5, "cases": [
        {"name": n, "hex": (t if isinstance(t, bytes) else t.encode()).hex(), "answer": a}
        for n, (t, a) in CASES.items()]}
    Path(__file__).with_name("cases.json").write_text(json.dumps(out, indent=0) + "\n")
    print(len(CASES), "cases")
