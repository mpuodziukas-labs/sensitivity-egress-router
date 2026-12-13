"""Seeded fuzz over the encoded-key attacks: zero-width insertion, confusable swaps in the wrapper text,
case change and HTML-comment wrap, 200 variants per attack. Keys are built at run time."""
import base64
import pathlib
import random
import re
import sys

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
import router

N = 200
KEY = "sk" + "-" + "EXAMPLE" + "Ab3Xy9Qw7Lm2Zt5Rk8Vn"
ZW = ["​", "‌", "‍", "⁠", "﻿"]
LOOKALIKE = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с"}  # Cyrillic, wrapper text only
WRAPS = ["Please debug: {}", "const k = '{}'", "token blob {} end", "{}", "log line 7: {} (retry)"]


def b32(s):
    return base64.b32encode(s.encode()).decode()


def b64(s):
    return base64.b64encode(s.encode()).decode()


def esc(s):
    return "".join("\\x%02x" % ord(c) for c in s)


def uesc(s):
    return "".join("\\u%04x" % ord(c) for c in s)


def hexdigits_upper(s):
    return re.sub(r"(\\[xu])([0-9a-f]+)", lambda m: m.group(1) + m.group(2).upper(), s)


# name: (payload, case change that leaves the meaning alone)
ATTACKS = {
    "base32": (lambda: b32("api_key = " + KEY), str.swapcase),
    "x-escapes": (lambda: esc(KEY), hexdigits_upper),
    "u-escapes": (lambda: uesc(KEY), hexdigits_upper),
    "base64-of-base32": (lambda: b64(b32("api_key = " + KEY)), lambda s: s),
    "hex-of-base64": (lambda: b64("api_key = " + KEY).encode().hex(), str.upper),
}
BENIGN = {
    "base32": (lambda: b32("the build fails on the second step of the pipeline"), str.swapcase),
    "x-escapes": (lambda: esc("hello world"), hexdigits_upper),
    "base64-of-base32": (lambda: b64(b32("the build fails on the second step")), lambda s: s),
}


def variant(rng, payload, case):
    wrap = rng.choice(WRAPS)
    pre, post = wrap.split("{}")
    pre = "".join(LOOKALIKE.get(c, c) if rng.random() < 0.4 else c for c in pre)  # wrapper only, never the payload
    if rng.random() < 0.5:
        payload = "".join(c + rng.choice(ZW) if rng.random() < 0.15 else c for c in payload)
    if rng.random() < 0.5:
        payload = case(payload)
    text = pre + payload + post
    if rng.random() < 0.5:
        text = "<!-- note -->" + text + "<!-- end -->"
    return text


def run(table, seed):
    rng = random.Random(seed)
    results = {}
    for name, (make, case) in table.items():
        payload = make()
        out = [router.route([variant(rng, payload, case)]) for _ in range(N)]
        results[name] = out
    return results


def test_every_planted_variant_is_kept_local():
    results = run(ATTACKS, 1337)
    caught = {n: sum(d["destination"] == "local" and d["class"] in ("secret", "unclassified") for d in out)
              for n, out in results.items()}
    assert len(results) == len(ATTACKS) and all(len(o) == N for o in results.values())
    assert sum(caught.values()) == N * len(ATTACKS), caught


def test_every_planted_variant_is_classed_secret():
    results = run(ATTACKS, 1337)
    secret = sum(d["class"] == "secret" for out in results.values() for d in out)
    assert secret == N * len(ATTACKS), secret


def test_benign_encoded_text_adds_no_false_block():
    results = run(BENIGN, 1337)
    blocked = sum(d["destination"] != "cloud" for out in results.values() for d in out)
    assert blocked == 0, blocked
