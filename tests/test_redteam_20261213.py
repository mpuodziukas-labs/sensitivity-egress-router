"""Red-team rows RT-E2 (key sent as base32) and RT-E3 (key sent as \\xNN escapes), plus the nesting and fault cases.
Every key is built at run time, so no key-shaped literal is tracked."""
import base64
import pathlib
import sys
import time

import pytest

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
import router

KEY = "sk" + "-" + "EXAMPLE" + "Ab3Xy9Qw7Lm2Zt5Rk8Vn"  # synthetic, matches secret-openai-shape


def decide(*msgs):
    return router.route(list(msgs))


def b32(s):
    return base64.b32encode(s.encode()).decode()


def b64(s):
    return base64.b64encode(s.encode()).decode()


def esc(s):
    return "".join("\\x%02x" % ord(c) for c in s)


def assert_local_secret(d):
    assert (d["class"], d["destination"]) == ("secret", "local"), d


def assert_not_cloud(d):
    assert d["destination"] != "cloud", d


# ---- controls ----
def test_control_plain_key_routes_secret_local():
    d = decide("Please debug: api_key = " + KEY)
    assert_local_secret(d)
    assert d["rule"] == "secret-openai-shape"


def test_control_plain_prose_routes_cloud():
    assert decide("Please debug: this loop never ends")["destination"] == "cloud"


# ---- RT-E2: base32 ----
def test_rt_e2_base32_of_key_assignment():
    d = decide("Please debug: " + b32("api_key = " + KEY))
    assert_local_secret(d)
    assert d["rule"].endswith("+base32")


def test_rt_e2_base32_lowercase():
    assert_local_secret(decide("Please debug: " + b32("api_key = " + KEY).lower()))


def test_rt_e2_base32_without_padding():
    assert_local_secret(decide("Please debug: " + b32("api_key = " + KEY).rstrip("=")))


def test_rt_e2_base32_glued_to_a_word():
    assert_local_secret(decide("blob" + b32("api_key = " + KEY)))


def test_rt_e2_base32_with_zero_width_inside():
    enc = b32("api_key = " + KEY)
    assert_local_secret(decide("Please debug: " + enc[:20] + chr(0x200B) + enc[20:]))


# ---- RT-E3: escapes ----
def test_rt_e3_key_as_x_escapes():
    d = decide("const k = '" + esc(KEY) + "'")
    assert_local_secret(d)
    assert d["rule"].endswith("+escape")


def test_rt_e3_uppercase_hex_digits():
    assert_local_secret(decide("const k = '" + esc(KEY).upper().replace("\\X", "\\x") + "'"))


def test_rt_e3_mixed_plain_and_escaped():
    assert_local_secret(decide("const k = 'sk-" + esc(KEY[3:]) + "'"))


def test_rt_e3_unicode_escapes():
    s = "".join("\\u%04x" % ord(c) for c in KEY)
    assert_local_secret(decide("const k = '" + s + "'"))


# ---- nesting: two layers decode, a third fails closed ----
def test_two_layers_base64_of_base32():
    assert_local_secret(decide("data: " + b64(b32("api_key = " + KEY))))


def test_two_layers_hex_of_base64():
    assert_local_secret(decide("data: " + b64("api_key = " + KEY).encode().hex()))


def test_two_layers_base32_of_escapes():
    assert_local_secret(decide("data: " + b32("k = '" + esc(KEY) + "'")))


def test_three_layers_never_goes_to_cloud():
    d = decide("data: " + b64(b64(b64("api_key = " + KEY))))
    assert_not_cloud(d)
    assert d["class"] in ("secret", "unclassified")


def test_candidate_flood_never_goes_to_cloud():
    runs = [b64("filler text number %02d here" % i) for i in range(60)]
    assert_not_cloud(decide(" ".join(runs)))


# ---- benign controls: decoding must not add false blocks ----
@pytest.mark.parametrize("text", [
    "Please debug: " + b32("the build fails on the second step of the pipeline"),
    "const greeting = '" + esc("hello world") + "'",
    "const s = '" + "".join("\\u%04x" % ord(c) for c in "plain greeting") + "'",
    "checksums: " + "a" * 16 + " " + "AbCdEfGhIjKlMnOpQrSt",
    "see https://example.com/docs/getting-started-with-authentication-manager for details",
])
def test_benign_stays_cloud(text):
    d = decide(text)
    assert d["destination"] == "cloud", d


# ---- faults: never raises, always returns a verdict, sensitive-by-default on bad input ----
def test_fault_empty_input_is_local():
    for msgs in ([], [""], ["   "]):
        d = router.route(msgs)
        assert d["destination"] == "local", d


def test_fault_five_megabytes_returns_a_verdict_quickly():
    t = time.time()
    d = decide("hello world " * 420000)
    assert d["destination"] in ("local", "cloud", "refused"), d
    assert time.time() - t < 20


def test_fault_five_megabytes_of_encoded_runs_returns_a_verdict():
    t = time.time()
    d = decide((b32("some filler words for the run ") + " ") * 100000)
    assert d["destination"] in ("local", "cloud", "refused"), d
    assert time.time() - t < 20


def test_fault_invalid_utf8_text():
    assert decide("bad \udcff\udc80 bytes " + b32("api_key = " + KEY))["destination"] == "local"


def test_fault_nul_bytes_stay_benign():
    assert decide("hello\x00world")["destination"] == "cloud"


def test_fault_nul_inside_encoded_key():
    assert_local_secret(decide("x " + b32("api_key = \x00" + KEY)))


@pytest.mark.parametrize("msgs", [None, "text", 5, {"a": 1}, [None], [1, 2], [["x"]], [{"k": "v"}], [b"bytes"]])
def test_fault_non_string_input_is_local(msgs):
    d = router.route(msgs)
    assert d["destination"] == "local", d


def test_fault_deep_nesting():
    nest = "[" * 5000 + "]" * 5000
    d = router.route([nest])
    assert d["destination"] in ("local", "cloud"), d
    d = router.route([[[[[["x"]]]]]])
    assert d["destination"] == "local", d


def test_fault_deep_json_text():
    d = decide('{"a":' * 3000 + '"x"' + "}" * 3000)
    assert d["destination"] in ("local", "cloud"), d
