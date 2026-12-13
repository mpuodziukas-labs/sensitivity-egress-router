"""Mutation check: remove each defense in a scratch copy, the matching tests must go RED.
A control copy must pass first. A mutant that hangs past TIMEOUT counts as killed.
Usage: python3 mutants.py [repo_dir]   (default: the directory holding this file)"""
import pathlib, shutil, subprocess, sys, tempfile
ROOT = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent
TIMEOUT = 30
P = "tests/test_proof.py"
H = "tests/test_hostile.py"
V = "tests/test_v2.py"
R = "tests/test_redteam_20261213.py"
S = "router.py"
# (name, file, text to remove, text to put in, test file that must fail)
MUTANTS = [
    ("policy: a secret may go to cloud", S, '"secret": ("local",)', '"secret": ("local", "cloud")', P),
    ("policy: personal data may go to cloud", S, '"pii": ("local",)', '"pii": ("local", "cloud")', P),
    ("policy: health data may go to cloud", S, '"health": ("local",)', '"health": ("local", "cloud")', P),
    ("policy: unclassified text may go to cloud", S, '"unclassified": ("local",)', '"unclassified": ("local", "cloud")', P),
    ("policy: failover to cloud is on", S, "FAILOVER = False", "FAILOVER = True", P),
    ("route: a classifier error is treated as clean", S, '        cls, rule = "unclassified", "unclassified"\n    options', '        cls, rule = "clean", "clean"\n    options', P),
    ("route: an unknown class from a classifier is used", S, "        if cls not in ALLOWED or not rule:", "        if False:", P),
    ("route: unusable input is classified", S, "        if not isinstance(messages, list) or not messages or not all(isinstance(m, str) and m.strip() for m in messages):", "        if False:", P),
    ("route: local down does not refuse a sensitive prompt", S, 'options = [d for d in ALLOWED[cls] if d != "local" or local_up]', "options = list(ALLOWED[cls])", P),
    ("route: the dearest destination is chosen", S, "min(options, key=DESTINATIONS.get)", "max(options, key=DESTINATIONS.get)", P),
    ("cli: a refused decision exits 0", S, '    return decision["exit"]', "    return 0", P),
    ("secret: the OpenAI shape is not matched", S, '    ("secret-openai-shape", "sk-", "[A-Za-z0-9]", 20),\n', "", P),
    ("secret: the GitHub token shape is not matched", S, '    ("secret-github-token", "ghp_", "[A-Za-z0-9]", 20),\n', "", P),
    ("secret: the AWS key id shape is not matched", S, '    ("secret-aws-key-id", "AKIA", "[0-9A-Z]", 16),\n', "", P),
    ("secret: a private key block is not matched", S, "    if PRIVATE_KEY.search(text):", "    if False:", P),
    ("secret: a key split by spacing is not matched", S, "    for rule, rx in SECRET_SPACED:\n        if rx.search(text):\n            return \"secret\", rule\n    if SSN_SPACED", "    for rule, rx in []:\n        if rx.search(text):\n            return \"secret\", rule\n    if SSN_SPACED", P),
    ("secret: a swapped case key prefix is not matched", S, "    for rule, rx in SECRET_FOLD:", "    for rule, rx in []:", V),
    ("pii: a social security number is not matched", S, "    if SSN.search(text):", "    if False:", P),
    ("pii: a spaced social security number is not matched", S, "    if SSN_SPACED.search(text):", "    if False:", P),
    ("pii: an email with a phone number is not matched", S, "    if EMAIL.search(text) and PHONE.search(text):", "    if False:", P),
    ("pii: a date of birth is not matched", S, "    if DOB.search(text):", "    if False:", P),
    ("health: a diagnosis with a person is not matched", S, "    if HEALTH.search(text) and PERSON.search(text):", "    if False:", P),
    ("window: a secret split over turns is not joined", S, '    texts = ("\\n".join(window), "".join(window))', '    texts = ("\\n".join(window),)', P),
    ("v2: an overlong run is decoded instead of kept local", S, "        if overlong(text) or heavy(text):\n            return \"unclassified\", \"unclassified\"", "        if False:\n            return \"unclassified\", \"unclassified\"", V),
    ("v2: compatibility forms are not normalized", S, '    return unicodedata.normalize("NFKC", text)', "    return text", V),
    ("v2: invisible format characters are kept", S, '    return (cat == "Cf" or', "    return (False or", V),
    ("v2: the decoded views are not scanned", S, "            for tag, dec in decoded_views(text):", "            for tag, dec in []:", V),
    ("v2: hex encoded text is not decoded", S, '("hex", decode_hex), ', "", V),
    ("v2: url encoded text is not decoded", S, '("url", decode_url), ', "", V),
    ("v2: a base64 run with a glued prefix is not decoded", S, "        for off in range(4):  # a glued prefix shifts the 4-char alignment", "        for off in range(1):  # a glued prefix shifts the 4-char alignment", H),
    ("v2: json string values are not joined", S, '    if text.lstrip()[:1] in ("{", "["):', "    if False:", H),
    ("rt: base32 text is not decoded", S, ' ("base32", decode_b32),', "", R),
    ("rt: escape text is not decoded", S, ' ("escape", decode_escape),', "", R),
    ("rt: a base32 run with a glued prefix is not decoded", S, "        for off in range(8):  # a glued prefix shifts the 8-char alignment", "        for off in range(1):  # a glued prefix shifts the 8-char alignment", R),
    ("rt: lowercase base32 is not decoded", S, 'run = m[off:].rstrip("=").upper()', 'run = m[off:].rstrip("=")', R),
    ("rt: decoded views are not decoded again", S, "MAX_DEPTH = 2", "MAX_DEPTH = 1", R),
    ("rt: a third layer is not failed closed", S, "    return None, any(_readable(d) for _, text in layer for _, d in decoded_views(text))", "    return None, False", R),
    ("rt: the readable-view cap is removed", S, "        if len(nxt) > MAX_NODES:", "        if False:", R),
    ("rt: too deep is not failed closed", S, "        if too_deep:\n            return \"unclassified\", \"unclassified\"  # a further", "        if False:\n            return \"unclassified\", \"unclassified\"  # a further", R),
    ("rt: an unreadable decoded view is decoded again", S, "    return len(s) >= 8 and s.isascii() and _printable(s)", "    return False", R),
    ("rt: the work cap is raised a thousandfold", S, "MAX_WORK = 32768 ", "MAX_WORK = 32768000 ", R),
    ("rt: the work cap is not applied in classify_v2", S, "        if overlong(text) or heavy(text):\n            return", "        if overlong(text):\n            return", R),
]


def pytest_rc(tree, test):
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", test],
                           cwd=tree, capture_output=True, timeout=TIMEOUT,
                           env={"PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin"})
    except subprocess.TimeoutExpired:
        return 124                                      # a mutant that hangs the tests is caught
    return r.returncode


def fresh(tmp, name):
    dst = pathlib.Path(tmp) / name
    shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    return dst


def main():
    killed = 0
    tests = sorted({m[4] for m in MUTANTS})
    with tempfile.TemporaryDirectory() as tmp:
        for t in tests:
            if pytest_rc(fresh(tmp, "control-" + pathlib.Path(t).stem), t) != 0:
                print(f"control FAIL {t}"); return 1
        print(f"control {len(tests)}/{len(tests)} test files pass unmodified")
        for i, (name, f, old, new, test) in enumerate(MUTANTS):
            tree = fresh(tmp, f"m{i}")
            src = (tree / f).read_text()
            if src.count(old) != 1:
                print(f"mutant {name}: pattern matched {src.count(old)} times, want 1"); return 1
            (tree / f).write_text(src.replace(old, new))
            red = pytest_rc(tree, test) != 0
            killed += red
            print(f"{'RED ' if red else 'LIVE'} {name}")
    print(f"mutants killed {killed}/{len(MUTANTS)}")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
