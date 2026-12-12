#!/usr/bin/env python3
"""spec_trace: every requirement in SPEC.md is covered by a test, and every test tag names a real requirement.

Requirement definition: a SPEC.md line that starts with the ID, optionally after a list
marker or a table pipe, e.g. "- **R3** ..." , "R3. ...", "| R3 | ...". When the spec has a
"Requirements" heading, only lines inside that section count; other sections may start
lines with IDs freely. With no such heading the whole file counts.
Coverage tag: a line in any file under the tests directory containing "covers: R1, R3".

Usage:
  spec_trace.py [SPEC.md] [tests_dir]   default SPEC.md tests
  spec_trace.py --table [SPEC.md] [tests_dir]   also print the trace table
  spec_trace.py --selftest
Exit: 0 GREEN, 1 RED, 2 usage or input error. Standard library only.
"""
import os
import re
import sys
import tempfile

HEAD_RE = re.compile(r"^(#+)\s+(.*)")
DEF_RE = re.compile(r"^\s*(?:[-*]\s+|\|\s*)?\**(R\d+)\**(?=[\s.:|)*])")
TAG_RE = re.compile(r"covers:\s*((?:R\d+\s*,?\s*)+)")
ID_RE = re.compile(r"R\d+")
TEST_EXT = (".py", ".sh", ".sql", ".js", ".ts")


def definitions(spec_text):
    ids, dups = [], []
    lines = spec_text.splitlines()
    heads = [(i, len(m.group(1)), m.group(2)) for i, m in ((i, HEAD_RE.match(l)) for i, l in enumerate(lines)) if m]
    req = [(i, lvl) for i, lvl, title in heads if title.strip().lower().startswith("requirements")]
    if req:
        start, lvl = req[0]
        end = next((i for i, l2, _ in heads if i > start and l2 <= lvl), len(lines))
        lines = lines[start + 1:end]
    for line in lines:
        m = DEF_RE.match(line)
        if m:
            (dups if m.group(1) in ids else ids).append(m.group(1))
    return ids, dups


def coverage(tests_dir):
    cov = {}
    for root, _, files in os.walk(tests_dir):
        for name in sorted(files):
            if not name.endswith(TEST_EXT):
                continue
            path = os.path.join(root, name)
            with open(path, encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    for m in TAG_RE.finditer(line):
                        for rid in ID_RE.findall(m.group(1)):
                            cov.setdefault(rid, []).append(f"{os.path.relpath(path, tests_dir)}:{n}")
    return cov


def check(spec_path, tests_dir, table=False, out=sys.stdout):
    if not os.path.isfile(spec_path) or not os.path.isdir(tests_dir):
        print(f"spec-trace: ERROR missing {spec_path if not os.path.isfile(spec_path) else tests_dir}", file=out)
        return 2
    with open(spec_path, encoding="utf-8") as fh:
        ids, dups = definitions(fh.read())
    cov = coverage(tests_dir)
    uncovered = [r for r in ids if r not in cov]
    unknown = sorted(r for r in cov if r not in ids)
    if table:
        print("| requirement | covered by |\n|---|---|", file=out)
        for r in ids:
            print(f"| {r} | {', '.join(cov.get(r, ['NONE']))} |", file=out)
    problems = []
    if not ids:
        problems.append("no requirements defined")
    problems += [f"duplicate {r}" for r in dups]
    problems += [f"uncovered {r}" for r in uncovered]
    problems += [f"unknown {r} at {cov[r][0]}" for r in unknown]
    for p in problems:
        print(f"RED {p}", file=out)
    covered = len(ids) - len(uncovered)
    state = "GREEN" if not problems else "RED"
    print(f"spec-trace: {state} requirements covered {covered}/{len(ids)}", file=out)
    return 0 if not problems else 1


def selftest():
    good_spec = "# SPEC\n## Requirements\n- **R1** parse input.\nR2. reject bad input.\n| R3 | stable output |\n## Notes (R2)\n"
    good_test = "def test_a():\n    # covers: R1, R2\n    pass\ndef test_b():\n    '''covers: R3'''\n"
    cases = [
        ("clean", good_spec, good_test, 0),
        ("uncovered", good_spec, "# covers: R1, R2\n", 1),
        ("unknown tag", good_spec, good_test + "# covers: R9\n", 1),
        ("duplicate id", good_spec.replace("## Notes", "- R1 again\n## Notes"), good_test, 1),
        ("id outside Requirements is not a definition", good_spec + "## Limits\n- R1 to R3 run offline\n", good_test, 0),
        ("no Requirements heading counts whole file", "# SPEC\n- **R1** a\n- R1 again\n", "# covers: R1\n", 1),
        ("empty spec", "# SPEC\nno ids here\n", "def test_a():\n    pass\n", 1),
        ("mention is not a definition", "# SPEC\nSee R1 later.\n", "# covers: R1\n", 1),
        ("no tag means no coverage", good_spec, "R1 R2 R3 mentioned without tag\n", 1),
    ]
    passed = 0
    with tempfile.TemporaryDirectory() as tmp:
        for i, (name, spec, test, want) in enumerate(cases):
            d = os.path.join(tmp, str(i))
            os.makedirs(os.path.join(d, "tests"))
            with open(os.path.join(d, "SPEC.md"), "w") as fh:
                fh.write(spec)
            with open(os.path.join(d, "tests", "test_x.py"), "w") as fh:
                fh.write(test)
            with open(os.devnull, "w") as sink:
                got = check(os.path.join(d, "SPEC.md"), os.path.join(d, "tests"), out=sink)
            ok = got == want
            passed += ok
            print(f"{'PASS' if ok else 'FAIL'} {name}: want rc={want} got rc={got}")
        with open(os.devnull, "w") as sink:
            got = check(os.path.join(tmp, "nope.md"), tmp, out=sink)
        ok = got == 2
        passed += ok
        print(f"{'PASS' if ok else 'FAIL'} missing spec: want rc=2 got rc={got}")
    total = len(cases) + 1
    print(f"spec-trace selftest: {'PASS' if passed == total else 'FAIL'} {passed}/{total}")
    return 0 if passed == total else 1


def main(argv):
    if argv[:1] == ["--selftest"]:
        return selftest()
    table = False
    if argv[:1] == ["--table"]:
        table, argv = True, argv[1:]
    if len(argv) > 2:
        print(__doc__)
        return 2
    spec = argv[0] if argv else "SPEC.md"
    tests = argv[1] if len(argv) > 1 else "tests"
    return check(spec, tests, table)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
