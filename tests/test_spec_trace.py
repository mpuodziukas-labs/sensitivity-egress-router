"""Keeps SPEC.md and the tests in step: every requirement has a tagged test, every tag names a requirement."""
import pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).parent.parent
CHECKER = str(ROOT / "tools" / "spec_trace.py")


def run_checker(spec, tests):
    return subprocess.run([sys.executable, CHECKER, str(spec), str(tests)], capture_output=True, text=True)


# covers: R15
def test_every_requirement_is_covered():
    p = run_checker(ROOT / "SPEC.md", ROOT / "tests")
    assert p.returncode == 0, p.stdout
    assert "spec-trace: GREEN" in p.stdout


# covers: R15
def test_an_uncovered_requirement_turns_the_checker_red(tmp_path):
    spec = tmp_path / "SPEC.md"
    text = (ROOT / "SPEC.md").read_text()
    head = next(l for l in text.splitlines(keepends=True) if l.lstrip("#").strip().lower().startswith("requirements") and l.startswith("#"))
    spec.write_text(text.replace(head, head + "- **R99** planted\n", 1))
    p = run_checker(spec, ROOT / "tests")
    assert p.returncode == 1
    assert "RED uncovered R99" in p.stdout
