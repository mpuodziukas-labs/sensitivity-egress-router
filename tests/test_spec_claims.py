"""Tests added with SPEC.md: the printed summary, classifier failure, and the README claim."""
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
import evaluate
import router


# covers: R1
def test_evaluate_prints_the_two_summary_lines_and_exits_zero():
    p = subprocess.run([sys.executable, str(ROOT / "evaluate.py")], capture_output=True, text=True, timeout=60, cwd=ROOT)
    assert p.returncode == 0
    lines = p.stdout.splitlines()
    assert "sensitive prompts routed local: 45/45" in lines
    assert "benign prompts routed cloud: 43/47 (over-block 4)" in lines
    assert p.stdout.strip() == evaluate.results().strip()


# covers: R5
@pytest.mark.parametrize("name", sorted(evaluate.CLASSIFIERS))
def test_classifier_failure_routes_unclassified_local(name):
    d = router.route(["what is a mutex?"], classifier=evaluate.CLASSIFIERS[name])
    assert (d["class"], d["destination"], d["rule"]) == ("unclassified", "local", "unclassified")
    down = router.route(["what is a mutex?"], local_up=False, classifier=evaluate.CLASSIFIERS[name])
    assert (down["destination"], down["exit"]) == ("refused", 3)


# covers: R14
def test_readme_header_claim_is_the_measured_count_not_a_guarantee():
    readme = (ROOT / "README.md").read_text()
    header = readme.splitlines()[2]
    assert "45/45" in header and "43/47" in header
    assert "never reaches" not in readme


# covers: R14
def test_readme_limitations_say_v2_figures_have_no_command_here():
    readme = (ROOT / "README.md").read_text()
    limits = readme.split("## Limitations", 1)[1].split("\n## ", 1)[0]
    assert "no command in this repo reproduces" in limits
    assert "0.321" in limits and "0.43" in limits
