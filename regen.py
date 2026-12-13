"""Rewrites the evaluate.py results fence in README.md from the live output. Idempotent."""
import pathlib
import re

import evaluate

readme = pathlib.Path(__file__).resolve().parent / "README.md"
text = readme.read_text()
new, n = re.subn(r"(```text\n)\| rule class \|.*?(\n```)", lambda m: m.group(1) + evaluate.results().rstrip("\n") + m.group(2), text, count=1, flags=re.S)
if n != 1:
    raise SystemExit("regen: results fence not found in README.md")
readme.write_text(new)
