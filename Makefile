PYTHON ?= python3

.PHONY: test mutants regen

# what CI runs: the results table, then the pytest suite
test:
	$(PYTHON) evaluate.py
	$(PYTHON) -m pytest -q

# removes each defense in a scratch copy; exit 0 only if every mutant turns the suite red
mutants:
	$(PYTHON) mutants.py

# rewrites the results fence in README.md from evaluate.py output
regen:
	$(PYTHON) regen.py

.PHONY: selftest
selftest: mutants  ## planted-bug run: every planted bug must be caught
