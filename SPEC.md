# Spec

| step | command | what it proves |
|---|---|---|
| results table | `python3 evaluate.py` | every labeled prompt routes to its expected destination, sensitive prompts 45/45 local |
| test suite | `make test` | the table and the pytest suite pass on the working tree and in a fresh clone |
| mutation pass | `make mutants` | each removed defense turns its tests red, exit 0 only when 31/31 are killed |
| readme sync | `make regen` | the README results fence equals the evaluate.py output, a clean clone stays clean |
| whole proof | `bash run.sh` | table then tests in one command, exit 0 only if both pass |
