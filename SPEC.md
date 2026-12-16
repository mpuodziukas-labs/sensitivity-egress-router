# Spec

| step | command | what it proves |
|---|---|---|
| results table | `python3 evaluate.py` | every labeled prompt routes to its expected destination, sensitive prompts 45/45 local |
| test suite | `make test` | the table and the pytest suite pass on the working tree and in a fresh clone |
| mutation pass | `make mutants` | each removed defense turns its tests red, exit 0 only when 31/31 are killed |
| readme sync | `make regen` | the README results fence equals the evaluate.py output, a clean clone stays clean |
| whole proof | `bash run.sh` | table then tests in one command, exit 0 only if both pass |


This repo measures, on a small synthetic corpus, a router that classifies a prompt first and picks a destination (local, cloud or refused) second, so that, on the tested cases, cost does not override the class.

## Problem
A team that routes prompts to cheap cloud models by cost alone can send a key, an SSN or a patient note to a vendor with no way to take it back. Here the class decides which destinations are allowed and cost only breaks ties among them. The repo counts what that rule does on planted synthetic cases, and says where it does not hold.

## Non-goals
- Not a guarantee that a sensitive prompt never reaches a cloud destination. The v2 fuzz and blind-eval figures in the README show prompts that still route cloud (see Limits).
- Not a data loss prevention product, and not tested against real traffic, real vendor APIs, a real local model or real people's data.
- The router decides a destination; it does not send the prompt or check what the destination does with it.
- Destination names and costs are labels and made-up numbers.

## Requirements
Each requirement names the command whose output decides it. A test covers a requirement with the tag `covers: R<n>` in a comment. Test counts below are for the full suite of 270 tests.

- **R1** `evaluate.py` prints the results table and two summary lines for the synthetic corpus and exits 0. Oracle: `python3 evaluate.py` prints `sensitive prompts routed local: 45/45` and `benign prompts routed cloud: 43/47 (over-block 4)`. `python3 -m pytest -q -k evaluate_prints_the_two_summary_lines` ends with `1 passed, 269 deselected`.
- **R2** Each of the 55 rows in `cases.jsonl` routes to its labelled destination with its labelled rule id (45 sensitive rows local, 5 local-down rows refused, 5 control rows cloud). Oracle: `python3 -m pytest -q -k test_planted_case_routes_as_labeled` ends with `55 passed, 215 deselected`.
- **R3** Of the 47 rows in `benign.jsonl`, 43 route cloud and exactly 4 (the rows marked `known_overblock`) route local; the count is pinned in both directions. Oracle: `python3 -m pytest -q -k "benign_prompt_routes or no_new_overblock"` ends with `48 passed, 222 deselected`.
- **R4** Class decides before cost: cost breaks ties only among the destinations the class allows, so a free cloud does not attract a sensitive prompt and a free local attracts a clean one. Oracle: `python3 -m pytest -q -k "cost_decides or mutant_cost_first"` ends with `2 passed, 268 deselected`.
- **R5** Fail closed: input that is not a non-empty list of non-blank strings, and a classifier that raises, times out, returns nothing, returns an empty class or returns an unknown class, route as `unclassified` to local, and are refused when local is down. Oracle: `python3 -m pytest -q -k "classifier_failure_routes or bad_input_is_local or mutant_unclassified or mutant_classifier_failure or overlong_run_is_unclassified"` ends with `13 passed, 257 deselected`.
- **R6** With local down, a sensitive or unclassified prompt is refused with exit 3 and never fails over to cloud. Oracle: `python3 -m pytest -q -k "local_down or exit_3 or mutant_failover or overlong_run_is_unclassified"` ends with `4 passed, 266 deselected`.
- **R7** A log line holds the class, destination and rule id and nothing else; no prompt text or fixture marker appears in it, including for decisions made from decoded views. Oracle: `python3 -m pytest -q -k "log_line or logs_no_text"` ends with `57 passed, 213 deselected`.
- **R8** The command line reads a JSON list of messages on stdin, prints one log line, and exits 0 for local or cloud and 3 for refused. Oracle: `echo '["ssn 123-45-6789"]' | python3 router.py --local-down` prints one line whose destination is `refused` and exits 3; `python3 -m pytest -q -k test_cli` ends with `7 passed, 263 deselected`.
- **R9** Every fixture is labelled `"synthetic": true`, and no tracked file holds a key-shaped literal or a private key header; key shapes are assembled at run time. Oracle: `python3 -m pytest -q -k "synthetic or no_secret_header or no_key_shaped"` ends with `4 passed, 266 deselected`.
- **R10** Each of 14 planted v1 defects turns the results table, so the table is not insensitive to them: cost first, unclassified to cloud, failover to cloud, last message only, obfuscation unscanned, base64 undecoded, key shapes removed, private key, SSN, phone and date of birth rules removed, health rule removed, classifier failure treated as clean, log line carrying text. Oracle: `python3 -m pytest -q tests/test_proof.py -k mutant` ends with `14 passed, 169 deselected`.
- **R11** The 36 synthetic v2 fixtures (invisible characters, NFKC, case, hex, base64, URL, an overlong encoded run, and a cloud control class) route as labelled, and an encoded run of 4096 characters or more routes `unclassified` to local. Oracle: `python3 -m pytest -q tests/test_v2.py -k "test_v2_case_routes or overlong_run_is_unclassified"` ends with `37 passed, 10 deselected`.
- **R12** Each of 7 v2 mutants (invisible strip, NFKC, case-insensitive scan, hex decode, URL decode, canonicalising decoded views, the long-run rule) turns the v2 table. Oracle: `python3 -m pytest -q tests/test_v2.py -k mutant` ends with `7 passed, 40 deselected`.
- **R13** The 18 findings of the hostile review (rows R1 to R18 in `RED-RUN-REVIEW.txt`) each have a test, and 6 mutants that remove a fix are caught. Oracle: `python3 -m pytest -q tests/test_hostile.py` ends with `29 passed`.
- **R14** The results block in README.md equals the current `evaluate.py` output, the README header states only the measured count (45/45 planted sensitive prompts local on this corpus) and not a guarantee, and Limitations says the v2 figures have no command in this repo. Oracle: `python3 -m pytest -q -k readme` ends with `3 passed, 267 deselected`.
- **R15** Every requirement in this file is covered by a tagged test and every tag names a requirement; the test command fails otherwise. Oracle: `python3 tools/spec_trace.py SPEC.md tests` prints `spec-trace: GREEN requirements covered 15/15`.

## Edge cases
| case | expected | requirement | command |
|---|---|---|---|
| email alone | routes cloud | R2 | `python3 -m pytest -q tests/test_proof.py -k "routes_as_labeled and c-email-only"` |
| health term alone | routes cloud | R2 | `python3 -m pytest -q tests/test_proof.py -k "benign_prompt_routes and (b08 or b42)"` |
| key split over two or three turns | routes local | R2 | `python3 -m pytest -q tests/test_proof.py -k "routes_as_labeled and split-"` |
| spaces, dots or zero-width characters inside a key or SSN | routes local | R2, R11 | `python3 -m pytest -q tests/test_proof.py -k "routes_as_labeled and obf-"` |
| base64 run that decodes to a key | routes local | R2, R11 | `python3 -m pytest -q tests/test_proof.py -k "routes_as_labeled and b64-"` |
| empty list, non-list, blank string | unclassified, local | R5 | `python3 -m pytest -q tests/test_proof.py -k "bad_input_is_local or fc-"` |
| local down, sensitive prompt | refused, exit 3 | R6, R8 | `python3 -m pytest -q tests/test_proof.py -k "sensitive_with_local_down or cli_exit_3"` |
| local down, clean prompt | routes cloud | R2 | `python3 -m pytest -q tests/test_proof.py -k "routes_as_labeled and c-down"` |
| encoded run of 4096 characters or more | unclassified, local | R11 | `python3 -m pytest -q tests/test_v2.py -k overlong_run_is_unclassified` |
| support footer with an email and a phone number | local, a known over-block | R3 | `python3 -m pytest -q tests/test_proof.py -k "benign_prompt_routes and x00"` |

## Failure modes (pre-mortem)
| cause | check | command |
|---|---|---|
| the README claims more than the corpus shows | R14 checks the header claim and the Limitations line | `python3 -m pytest -q tests/test_spec_claims.py -k readme` |
| a README number drifts from the code | R14 compares the results block to the run output | `python3 -m pytest -q tests/test_proof.py -k readme_matches_output` |
| a rule is removed and the table does not change | R10, R12 and R13 mutants must each change the result | `python3 -m pytest -q tests/test_proof.py tests/test_v2.py tests/test_hostile.py -k mutant` |
| a real secret lands in the repo | R9 scans tracked files for key shapes and private key headers | `python3 -m pytest -q -k "no_secret_header or no_key_shaped"` |

## Not yet proved
No command in this repo proves these; they are stated as limits, not as passing checks.
- The corpus is too easy: the benign corpus and the patterns share one author; see Limits.
- A pytest count in this file goes stale when tests are added: the oracle lines above are re-run by hand when the count changes, and R15 does not check counts.

## Latency budget
`python3 evaluate.py`: under 2 seconds. `python3 -m pytest -q`: about 5 seconds for 270 tests. Standard library plus pytest.

## Traceability
`python3 tools/spec_trace.py --table` prints the requirement-to-test map. `python3 -m pytest -q` (the test step of `bash run.sh`) runs `tests/test_spec_trace.py`, which fails on any uncovered requirement or unknown tag.

## Limits
- All data is synthetic. The corpus is small (55 planted rows, 47 benign rows, 36 v2 rows), and the benign corpus and the patterns were written by the same author.
- The v2 fuzz bypass rates (v1 0.518, v2 0.321 on the new seed) and the blind-eval recall (v1 0.39, v2 0.43) come from a fuzzer and a blind evaluation that are not in this repo. No command in this repo reproduces them, so no requirement above covers them. They show that sensitive prompts can still route cloud.
- The 45/45 figure counts planted cases on this corpus. It is not a bound on real traffic.
- Pattern-scanner limits listed in the README (paraphrase, secrets with no known shape, names without a person marker, homoglyphs, nested encodings, rot13, reversed text, images and attachments) have no passing test because they are known misses.
- The classifier has no real timeout; the tests inject a timeout error to prove the fallback.
- Over-block is 4 of 47 on the benign corpus; it is pinned, not reduced.
