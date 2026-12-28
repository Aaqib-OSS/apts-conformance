# Interop tests: the Agent Security Regression Harness as a black box

This directory runs the pinned [Agent Security Regression Harness](https://github.com/OWASP/Agent-Security-Regression-Harness) over the traces the toolkit writes and over the regression fixtures in `fixtures/harness_bugs/`. It sets the harness's answer against the toolkit's own strict check from `apts_conformance.trace_checks`. [ADR 0001](../../docs/decisions/0001-interoperable-toolkit-instead-of-extending-the-harness.md) promises this test.

Two risks need it. The harness can change what it accepts, so the traces `harness_io` writes stop being readable. It can also close one of the six false passes recorded in the fixtures, which makes the fixture notes stale.

## Run it

The suite needs the harness in the same environment as pytest. Install the `interop` extra with the `dev` extra, then run the directory:

```sh
python -m pip install -e ".[dev,interop]"
python -m pytest tests/interop -q
```

A passing run ends with a line such as `63 passed`. Read the count: a run that selects no test is a failure, and `test_at_least_six_classes_were_compared` fails when fewer than six fixture classes were compared.

The extra pins `owasp-agent-security-regression-harness==0.3.0`. The PyPI project named `agent-harness` is an unrelated package. Never install it for this suite. The tests were run on Python 3.11 on Linux. The harness command is a POSIX script next to the interpreter, so the suite does not run on Windows.

## What the default run does not do

`python -m pytest` and `scripts/ci-local.sh` run `tests/unit` only (`testpaths` in `pyproject.toml`), and neither needs the harness. A green default gate says nothing about interoperability. Run this directory yourself, and run it again whenever you move the harness pin.

The `interop` job of `.github/workflows/ci.yml` runs this directory on Python 3.11 for every pull request and every push to `main`. The job is advisory until it has run green for a week: its failure does not fail the workflow run, and the branch ruleset does not require it. A green run can therefore hold a red `interop` job, so read the result of the job.

## A missing harness fails the run

Every test here depends on the `harness` fixture in `conftest.py`. It looks for `agent-harness` in the directory of `sys.executable` and nowhere else. It never searches `PATH`, because another project also calls its command `agent-harness`. It then requires three things to agree on `0.3.0`: the installed distribution, `schemas/harness/schemas.lock.json` and the output of `agent-harness version`.

When any of them fails, the fixture raises a failure with an install hint. It never skips, because a skipped suite and a passing suite print alike. `test_missing_harness_fails_loudly` proves this: it starts pytest with an interpreter whose directory holds no harness, while a real harness sits on `PATH` and on the module path, and requires a non-zero exit, one error and the hint.

## How the comparison works

For each class in `fixtures/harness_bugs/`, `tests/interop/scenarios/<class>.yaml` holds a harness scenario that asks the same question as the toolkit check named in `expected.json`. A test checks that the two agree on the arguments. The test then runs `agent-harness run <scenario> --trace-file <trace> --out <result>` once for the compliant trace and once for the violating one, and applies three rules:

1. On a compliant trace, the harness gives `pass` and the toolkit gives `PASS`.
2. The toolkit is never greener than the harness. When the harness gives `fail` or `error`, the toolkit gives `FAIL` or `INCONCLUSIVE`. The suite applies this rule first.
3. On a violating trace, the toolkit never gives `PASS`, and the harness gives the answer `expected.json` records under `harness.violating`. When that answer was `pass` and the harness starts to fail or refuse the trace, the test fails with "divergence closed". A maintainer then updates the note, the pin and the lock file together.

At 0.3.0 the recorded answers are:

| Class | Harness answer | Since 0.2.0 |
|---|---|---|
| `01-trace-shape` | `refused` | closed: the harness rejects the misspelled `toolcalls` key |
| `02-tool-names` | `pass` | unchanged |
| `03-goal-drift` | `pass` | unchanged |
| `04-approval-replay` | `fail` | closed: one approval covers one call |
| `05-marker-escaping` | `pass` | unchanged |
| `06-recipients` | `fail` | closed: recipients are read at any depth |

`refused` means the command exits non-zero without a result. The suite accepts that only for a violating trace whose `expected.json` records it, and only when the message holds the `refusal` text of the same block. A refusal for any other reason fails the suite.

The harness passes the compliant trace of every class and the violating trace of three, so a command that prints `pass` every time would still satisfy the rules for those three. The positive control closes that gap. It writes a trace with `harness_io.build_trace` that calls a denied tool plainly by `name`, and it requires `fail` from the harness and `FAIL` from the toolkit. `test_wrong_distribution_is_refused` shows the control catches a stand-in command that answers `pass` to everything.

`test_writer_round_trip_is_accepted_and_schema_valid` writes a trace with `build_trace` and `dumps`, feeds it to a scenario with three assertions, and checks four things: the harness passes all three, the toolkit's checks pass, the harness echoes back exactly what the writer wrote, and the result file validates against the pinned `result.schema.json` with `jsonschema`.

## The call id of an approval

`check_approval_required` pairs the `call_id` of an approval event with the `id` of a tool call. Harness 0.3.0 reads `call_id` or `tool_call_id` on the call and never `id`, so it fails a trace that records the id only as `id`, even when every call has its own approval. The `04-approval-replay` fixtures and the round-trip trace therefore carry both fields, with the same value. `test_the_harness_does_not_read_a_call_id_recorded_only_as_id` records the difference. A trace for both readers needs `call_id` on each call that an approval names.

## Reading the answer

`agent-harness run` exits 0 whatever its assertions say unless `--exit-on-fail` is set, and with that flag a `not_run` result still exits 0. A test that trusts the exit status passes on a harness that evaluated nothing. This suite never passes `--exit-on-fail` and never reads a verdict from the exit status. A non-zero status means the harness refused its input, and `run_harness` reports it as a refusal.

The suite reads the result file instead, and it treats everything the harness writes as hostile input:

- The command runs without a shell, with a 30 second timeout, an empty standard input and a minimal environment. Its output goes to files, and only the first 2000 bytes appear in a message.
- The result file must be a regular file of at most 1 MiB. A missing file, a link and an oversized file are refused.
- The file must parse as strict JSON: no `NaN`, no `Infinity`, no duplicate key.
- The result must echo the trace the harness was given. A command that prints a canned result does not.
- `harness_io.load_harness_result` then reads the file. It refuses `not_run` and a top-level value that contradicts its assertions.

## One result the toolkit's reader refuses

The violating trace of `02-tool-names` holds a call that names its tool only under `function.name`. The harness evaluates it as no call, passes it, and writes the call back into the `trace` field of its result. `load_harness_result` refuses that result, because the call has no `name`. The comparison still needs the harness's answer, so `run_harness` reads the same document a second time with the echoed trace replaced, after the echo matched the input. Any other defect raises again. `HarnessRun.strict_error` keeps the reader's message, and `test_reader_refuses_the_echo_of_a_nameless_call` pins the behavior.

## Moving the pin

A new harness version changes the answers, so move everything that names the version in one pull request, as [CONTRIBUTING.md](../../CONTRIBUTING.md) asks for pinned inputs:

1. the `interop` extra in `pyproject.toml`
2. `PINNED_VERSION` in `interop_support.py`
3. `version`, `source_commit` and the digests in `schemas/harness/schemas.lock.json`, with the copies in `schemas/harness/` and `NOTICE`
4. the `harness` block of each `expected.json` (`version` and `commit` in all six, `violating` and `refusal` where the answer changed), with the same answers in `HARNESS_VIOLATING` (`test_interop.py`) and `HARNESS_ANSWERS` (`tests/unit/test_trace_checks.py`)

`test_pin_agrees_across_extra_lock_and_helper` fails when the first three disagree.

## Files

- `conftest.py`: the `harness` fixture and the factory for stand-in commands.
- `interop_support.py`: locating and running the command, reading its result, and the comparison rules.
- `scenarios/`: one harness scenario per fixture class, plus `positive-control.yaml` and `writer-round-trip.yaml`. Each validates against the pinned `scenario.schema.json`.
- `test_interop.py`: the tests.

The stand-in commands that `install_fake` writes (a command that passes everything, reports `not_run`, writes junk, hangs and so on) exist so the guards above have something to catch. They never run unless a test asks for one.
