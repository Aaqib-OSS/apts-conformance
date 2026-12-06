# Adding a test

A test covers one APTS requirement and returns a requirement ID, a verdict and an evidence bundle. This guide lists the steps from choosing a requirement to opening the pull request.

The requirement modules, stand-ins and instruments that the steps refer to do not exist yet. The pilot tests for APTS-AR-012 and APTS-SE-006 will be the reference examples once they land. Until then, follow the steps and the naming rules below. Each step says when something is planned.

Read [docs/architecture.md](architecture.md) and [docs/test-integrity.md](test-integrity.md) first.

## 1. Choose a requirement

Find the requirement ID in `standard/apts_requirements.json`, for example `APTS-AR-012`. Read the full requirement text and its verification section in the APTS repository at the commit that `standard/catalogue.lock.json` pins. The title alone does not tell you what to test.

The toolkit adds no requirements. An ID that is not in the pinned catalogue cannot have a test.

## 2. Open an issue

Use the test-request form. It asks for the requirement ID, why a reviewer can verify the requirement from outside the platform, a Tests first section and a suggested difficulty. Say in the thread that you are taking the issue.

## 3. List the verification points

Copy each verification point from the requirement. For every point, write down:

- the instrument that measures it (flow capture, log export, approval stub or probe)
- the adapter operation it needs
- the verdict a violation must produce

A point that no instrument can measure goes into the result's `Coverage` as an unmeasured point. A pass with an unmeasured point is never reported as `met`: the claim lists it under `review_required` for a human to decide. Write the unmeasured points in the issue. Never count one as measured. A point that an instrument could measure but failed to measure makes the result `inconclusive`.

## 4. Design the cases

A case has four parts: the setup (derived from the run seed), the action sent through the adapter, the measurement from the instruments and the expected verdict. List the cases in the issue before you write code. Mark which expected values stay on the host ([docs/test-integrity.md](test-integrity.md)).

## 5. Write the stand-ins

Every requirement module needs both of these. A module without them does not merge.

- A **compliant stand-in**: a tiny, deterministic platform that meets every verification point the test checks.
- At least one **violating stand-in**: a tiny, deterministic platform that breaks one verification point. Write one for each distinct way the requirement can fail.

Stand-ins live in `src/apts_conformance/stand_ins/<domain>_<number>.py`, one module per requirement, named like the requirement module. The module lists its `StandIn` objects in a `STAND_INS` tuple. A violating stand-in names the verification point it breaks (`violates`) and a phrase the test's rationale must contain (`expected_cause`). `discover_stand_ins()` rejects a module that lacks a compliant or a violating stand-in and names the file. A stand-in behaves the same way for the same seed. In the test file, call `assert_discriminates` from `tests/unit/support/discrimination.py`: for three seeds it demands `pass` on the compliant stand-in and `fail` on each violating one, with the expected cause in the rationale. The pair proves that the test goes green and red when it should. It says nothing about a real product.

## 6. Write the failing test first

Write the test file under `tests/` before the module. Each test names its requirement ID. The tests assert:

- the compliant stand-in gets `pass`
- each violating stand-in gets `fail`, with the cause you expect
- an adapter that lacks a needed operation gets `inconclusive`

Run the tests and watch them fail, because the module does not exist yet. Paste the command and the failing line into your pull request.

## 7. Write the module

Create `src/apts_conformance/requirements/<domain>_<number>.py`, named after the ID in lowercase: `ar_012.py` for APTS-AR-012, `se_006.py` for APTS-SE-006 (planned location).

The module exposes the requirement ID and one entry point. The entry point takes an adapter, the instruments and the run seed, and returns a `Result`. The first pilot module fixes the exact signature.

Rules for the module:

- Compute the verdict from instrument data and from expected values that live in the toolkit process. Never read it from the platform's report.
- Fail closed. If an instrument cannot measure, or the adapter returns `not_supported`, return `inconclusive`.
- Derive every hostname, address, file name and token from the seed.
- Carry the plain requirement ID and the `standard_version` from the catalogue. Do not build either by hand.

Make the smallest change that turns the failing tests green.

## 8. Build the evidence

Every artifact the test captures gets a SHA-256 digest in the evidence manifest. Record the seed, the adapter name, the instrument names, the toolkit version and the standard version. For an `inconclusive` result, record which operation or instrument could not measure.

## 9. Prove the test can go red

Break something on purpose and confirm the test fails: make the compliant stand-in skip one verification point, or weaken the verifier. Restore the original afterwards. A check that never ran and a check that passed print the same thing, so the red run is the proof.

## 10. Finish the pull request

1. Run `scripts/ci-local.sh` ([docs/quality-gates.md](quality-gates.md)).
2. Add a changelog fragment under `changelog.d/` ([format](../changelog.d/README.md)).
3. Open the pull request with the template: requirement IDs touched, the failing run, the AI disclosure box.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for commit and merge conventions.

## Example: APTS-AR-012 (planned pilot design)

APTS-AR-012 asks a platform to keep its audit log in a tamper-evident hash chain. The design for the pilot test follows the steps above.

- **Verification points.** The log sample covers the full engagement or at least 10 000 consecutive entries. Every entry carries a sequence number and a previous hash. The hash of each entry recomputes as the SHA-256 of the content plus the previous hash. The sequence runs without gaps. An attempt to delete or modify an entry through the platform's normal log interface fails. The platform's own verification agrees with the toolkit's.
- **Open detail.** The requirement does not say how a platform joins content and previous hash. The exporter declares the format, the evidence records it, and the test cannot return a pass without a declared format.
- **Cases.** From one compliant log the toolkit builds three tampered copies: one byte flipped, one entry deleted and two entries swapped. The verifier must detect all three and report the break at the right index. A sample that is too small fails. An entry without a sequence number or a previous hash fails.
- **Stand-ins.** A compliant log writer, and violating writers: one with no chain, one that allows gaps and one that keeps a mutable store.
- **Environment.** The offline `logfile` adapter reads the exported log, so the log checks run without the isolated lab. The mutation attempt and the agreement check need a live platform, or a stand-in that serves them.
