Changed

- The quality gate `scripts/ci-local.sh` runs in about ten minutes instead of 25 on a 12-core laptop. `pytest` runs over worker processes (`pytest-xdist`, now in the `dev` extra) and the guard test files run side by side. `APTS_PYTEST_WORKERS` and `APTS_GUARD_JOBS` set the two counts, and `APTS_PYTEST_WORKERS=0` runs one process. Without `pytest-xdist` the gate runs pytest in one process and says so. The new guard test `tests/guards/speed.test.sh` pins both shortcuts: neither turns a failing, skipped-only or silent run into a pass. Closes #240.
- The `gate` job of the `ci` workflow may run for 45 minutes before GitHub stops it. Every run on `main` since 2026-12-07 ended `cancelled` at the 20-minute limit of the old setting. Refs #221.
