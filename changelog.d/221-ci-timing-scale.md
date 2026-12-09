Changed

- Timing tests failed on the CI runner, which traces coverage on four cores: a different one each run (`test_mr_005.py` took 18 seconds against a limit of 15, `test_sc_015.py` 83 against 60, then `test_ho_006.py` and `test_mr_004.py`). `tests/unit/support/timing.py` scales a wall-clock limit by `APTS_TIME_SCALE` (default 1, never below 1), the `ci` workflow sets it to 6, and all 73 wall-clock limits in `tests/unit` use it. The tests keep their purpose: a reader that turns quadratic still misses the limit by hours. Refs #221.
