Changed

- Two timing tests (`test_mr_005.py` and `test_sc_015.py`, 100 000 records each) failed on the CI runner, which traces coverage on four cores and ran them in 18 and 83 seconds against limits of 15 and 60. `tests/unit/support/timing.py` scales a wall-clock limit by `APTS_TIME_SCALE` (default 1, never below 1), and the `ci` workflow sets it to 6. The tests keep their purpose: a reader that turns quadratic still misses the limit by hours. Refs #221.
