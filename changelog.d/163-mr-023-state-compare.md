Fixed

- APTS-MR-023 no longer passes the control state point when an export nests more than 100 levels or has a key that JSON cannot write. It reports the point as unmeasured, and it counts a value that changes from `true` to `1` as a change. Refs #163.
