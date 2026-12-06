Fixed

- An installed `apts-conformance` finds the pinned catalogue. The wheel carries `standard/*.json` and `schemas/harness/*.json` under `share/apts-conformance/`, and `default_root()` locates that folder through the package metadata. `apts-conformance verify-catalogue` run from any directory in a fresh virtual environment prints `catalogue OK` and exits 0, where it printed `error: cannot read catalogue lock` and exited 4. A repository checkout still wins over an installed copy, and the lock still guards the packaged copy. Closes #8.
