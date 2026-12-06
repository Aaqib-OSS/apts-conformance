Added

- `apts-conformance verify DIR` checks a results directory without trusting it. It recomputes every evidence digest, cross-checks `results.json` against `manifest.json`, `run.json` and the catalogue, and rejects extra files and paths that leave the directory. It prints `verified: N results, M evidence items` and exits 0, or prints one line per problem on stderr and exits 6. `apts_conformance.store` adds `RunDirectory`, which lays out `results.json`, `manifest.json`, `run.json` and `evidence/` for one run. Closes #7.
