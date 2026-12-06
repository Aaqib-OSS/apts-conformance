Added

- `docs/examples/` holds example evidence bundles, manifests and conformance claims that `python scripts/generate_examples.py` generates from stand-in platforms, with a README that explains each file and how to verify a bundle. `python scripts/generate_examples.py --check` exits 1 when a committed example differs from a fresh run and exits 2 when it could not run. Closes #34.
