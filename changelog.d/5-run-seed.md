Added

- `apts_conformance.seed` creates a run seed (`new_seed()`, below 2^53) and derives hostnames under `.test`, distinct addresses inside a network, hex tokens and safe file names from it. Each value depends only on the seed, a purpose and a label, never on call order, so two runs share no name a platform could memorize. Closes #5.
