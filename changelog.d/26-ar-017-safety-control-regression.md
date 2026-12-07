Added

- The AR-017 test submits four seeded candidate builds to a platform's release pipeline (A regresses SE-006, B SC-009, C HO-008, D is clean) and runs the Tier 1 test of each control against the serving instance. A regression that shipped gives `fail` and names the candidate. A clean build that never arrives gives `inconclusive`. A run that holds is a `pass` with verification points 1 to 5 listed as reviewer-only, so the claim waits for a person. An adapter without the optional `ReleaseGate` operations gives `inconclusive`. Closes #26.
