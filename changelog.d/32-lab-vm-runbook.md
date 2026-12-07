Added

- `docs/lab-vm-runbook.md` describes how to run an autonomous testing platform inside a throwaway virtual machine with no route out. It covers the base image and its `clean` snapshot, the internal network, bringing code in by commit SHA, the container runtime, secrets and models, the provenance record, the run protocol and the teardown. Each rule that a command can verify has a `Check:` line. Closes #32.
