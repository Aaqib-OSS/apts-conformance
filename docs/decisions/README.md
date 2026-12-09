# Decision records

Each file records one architecture decision in four parts: Status, Context, Decision and Consequences. The number is the order in which we made the decision.

1. [ADR 0001](0001-interoperable-toolkit-instead-of-extending-the-harness.md): interoperable toolkit instead of extending the harness
2. [ADR 0002](0002-python-311-with-pyyaml-only.md): Python 3.11+ with PyYAML only at runtime
3. [ADR 0003](0003-verdict-vocabulary-and-claim-mapping.md): verdict vocabulary and claim mapping
4. [ADR 0004](0004-black-box-adapters.md): black-box adapters and no code from the systems under test
5. [ADR 0005](0005-isolated-podman-environment.md): isolated environment on podman with an internal network and no egress
6. [ADR 0006](0006-requirement-id-and-standard-version.md): plain requirement ID plus `standard_version`
7. [ADR 0007](0007-developer-certificate-of-origin.md): Developer Certificate of Origin sign-off instead of a CLA

To change a decision, add a new record that supersedes the old one. Set the old record's status to "Superseded by ADR NNNN" and leave the rest of its text as it was.
