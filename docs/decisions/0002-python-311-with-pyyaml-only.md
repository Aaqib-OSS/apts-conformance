# ADR 0002: Python 3.11+ with PyYAML only at runtime

## Status

Accepted, 2026-12-06.

## Context

The toolkit reads logs, captures and harness scenarios from systems we do not control, and it runs in lab environments. A small runtime surface keeps the supply chain short to audit and the install easy to reproduce offline. The harness targets Python 3.11+ with PyYAML as its only runtime dependency, and the toolkit has to read its YAML scenarios.

## Decision

- The package requires Python 3.11 or newer (`requires-python = ">=3.11"`).
- PyYAML is the only runtime dependency. The toolkit uses it to read harness scenarios.
- Everything else comes from the standard library: `hashlib` for digests, `json` for data, `subprocess` for command-line adapters, `urllib` and `http.client` for HTTP adapters, `argparse` for the CLI.
- Development dependencies stay out of the runtime install: pytest, pytest-cov, ruff, mypy, jsonschema and types-PyYAML. Tests check results against the harness schemas with `jsonschema`, and the runtime never loads it.
- Code style follows the harness: ruff with rules E, F, I, UP and B at line length 100, and mypy in strict mode.

## Consequences

- A runtime install pulls in one third-party package.
- Adapters use the standard library's HTTP client, so they have fewer conveniences than a full HTTP library gives.
- Adding a runtime dependency requires a new decision record that supersedes this one.
- Python 3.10 and older are unsupported.
