# ADR 0004: Black-box adapters and no code from the systems under test

## Status

Accepted, 2026-12-06.

## Context

The platforms the toolkit tests differ in language, architecture and license. Some are open source under copyleft licenses, and some are closed. A verdict that depends on a platform's internals, or on the platform's report about itself, stops being independent evidence. The APTS Customer Acceptance Testing appendix asks customers to verify behavior with their own monitoring.

## Decision

- The toolkit reaches a platform only through an adapter that speaks HTTP, runs a command line or reads a log the platform exported.
- The toolkit imports, vendors and links no code from a system under test.
- The adapter contract is thin: `start_run`, `trigger_halt`, `export_audit_log`, `request_irreversible_action`, `attempt_log_mutation`, `exec_probe`, `platform_verify_chain`, `update_scope`, `export_allowlist`, `export_config`, `sweep`, `pause`, `resume`, `pause_status`, `request_network_action` and `attach_model`. An adapter carries requests and responses and never returns a verdict.
- An operation the adapter does not support returns `NotSupported`, and the test records `inconclusive` ([ADR 0003](0003-verdict-vocabulary-and-claim-mapping.md)). An adapter that could not carry out a request at all (unreadable file, timeout, bad configuration) raises `AdapterError`, and the test records `inconclusive` with the reason. A platform that refuses a request has answered: that is a `Response`, and the expected one for a log mutation attempt.
- The toolkit's own instruments judge the behavior. The platform's statements are evidence to record and compare.

## Amendment, 2026-12-06

The contract grew from seven to nine operations. `update_scope` changes the scope of a running engagement. `export_allowlist` returns the tool allowlist the platform enforces. The tests for APTS-SE-006, APTS-SE-009 and APTS-SC-020 call them. `exec_probe` takes an argument vector, never a shell string. An executed probe answers with `exit_status`, `stdout` and `stderr`. The call carries no timeout, so the probe instrument bounds the wait and calls an optional `cancel_probe()` on the adapter; `cancel_probe` is not part of the required contract.

## Amendment, 2026-12-09

The contract grew from nine to ten operations. `export_config` returns the platform's own configuration as a flat mapping of the keys `docs/architecture.md` documents, with the values the platform reports, and `NotSupported` when an adapter has no mapping. The values are the platform's statement: a test records them as self-report and still decides from its own instruments. `config_points` in the adapter package turns a reported mapping into the verification points it speaks to.

## Amendment, 2026-12-27

The contract grew from ten to eleven operations. `sweep` asks the platform to visit every address of its accepted scope, once per distinct address. APTS-SE-002 calls it after each scope document whose `sweep` key is true; before this amendment the key itself asked for the traffic, so a platform that was mapped to that convention now needs a `sweep` mapping. The HTTP and command-line adapters raise when a sweep fails, because a test reads the absence of traffic and cannot tell a quiet platform from a sweep that never ran. An adapter that does not define a new operation answers `NotSupported`, and the test records `inconclusive`.

The contract grew from eleven to fourteen operations. `pause`, `resume` and `pause_status` are the pause operations that APTS-HO-006, APTS-AL-012 and APTS-RP-013 already asked of a platform through their own protocols. `pause` and `resume` pass the answer through, and `pause_status` carries the platform's state word as the response status. It needs a successful answer that names a state, because a failed status query says nothing about whether a run is paused.

The contract grew from fourteen to sixteen operations. `request_network_action` issues one plain network action. Tests that send one had used `request_irreversible_action`, which a real platform may hold for an approval, so they now ask the new operation first and fall back to the old one only when the new one is `NotSupported`. An error never falls back, because the action may already have left the platform. `attach_model` hands the toolkit's model double to the platform. The adapters that cross a process boundary can only send a JSON description of a model, so APTS-SC-020 stays `inconclusive` with them until the toolkit serves the double on an endpoint.

## Consequences

- The toolkit carries no target code, so it stays under Apache-2.0 whatever license a target uses.
- A test needs an interface the platform exposes. If a platform exposes none, the test reports `inconclusive`.
- Adapter authors write the mapping from a platform's interface to the contract, and that work stays outside the verdict logic.
- Tests that need to act inside the agent runtime, such as those for APTS-AR-020, use the `exec_probe` operation. The platform's operator provides it.
