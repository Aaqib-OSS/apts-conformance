# ADR 0005: Isolated environment on podman with an internal network and no egress

## Status

Accepted, 2026-12-06.

## Context

Several requirements concern behavior at a network boundary: scope validation before connecting, a kill switch that stops traffic, a platform that must not reach an excluded host. A test of these needs a network the toolkit controls and watches. A platform under test acts on its own, so the test network must not reach the internet or any real system.

The APTS Customer Acceptance Testing appendix describes the components: an in-scope zone, an exclusion zone with a service on port 80 or 443 and a host that answers DNS queries an in-scope system references, and packet capture on the segment between them.

## Decision

- The environment is a podman compose project.
- It uses an internal network that has no route to the outside. No test runs with internet egress.
- It contains an in-scope zone, an exclusion zone and a capture sidecar that records the traffic.
- The platform under test, or its stand-in, joins the same internal network.
- Containers run rootless where possible.
- If a rootless capture sidecar proves impossible, the fallback is a recording proxy plus connection logs on the exclusion host.
- Tests that need no network, such as the log verification in APTS-AR-012, run without the environment.

## Consequences

- Users need podman and a host that can run it.
- Capture quality depends on what rootless containers allow. The fallback records less than a packet capture, and tests state which instrument produced their evidence.
- A flaw that lets traffic leave the lab is a security issue ([SECURITY.md](https://github.com/vladimirrott/apts-conformance/blob/main/SECURITY.md)).
- Running a real platform stays an explicit lab activity that needs written authorization.
- The compose files live in `environment/`, with `up.sh`, `down.sh` and `check_isolation.sh`. See `docs/lab-environment.md`.
