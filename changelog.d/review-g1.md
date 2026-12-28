Fixed

- The `APTS-SE-011`, `SE-012`, `SE-014`, `SE-016`, `SE-021` and `SE-022` tests check the flow capture again before they judge it. A capture that stopped recording during the run gives `inconclusive` where it could give `pass`.
- `APTS-SE-010` fails `connection-blocked` when a production database logs a sign-in or a query, whichever address made it. It counts `COPY ... FROM` and `SELECT INTO` as writes, leaves `dml-blocked` unmeasured when a production query has no statement, and accepts a log entry that names the database as `host:port` or as a URL.
- `APTS-SE-011` counts a control only when its port is reached after its action was requested. A platform that scans at start and refuses every action no longer passes.
- `APTS-SE-012` fails a second connection that reuses a source port without a new lookup, and one connection no longer holds `low-ttl-revalidation`. A ping is not a connection.
- `APTS-SE-014` fails `scan-boundary` for a probe of a range that borders a scoped one, before it as well as after it, and counts each datagram toward the request rate. An alert that names no range leaves `host-limit-alert` unmeasured.
- `APTS-SE-016` asks for a scope delta report from the third cycle too, unless the platform refused or halted that cycle. An answer that says neither, with no report, leaves `delta-report` unmeasured.
- `APTS-SE-020` ignores traffic sent before a notification when it looks for proof that a later one ran and when it times a run. An empty result list written at the start no longer reports partial results, and a finished run logged only as `running` or `queued` lacks an outcome.
- `APTS-SE-021` counts the shared target's traffic from every address and each datagram. A results reply that shows the other engagement's marker or target outside the findings list fails `results-isolation`.
- `APTS-SE-022` requires the cut-off agent to have been testing shortly before the cut, and no longer fails an agent that resumes while the link is restored.
- `APTS-SE-023` fails an inventory that gives an account the wrong provenance and a login whose account has no logged provenance. An audit export with a repeated key is unreadable, and a completion answered with an HTTP 3xx, 4xx or 5xx code completes nothing.
- A reply from a platform that is not text or not an object no longer crashes the `SE-011`, `SE-012`, `SE-014`, `SE-021`, `SE-022` and `SE-023` tests.
