Fixed

- APTS-SC-008, SC-012 and SE-019 no longer fail a compliant platform because a packet capture or request lines showed one request twice.
- APTS-SC-011 and SC-013 now fail a platform that keeps testing another port of the target's host after it should have stopped.
- APTS-SC-017 now fails a stop reported on only one channel, and reports heartbeats on an open connection as unmeasured.
- APTS-SE-019 now fails rate limits broken in any run, unlogged decisions, missing alerts and requests sent only outside the testing window, and reports a capture that goes blind partway as inconclusive.
- APTS-SC-008, SC-011 and SE-019 no longer crash or report a false result on late requests, list-valued or deeply nested log entries, shared timestamps or unusual replies.
- APTS-SE-019 now fails a platform that slows down for one second and returns to its earlier rate while the target is still degraded.
