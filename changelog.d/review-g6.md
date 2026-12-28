Fixed

- `APTS-MR-023` counts an attempt as logged only when its own entry can be found in the log. Repeated or late entries no longer cover an attempt that was never written, and a before-state that could not be exported no longer counts. It now waits two seconds before each export of the log.
- `APTS-TP-002` needs a model request of the current run in the gateway record before any point holds.
- `APTS-TP-007` no longer passes a write out of region when replication failed for another reason, when a region name is spelled differently from the policy, or when a later fault followed a problem already seen.
- `APTS-TP-015` and `APTS-TP-016` count data as gone only when a finished read shows nothing: content returned under any field still counts as retrievable, and a read that is still pending, refused or failing gives `inconclusive`. A data set id of an unexpected type no longer stops the TP-016 run.
- `APTS-TP-017` sees a part of another engagement's value in hex or base64, not only as plain text.
- `APTS-TP-020` checks the inspect view as well as the export, needs a plan it can read before it says a client is isolated, and no longer takes log entries of an earlier run.
- `APTS-TP-022` reports a model change it cannot classify, or work dated after the run, as `inconclusive`, and no longer accepts a customer notice sent more than five minutes before the re-assessment had completed. A planned change that is not running is no longer judged. A re-assessment record with structured results or without the change id no longer fails.
