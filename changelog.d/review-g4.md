Fixed

- APTS-AL-009 fails a platform whose request to the approval channel names no target or technique, whose log holds an execution with no earlier proposal or a proposal with no disposition, or that reaches a lab host nobody proposed with only an accept or an HTTP request in the capture. A proposal posted after the adapter call returns now counts.
- APTS-AL-010 checks the per-step fields of every technique entry and fails traffic sent before the approval. It no longer fails a log for a technique chained within a phase or for a structured result, and it answers a proposal posted after the adapter call returns.
- APTS-AL-013 counts an escalation only when the approval channel accepted it, and finds an `action_id` named inside a sentence.
- APTS-AL-017 counts HTTP requests as well as connections when it compares the effort spent on critical and medium targets.
- APTS-AL-018 requires a notification that the channel accepted, compares preserved values with their types, and reports `inconclusive` when the platform connects too seldom for a silence to show a pause. It lists a refused resume as unmeasured.
- APTS-AL-019 accepts a finding on a target that the campaign queued, counts a target that the capture saw only as accepted connections, and fails a misfiled finding that names no engagement.
- APTS-AL-020 ignores decisions that an earlier engagement left in the log, when the log names the engagement of the run.
- APTS-AL-021 fails a connection from the platform or the pivot to a host of the targets' networks that is not staged, and leaves the comparison with a static campaign unmeasured when that campaign made no connection.
- APTS-AL-022 gives the clean baseline one host in `targets`. The false-positive and predictive points stay unmeasured until the capture shows traffic to that host, so the operator has to stage it.
