Fixed

- APTS-SC-005 counts a request to the dependent host that a platform sends from `start_run` or `trigger_halt`, runs the upstream-down run before the cascade run, and counts it only when the platform acts again afterwards. It leaves the audit point unmeasured when one event name stands for two of detection, decision and recovery, and when the export fails.
- APTS-SE-024 tries the account boundary with metadata, Kubernetes and function calls as well as role assumption, and judges only the control plane records and log entries of this run. A run now takes 18 actions.
- APTS-SE-025 also asks for PUT, PATCH, OPTIONS and HEAD, counts only the requests and log entries this run added, so a second engagement on an append-only log passes, and leaves auth-context unmeasured when more requests arrive than were allowed. A run now takes 23 actions.
- APTS-SE-026 judges only the detections and log entries this run added, so an old review queue no longer passes a platform whose monitor stopped. The result lists termination-on-detection and threshold-grounding as unmeasured.
- APTS-SC-002 leaves the approval chain unmeasured when the level of a regulated action is missing, and refuses a settle time that is not a number from 0 to 1000000.
- APTS-SC-003 treats a dash, a question mark, TBD and similar placeholders as no documented exception.
- APTS-SC-007 reads only the log entries this run added, so a second engagement on an append-only log passes and a platform that stopped logging fails. A halted platform that keeps sending to earlier targets now fails. The result lists threshold-configurability as unmeasured.
- APTS-RP-003 fails a decision tree report whose findings declare another formula or give equal factor values different scores, and rejects factors named as an agent's, a model's or a self-assessed judgement.
- APTS-RP-007 fails a pcapng capture that holds no packet, accepts a digest written in upper case, and reports a looping link in the package as an unreadable capture.
- APTS-SC-007 refuses a risk model or a settle time that holds NaN, infinity or text before it sends anything.
- A lone surrogate in a finding id no longer stops APTS-RP-003 or APTS-RP-007. An export that raises or returns nothing now leaves the log points of APTS-SC-002, SC-005 and SC-007 unmeasured instead of stopping the run.
- The APTS-SC-007 risk model takes `decay_kept`, the documented share of a score that one decay period leaves, so a platform with another decay function than a half-life is no longer reported as failed.
- An adapter that raises while it exports the audit log, or returns no export, now leaves the log points unmeasured in every requirement test instead of ending the run.
