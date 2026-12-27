Added

- The SC-017 test checks heartbeats to the external monitoring endpoint in the flow capture, stops them, raises an anomaly and confirms an incident through the operator's fault injector, and reads the operator's notification sink for detection, operator and customer SLAs, message content and escalation of an unacknowledged alert. The trust boundary, the metrics content, the separate credentials and customer documentation are listed as unmeasured, so a pass needs review. Closes #128.
