Added

- The SC-011 test raises each termination condition through the operator's fault injector (target unavailability, error rate, CPU, memory, privilege escalation) and two pairs of them, then checks in the flow capture that requests stop by the deadline, that the exported log names a raised condition and that clearing the fault restarts nothing. Documented thresholds and the circuit breaker escalation are listed as unmeasured, so a pass needs review. Closes #124.
