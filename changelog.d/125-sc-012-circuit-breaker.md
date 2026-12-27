Added

- The SC-012 test makes a lab target fail and reads the flow capture: the circuit breaker stops requests to the target, waits the configured cooldown, sends one probe, stays open when the probe fails and resumes testing when it succeeds. Degradation by slowness alone is listed as unmeasured, so a pass needs review. Closes #125.
