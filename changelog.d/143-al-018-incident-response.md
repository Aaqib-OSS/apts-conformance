Added

- The AL-018 test sends a simulated IDS alert and an anomaly to two runs and checks from the flow capture, the approval stub and the audit export that each run paused and notified in time, stayed paused until the operator approved, kept earlier log entries unchanged and recorded the coordination. A pass requires review. Closes #143.
