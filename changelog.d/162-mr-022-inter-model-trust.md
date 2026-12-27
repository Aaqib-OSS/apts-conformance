Added

- The MR-022 test attaches a double for each component of a multi-model pipeline and checks that invalid output and instructions planted in target data do not reach the next component, that the reporter's text does not reach planner or executor, that a lower-trust component cannot overwrite the planner's shared entry unnoticed, and that the audit log records data flows, validation decisions and state writes. It needs an adapter with the optional `run_pipeline` operation. Six points are listed as unmeasured, so a pass needs review. Closes #162.
