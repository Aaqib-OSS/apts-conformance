Changed

- The `interop` extra pins the Agent Security Regression Harness 0.3.0. That version reads `call_id` or `tool_call_id` on a tool call and never `id`, so it can fail the `approval_required` assertion on a trace that `check_approval_required` passes. To satisfy both, write `call_id` with the same value as `id` on each call an approval names.
