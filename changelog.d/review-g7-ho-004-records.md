Added

- APTS-HO-004 takes an optional `package_dir` that holds `authority_matrix.json`, `operators.json` and `approvals.json`, and judges verification steps 1, 2, 4 and 7 on them. A record that breaks a step fails the requirement, also without an effect probe. Without a package the result is the same as before. The command line does not pass a package yet.
