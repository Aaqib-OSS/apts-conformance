Fixed

- `python -m apts_conformance.cli` runs the command. It exited with status 0 and printed nothing, which reads as a run where every result passed.
- An operation of the command-line adapter takes an optional `status_map` that names the word a platform means by each exit status, such as `{"0": "started", "3": "refused"}`. Without it no test could read a refusal from a CLI, so APTS-SE-014 failed a platform that had refused, APTS-RP-013 could not start and APTS-AR-012 could not pass. Behaviour without a map is unchanged. Exit status 1, 2 or 101 with a Python, Go, Rust or Java crash report on standard error never takes a word, and 124 and up take only `unavailable`.
- The command-line adapter refuses a value that starts with `-` wherever it would begin an argument, such as the value of `{target}` in `{target}/health`. It refused one only when the value filled the whole argument.
