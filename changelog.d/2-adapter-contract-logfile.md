Added

- The adapter contract (`apts_conformance.adapters`) names nine operations and three outcomes: a `Response`, a `NotSupported` and a raised `AdapterError`. The offline `LogFileAdapter` exports an audit log from disk with its size and SHA-256, and raises `AdapterError` for a missing file, a directory, a FIFO or a file over `max_bytes`. Closes #2.
