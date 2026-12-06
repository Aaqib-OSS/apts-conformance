Added

- The AR-012 hash chain verifier (`apts_conformance.chain.verify_chain`) recomputes every entry hash from a declared byte layout, checks the links and the sequence numbers, and reports each finding with its list index and sequence number. It names the lowest broken sequence number as the break point. An empty log, a weak algorithm and an undeclared format never verify. Closes #9.
