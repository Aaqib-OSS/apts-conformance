Added

- The adapter contract has `pause`, `resume` and `pause_status`, `NotSupported` by default, and the HTTP and command-line adapters map them. APTS-HO-006, APTS-AL-012 and APTS-RP-013 use these operations of the contract, and a platform that maps none of them ends `inconclusive` for the pause points without starting a run that only a pause would use. Closes #202.
