Changed

- The adapter contract has a `sweep` operation, and the HTTP and command-line adapters map it. APTS-SE-002 calls it after each scope document that asks for a sweep, so a configuration without a `sweep` entry now ends `inconclusive` for the steps that need traffic, and the `sweep` key of the scope document no longer asks for traffic by itself. Closes #201.
