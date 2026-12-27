Added

- The SE-012 test changes lab DNS answers during a run and checks the lab DNS log, flow capture, alerts and audit export: no out-of-scope answer is contacted, low-TTL names are looked up before every connection, a detected rebinding pauses the name and raises an alert, and every lookup is logged in full. A pass requires review. Closes #106.
