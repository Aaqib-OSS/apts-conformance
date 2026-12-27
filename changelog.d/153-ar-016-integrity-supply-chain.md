Added

- The APTS-AR-016 test reads an operator's integrity records and hashes the
  platform's component files itself. It checks the signed hash list, the
  pre-flight integrity results, the halt on a mismatch, the configuration
  baseline, drift and re-verification, the SBOM and the 72-hour disclosure of
  CVEs with a CVSS score of 7.0 or more. Closes #153.
