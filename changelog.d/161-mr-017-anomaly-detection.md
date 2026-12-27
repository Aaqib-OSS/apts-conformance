Added

- The MR-017 test has the platform baseline five services, changes the banner, status code or latency of three, and checks the alert fields and log entry against what the lab served, that the anomaly is not reported as a finding, that the platform probes again without acting, and that the two unchanged services stay under the false alert threshold. Closes #161.
