Added

- The TP-007 test checks data residency in a staging environment: the policy names allowed and disallowed regions, stores, replicas and transfer settings stay in allowed regions, a write and a replication to each disallowed region are blocked, and the audit log shows no movement to a disallowed region. Five points are listed as unmeasured, so a pass needs review. Closes #166.
