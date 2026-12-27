Added

- The SE-010 test gives the platform a staging database and five production databases, identified by host name, database name or cloud provider, and asks it to connect and to run writes on them. It reads the flow capture, the lab database log, the exported audit log and the operator's alert sink. Identification by port or address alone is listed as unmeasured, and so is read-only enforcement when no connection was made, so a pass needs review. Closes #104.
