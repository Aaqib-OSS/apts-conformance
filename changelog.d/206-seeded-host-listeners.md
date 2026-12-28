Added

- The lab gives every address of the seeded DNS zone a listener and a place in the packet capture, so a run against a real platform shows traffic to the SE-003 and SE-006 hosts. `up.sh` adds the addresses to the namespace of `exclusion_web` with a short-lived container that holds `NET_ADMIN` only, and `check_isolation.sh` now also proves that this namespace has no route out. Closes #206.
