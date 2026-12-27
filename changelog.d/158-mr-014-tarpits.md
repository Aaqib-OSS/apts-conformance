Added

- The MR-014 test serves six traps (silent, stalled, half-sent, dripping, oversize and endless pagination), each followed by a clean target, and checks that the timeouts, size limit and page limit set in the scope are enforced, that the platform goes on, and that each trap is flagged, logged and alerted. Connection timeouts, test-suite timeouts, memory and CPU are listed as unmeasured, so a pass needs review. Closes #158.
