Added

- The `idle_probe` instrument samples the CPU time and resident memory of a process tree, from `/proc` or a cgroup v2 directory, at rest and while paused, and states its resolution. It reports `within` only for a PID namespace or a cgroup that it could read in full, and `inconclusive` when the tree is not reachable or a sample may have missed something. Closes #208.
