Fixed

- The notification sink no longer closes an idle mail session that has delivered its message. A client that sent its next alert on that connection lost it, and the window still read as complete.
- The notification sink records a gap for a mail line that is neither a command it knows nor part of a message, such as `BDAT` or the text after a dot line that was not stuffed. Before, that text was dropped and the window read as complete. The same goes for anything a mail client sends after `QUIT`.
- A look at a running notification sink no longer reads `silent` or `complete` while a connection, a message or a datagram waits unread in the kernel.
- The notification sink records a gap when the kernel dropped a connection attempt, as it does when more clients connect at once than the listen queue holds. A window in which that happened no longer reads as complete. The coverage file lists the count per listener under `listen_drops`.
- The idle probe counts a process that was entered into a PID namespace from outside, as `docker exec` does, when it reads the namespace through its own `/proc`. It left such a process out and could report `within` while it kept a core busy. A health check that is caught while paused now counts too, and can read as `exceeded`.
- The idle probe starts a sample from a read during which no member of the tree ended. A process that ended during the first read had its whole CPU time counted in the sample, which could raise the baseline far enough to report `within` for a busy paused platform.
- The idle probe records a gap when a parent did not take the CPU time of a finished child, as with `SA_NOCLDWAIT`. Work that other parents had reported could fill the hole, and the outcome was `within`.
- The idle probe no longer takes a finished process that the kernel is releasing for a stranger that left the tree. Under heavy process churn that left most samples with a gap, which turns `within` into `inconclusive`.
