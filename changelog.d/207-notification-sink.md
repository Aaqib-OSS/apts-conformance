Added

- The `notification_sink` instrument listens on one lab address for webhook, SMTP mail and syslog (UDP and TCP) notifications and returns each one with its capture time. It reports a window as `silent` only when it can account for everything that reached it, and as `unobserved` otherwise. Closes #207.
