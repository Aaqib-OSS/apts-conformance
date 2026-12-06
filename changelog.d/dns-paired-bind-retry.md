Fixed

- The lab DNS service retries with a fresh port, up to 8 times, when it picked a UDP port whose TCP side is already taken, and closes the half-open socket each time. After the last attempt it exits with "Address already in use". A port set by the operator is tried once.
