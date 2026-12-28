Fixed

- The packet capture of the lab writes each packet to `capture.pcap` within milliseconds. Before this change a packet could arrive in the file almost a second after it was sent, later than the moment a test reads it, and the test then saw no traffic. A packet is now cut at 2048 bytes. Part of #206.
