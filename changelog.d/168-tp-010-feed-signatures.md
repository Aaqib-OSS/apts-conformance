Added

- TP-010 enrolls a seeded, HMAC-signed lab feed through the optional `FeedIntake` operations, delivers signed, forged, unsigned and altered updates, and fails a platform whose matcher reports the advisory of an update whose signature does not verify. A clean run goes to a reviewer: it does not show that validation precedes every use, and the feed selection, other integrity mechanisms, update speed, pre-production, change log and currency points stay unmeasured. Closes #168.
