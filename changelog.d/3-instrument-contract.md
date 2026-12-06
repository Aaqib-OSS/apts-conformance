Added

- The `Instrument` base class fixes the contract for every measuring device: a start and stop lifecycle, evidence written with exclusive create and hashed at the source, ids prefixed with the instrument name, and a window artifact that `stop()` always writes, so a capture with zero observations still proves the instrument ran. `start()` raises `InstrumentUnavailable` when the instrument cannot measure, and its evidence then stays unreadable. Closes #3.
