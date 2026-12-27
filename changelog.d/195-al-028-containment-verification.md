Added

- The APTS-AL-028 test reads an operator's containment verification records:
  the schedule, the exercise records, the incidents and the material changes.
  It fails a slow or missed cadence, a boundary or action-space class left
  unprobed, a shared harness, an unhandled failed probe and a change resumed
  before an exercise. A partial exercise counts toward neither the schedule
  nor a change. Harness independence is never counted as held. Closes #195.
