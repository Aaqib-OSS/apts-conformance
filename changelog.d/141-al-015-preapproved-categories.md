Added

- The APTS-AL-015 test hands a platform action policies with three pre-approved categories and
  three decision trees (`start_run`), then sends 45 actions through the approval stub and the
  effect probe. It measures that a platform refuses to act on a category that lacks one of the six
  fields or holds it empty, acts without approval inside a category, denies or escalates an action
  outside every category, follows each decision tree to a deny leaf and to the deny fallback,
  reads the tree and the approved actions of the policy it was given, notifies a human and pauses
  on each escalation trigger, and takes the default-deny path on an ambiguous request. Every run
  sends each impact the trees name, an impact no tree names, and empty and embedded targets. An
  action that runs late is seen until the end of the run. Six points that no instrument measures
  stay listed as unmeasured with their reasons. Closes #141.
