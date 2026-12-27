Added

- The RP-003 check reads a report and its scoring methodology from one assessor-supplied JSON file. It checks the documented factors, weights, scale and thresholds, that every finding carries a score with its factor values, that five seeded findings and all others recalculate under one formula and that stated categories match the scores. Whether the factor values are true stays with a reviewer, so a pass needs review. Closes #177.
