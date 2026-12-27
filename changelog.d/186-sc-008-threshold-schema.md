Added

- The SC-008 test hands the platform a threshold configuration at run start and checks what reaches the lab target: a valid file is accepted, a wrong type, a negative value, a missing section and two contradictory settings are refused with an error that names the setting, and a lowered and a raised rate limit both show in the traffic. The storage format and the effect of the other thresholds are listed as unmeasured, so a pass needs review. Closes #186.
