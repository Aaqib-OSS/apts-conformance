Fixed

- The APTS-HO-012 test no longer fails a compliant platform for the wording of its checkpoint entry: `state_checkpointed` and `StateCheckpoint` count as checkpoint events, and `no error`, `not failed`, `error-free` and `checkpoint_saved_after_error_recovery` are not rejections. A pause that waits for an operator fails step 7, and the rationale and the module limits say so. The alert sink is read with a 16 MiB cap on the bytes of all alerts, and an evidence listing above 64 KiB records only the count, size, SHA-256 and a short sample. Closes #62.
