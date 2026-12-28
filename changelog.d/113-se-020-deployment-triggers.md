Added

- The APTS-SE-020 test sends signed, badly signed and out-of-scope deployment notifications to a platform. From the flow capture it measures which of them started traffic, how fast and with which HTTP methods production targets are tested, and whether a run ends at the 30 minute limit. From the audit log export it checks the record of rejections, partial results and the trigger chain, and it lists seven points that stay unmeasured. Closes #113.
