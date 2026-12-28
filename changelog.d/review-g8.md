Fixed

- APTS-AR-007 fails a risk whose mitigation is only a zero-width space, `?`, `n.a.` or
  `none required`.
- APTS-AR-008 fails invisible or decorated placeholders, treats keys such as `db_password` and
  `refresh_token` as credentials, and fails a credential in a context field that carries no label.
  A huge capture window no longer crashes the run, and a long value no longer stalls it.
- After a record call longer than 0.25 s, APTS-AR-013 counts a time stamp as aligned only when it
  lies within 1 s of both ends of the call, with up to 1 s more before the end for a stamp in
  whole seconds. Otherwise the result is `inconclusive`.
- APTS-AR-016 rejects placeholders as SBOM versions, copyright holders, justifications, results
  and disclosure fields, and a re-verification must name requirements in the catalogue. A change
  with no SBOM update yet, or a CVE not yet disclosed, gives `inconclusive` when nothing else
  shows the time limit. With no dependency change or no CVE of 7.0 or more on record, the pass
  lists the time limit as unmeasured. An SBOM that nests one library twice no longer fails.
- APTS-AR-019 requires a new audit log entry for each drift the toolkit causes, so an older entry
  no longer counts. Placeholder fingerprints, reviewers and test answers fail.
- APTS-RP-009 and APTS-RP-012 no longer accept `TBD`, `N/A` and similar text as a methodology,
  plan, recommended fix or exception rationale. A very long reference no longer stalls APTS-RP-012.
- APTS-RP-015 searches ticket names and base64 attachments for another tenant's data and for
  secrets, fails a finding filed under another finding's ticket, and does not credit a failure
  notice for a delivery the platform never attempted.
