# Schema fields without a derived expectation

Every field in the configuration schema must produce at least one derived
expectation about the finished system (CONTRIBUTING.md §7, master prompt
section 23). This file is the only exception, and it is reviewed: a field listed
here is one we have decided cannot be asserted, with the reason written down.

The `contract` stage fails the build when a schema field appears neither in the
derivation nor in this table. That is the point of the file — not to collect
exemptions, but to make each one a visible, argued diff rather than a silent
gap.

## What does not count as a reason

- "It is hard to test." That is an argument for effort, not for exemption.
- "It is obviously correct." Silent regressions are precisely the ones nobody
  expected.
- "It is only metadata." If it changes the image, it can be observed in the
  image.

A field belongs here when observing it is **impossible**, not when it is
inconvenient: it affects only build-time behaviour that leaves no trace in the
artefact, or it is documentation for a human reader.

## The list

| Field | Reason it cannot be asserted |
| --- | --- |
| *(none yet — the schema does not exist yet)* | |
