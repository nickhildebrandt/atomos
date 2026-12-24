# 0162 -- One software-advisory step on the finished image

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-15 by the owner's voice
(proposed about 22:20, refined about 22:25, approved about 22:28), recorded
2026-12-20 by the reconciliation of that day (R-08); not built (roadmap
M4.82) · **Absorbs:** [decision 0075](0075-the-vulnerability-scan.md) (the
scan becomes part of this step) · **Amends:** [decision
0042](0042-the-warnings-catalogue.md) through Q-479's three levels ·
**Q-row:** Q-567; [0075](0075-the-vulnerability-scan.md) · **Paragraphs:**
§6a, §12c, §13 · **Amended by:**
[0276](0276-conflicts-one-judgement-over-claimed-objects.md) (2026-12-22,
CD-F7): its hand list "provided by atomos" replaced by the derivation of
claims

## Context

A project may install anything Debian ships, and more: Python packages,
npm modules, Go and Rust programs, loose binaries. Some of it duplicates
what atomos already provides (avahi-daemon beside atomos's own mDNS
reflection), some runs against atomos's principles, some is at its end of
life or known vulnerable. Decision 0075 built a separate vulnerability
scan, `atomos scan`, over an image's Debian packages; nothing warned about
the rest.

The owner, voice, 2026-12-15 about 22:20, as recorded: users can install
anything from Debian, and atomos keeps a large index of software it
advises against -- software atomos already provides, software against
atomos's principles, obsolete or vulnerable software and old versions
where a better way exists; the final image is scanned quickly, with no
false positives, and the user acknowledges before building. On severity:
only helpful hints need no acknowledgement; everything else is
acknowledged in the project, so that decisions are documented, by one
uniform, fixed rule.

The refinement (about 22:25): feed as much as possible automatically, and
use **one** check step only, on the whole final image, with nothing done
twice. Approved (about 22:28): the three levels -- a hint never blocks, a
warning blocks until it is acknowledged with a reason, an error never can
be -- and one check step on the final image that absorbs the
vulnerability scan, is fed automatically and has two hand lists.

## Decision

**One step reads the finished image's inventory.** Its bill of materials
(decision 0046) lists the Debian packages and, beside them, the pip, npm,
Go and Rust components and the loose binaries the image holds. The step
matches exact names and version ranges -- never a text search of the
configuration -- and runs once, on the finished image.

**Fed automatically, through the one feed catalogue** (`atomos-feeds`):

- Debian's security tracker -- CVEs with Debian's own "fixed in", so that
  no upstream version number makes a false positive (decision 0075's rule
  that the tracker decides stands);
- OSV, for the language ecosystems;
- endoflife.date;
- Debian's data on removed and orphaned packages.

**By hand, two lists**, versioned with atomos itself: *provided by atomos*
(software whose job atomos already does) and *against atomos's
principles*.

**Severity by the one rule** (Q-479, the risk analysis per machine and
role by Q-338): a hint never blocks; a warning withholds the image until
the project acknowledges it with a reason; an error cannot be acknowledged.

**Acknowledging changes no content.** An acknowledgement is written in the
project and only the check reruns; the image is not built again.

**The vulnerability scan is part of this step.** Decision 0075's matching
of Debian's packages -- source packages, `Built-Using`, the tracker
deciding and OSV adding -- becomes the step's Debian part; there is no
separate scan step besides it. Roadmap M4.4 (container images, RustSec,
firmware) is read as part of this step.

**CISA's catalogue of known exploited vulnerabilities (KEV) stays.** The
owner accepted the fleet research's part 4 by voice in the night of
2026-12-18, in which "the vulnerability page ranks KEV-with-fix first":
the step keeps KEV to rank what it finds.

**Open, never answered:** whether NVD and FIRST's exploitation scores
(EPSS), which decision 0075 also fetches to rank and score findings, stay
among the step's feeds. Neither the decision of 2026-12-15 nor a later one
mentions them; until the question is put and answered, this record decides
nothing about them, and roadmap M4.82 carries it as open.

## Alternatives

- **A check at `validate` and again on the image** (the coordinator's
  first proposal): two places that can disagree; the owner asked for one
  step with nothing done twice.
- **A search of the configuration's text** for package names: misses what
  dependencies pull in, and makes false positives the owner ruled out.
- **The scan kept as a step of its own**: the same inventory read twice,
  by two sets of rules.

## Consequences

- Decision 0075's scan is no longer a step of its own; its matching and
  feed handling live on inside this step.
- Every image says, before it is handed over, what it holds that atomos
  advises against, and the project records each acceptance with a reason.
- The two hand lists are part of every atomos release and reviewed with
  it.
