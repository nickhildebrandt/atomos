# 0162 -- One software-advisory step on the finished image

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-15 by the owner's voice
(proposed about 22:20, refined about 22:25, approved about 22:28), recorded
2026-12-20 by the reconciliation of that day (R-08); built 2026-12-25, amended below (roadmap
M4.82, M4.257) · **Absorbs:** [decision 0075](0075-the-vulnerability-scan.md) (the
scan becomes part of this step) · **Amends:** [decision
0042](0042-the-warnings-catalogue.md) through Q-479's three levels ·
**Q-row:** Q-567; [0075](0075-the-vulnerability-scan.md) · **Paragraphs:**
§6a, §12c, §13 · **Amended by:**
[0276](0276-conflicts-one-judgement-over-claimed-objects.md) (2026-12-22,
CD-F7): its hand list "provided by atomos" replaced by the derivation of
claims; [0416](0416-no-firmware-updates-before-1-0.md) (2026-12-28: no firmware before 1.0)

**Amended 2026-12-25** (block advisorystep, roadmap M4.82; implementation
details within this decision, Q-479, Q-338 and Q-567): **the step is
built on the finished image, `atomos scan --machine <name>
--bill-of-materials <image>.cdx.json`** -- its hook into every build stays roadmap M0.34's. Its levels
are one function's (`atomos_scan::level`): malicious code an error;
an urgent finding a warning on every machine; Debian's `unimportant` a
hint; a released fix the image does not hold a warning; the rest a warning
where the risk analysis weighs it high or critical on the machine, else a
hint, said once an image. One finding for one root cause (Q-617; the
coordinator's ruling on the review's finding 1, 2026-12-25): each urgent
vulnerability is a finding of its own (`known-vulnerability`, "KEV-with-fix
first"), and every other warning of a package at the version held is one
finding of that package (`vulnerable-package`), its digest over the facts
of every vulnerability it holds, the report listing each. A warning is acknowledged by the one
`Acknowledgement` in the machine's file, of a new kind of knowledge, of
the image (`Known::Image`), which changes no step of the build. GitHub's
rating alone and Debian's urgency are weighed as every rating is (the
point [decision 0287](0287-the-crates-of-crates-io-in-the-scan.md) left to
this step), and the scan's own rule of what holds an image back is gone.
The hand list "against atomos's principles" is versioned data with its
reasons (`atomos_scan::principles`, decision 0300 point 12); "provided by
atomos" is a typed slot for the conflict detection's derived list. Its
finding, `software-against-principles`, is a warning held until
acknowledged, as this decision makes the hand lists, and weighed by its
entry's impact on the machine as every held finding is. **That conflicts
with [decision 0300](0300-the-exit-from-debian.md) point 12**, "no
compilers or languages are in an image", which admits no acknowledgement
-- under Q-479 an error. It stays a warning until roadmap M24.19 has
landed (the coordinator's ruling on the review's finding 6, 2026-12-25),
for one image: atomos's own prober carries Python for ssh-audit, recorded
as the makeshift `PYTHON` (`atomos_config::makeshift`, until 2027-01-15,
its carrier M24.19). Until then the step runs after no build (M0.34), so
nothing withholds the prober; where M0.34 runs it on the prober's image
before M24.19, the prober's `python3` is answered by that makeshift
record -- the one dated record of the exception -- never by an
acknowledgement, which the prober has no machine's file for. **Once M24.19
has landed, `software-against-principles` becomes an error**: no
acknowledgement answers it, as point 12 says. Whether NVD and EPSS stay
stays open, measured twice with live feeds on 2026-12-25 -- on the
fixture's bill of old versions NVD's CVSS makes 514 of 520 urgent
findings urgent and changes the level of 20 of 10,092 on a household's
machine, none on a gateway's, and EPSS changes none; on the bill of a
desktop image built that day (597 components, 419 source packages) NVD's
records make all 33 urgent findings urgent -- 4 by NVD's own score, the
rest by a numbering authority's score only NVD's records carry -- and
change the level of 33 of 1,695 on a household's machine, none on a
gateway's, EPSS (on 1,612) none, and one finding a root cause leaves 35
held findings on a household's machine and 131 on a gateway's ([the
step](../build/scan.md#the-software-advisory-step)).

**Amended 2026-12-28** (block browserlevel, roadmap M4.257; the brief of
withoutdebian of 2026-12-23, and the coordinator's rulings of 2026-12-28
on its review, points 1 to 4): **the step says one fact more of an image
that holds a browser, how far it is behind its maker's newest security
release** -- Chromium, held to Google's listing of Stable for Linux, the
one line Google releases for Linux. The listing is one feed of the step's
catalogue, read by the one reader every part of atomos shares
(`atomos_intake::chromiumdash`; the watch of every upstream is to read it
too, never a reader of its own, ruling 4 (a)), fetched only where an
image holds a browser and frozen past 28 days ([measurement
0479](../measurements/0479-how-often-google-releases-chromium.md)). Its
level is the one intake rule's (`atomos_intake::rule::due`), no
threshold of its own: a browser whose first missing release the intake
holds within its week is a hint, `browser-release-pending`; one past its
week, or due at once for an urgent finding of the browser's package, is a
warning held until acknowledged, `browser-behind`. The milestones it
lacks are a fact beside the level, never a threshold: a newer milestone's
first release is held a week as every release is (ruling 1 (b)). Its
acknowledgement answers the milestone of Google's newest release, not the
release, so that it lapses as the browser falls a milestone further
behind, not at each weekly release (ruling 2). An urgent lag is a warning
weighed critical, as every urgent finding is, and no error: this
decision's errors stay malicious code alone (ruling 3, which confirms the
reading of the brief's "error level is the one `urgent()` predicate")
([the step](../build/scan.md#how-far-the-browser-is-behind)).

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
firmware) is read as part of this step. *Amended 2026-12-28* ([decision
0416](0416-no-firmware-updates-before-1-0.md); D-20261228-0320-2): firmware is not
read before 1.0; the step claims nothing about a newer or an unsafe
firmware.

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
