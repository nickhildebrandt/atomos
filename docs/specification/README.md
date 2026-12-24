# The specification

The requirements of atomos, a page per area (decision 0259 §1): each
requirement once, with its stable `REQ-<AREA>-<n>` identifier that is
never reused, and the tests that verify it, each naming it in the first
line of its doc comment as `Verifies: REQ-<AREA>-<n>`.

| Page | Area |
| --- | --- |
| [ci.md](ci.md) | The CI: its driver and the stages it runs |
| [dependencies.md](dependencies.md) | The dependencies and what holds them |
| [security.md](security.md) | Security |

## The table

Every page holds one table of seven columns: the requirement's id, the
requirement, its source, its status, its quality characteristic of
ISO/IEC 25010:2023, its integrity level, and what verifies it. The
characteristic and the level are read from the row's end, so that a
requirement's text may hold a `|` escaped.

## The integrity levels

Decision 0259 §6 ranks every requirement by the impact of its failure,
across every characteristic:

- **Critical**: a failure can breach the confidentiality, integrity or
  authenticity of a machine or its secrets; lose or silently corrupt
  persistent data; leave a machine unbootable or unrecoverable without
  physical access; accept or ship an artefact that is not the one
  signed; or let a gate pass that should fail.
- **Major**: a function a person or an operator relies on fails, visibly
  and recoverably.
- **Minor**: cosmetic, or for developers alone.

Two floors raise a level. What reads input from outside the machine's
trust boundary is at least major. A requirement of **updates, rollback,
backup, the installer or traffic** is at least **critical**, whatever its
characteristic (0259 §6, amended 2026-12-24). Every test of a critical
requirement runs in every run. `ci/obsolete.tsv` never leaves one out
(CONTRIBUTING §9).
