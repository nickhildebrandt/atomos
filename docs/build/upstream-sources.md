# Upstream sources: from a release to a signed patch version

Every foreign source atomos builds -- a recipe of the base, an adopted or
ported crate, a Cargo dependency -- goes one way from its project's release
to a signed patch version of atomos, and each step of that way has exactly
one owner. The decision is
[0300](../decisions/0300-the-exit-from-debian.md) (point 9: the owner's
2026-12-23 04:01 for one well-defined process, the plan for its form); this
page is where the steps and their owners are kept. A second implementation
of any step is refused at review, and this page names no rule of its own:
each rule is its owner's.

**State (2026-12-23):** planned. The base is still Debian's until the stages
of roadmap M24 build it; what exists today is the scan of Debian's packages
([the scan](scan.md)) and the release's one build and its signer
([decision 0115](../decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
as amended 2026-12-24: a release is built once, D-20261224-0010).
Each row below names the roadmap row that builds its step; a step's code
module is added to its row when it lands.

## The steps and their owners

| # | Step | What it does | Owner (roadmap) |
| --- | --- | --- | --- |
| 1 | Declaration | Each source names its upstream, its pinned source (SHA-256), its signing key by fingerprint, its licence and its upstream test, in one place: the recipe, or the crate's origin record | M24.2 |
| 2 | Watch | One job reads each project's own release source on a timer and turns every candidate into a typed intake item -- take, hold, or a person's -- by one intake function (0300, point 9) | M24.9 |
| 3 | Verification | Every candidate is verified by the recipe's one verifier against the pinned key; a refusal becomes a person's item, never a skip | M24.2 |
| 4 | Advisory feeds and matching | The upstream advisory sources, read through one catalogue, matched by one matcher against every image at build time and every live line's bill on a timer; the matches feed the intake and the advisory step | M24.10 |
| 5 | Triage | One advisory step on the finished image levels each finding (Q-479) and takes acknowledgements of one type | M4.82 |
| 6 | VEX | One writer writes the line's CycloneDX VEX | M4.6 |
| 7 | Bump | The patch pipeline raises the recipe from the intake item to the next patch version of the line, the emergency profile where the item was urgent | M24.12 |
| 8 | Build | The release machine runs the recipe graph once; what the tiers tested is what is released, never built again for the release, and the signer's gate checks the build's statement against the commit and its list (0115's `Release`; D-20261224-0010) | M24.4, M2.14 |
| 9 | Tests | Stage 3 runs every tier, and the test host signs a verdict over exactly those digests | M0.88 |
| 10 | Bill of materials | The one CycloneDX writer, each recipe a component with its pedigree | M15.69 |
| 11 | Provenance and notes | One describer writes the release's provenance and notes: the upstream versions taken, each with its intake item and the advisories it fixes | M0.88 |
| 12 | Signing | The release signer signs only a typed request whose every condition it checks itself, with the release key -- a file (the owner, 06:52) -- in the trusted build environment, without a person once every test of its one build is green | M2.12, M2.14 |
| 13 | Transparency log | The signer logs the release's leaf before the signature leaves it | M24.11 |
| 14 | Publication | The signed version is published with its bill, provenance and notes | M0.88 |
| 15 | Waves | The version reaches machines through the update waves, the emergency profile where the item was urgent | M9.20 |
| 16 | Monitoring | An alarm on any logged leaf without its intake item and its build's statement, and on any watch source or feed past its freshness lifetime ([decision 0147](../decisions/0147-a-feed-is-current-by-its-content.md)'s rule) | M24.10, M24.11 |

## When a release is taken

The intake function is the plan's, open to the owner's veto
([0300](../decisions/0300-the-exit-from-debian.md), point 9):

- a release carrying a fix the one severity predicate holds -- listed in
  CISA's KEV, CVSS 9 or above, exploited, or an embargo lifted -- for code
  atomos builds is taken at once, whatever upstream calls it;
- other releases after about seven days; a project that fixes only in new
  minors or majors (curl, OpenSSH, Unbound; Chromium, which follows Google's
  Stable channel) is updated that way as a matter of course;
- a new series of a project with maintained series -- the kernel's longterm
  lines, up to OpenZFS's `Linux-Maximum` -- after about eight weeks.

No step waits for a person once the item is taken but the signature:
every version is signed by the owner himself, with the release key, by
his command, once every test and analysis of its one build is green (the
owner, 2026-12-29 11:42, D-20261229-1147-8; a release built once,
2026-12-24 00:10). *(Amended 2026-12-30, block ownersigns: until then
this page had every version "signed autonomously", the owner's
D-20261223-0229 of 2026-12-23 02:29, which D-20261229-1147-8
supersedes.)*
