# 0281 -- What software's suppliers and tools say about it: one evidence model, bound, scoped and checked

**Date:** 2026-12-22 · **Status:** proposed 2026-12-22, from the owner's
written request (about 07:40: "ingest CycloneDX/SPDX/VEX/CSAF/SARIF from
external tools into the risk analysis, warnings and pentest; export the
same"). R1, R2 (CycloneDX, OpenVEX), R3's refusals and R4 within recorded
decisions; R2's SPDX (Q2), SARIF (Q3), CSAF (Q1, Q5) and DSSE (Q5) wait for
the owner; R5 waits for Q1 and Q5; R6 for M15.69; R7 is M4.82's; R8 reads
existing claims, its exploit scope M4.81's; R9's SARIF waits for Q3, its
VEX for F-E4 (report securityinterfaces, "Fragen an Nick") · **Amends:**
[0075](0075-the-vulnerability-scan.md)'s crate scope (the formats move to
`atomos-security-documents`); [0046](0046-cyclonedx-only.md)'s serial
("the same image and the same referenced documents is the same
document") · **Relates to:** 0119 (unchanged), 0147, 0154, 0162, M4.6,
M4.75, M4.82, M15.69, Q-401, Q-480, round 16's supply chain, CONTRIBUTING
§13 · **Paragraphs:** §3, §5, §5d, §6a, §7, §12, §13

## Context

atomos matches every Debian package of an image against Debian's tracker
and OSV (0075, 0147) and writes a CycloneDX bill (0046). What a supplier
says about its own software -- the components it built in, what it knows
not to affect it, what its scanners found, how it was built -- reached
atomos by no path. The tools that read such documents apply them to
whatever package URL they name, believe the author they claim, let a
supplier speak about the deployer's perimeter, and believe a statement the
artefact contradicts. atomos holds the immutable image and its
configuration, and so can do none of that.

## Decision

**R1 One evidence model.** Five assertions -- composition, vulnerability
record, statement, finding, provenance -- each about a subject node (an
artefact by digest, or a component node of its evidence). Each carries its
origin: format, SHA-256, where taken, declared author, its moment by
content (0147); its integrity -- bound (names the subject's digest, or a
registry relates it), unbound, or refused (names another digest); and its
authorship -- signed against a root atomos carries, or "author unverified",
never attributed to whom it claims. Vulnerability identity is the feeds'
alone (0075); a document's own aliases join nothing. Statements are kept in
CISA's minimum-requirements vocabulary; CycloneDX's words are read by one
fixed table, each cell atomos's stated choice, the original kept.
"Supplier" is the one word for whoever supplies software.

**R2 One reader per format, one pure leaf crate**
(`atomos-security-documents`): CycloneDX JSON, OpenVEX 0.2.0, and -- as
the owner decides -- SPDX 2.3/3.0.1, SARIF 2.1.0, CSAF 2.0, DSSE with the
in-toto Statement v1 and SLSA v1; OSV's record moved in from the scan.
Pure, bounded by the one `Limits`, fuzzed; strict on fields used,
extensions pass; atomos's own property namespace stripped and every
foreign `bom-ref` re-namespaced by the document's digest. 0119's checker
stays a development dependency.

**R3 A document belongs to a subject of the project** by one key,
`security_documents:`, on the subjects the owner allows (Q11): a
workload's image, the project's own laid program; or is carried by a
foreign image, or published by a named supplier's CSAF provider. atomos
reads nothing it finds by itself. A document naming no subject, or another
digest than its subject's, is refused at its line.

**R4 Authority is scoped.** Statements and findings join by subject-node
identity, never by package URL; a supplier's entries for packages atomos
inventories itself (`pkg:deb`) are ignored with a note; namespace
qualifiers are honoured before a public registry's records are matched. A
supplier speaks for its code: of CISA's justifications only
`component_not_present`, `vulnerable_code_not_present` and
`vulnerable_code_not_in_execute_path` can lower; the other two are shown.
Raising assertions count from every source.

**R5 (owner: Q1, Q5) Lowering is earned.** A lowering statement counts
only when signed, in scope by R4, of a lowering justification, not
contradicted by R6, not about a KEV vulnerability, and within its maximum
age. What it then does is the owner's: recommended, it proposes one
acknowledgement per finding (0154), re-published attributed to its
supplier. A vulnerability no finding holds is shown as evidence on its
component, outside the catalogue.

**R6 What it is told, atomos checks, where it can.** Against the subject's
evidence (M15.69) in the ecosystems where that evidence is complete: a
statement it contradicts is refused and its vulnerability stands; a bill
that disagrees is one finding per document. Elsewhere: "not checked", said.

**R7 Joined once, in 0162's step (M4.82).** A supplier's bill is
referenced from its subject's component (`externalReferences`, type `bom`,
with its SHA-256), never nested; its components enter the step's
inventory. The finding is (subject, vulnerability), the same identity for
the acknowledgement, the VEX statement and SARIF's fingerprint. OSV
ecosystem archives come through `atomos-feeds`; orders: Semantic Versioning
2.0.0 (Go, crates.io, npm), PEP 440 (PyPI), exact versions; else not
assessed. `MAL-` records fail the image. A document that alone holds an
image at "no verdict" is a finding of its own.

**R8 The penetration test reads the join.** A finding on a subject a
service runs gives the derived penetration test (M4.81) the service, its
endpoints and the vulnerability; the reach is the existing
`services:reachable` claims'. What the test exercises is M4.81's.

**R9 Out.** The bill stays CycloneDX (0046), its serial covering the
documents it references. VEX as M4.6 and F-E4 settle. Findings, if the
owner decides (Q3), as SARIF 2.1.0 from `validate`, `build` and `test`
through `--report sarif=<file>`, each at the line of its cause, acknowledged
ones as suppressions; a typed writer, no schema checker. The project's
statements are written in the one `acknowledge:` block.

**Checks (01-standardsgate):** no reader outside the crate reads these
formats; no `atomos:*` property survives a read; no lowering path without
R5's conditions (a decision-table test the gate runs).

## Alternatives

- **Run Trivy, Grype, Syft or cosign:** external commands (§3).
- **Apply every VEX given:** a careless or forged statement silences a real
  vulnerability.
- **Bound as authenticated:** anyone can hash a file and claim an author.
- **Nest suppliers' components in the bill:** breaks M4.75's required
  fields and 0046's serial.
- **A graph store of everything (GUAC):** a second graph beside 0264.
- **An OSV-compatible query service:** others' data served again (0075).
- **Schema-check incoming CycloneDX or outgoing SARIF at run time:** makes
  0119's development check a product dependency, and SARIF's draft-04
  schema a second checker.

## Consequences

- A supplier's bill adds what only the supplier knows, checked where atomos
  can check it, and said to be unchecked where it cannot.
- Suppliers' VEX saves work without one line answering many findings.
- A vulnerability found after publication is operational (0154, M3.113);
  a statement about it is about the image's described state.
- `atomos-scan` keeps the matching; its formats move. M4.82's brief carries
  the join, the OSV ecosystems and the MAL rule.

## What is built

- **R1 and R2, for CycloneDX and OSV** (roadmap M4.104, block
  securityintake, 2026-12-23): the crate `atomos-security-documents` --
  `cyclonedx` (JSON 1.4 to 1.7: bill, VEX and VDR, bounded, a third
  party's document with atomos's namespace stripped and its references held
  to its digest), `osv` (moved from `atomos-scan`), `purl` (moved), the
  evidence model (`evidence`: origin, integrity, authorship, references)
  and CISA's vocabulary with CycloneDX's words read by one table
  (`statement`). `atomos scan` reads its bills through it. Who wrote a
  document is said by whoever hands it over (`Writer`), never by the
  document; the scan names an image's bill atomos's. The build record does
  not yet carry the digests of the documents a build writes, which R1's
  "known by its digest" needs once a subject's documents are read (M4.105).
- **Bounds, as built:** a document's size is refused before it is read;
  its depth and its entries are counted once serde has built its form, so
  that the memory a document costs is bounded by its bytes alone (256 MiB,
  several GiB at worst for a hostile list of tiny elements). Counting
  entries and depth while reading (M4.80's `Limits`) is a precondition of
  M4.105: no foreign document is read before it holds.
- **Cost, as measured:** the reader takes 1.2 to 1.4 times as long as the
  scan's former reader of bills, 4 to 10 ms more on bills of 3 to 9 MB, a
  fifth of it the SHA-256 R1's origin requires (measurement 0238); accepted
  by the coordinator on 2026-12-23.
