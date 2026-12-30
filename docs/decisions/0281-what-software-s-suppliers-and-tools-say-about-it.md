# 0281 -- What software's suppliers and tools say about it: one evidence model, bound, scoped and checked

**Date:** 2026-12-22 · **Status:** accepted 2026-12-22, from the owner's
written request (about 07:40: "ingest CycloneDX/SPDX/VEX/CSAF/SARIF from
external tools into the risk analysis, warnings and pentest; export the
same"). R1 to R4 and R6 to R8 within recorded decisions; Q1 the owner's
(voice, ~20:27: (i) with (b)); Q2 to Q10 the coordinator's as recommended,
explained to the owner in the talk (~20:27; the evening list, cluster 4),
Q8 widened by the owner on 2026-12-23 (D-20261223-0556-5, Nick, 05:56);
Q11 the coordinator's, changed after the owner's ~20:12 (~20:56); R6 waits for M15.69's evidence, R7 is M4.82's, R8's exploit
scope M4.81's (report securityinterfaces, "Fragen an Nick") · **Amends:**
[0075](0075-the-vulnerability-scan.md)'s crate scope (the formats move to
`atomos-security-documents`); [0046](0046-cyclonedx-only.md)'s serial
("the same image and the same referenced documents is the same
document"), and 0046 for SARIF only, a findings format, not a bill (R9,
Q3) · **Relates to:** 0119 (unchanged), 0147, 0154, 0162, 0276 (CD-F4,
the one acknowledgement), M4.6, M4.75, M4.82, M15.69, Q-401, Q-480, round
16's supply chain, CONTRIBUTING §13, the owner's ~20:12 of 2026-12-22
(foreign software at build time: its documents attach to what brought it
in) · **Paragraphs:** §3, §5, §5d, §6a, §7, §12, §13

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
(`atomos-security-documents`): CycloneDX JSON and OpenVEX 0.2.0 read
(4.3's "OpenVEX isn't added" concerns output, F-E4); SPDX 2.3 JSON read,
and 3.0.1 once an image carries it, SPDX never written (Q2 (b)); SARIF
2.1.0 read (the project's own scanners) and written (Q3 (a)); CSAF 2.0
read from named suppliers' providers (Q1, Q5) and never written (Q3 (a));
DSSE with the in-toto Statement v1 and SLSA v1 read under Q5's roots;
OSV's record moved in from the scan.
Pure, bounded by the one `Limits`, fuzzed; strict on fields used,
extensions pass; atomos's own property namespace stripped and every
foreign `bom-ref` re-namespaced by the document's digest. 0119's checker
stays a development dependency.

**R2 amended 2026-12-27** (cyclonedxone, roadmap M4.242; the
coordinator's ruling of 2026-12-27 on the block's review, its option (a)):
CycloneDX is read into the one form it is written from,
`atomos-cyclonedx-form`, and every member that form names is held to
CycloneDX's schema, used or not: an alias without its `source`, an
ancestor without its `type`, refuses the document, where "strict on
fields used" above would have read past it. Members the form does not
name still pass. Reader and writer share one `Service`, so a supplier
document's `services[].data` is decoded: a malformed data entry refuses
the document, and each flow, its sources and its destinations count
toward the bound of entries. A refused document is never silent: the scan
stops, naming the file, the member that is missing, and that none of the
document's statements counted, a sentence a test of the scan holds.

**R3 A document belongs to a subject of the project** by one key,
`security_documents:`, attached to whatever brought a program in: a
`files:` entry, a download, a build command, a workload's image (Q11 as
changed after the owner's ~20:12; 4.11, ~20:56); a supplier's program is
never refused for the way it came. Or it is carried by a foreign image,
or published by a named supplier's CSAF provider. atomos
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

**R5 Lowering is earned** (Q1 (i) with (b), the owner, ~20:27; Q5 (a)).
A lowering statement counts only when it is signed by a root of Q5 (a),
in scope by R4, of a lowering justification, not contradicted by R6, not
about a KEV vulnerability, and younger than 90 days or superseded by a
newer statement. It then proposes one acknowledgement per finding (0154),
which a person confirms with one line (~20:27). Accepted statements are
re-published in the image's VEX, attributed to their supplier. The roots
(Q5 (a)) are those atomos carries: Sigstore's public trusted root,
shipped and refreshed with each release, the project naming only the
identity it expects; and a short list of named suppliers' own keys that
atomos carries, each argued where it is added. No key comes from the
project or from the document. A vulnerability no finding holds is shown
as evidence on its component, outside the catalogue.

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
assessed. `MAL-` records are an error no acknowledgement passes (Q9
(a)). A document that alone holds an
image at "no verdict" is a finding of its own.

**R8 The penetration test reads the join.** A finding on a subject a
service runs gives the derived penetration test (M4.81) the service, its
endpoints and the vulnerability; the reach is the existing
`services:reachable` claims'. What the test exercises is M4.81's.

**R9 Out.** The bill stays CycloneDX (0046), its serial covering the
documents it references. VEX out as CycloneDX VEX only (Q3 (a), F-E4).
Findings as SARIF 2.1.0 (Q3 (a); 0046 amended for SARIF only, a findings
format, not a bill) from `validate`, `build` and `test`
through `--report sarif=<file>`, each at the line of its cause, acknowledged
ones as suppressions; a typed writer, no schema checker. The project's
statements are written in the one `acknowledge:` block (the one
acknowledgement: 0276 CD-F4, 29-findingsmodel).

## The answers

- **Q1 (i) with (b)** (the owner, ~20:27): a supplier's lowering statement
  counts only as R5 says, and proposes an acknowledgement a person
  confirms with one line (02-securitysupplier, 02-securityvex).
- **Q2 (b)**: SPDX 2.3 JSON read, 3.0.1 once an image carries it, never
  written (02-securityprovenance, 02-securityattach).
- **Q3 (a)**: CycloneDX bill and CycloneDX VEX, plus SARIF 2.1.0 for
  findings; no CSAF, OpenVEX or SPDX out (02-securitysarif,
  02-securityvex).
- **Q4 (a)**: the fleet's bills, VEX and findings through the management
  API, under the existing rights and audit (02-fleettransparency, M17.28,
  M9.17).
- **Q5 (a)**: only the roots atomos carries, as R5 says
  (02-securityprovenance, 02-securitysupplier).
- **Q6 (a)**: OTLP only; a second receiver for security events only; a
  receiver outside the retention control is a finding acknowledged with
  its reason (0160) (02-securityevents).
- **Q7 (a)**: TAXII 2.1 as a keyed feed of equality indicators only,
  declared and off by default (02-threatexchange).
- **Q8 (a)**, widened by the owner on 2026-12-23 (D-20261223-0556-5,
  Nick, 05:56): atomos states its own "not affected" from its own evidence
  by the two named methods -- the component absent where the evidence is
  complete, and Go's vulnerable symbols absent from the binary -- never by
  what a run did not load, taking Q1's path; and, without a person, where
  the code is not built (the kernel CNA's `programFiles`) or the recipe
  switched the feature off, each with a test that proves the mapping.
  The bound for KEV (the coordinator, 2026-12-24 10:45): a "not affected"
  atomos proves stands for a vulnerability on the KEV list as well where
  the code is not in the image; where the code is there and only switched
  off by configuration, the statement holds for that built image alone and
  is proven anew for each, and a KEV vulnerability is then shown beside
  its reason instead of leaving the list silently; nothing about it is
  acknowledged on a person's behalf. One decision table holds these
  rules, tested by both carriers (02-securityvex, M4.6;
  02-securitysupplier, M4.112).
- **Q9 (a)**: a known-malicious component (`MAL-`) is an error no
  acknowledgement passes (R7; M4.82's step).
- **Q10 (a)**: the bill describes the image's services and their reach
  (02-billservices).
- **Q11, changed after the owner's ~20:12** (the coordinator, ~20:56):
  `security_documents:` attaches to whatever brought a program in, as R3
  says; a supplier's program is never refused for the way it came
  (02-securityattach).

**Checks (01-standardsgate), positive and by construction** (the owner,
2026-12-22 05:29; decision 0279's classes): the formats are read only
through `atomos-security-documents`, which alone holds their types
(class C, by construction); that no `atomos:*` property survives a
foreign read is a property test of the reader; R5's lowering conditions
are a decision-table test. Their carriers are 02-securityintake and
02-securitysupplier.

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

## Amendment (2026-12-26, block securityattach): Q11 as the owner narrowed it, Q-401, and what is built of R3, R4 and R7

**Q11, as the owner's words since narrowed it.** The answer of ~20:56 rests
on the owner's ~20:12: a supplier's program is not refused for the way it
came. Since then the owner decided that atomos does not officially support
foreign programs in the system itself, development environments, containers
and virtual machines being recommended, and that whoever installs something
else brings and tends it (D-20261223-0653-3, Nick, voice, 2026-12-23
06:53): nothing stops a person who brings one, and nothing here refuses it.
`security_documents` attaches to whatever brought the program in, bound to
the digest of what was brought in; a supplier's program brought by
`files:` is never refused for that. The answer also named a module of an
outside author as a subject; that subject fell with the owner's "atomos has
no plugins" (D-20261223-0644, Nick, voice, 2026-12-23 06:44; decision
0311), and no such subject exists.

**Q-401 stays a recommendation for workloads**, never a refusal: "foreign
software runs from its maker's official image" says where a project should
take a workload's program from, and is not a rule by which a copy is
refused.

**What is built (roadmap M4.105, block securityattach, on train O's base
03cc26a70a):**
- `security_documents:` on a copy (`files:`): project-relative paths
  resolved as `from` is, each read by its content
  (`atomos_security_documents::attachment`): CycloneDX JSON 1.4 to 1.7 by
  its `bomFormat`, OpenVEX 0.2.0 by its JSON-LD `@context`, anything else
  refused naming those two. The check step's third level refuses at the
  document's line one that does not read; a CycloneDX bill without
  `metadata.component` (R3's "naming no subject"); statements of which none
  names the copy by its SHA-256 or a component one of its bills declares
  (R4); and one that names SHA-256 digests none of which is the copy's --
  of a tree, none of its files' -- naming both (R3's "another digest").
  One that names none is unbound, and said so beside each statement of it;
  one naming a digest of a copy that holds no file -- a link, copied as a
  link, or a tree of none -- is about other bytes, and refused. The check,
  the build and the step find a document by one path and read it by one
  bounded reader, a link followed to its file.
  The build holds each document again to the bytes the finished image
  holds of its copy and refuses one about others.
- A workload's `image`, pinned by its digest, takes the key too, with the
  copy's check: each document a file of the project's beside its file,
  held to the image's digest and refused at its line where it names
  another or its statements name nothing of the image (the coordinator's
  answer of 2026-12-27: one key on every subject the brief allows, a
  workload among them). No step scans a workload's image yet (M5.35), so
  `atomos validate` holds the documents and nothing reads them further.
  Downloads and build commands are no primitives of the configuration on
  this base, and join the one key when they are.
- The record of a build names every copy, its files' SHA-256 as the
  finished tree holds them and each document attached with its SHA-256 and
  what it is; and the SHA-256 of every document the build writes -- the
  image's bill (`documents`). `atomos scan` reads a bill as atomos's only
  where the record beside it names its digest, and as a third party's
  otherwise, so that the operator's word no longer decides it (M4.104's
  review). This holds the bill to the record its build left beside it, a
  check of the pair as the build wrote it; it proves nothing of who wrote
  either -- whoever can write both can write a pair that agrees. That is a
  signature's to prove, under the roots M4.111 brings.
- The image's bill names each copy as a component and refers from it to
  each document by its SHA-256 -- `bom` for a bill,
  `exploitability-statement` for statements -- never nested (R7); its
  serial number is made from the image's hash and those digests, the
  image's hash alone where it refers to none (0046 as amended here).
- The step reads the documents the bill refers to where the machine's
  configuration names them, held to the bill's digests; a supplier's
  crates of `crates.io` enter its inventory declared by the copy's
  document (`declared_by`: the copy and the document's SHA-256), never as
  what atomos measured (R1) -- a crate both measured and declared is one
  finding naming both origins apart; the graph of what each node holds is
  M15.69's --, a
  `repository_url` of another registry keeping them from `crates.io`'s
  records; `pkg:deb` entries are passed over with a note; what it cannot
  assess, and a document it cannot read, is the document's own finding
  (`supplier-document-unassessed`), never the image's no verdict (R7).
- Statements join by subject-node identity (R4): the copy by its SHA-256
  -- of a tree of several files, one file's SHA-256 is that file, within
  the copy and never the whole of it --, or a component its bills declare
  by package URL or SHA-256 within that copy alone; each is said beside a
  finding on a crate the copy's supplier declares, matched by
  the feeds' identifier or aliases of it, attributed as declared, "author
  unverified" (M4.111), bound or unbound -- and lowers nothing (R5 is
  M4.108's).
- OpenVEX 0.2.0 is read (`atomos_security_documents::openvex`, fuzzed as
  `read_openvex_document`); every reader counts the elements of every array
  over a document's bytes before any of it is built, and reads a package
  URL with 64 namespace segments and 64 qualifiers at most, so that its
  memory is bounded by its entries and not its bytes alone (the
  precondition the review of M4.104 set).


## Amendment (2026-12-29, block securitysarif): what is built of R9 and of R2's SARIF

Q3 (a) and Q11 stand as the answers above record them (the owner's and
the coordinator's of 2026-12-22 evening, fragen-2026-12-22-abend.md items
4.3 and 4.11): SARIF is written beside CycloneDX, 0046 amended for SARIF
alone, and a scanner's results attach to any subject, a supplier's program
laid by `files:` among them.

**What is built (roadmap M4.106 and M4.107):**
- **SARIF's one form** is `atomos_security_documents::sarif`: the
  specification's objects by their names, for the members atomos writes or
  reads and nothing else, serialised and read by the same types. The
  writer is these types; no JSON Schema is checked (R9; 0119 unchanged).
- **`--report sarif=<file>`** on `atomos validate`, `atomos build` (with
  or without `--test`) and `atomos test`, written whether the command held
  or not: every finding the command said -- the catalogue's, each its
  entry as the rule and the word it is labelled with as its level -- every
  finding it stopped at, and every refusal at a line of a file it read.
  Each is at the file a person edits, by a URI relative to the folder the
  command ran in (`%SRCROOT%`, that folder's `file:` URI in
  `originalUriBaseIds`), its line and column as atomos counts them
  (`columnKind: unicodeCodePoints`), the field that raised it a logical
  location of the kind `property`; a finding of no line at its file's
  first, as GitHub's ingestion requires a line of every result, a choice
  not written at the line it goes after. A finding the command stopped at
  is an error, and one result where it was said as well. A need of a
  module no machine of the project meets refuses the project as such a
  finding does, and, at no line and of no entry of the catalogue, is an
  error beside the run (`toolExecutionNotifications`). A run that failed
  otherwise than at a finding after it judged every machine it read lists
  all it found and says that it failed (`invocations`,
  `executionSuccessful: false`, the reason a notification); one that
  failed before writes no report, leaves an earlier one as it was and
  says so, as a list of results it did not finish would close at a forge
  what it never looked at (the coordinator, 2026-12-29, on the block's
  review). The command and what it was asked are the category
  (`automationDetails.id`, `atomos build/<file>/`, the file named as a
  result's is), so that a forge keeps the reports of two machines or two
  projects apart. An
  acknowledged finding is suppressed, `external`, its justification the
  configuration's reason; every result says how it is answered, an empty
  list where nothing answers it. The results run most severe first, so
  that GitHub's 5,000 kept are the worst; each has one location.
- **The identity** (R7) generalised to every finding: SARIF's
  `partialFingerprints` (`atomosFinding/v1`) is the digest of the file,
  the entry and the subject -- what an acknowledgement answers; of an
  entry without subjects the field that raised it, else its words --
  never the line. A vulnerability's (subject, vulnerability) is
  this identity once the step's findings reach a build.
- **A SARIF log read** (`atomos_security_documents::sarif::read`, fuzzed
  as `read_sarif_log`): bounded by its bytes and its entries, a third
  party's whatever its tool says; each run's results counted open by their
  rule -- `fail`, `review` and `open`, not absent since the baseline --
  what the log suppresses itself counted beside them and open all the
  same (raise-only), and the SHA-256 digests of the artefacts it analysed.
  A result names its rule by identifier, by index, by `guid` or by
  several, in the driver or in an extension (`rule.toolComponent`, by
  index, `guid` or name), as CodeQL writes; a reference that names none,
  or two that disagree, is refused. A run bears on security or
  correctness (0154) unless every rule of its open results says it does
  not: tags of its own and neither `security` nor `correctness` among
  them, and no `security-severity`; a result of no rule bears.
- **The scanner's finding** (M4.107), joined once, in 0162's step, as R7
  and REQ-SCAN-78 say: a log attached to a copy by `security_documents:`
  is the attachment kind `static-analysis-report`, bound to the copy where
  it analysed the copy's bytes, unbound where it names none of them --
  never refused as R3 refuses another digest: a scanner names the sources
  it read, which are not the copy (whether R3 is to apply to a log is the
  block report's question); the step raises one finding of the copy
  (`Known::Image`, as every supplier's document's) per run of each log
  that leaves results open or did not end, with how many and of which
  rules: `scanner-results-open`, held
  until acknowledged, its subject the copy, the log and the tool, where
  the run bears on security or correctness or did not end;
  `scanner-results-noted`, information, where it bears on neither.
  Raise-only: what the log suppresses itself stays open.

**What waits, and why:**
- **The vulnerability's own members** -- `security-severity` from the CVSS
  score, the package URL and the image's digest as logical locations, a
  vulnerability at its subject's `files:` or `workloads:` entry or a
  module's block through 0264's edge reasons -- have no finding to carry
  them in `validate`, `build` or `test`: the software-advisory step runs as
  `atomos scan --machine` (0162 as amended 2026-12-25), after no build until
  roadmap M0.34, and `atomos scan` writes no SARIF (R9). They are written
  when M0.34 runs the step after every build.
- **Whether a scanner's log is referred to from the image's published
  bill** is a question of its own (the block's report): the step finds a
  copy's documents by the bill's references, so the bill refers to the
  log as to a supplier's documents -- by its name in the configuration,
  its type `static-analysis-report` and its SHA-256, never what it says.
  Should the owner want no such reference, the step reads the log where
  the machine's configuration names it instead.
- **The differential test** REQ-CLI-131 names (a reference consumer of
  SARIF reading what atomos writes, beside atomos's own reader): no such
  consumer runs offline in the test environment yet; the requirement
  stays not met until one does.

## Amendment (2026-12-30, block normeditions2): CSAF 2.0 and 2.1

R2's "CSAF 2.0 read from named suppliers' providers" now reads **CSAF 2.0
and 2.1**. OASIS published CSAF 2.1 (Committee Specification 01,
2026-11-09), and its section 7.4 moves a provider from 2.0 to 2.1 through
a transition in which it serves both: its 2.0 provider metadata at
`/.well-known/csaf/v2.0/provider-metadata.json`, its 2.1 provider metadata
at `/.well-known/csaf/v2.1/provider-metadata.json`, and at
`/.well-known/csaf/provider-metadata.json` the 2.0 one until the
roll-over date and the 2.1 one after it, 2.0 no longer maintained once the
transition ends. A reader of 2.0 alone would lose a supplier at the end of
its transition. CSAF stays read and never written (Q3 (a)), and read only
from named suppliers' providers (Q1, Q5). Nothing of it is built yet: the
reader stays roadmap M4.109's.

