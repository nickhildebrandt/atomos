# 0314 -- The release document: a signed archive of JSON and HTML

**Date:** 2026-12-23 · **Status:** amended 2026-12-24 by 0353 and
2026-12-27 by the owner's D-20261226-1638; accepted
2026-12-23, the builder's design within the owner's decision (voice,
2026-12-23 07:42,
D-20261223-0742-9: "Typst goes completely. Every release's project
document is JSON and HTML, signed, interactive, complete in content --
what standards demand and what is planned, each thing only once it is
built; printing does not matter"; the coordinator's proposal to cut the
content was refused) · **Design:** [the release
document](../planning/the-release-document.md), with every roadmap row's
place in it ([placement](../planning/the-release-document-placement.md)) ·
**Amends:** Q-504 (the typesetter, the PDF form and the approval tied to
it withdrawn; approval stays outside atomos, on the signed document; the
rest stands: one document per release, generated and signed
automatically, complete, its diagrams automatic, Grafana and the document
split by kind of data, project metadata mandatory, emergency contacts
optional, no confirm right, layout and design the coordinator's, the full
scope before 1.0); Q-502 (the one diagram tool for generated diagrams is
atomos's own engine, `atomos-diagram`; "no second tool, under no
circumstances" stands, and is why the manual follows, roadmap M14.53,
held for the owner's word); [0087](0087-the-documentation-explains-the-principles.md)
as Q-502 amended it (the text equivalent stays for screen readers alone);
0254 (proposed, pdfsyntax): its one named exception for a typeset release
document has nothing left to except, because atomos writes no PDF of a
release document at all · **Roadmap:** M14.1, M14.3, M14.25-M14.34,
M14.52-M14.54, M7.25, M9.61, M14.23, M14.38, M14.44, M17.10 ·
**Amended by:** [0353](0353-the-composite-signature-s-forms.md) (the
context's spelling, the fingerprint's digest, one key file); the owner's
D-20261226-1638 (2026-12-27: no accessibility rules, no text equivalent for
screen readers); the amendment of 2026-12-29 (docprotection, M14.66: the
protection matrix, chapter 10, a part of the model)

## Context

Q-504 (2026-12-16) made a signed, typeset PDF document part of every
release. On 2026-12-23 at 06:44 the owner removed WebAssembly from atomos
(0311, proposed, noplugins; it supersedes
[0049](0049-modules-as-webassembly-components.md)), which took the WebAssembly build of Graphviz the typesetter
drew diagrams with; the typesetter itself would have brought about 200
crates, two unmaintained YAML crates, a second PDF reader and zlib-rs,
which atomos does not take. Asked what of the document is needed, the
owner decided: the typesetter goes completely; the document is JSON and
HTML, signed, interactive and complete.

## Decision

1. **Content: complete, and only what is built.** The document states
   everything the standards atomos maps to demand of documented
   information that a generated system document can supply (ISO/IEC
   27001:2022 with Amd 1:2024 and its Annex A, ISO/IEC 27002's attributes,
   IEC 62443-2-1:2024, 3-2 and 3-3, BSI-Standard 300-1 and the
   Grundschutz++ catalogue, BSI-Standards 200-2 and 200-4, NIS2 with
   Implementing Regulation (EU) 2024/2690 and § 30 BSIG, the GDPR's
   Articles 30, 32 and 35, BSI TR-03183-2, the Cyber Resilience Act's
   Annexes II and VII), and every feature atomos plans has its place in
   it (the design's table of contents; every roadmap row placed in the
   placement page). A section appears only when its feature is built: the
   document never states as present what is not built, and it carries no
   list of what is planned. A chapter that does not apply to the project
   is one row of the "not applicable" table with its reason; a field
   without a value says why. What stays the organisation's (its policies,
   its risk acceptance, business processes, contact persons) is named as
   the organisation's, with the inputs the document supplies.

   **Amended 2026-12-26** (docsjson1; the coordinator's ruling on review
   1, items 4 and 8): *complete in content* names the whole a release's
   document is -- the stored document and, for what Q-489 keeps out of
   it, the names annex of an export (M14.33), rendered on demand and never
   stored. An acknowledged finding is in the document by who signed the
   acknowledgement (`Admin #n`, or that nobody did, as nobody signs one in
   a file), until when it answers, and the finding it answers; its reason,
   a person's own words that may name one, stands in the annex. The model
   is written by `atomos doc show` (the noun `doc`, Q-318, and the verb
   `show`, CLI-001), which has no `--version`: that long name is the
   tool's own flag, whose one definition every command shares (CLI-035).
   An older version's document is not made again from today's reading of
   that version's project; it is the `model.json` in that version's
   signed archive, kept with its release (M14.1's archive and its store of
   versions).
2. **One document, several views.** The views *technical* (everything),
   *management*, *audit*, *emergency* and *handover* are filters of the
   one document, never separate documents; without scripts every part is
   shown. The first page is the overall verdict and the key figures, from
   which every number leads to its chapter (overview first, then the
   drill-down).
3. **The form: one signed archive.** A deterministic ZIP written by
   atomos's own writer, `atomos-archive`
   ([0135](0135-tar-and-zip-are-atomos-s-own.md)), conforming to ISO/IEC
   21320-1, named `<project>-<version>-release-document.zip`, with one
   folder holding, in this order: `manifest.json`, `manifest.sig`,
   `index.html`, `model.json`, `schema.json`, `README.txt`, the signer's
   public key as one file, `release-key.pem` (one PEM block of the
   composite SubjectPublicKeyInfo, decision 0353), the bills of
   materials under `sbom/`,
   and `ledger-proof.json` last. `manifest.json` lists every other
   member's path, size and SHA-512 except the signature and the ledger
   proof; it alone is signed, by RFC 10073's composite
   MLDSA87-ECDSA-P384-SHA512 ([0074](0074-the-cryptography-crate.md)) with
   the application context `atomos/release-document/v1`
   (`signature::Namespace::ReleaseDocument`; one context per kind of
   signed object, all of them in `Namespace::ALL`, decision 0353), so the signature survives unpacking and
   repacking. The archive and the evidence package (M14.26) are one
   format; M17.10's reports are written the same way.
4. **The model is the truth.** `model.json` is canonical JSON (RFC 8785)
   of the schema `atomos.doc/1`, published as JSON Schema 2020-12
   (`schema.json`, identifier `urn:atomos:schema:doc:1`) and in the
   manual. The model holds integers and strings only, so its canonical
   form is exact by construction. Its two digests stay as Q-358 needs
   them: the design part's digest goes into the plan the approvers sign,
   the observed part's is the checkpoint's.
5. **The page is a rendering, self-contained.** `index.html` is generated
   from the model alone, one file that works when copied out alone
   (Windows opens a double-clicked member of a ZIP as a lone temporary
   copy): its style sheet, its scripts, its diagrams as inline SVG and a
   subset of its two font families (Liberation Sans, with Arial's widths,
   and Liberation Mono, with Courier New's; SIL OFL 1.1; the diagrams
   measure each label in the family it is drawn in) are inside it. It loads nothing from anywhere, under a Content Security
   Policy in its first `<meta>` allowing only its own style and script by
   their SHA-256. It reads completely without scripts; scripts add the
   views, search, table filters, the light and dark switch and the
   figures' highlighting. (It no longer claims WCAG 2.2 AA nor is held
   to it by checks: the amendment of 2026-12-28.) It
   shares the manual's diagram classes and the colour variables of
   mdBook's stock themes (Q-503).
6. **The page never vouches for itself.** It says so, and shows what to
   compare outside it: the signer key's fingerprint (SHA-512 over the
   composite SubjectPublicKeyInfo, 128 hexadecimal digits,
   `PublicKey::fingerprint`), the model's SHA-512, and an
   eight-character Crockford Base32 code for lookup. `atomos doc verify`
   checks the signature against the trusted key, every member's digest,
   the model against its schema and canonical form, re-renders the page
   from the model and compares bytes, and checks the ledger proof (one exit enum, roadmap M3.42 and
   [0095](0095-journal-verification-in-rust.md): 0 valid, 4 invalid,
   3 incomplete, 1 not read); `README.txt` and an appendix give the
   same check in four OpenSSL 3.5 steps
   ([0040](0040-openssl-everywhere.md)), tested against every release.
7. **Diagrams: atomos's own engine.** Every diagram atomos generates --
   the release document's, the Management Plane's views in Grafana
   (M7.25) and, with the owner's word, the manual's (M14.53) -- is laid
   out by one crate, `atomos-diagram` (M14.52), in safe Rust over
   `atomos-graph` ([0159](0159-the-dependency-model-s-engine.md)):
   layered layouts for flows and zones, the network plan's bus layout,
   tidy trees, sequences; each output held by a geometric check (no label
   on a label or a foreign node, no line through a foreign node or a
   cluster's title, every label inside its box, a drawing within its
   width) and written as SVG with semantic classes, ids that link to the
   document's sections (the diagram in words for screen readers it
   named is not built: the amendment of 2026-12-27).
   Graphviz is not taken: run at `atomos publish` it would be an external
   command (CONTRIBUTING §3), linked it needs `unsafe` (an exception only
   the owner grants), and building it ourselves contradicts §3's rule
   that C libraries are Debian's; WebAssembly leaves atomos (0311). The
   layered layout is adopted, not written anew: the Rust port of dagre.js
   (`dagre`, Apache-2.0, carrying dagre.js's MIT notice) becomes atomos's
   own code under the adopted-code rule
   ([0149](0149-the-event-loop-adopted-from-calloop.md), CONTRIBUTING §5),
   with its cycle removal replaced by atomos-graph's; the network plan's
   bus layout, the trees, the sequences and the check are atomos's. A
   spike on the office example with 30 machines measured the bus layout
   against Graphviz 2.42.4 by the same check: 0 findings and 1
   unavoidable crossing against 35 findings and 17 crossings (the
   design's "Diagrams").
8. **Long-term readability** takes the place of an archival PDF profile:
   ZIP (ISO/IEC 21320-1), UTF-8 HTML with its font inside, JSON with its
   schema, all on the Library of Congress's recommended format lists; the
   signature's lasting proof is the ledger's inclusion under a
   checkpoint, whose tree heads are signed again under newer algorithms
   when an algorithm weakens (RFC 4998's evidence-record renewal).

## Alternatives

- **The typeset PDF document** of Q-504 as of 2026-12-16: removed by the
  owner.
- **One HTML file with an embedded or a detached signature:** a page
  cannot exclude its own signature without a canonicalisation of HTML; a
  detached file is lost by the first mail. Rejected.
- **ETSI ASiC-E:** the EU's signed container, but no ASiC profile carries
  a composite signature yet; atomos's archive is ASiC-shaped (a signed
  manifest of digests in a ZIP), so moving to it later wraps the same
  signature bytes into CMS.
- **Graphviz in any form**, Mermaid's renderers, D2, ELK: see point 7.

## Consequences

- No typesetter, no PDF writer or reader for this document, and no
  font set of a typesetter's enters atomos; M9.61's
  claim says "no document renderer" in a consumer image.
- A printed copy is whatever a browser prints; no print profile, page
  furniture or thumb index is built (the owner: printing does not
  matter).
- The renderer is linked into the command line and the Management Plane
  only, never a consumer image (M9.61, M14.44); the plane's own image
  carries it, as the periodic issue is rendered there.
- Until the owner answers M14.53, two diagram tools exist: Graphviz in
  the manual's docs build and `atomos-diagram` in the product. That is a
  departure from Q-502's "one tool", carried by M14.53, never by a lane's
  choice.
- Reversing it costs the renderer (M14.54) and the archive's form
  (M14.1); the model, its schema and the diagram engine stand under any
  renderer.

## Amendment (2026-12-25, roadmap M14.52 part 1, diagramengine1): the faces and their reader

The faces section 5 names, and the widths section 7's engine measures
labels by, are one leaf crate, `atomos-font`: Liberation Sans Regular,
Liberation Sans Bold and Liberation Mono Regular, taken whole from the
Liberation project's own release 2.1.5
(`liberation-fonts-ttf-2.1.5.tar.gz`, SHA-256
`7191c669bf38899f73a2094ed00f7b800553364f90e2637010a69c0e268f25d0`), each
file pinned by its own digest and compiled in with the release's licence
(SIL OFL 1.1). Decision 0300's draft allows fonts as their makers'
finished files; Debian's package is not taken, so that the page embeds and
the engine measures the very same bytes on every machine. The licence
reserves the name "Liberation", so a subset the page embeds is declared
under a family name of atomos's own ("atomos Document Sans", "atomos
Document Mono"), and the diagrams' style sheet names those first.

**Dependency: `skrifa`** (0.50.0, without its default features; the
workspace's one entry, the PDF engine's too). It reads a font's table
directory and the tables a text's width is made of -- `head`'s em,
`hhea`'s line, `maxp`'s glyphs, `cmap` and `hmtx` -- and `atomos-font`
parses no table itself. Why this one: decision 0254 makes `skrifa` and
`read-fonts` atomos's reader of every font program, for the PDF engine's
outlines, and one format has one reader; it is Google's reader of fonts
for Chromium's and Android's text, maintained, fuzzed upstream and free of
`unsafe` (`#![forbid(unsafe_code)]`). The alternatives were the spike's
own reader of `cmap`, `hmtx` and `hhea`, about 150 lines -- a second
reader of TrueType beside 0254's -- and `ttf-parser`, a third. Dropping it
costs `atomos-font`'s `read` alone, rewritten over another reader; the
faces, the engine and its tests stay. The test that holds every advance
reads the font's own `cmap` and `hmtx` straight from the bytes, by
OpenType's layout, as its oracle: test code, no second reader in a build.

## Amendment (2026-12-27, the owner's D-20261226-1638): no accessibility rules, no diagram in words

Section 7's diagram in words for screen readers is not built: the owner
builds nothing for blind, deaf or otherwise disabled people
(D-20261226-1638; [decision 0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
point 2), and the coordinator took it out of the engine before it landed.
The SVG writer gives a figure no ARIA role or name and writes no `<desc>`;
a figure's caption is the page's visible one, its id still kept from every
element's. What serves every reader stays: the caption, the labels, the
links into the document's sections.

Nor is the document held to WCAG 2.2 AA (the owner, voice, 2026-12-26
16:38; roadmap M22.630, M14.34): its conformance asks atomos's structure
rules alone. Where this record says otherwise above, this amendment
stands.

## Amendment (2026-12-28, the owner's D-20261226-1638): no accessibility checks of the page

Section 5's WCAG 2.2 AA held by checks is not built, by the owner's
D-20261226-1638 ([decision
0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
point 2): the page carries no ARIA attribute, no test reads it for WCAG's
criteria or its colours for their contrast, and REQ-DOCUMENT-20 is
superseded.

## Amendment (2026-12-29, roadmap M14.66, docprotection): the protection matrix, chapter 10

The model gains the part `protection_matrix`, the design's chapter 10, in
its place in the table of contents: after the system context, before the
risk analysis. For each machine of the project it holds the machine's
protection matrix (Q-494, roadmap M5.69) typed: every flow, by its class
(research network-isolation §7.1's C1 to C14, each by a word of its own),
the network it starts on or arrives by and what it goes toward; and every
cell of it, by its layer (the nine of a flow) and its kind -- `present`
with the mechanism and the claim that holds it, `absent_by_design` with
the reason, `other_machine` with the machine whose own matrix holds it
by its name, or which one it is where this machine's matrix cannot name
it (the network's provider, the destination machine), `at_run_time` and
`not_built` with the roadmap row, or `gap` with its finding's identifier
and its subject. A machine no flow passes says so: its flows are `none`,
with the reason (Q-461). A cell `not_built` is no list of what is
planned (point 1): it states that a layer a flow requires does not act,
which the matrix must say of every cell (the design's check "complete",
M14.25), and the row that builds the layer is that cell's reason -- the
one `atomos protection show` gives.

**One binding.** `atomos doc show` binds each machine by the one binding
`atomos validate`, `atomos protection show` and a build given no `--keys`
or settings file make (`claiming::bound`, M5.69's amendment of
2026-12-27: the root the machine trusts, the SSH host authority and the
certificate kept for it, the sockets), making nothing, and takes the
claims and the matrix that binding derives -- for chapter 10 and chapter
30 alike. A signed document never states as present what the image does
not carry: a VLAN a socket carries untagged is no `ingress:judged` claim
in either chapter, as it is none in the image. There is no second
computation of a cell and no text is read back. The machines are read
once, together, as the project assembles them; a finding held until
acknowledged is reported in chapter 25, never a refusal of the document,
and so is the binding's finding of a host certificate that ends soon
(Q-485), as `atomos validate` says it.

**Names.** A cell present by a claim names it as chapter 30 names it, so
that a reader goes from the cell to the claim and how it is broken. An
account in a claim is given by its place (`account-<n>`, Q-489) only
where the claim's kind is judged to name one, and at the place the
judgement says (`atomos_config::expectations::subjects`); a network,
link, machine or path that has an account's name stands as written, in
the rows and in every claim of it, so that the pseudonym is never undone
by a name read for another. REQ-DOCUMENT-5 names these names, and what a
flow goes toward, among what the model holds as written.

That every cell is what `atomos protection show` says is held by a
differential test over every example project, a weakened one and the
gateway fixture whose socket carries a VLAN untagged. The page (M14.54)
shows the part as a table when it renders the model.
