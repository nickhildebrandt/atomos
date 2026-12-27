# The PDF engine's diagnostics

A document that breaks ISO 32000-2 is still read where it can be: the
syntax (`atomos-pdf-syntax`, [decision
0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md))
repairs what it can repair by one deterministic pass, leaves out what it
cannot read, stops where the document's budget ends, and hands on what
it does not read yet. Each such deviation is a **diagnostic**: a stable
identifier from the table below, its class, the byte of the file it
concerns and the object, where there is one. Nothing the syntax does
differently from what a file says is silent (CONTRIBUTING §6a). A refused
operation -- an encrypted document, a file that holds no PDF at all -- is
no diagnostic but an error of the crate's `Error`.

A diagnostic's words name nothing of the document's content beyond an
object number and an offset: diagnostics are journalled, and a
document's text has no place in a journal.

## Which kind of finding they are

[Decision 0154](../decisions/0154-one-taxonomy-of-findings.md) sorts every
finding of atomos into four kinds: held until acknowledged, operational,
information and refused. The engine's diagnostics are its **operational**
findings -- "what an operation met" -- recorded with the operation, shown,
and never acknowledged:

- They describe a document an operation read, not the state a
  configuration describes. Decision 0154 keeps acknowledgements for the
  described desired state of the infrastructure alone (the owner,
  2026-12-20, 23:12); there is no file in which a damaged PDF could be
  acknowledged, and nothing a person could answer one with.
- They stop nothing by themselves. A repaired cross-reference table or an
  undecoded image is what the reader met and how it went on; what the
  operation's caller does with the document is its own decision.
- They are not information in 0154's sense, which has no bearing on
  correctness: a repaired file is read by a choice another reader may make
  otherwise, and a signature's validation (M22.205) must be able to say
  which choices were made.
- None is refused: a refused operation is the crate's error.

A document collects its diagnostics once each, in a stable order (by
code in the catalogue's order, then offset, then object), so that the
same file gives the same list; past `diagnostic::MOST_DIAGNOSTICS`
distinct ones they are counted, never dropped unsaid.

## The classes

- **repaired** -- the file broke a rule, and the syntax chose one reading
  of it and went on: the choice is the diagnostic.
- **ignored** -- something the file holds was left out because it could
  not be read.
- **exhausted** -- a limit of the document's budget stopped the work; what
  was done before it stands.
- **unsupported** -- the file uses something the engine does not read yet.

## The catalogue

The table is the crate's `diagnostic::Code::ALL`, in its order, with each
code's identifier, class and words: `tests/catalogue.rs` of
`atomos-pdf-syntax` holds the two to one list, and
`ATOMOS_BLESS=1 cargo test -p atomos-pdf-syntax --test catalogue` writes the
table again from the code.

| Identifier | Class | What it says |
| --- | --- | --- |
| `pdf-header-missing` | repaired | the file has no %PDF- header in its first kilobyte |
| `pdf-start-missing` | repaired | startxref is missing or points at no cross-reference section |
| `pdf-cross-reference-rebuilt` | repaired | the cross-reference data could not be read and was rebuilt by scanning the file |
| `pdf-entry-offset-wrong` | repaired | a cross-reference entry's offset does not hold its object; the scan's was taken |
| `pdf-entry-length-nonstandard` | repaired | a cross-reference entry is not 20 bytes long |
| `pdf-duplicate-object-chosen` | repaired | an object occurs more than once; the occurrence latest in the file was taken |
| `pdf-trailer-chosen` | repaired | the repair chose the latest trailer whose catalogue is there, a page tree's first |
| `pdf-catalogue-chosen` | repaired | no trailer names a catalogue; the latest catalogue object in the file was taken |
| `pdf-section-cycle` | ignored | the cross-reference chain revisits a section; the walk stopped |
| `pdf-section-chain-too-long` | exhausted | the cross-reference chain is longer than is read |
| `pdf-stream-length-wrong` | repaired | a stream's /Length does not end at endstream; the keyword was searched for |
| `pdf-reference-unresolved` | ignored | a reference names an object the file does not have |
| `pdf-object-stream-cycle` | ignored | an object stream names itself; the member was left out |
| `pdf-object-stream-broken` | ignored | an object stream's header or member could not be read |
| `pdf-page-tree-cycle` | ignored | the page tree revisits a node; the walk stopped there |
| `pdf-page-tree-rebuilt` | repaired | the page tree could not be read; pages were found by a scan |
| `pdf-nesting-too-deep` | exhausted | objects are nested deeper than is read |
| `pdf-filter-unknown` | unsupported | a stream names a filter the specification does not define |
| `pdf-filter-broken` | ignored | a filter's data broke its format; what came before stands |
| `pdf-predictor-broken` | ignored | a predictor's parameters are out of range; it was not applied |
| `pdf-image-codec-not-built` | unsupported | an image stream's codec is not built yet (M22.188) |
| `pdf-external-stream` | unsupported | a stream's data lives in an external file, which is not read |
| `pdf-budget-exhausted` | exhausted | the document's budget stopped a decode, a table, a walk or a read |
| `pdf-end-marker-missing` | repaired | the file ends without %%EOF after its last revision |
| `pdf-font-program-broken` | repaired | a font's embedded program could not be read; a substitute draws its glyphs |
| `pdf-font-substituted` | repaired | a font is not embedded; a face of the machine's fonts draws its glyphs |
| `pdf-font-type-unknown` | ignored | a font dictionary names no font type, or a composite font no CIDFont; its text is not drawn |
| `pdf-cmap-broken` | ignored | a CMap could not be read; the font goes on without it |
| `pdf-cmap-unknown` | ignored | an encoding names a CMap that is neither embedded nor predefined, or a composite font none |
| `pdf-font-glyph-relocated` | repaired | a TrueType program's loca does not give a glyph its data; the glyph was read by its own length |
| `pdf-font-loca-format-undefined` | repaired | a TrueType program's head gives an undefined loca format; loca was read by its length |
| `pdf-font-post-version-undefined` | repaired | a font program's post table has an undefined version; it was read as 3.0, without glyph names |
| `pdf-font-glyph-invalid` | ignored | a glyph breaks the rules of its table; it is drawn as nothing |
| `pdf-font-glyph-broken` | ignored | a glyph's outline broke off where it was read or drawn; what it drew before stands |
| `pdf-font-face-unreadable` | ignored | a face of the machine's fonts could not be read; a standard face draws the font |
| `pdf-font-code-unmapped` | ignored | a substitute's code stands for no one character its face draws; its glyph is drawn as nothing |
