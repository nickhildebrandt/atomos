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
operation -- an encrypted document the password given does not open, a
file that holds no PDF at all -- is no diagnostic but an error of the
crate's `Error`.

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
distinct ones the first in that order are kept, whatever the order they
were met in -- threads reading one document keep what one thread keeps --
and the recordings of the others are counted, never dropped unsaid.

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
| `pdf-version-unknown` | repaired | the header or the catalogue names no version of PDF; the header's or 1.0 was taken |
| `pdf-section-missing` | repaired | startxref is missing, or it, a /Prev or an /XRefStm points at no cross-reference section |
| `pdf-cross-reference-rebuilt` | repaired | the cross-reference data could not be read and was rebuilt by scanning the file |
| `pdf-entry-offset-wrong` | repaired | a cross-reference entry's offset does not hold its object; the scan's was taken |
| `pdf-entry-length-nonstandard` | repaired | a cross-reference entry is not 20 bytes long |
| `pdf-duplicate-object-chosen` | repaired | an object occurs more than once; the latest occurrence, or the catalogue chosen, was taken |
| `pdf-trailer-chosen` | repaired | the repair chose the latest trailer whose catalogue is there, a page tree's first |
| `pdf-catalogue-chosen` | repaired | no trailer names a catalogue; the latest catalogue object in the file was taken |
| `pdf-section-cycle` | ignored | the cross-reference chain revisits a section; the walk stopped |
| `pdf-section-chain-too-long` | exhausted | the cross-reference chain is longer than is read |
| `pdf-section-short` | ignored | a cross-reference section's rows end before its size; the section was not read |
| `pdf-section-broken` | ignored | a cross-reference section breaks its form; the section was not read |
| `pdf-stream-length-wrong` | repaired | a stream's /Length does not end at endstream; the keyword was searched for |
| `pdf-reference-unresolved` | ignored | a reference names an object the file does not have |
| `pdf-object-stream-cycle` | ignored | an object stream names itself; the member was left out |
| `pdf-object-stream-broken` | ignored | an object stream's header or member could not be read |
| `pdf-page-tree-cycle` | ignored | the page tree revisits a node; the walk stopped there |
| `pdf-page-tree-rebuilt` | repaired | the page tree could not be read; pages were found by a scan |
| `pdf-nesting-too-deep` | exhausted | objects are nested deeper than is read |
| `pdf-value-unreadable` | ignored | a token in a dictionary or an array is no object; it was skipped or read as null |
| `pdf-integer-from-real` | repaired | a real stands where an integer is required; it was read toward zero |
| `pdf-text-string-undecodable` | repaired | a text string holds bytes its encoding does not define; each run was read as U+FFFD |
| `pdf-text-string-little-endian` | repaired | a text string opens with FF FE, which the standard does not define; it was read as UTF-16LE |
| `pdf-filter-unknown` | unsupported | a stream names a filter the specification does not define |
| `pdf-filter-broken` | ignored | a filter's data broke its format; what came before stands |
| `pdf-predictor-broken` | ignored | a predictor's parameters are out of range; it was not applied |
| `pdf-predictor-row-short` | repaired | the data end inside a predictor's row; the row was undone as far as it goes |
| `pdf-predictor-row-type-unknown` | ignored | a PNG predictor's row names no filter type; the row was left as stored |
| `pdf-image-left-encoded` | unsupported | an image stream was handed on encoded, as no codec was given |
| `pdf-image-incomplete` | repaired | an image's data end or break part of the way; it was decoded as far as they go, the rest filled |
| `pdf-image-truncated` | ignored | an image's data end before any of its rows; the image was refused, no row decoded |
| `pdf-image-malformed` | ignored | an image's data break their format before any of its rows; the image was refused, no row decoded |
| `pdf-image-unsupported` | unsupported | an image's data use a part of their format that is not decoded; the image was refused, no row decoded |
| `pdf-image-too-large` | ignored | an image's data state a size or a count past its decoder's bound; the image was refused, no row decoded |
| `pdf-external-stream` | unsupported | a stream's data lives in an external file, which is not read |
| `pdf-stream-file-ignored` | ignored | a stream's /F names no file; it was left out and the stream's own data read |
| `pdf-budget-exhausted` | exhausted | the document's budget stopped a decode, a table, a walk or a read |
| `pdf-decoder-memory-refused` | exhausted | the document's budget refused a decoder's own memory; what came before stands |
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
| `pdf-operator-unknown` | ignored | a content stream names an operator the standard does not define; it was skipped |
| `pdf-operands-unreadable` | ignored | an operator's operands are missing or of the wrong kind; it was skipped |
| `pdf-resource-missing` | ignored | an operator names a resource the page does not hold; it was skipped |
| `pdf-colour-space-unreadable` | ignored | a colour space could not be read; its colours are drawn in DeviceGray |
| `pdf-form-too-deep` | exhausted | a form is drawn inside more forms than are read; it was left out |
| `pdf-content-self-invoking` | ignored | a form, a pattern or a glyph draws itself; that drawing was left out |
| `pdf-content-broken` | ignored | a content stream breaks off at a token it cannot read; what follows was not drawn |
| `pdf-drawing-too-deep` | exhausted | clips and groups nest deeper than is drawn; what lies inside was left out |
| `pdf-interpretation-exhausted` | exhausted | the document's budget stopped the page's interpretation; what was drawn before stands |
| `pdf-image-refused` | ignored | an image could not be decoded at all; it was not drawn |
| `pdf-shading-unreadable` | ignored | a shading could not be read as its type says; it was not drawn |
| `pdf-pattern-unreadable` | ignored | a pattern could not be read, or has more cells than are drawn; it was left out |
| `pdf-encryption-null` | repaired | a trailer's /Encrypt is null or names no object; the document is read as not encrypted |
| `pdf-encryption-mixed` | repaired | an encrypted document holds content plain by its own crypt filters; it is read as it is |
| `pdf-decryption-failed` | ignored | a string or stream of an encrypted document does not decrypt under its key; it is left out |
| `pdf-password-unprepared` | repaired | the password matched as typed, not in its revision's form; the writer skipped that step |
| `pdf-wrapper-payload-malformed` | ignored | a wrapper's encrypted payload lacks or breaks its /EP, its filter or its file; it is not reported |
