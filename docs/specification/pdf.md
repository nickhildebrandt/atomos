# Specification: the PDF engine

The requirements of atomos's PDF engine ([decision
0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md))
-- its syntax (`atomos-pdf-syntax`, roadmap M22.187) and the document
budget every crate of the engine draws on (`atomos-budget`) -- each once,
with a stable identifier that is never reused (decision 0259: the test
strategy's specification, a page per area). A test names the requirement
it verifies in the first line of its doc comment, as `Verifies:
REQ-PDF-<n>`. Every parser of a document that comes from outside the
machine is at least of major integrity; the budget, repair's choice of
an object and the revisions' offsets are critical, because a wrong
revision boundary makes a signature's check lie and a budget that lets a
decode past it aborts the reader (decision 0259, section 6). ISO 32000-2
is cited by its clauses (ISO 32000-2:2020).

| Id | Requirement | Source | Status | Characteristic | Integrity | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-PDF-1 | The syntax shall parse every object form of ISO 32000-2 §7.3 and every cross-reference form of §7.5 (table, stream, hybrid, object streams, incremental updates). | Decision 0254; ISO 32000-2 §7.3, §7.5 | In force | Functional suitability: completeness | Major | Tests: `tests/objects.rs`, `tests/cross_reference.rs`, `tests/documents.rs`, `tests/differential.rs` (atomos-pdf-syntax); fuzz targets `read_pdf_objects`, `read_pdf_cross_reference`, `read_pdf_object_stream` |
| REQ-PDF-2 | If a file's cross-reference data is missing or inconsistent, then the syntax shall reconstruct it by one deterministic pass and shall record every choice it made as a diagnostic with its byte offset. | Decision 0254; ISO 32000-2 §7.5; CONTRIBUTING §6a | In force | Reliability: fault tolerance | Critical | Tests: `tests/repair.rs`, `tests/diagnostics.rs`, `tests/catalogue.rs`, `tests/differential.rs` (atomos-pdf-syntax); fuzz target `read_pdf_cross_reference` |
| REQ-PDF-3 | The syntax shall give every revision of a file with the byte offset at which it ends. | Decision 0254 §7; ISO 32000-2 §7.5.6 | In force | Functional suitability: correctness | Critical | Tests: `tests/revisions.rs` (atomos-pdf-syntax); fuzz target `read_pdf_revisions` |
| REQ-PDF-4 | If a `/Prev`, `/Kids`, `/Parent` or object-stream chain revisits an object, then the syntax shall stop that walk and record a diagnostic. | Decision 0254; ISO 32000-2 §7.5.5, §7.5.7, §7.7.3 | In force | Reliability: fault tolerance | Major | Tests: `tests/cross_reference.rs`, `tests/documents.rs` (atomos-pdf-syntax); fuzz targets `read_pdf_cross_reference`, `read_pdf_object_stream` |
| REQ-PDF-5 | Before it allocates more than a fixed small amount for a decode or a table, the syntax shall reserve those bytes from the document's budget; if the budget refuses, then it shall return what it decoded so far and a diagnostic, and never abort. | Decision 0254 | In force | Performance efficiency: resource utilisation | Critical | Tests: `tests/filters.rs`, `tests/documents.rs`, `tests/diagnostics.rs`, `src/held.rs` (atomos-pdf-syntax); fuzz target `decode_pdf_filter` |
| REQ-PDF-6 | When a request's generation is stale, the syntax shall stop its work at the next object or decode boundary. | Decision 0254 | In force | Performance efficiency: time behaviour | Major | Tests: `tests/*.rs` (atomos-budget); `tests/documents.rs` (atomos-pdf-syntax) |
| REQ-PDF-7 | The syntax shall decode each filter of ISO 32000-2 §7.4 -- ASCIIHexDecode, ASCII85Decode, LZWDecode with `EarlyChange`, FlateDecode, RunLengthDecode, with the TIFF and PNG predictors -- and BrotliDecode as the PDF Association's extension of 2026 defines it, to the bytes the specification defines. | Decision 0254; ISO 32000-2 §7.4.2-§7.4.5 | In force | Functional suitability: correctness | Major | Tests: `tests/filters.rs` (atomos-pdf-syntax); fuzz target `decode_pdf_filter` |
| REQ-PDF-8 | If a document is encrypted, then the syntax shall refuse it with an error that names its security handler as not yet built. | Decision 0254 (until M22.189); ISO 32000-2 §7.6 | In force | Functional suitability: correctness | Major | Tests: `tests/documents.rs`, `tests/diagnostics.rs`, `tests/differential.rs` (atomos-pdf-syntax) |
| REQ-PDF-9 | The syntax shall never panic, hang or exceed its budget on any input. | Decision 0254 §8; CONTRIBUTING §7 | In force | Reliability: fault tolerance | Major | Fuzz targets `read_pdf_objects`, `read_pdf_cross_reference`, `read_pdf_object_stream`, `read_pdf_revisions`, `decode_pdf_filter`, `read_postscript_tokens`; property tests of `tests/objects.rs`, `tests/repair.rs`, `tests/diagnostics.rs` (atomos-pdf-syntax) |
| REQ-PDF-10 | When the syntax repairs the cross-reference data of a document it has repaired, it shall change nothing. | Decision 0254; pathcollapse (2026-12-22: a normalisation is idempotent by construction) | In force | Functional suitability: correctness | Major | Tests: `tests/repair.rs` (atomos-pdf-syntax) |
| REQ-PDF-14 | The budget shall let no sequence of reservations draw past an account's limit, shall take back the bytes of every reservation released, and shall keep the sum when reservations are made from several threads at once. | Decision 0254 | In force | Performance efficiency: resource utilisation | Critical | Tests: `tests/*.rs` (atomos-budget) |
| REQ-PDF-15 | The PostScript lexer shall read the tokens of CMaps and of Type 4 functions as their specifications define them. | Decision 0254; ISO 32000-2 §7.10.5; Adobe Technical Note #5014 | In force | Functional suitability: correctness | Major | Tests: `tests/postscript.rs` (atomos-pdf-syntax); fuzz target `read_postscript_tokens` |
| REQ-PDF-16 | While the budget is under pressure, the store shall evict its least recently used entries first, in the same order for the same sequence of uses. | Decision 0254 | In force | Performance efficiency: resource utilisation | Critical | Tests: `tests/*.rs` (atomos-budget) |

The diagnostics the syntax records under REQ-PDF-2, REQ-PDF-4 and REQ-PDF-5
are catalogued in [docs/pdf/diagnostics.md](../pdf/diagnostics.md).

The differential oracles: qpdf 12.2.0's reading of the crate's fixtures
(tables, cross-reference and object streams, an update that frees and
reuses numbers, encrypted and damaged files), made outside the tests and
kept with their hashes (`tests/fixtures/qpdf/`), is held against the
syntax by `tests/differential.rs`. Upstream hayro-syntax at the adopted
commit, as an oracle of every corpus file's object graph, is the corpus
lab's (roadmap M22.193), where the corpora are pinned.
