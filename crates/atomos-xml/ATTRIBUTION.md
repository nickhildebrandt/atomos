# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| quick-xml | crates.io | 0.43.0 | 0.43.0 | MIT |

This crate, atomos's one XML reader, is adopted code: the part of
**quick-xml** 0.43.0 (repository <https://github.com/tafia/quick-xml>,
crates.io's `quick-xml-0.43.0.crate`, SHA-256
`d2163a4eb88ec81db00536d33b0a98bc395555c95c6df9da1e5e12b9733b40d7`) that
the reader used -- the tokeniser of a document held in memory, its
attributes, its references and the resolver of its namespaces -- taken in
on 2026-12-28 (block ownxml; the owner's decision of 2026-12-27 19:53,
D-20261227-1953-2: quick-xml goes, atomos has its own XML), restructured,
cut down and held to every well-formedness rule of XML 1.0 (fifth edition)
and of Namespaces in XML 1.0 (third edition). Before it, the crate's own
tree builder, bounds and refusals read the events of quick-xml 0.41.0, a
dependency; they stay atomos's own (`src/read/mod.rs`). quick-xml is named
here as the origin only; the code is atomos's own, held to atomos's whole
standard, and compatible with nothing upstream. Upstream is watched: the CI
driver (`cargo xtask adopted`) fails the `deps` stage where an advisory
names the version followed, and a newer quick-xml release that changes a
file named below is a dated work item. The crate's origin is declared in
its manifest's `[package.metadata.atomos.origin]`, the upstream files it
follows are hashed in `ci/adopted/quick-xml.sha256` and its units listed in
`ci/adopted/quick-xml.units`, and stage 1's conformance rule C-ORIGIN-1
holds the three equal.

0.43.0 is the newest release on the day of the adoption; the two advisories
of 2026-06 were patched in 0.41.0, the version the crate depended on before.
quick-xml stays in the workspace's lock under `wayland-scanner`, which
`wayland-client` and `wayland-server` run at build time, until they leave
(roadmap M22.132); `ci/owners.tsv` refuses it to every other crate.

## Licence

quick-xml is licensed MIT. Its notice, which must travel with every copy
and substantial portion, is this, word for word from `LICENSE-MIT.md` in
that release:

    The MIT License (MIT)

    Copyright (c) 2016 Johann Tuffe

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:


    The above copyright notice and this permission notice shall be included in
    all copies or substantial portions of the Software.


    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
    THE SOFTWARE.

Its author, as its licence names him: Johann Tuffe, with the quick-xml
contributors. atomos's changes are licensed Apache-2.0, atomos's own
licence (the text is in `LICENSES/Apache-2.0.txt`); MIT permits that, and
the notice above travels with the crate in this file. Every source file
taken from quick-xml says in its header which part of quick-xml it follows
and what is atomos's own.

## What was changed, and what is atomos's own

- **One input, held whole.** The crate reads a document handed to it as
  bytes, checked as UTF-8 whole before a byte is cut, so every construct is
  a slice of the text and no reader of a stream, no buffer and no encoding
  but UTF-8 is taken (`src/reader/buffered_reader.rs`, `async_tokio.rs`,
  `src/encoding.rs`).
- **Every production read whole.** A start tag is read with its attributes
  in one pass -- each set apart by whitespace, `=` and a quoted value with
  no `<` in it; an end tag is a name and whitespace alone; a name is held
  to production 5 and a qualified name to Namespaces in XML's production 7;
  a processing instruction's target is never `xml` in another case; the
  XML declaration is its version, its encoding and whether it stands
  alone, in that order; a document type declaration is its name and an
  external identifier; `]]>` in text and a reference that is no reference
  are refused. Where the tokeniser met a construct it did not read
  whole, the reader now refuses it at its place.
- **Namespaces in XML held.** `xmlns` is never declared, `xml` never bound
  to another namespace nor its namespace to another prefix, a prefix never
  bound to no namespace (NS 1.0, "No Prefix Undeclaring"), an element never
  prefixed `xmlns`; each declaration's namespace is its normalised value,
  references resolved. The declarations in scope are bound by the depth of
  the element that makes them and end with it.
- **One walk, two builds.** The walk through the tokeniser builds either
  the resolved tree or the document as written (`src/document.rs`, decision
  0321): each element with the prefix it was written under and the
  declarations it makes, and each processing instruction with its target
  and its data, which the tokeniser hands on rather than passing over --
  what Exclusive XML Canonicalization renders. Both are held to the same
  bounds and refusals.
- **The tree's own bounds.** The resolver's own bound of declarations is
  gone: the reader's [`Bounds`] count them in scope.
- **Trimmed to what the reader uses** (CONTRIBUTING §5d rule 47): the
  tokeniser, the attributes and the resolver are the crate's own modules,
  none public; the public items are the reader's and its refusals'.
- **Faster** than the reader on quick-xml 0.41.0, 1.3 to 2.9 times on the
  workspace's documents, with 23 % fewer instructions (measurement 0490).
  It builds no event and copies no name into a buffer of the open
  elements, and tells a document whose every character XML holds so in one
  pass of its bytes rather than character by character in each construct.

## Tests

quick-xml 0.43.0's crate carries one file under `tests/`, `README.md`,
which describes the documents of its benchmarks in its repository; none is
a test. Its tests stand in its source files as `#[cfg(test)]` modules, each
written against its public `Reader`, `NsReader`, events and attribute
iterator, which atomos does not keep. The interface atomos keeps is the
reader's, and each upstream test module that exercises what it reads is
ported as a test of it:

| Upstream tests | atomos's test | |
| --- | --- | --- |
| `src/reader/mod.rs` `test::read_bang_element` (CDATA, comment, DOCTYPE, upper and lower case) | `src/read/tokens.rs` `what_a_production_forbids_is_refused_at_its_construct`, `a_document_is_cut_into_its_constructs_each_at_its_first_byte` | unclosed and malformed sections, comments and declarations; a lower-case `<!doctype` refused, as XML writes it upper case |
| `src/reader/mod.rs` `test::read_element`, `read_text`, `read_ref` | `src/read/tokens.rs`, the same two tests; `tests/read.rs` | tags open, self-closed and closed, text up to markup, a reference, the end |
| `src/reader/slice_reader.rs` `test` | `src/read/tokens.rs` `a_byte_order_mark_is_passed_over_and_no_character` | the byte order mark |
| `src/parser/element.rs` `parse` | `src/read/tokens.rs` `a_greater_than_sign_in_a_value_or_an_instruction_ends_neither`, `what_a_production_forbids_is_refused_at_its_construct` | a quoted `>` inside a value, an unclosed value |
| `src/parser/pi.rs` `pi` | the same two | a `>` inside a processing instruction, its end |
| `src/name.rs` `namespaces` (unprefixed, declared prefix, built-in prefixes `xml` and `xmlns`) | `src/read/namespaces.rs`, all four tests | |
| `src/events/attributes.rs` `xml` (`single`, `first`, `sparsed`, `duplicated`, `attribute_value_normalization`) | `src/read/attributes.rs` `white_space_written_is_a_space_and_referred_to_is_itself`; `tests/read.rs` `an_attribute_given_twice_under_one_expanded_name_is_refused` | its `html` module and `as_bool` not ported: atomos reads no HTML and no attribute as a boolean |
| `src/escape.rs` `normalization` (`eol::xml10`, `attribute`) | `src/read/attributes.rs`, `src/read/references.rs` | its `xml11` module not ported: XML 1.1 is not read |
| `src/events/mod.rs` `test` (the declaration's version and encoding) | `src/read/declaration.rs` `a_declaration_is_its_version_then_its_encoding_then_whether_it_stands_alone` | |
| `src/utils.rs` `tests` | `src/characters.rs` `a_name_is_what_its_production_allows_from_its_first_character` | its byte-display helpers not taken |
| `src/errors.rs` `serialize` | none | serde's errors; not taken |

Its documentation examples in the twelve files followed: 75 fenced
blocks, 60 of them Rust (two marked `ignore`) and 15 listings of XML, a
grammar or a diagram, which run nothing. Counted per file at 0.43.0:

| Upstream file | Rust examples | Listings | Ported or declined |
| --- | --- | --- | --- |
| `src/errors.rs` | 0 | 0 | |
| `src/escape.rs` | 2 | 0 | `resolve_xml_entity`'s five predefined entities ported as `src/read/references.rs` `the_five_predefined_entities_stand_for_their_characters`; `unescape_with`'s entities a caller resolves declined: no entity but the five is read |
| `src/events/attributes.rs` | 7 | 7 | the attribute value's normalisation (the listings among them) ported as `src/read/attributes.rs` `white_space_written_is_a_space_and_referred_to_is_itself`; a prefixed attribute's namespace by `NsReader` ported as the first example of `read`; the other five, of `Attribute`'s and `Attributes`' methods, declined: neither type is kept |
| `src/events/mod.rs` | 21 | 1 | declined: each shows an event type (`BytesStart`, `BytesEnd`, `BytesText`, `BytesCData`, `BytesComment`, `BytesPI`, `BytesDecl`, `BytesRef`) or the writer, none of them kept; what the declaration's are about -- its version, encoding and `standalone` -- is held by `src/read/declaration.rs` `a_declaration_is_its_version_then_its_encoding_then_whether_it_stands_alone` |
| `src/name.rs` | 11 | 1 | the resolver's binding, scope and undeclaring ported as the three examples of `read` (`src/read/mod.rs`), with XML 1.0's rule that a prefix is never bound to none; `QName`'s and `LocalName`'s accessors and the resolver's level declined: the types are not kept, `src/read/namespaces.rs` `a_qualified_name_is_one_colon_between_two_names_or_none` holds the split |
| `src/parser/element.rs` | 1 | 0 | declined: `ElementParser` fed in chunks is not kept, the whole document is in memory; what it shows, a `>` quoted in a value, ported as `src/read/tokens.rs` `a_greater_than_sign_in_a_value_or_an_instruction_ends_neither` |
| `src/parser/pi.rs` | 1 | 0 | declined: `PiParser` is not kept, as above; what it shows, a `>` inside an instruction, ported as the same test |
| `src/reader/mod.rs` | 4 | 4 | declined: `Reader`'s configuration (`allow_dangling_amp`), `read_event` and `read_to_end` are not kept; the listings are its state diagrams and a grammar |
| `src/reader/ns_reader.rs` | 9 (one `ignore`) | 0 | an element's namespace by prefix and by default, and the scope of a declaration, ported as the first two examples of `read`; `read_to_end` and the buffered readers declined |
| `src/reader/slice_reader.rs` | 4 (one `ignore`) | 0 | declined: `Reader`'s reading of a `&str` event by event, `read_to_end` and `read_text` are not kept |
| `src/reader/state.rs` | 0 | 2 | listings only |
| `src/utils.rs` | 0 | 0 | |

### Beyond upstream

- `tests/conformance.rs`: the W3C's XML Conformance Test Suite, release
  2013-09-23 (`xmlts20130923.tar.gz` from <https://www.w3.org/XML/Test/>,
  SHA-256 `9b61db9f5dbffa545f4b8d78422167083a8568c59bd1129f94138f936cf6fc1f`):
  each case of XML 1.0's fifth edition and of Namespaces in XML 1.0 that
  refers to no external entity, held to its verdict. Its contributors'
  terms differ: the University of Edinburgh's cases "may be freely
  redistributed provided copyright notice is retained", James Clark's,
  Sun's, OASIS's and IBM's grant no redistribution in another form than
  their own. The repository keeps the Edinburgh cases alone, their bytes
  as published and their directories' notices with them, in
  `tests/fixtures/xmlconf/eduni.tar.gz` -- the test every gate runs.
- `tests/w3c_suite.rs`: the whole of that release, every case of every
  catalogue `xmlconf.xml` includes, read from the store the stage lays
  (atomos-suites' row `w3c-xml`, held to the same SHA-256; decision
  0442), never kept in the repository; measurement 0490 recorded its
  first run.
- `tests/xmlconf/`: the cases' catalogues read and each case judged, shared
  by the two.
- `tests/measured.rs`: the reader's throughput and its count of
  instructions, the same file run in a tree of the reader before it
  (measurement 0490).
- `tests/read.rs`: the reader's bounds, refusals and places, and its
  properties over generated trees and arbitrary bytes.
- The fuzz target `read_xml`.

## Not taken

- `quick-xml:src/de/` -- serde's deserializer over XML; atomos reads into its own tree
- `quick-xml:src/encoding.rs` -- encodings but UTF-8, which the reader refuses
- `quick-xml:src/lib.rs` -- the crate's root and its re-exports; the root is atomos's own
- `quick-xml:src/se/` -- serde's serializer to XML; no member writes XML through serde
- `quick-xml:src/serde_helpers.rs` -- serde's helpers, with the two above
- `quick-xml:src/writer.rs` -- the writer; atomos-xml's writer is its own (block 02-xmlwriter)
- `quick-xml:src/writer/` -- the writer's asynchronous half, with the writer

## Files

- `quick-xml:src/errors.rs` -> `src/error.rs` -- the syntax errors and the ill-formed ones as one `Malformed`, each by the construct it breaks; no I/O, encoding or serde errors
- `quick-xml:src/escape.rs` -> `src/read/attributes.rs` -- XML 1.0's normalisation of an attribute's value; no XML 1.1 line ends, no entity resolver but the five predefined
- `quick-xml:src/escape.rs` -> `src/read/references.rs` -- a character's reference read, its number to a bound of digits, and the five predefined entities; no HTML entities
- `quick-xml:src/events/attributes.rs` -> `src/read/attributes.rs` -- the value's normalisation
- `quick-xml:src/events/attributes.rs` -> `src/read/tokens.rs` -- the attributes read with their start tag, each after whitespace
- `quick-xml:src/events/mod.rs` -> `src/read/declaration.rs` -- the XML declaration's version, encoding and standalone, read by their productions and in their order
- `quick-xml:src/name.rs` -> `src/read/namespaces.rs` -- the resolver: its reserved prefixes and namespaces, a qualified name split; its bound of declarations left to the reader's
- `quick-xml:src/parser/element.rs` -> `src/read/tokens.rs` -- a tag's end found past its quoted values
- `quick-xml:src/parser/pi.rs` -> `src/read/tokens.rs` -- a processing instruction's end
- `quick-xml:src/reader/mod.rs` -> `src/read/tokens.rs` -- the markup told by the byte after `<`; a comment, CDATA section and document type declaration told apart
- `quick-xml:src/reader/ns_reader.rs` -> `src/read/namespaces.rs` -- the declarations of an element bound at its start and out of scope at its end
- `quick-xml:src/reader/slice_reader.rs` -> `src/read/tokens.rs` -- text up to the next `<` or `&`, a reference up to its `;`, over the document's text in memory
- `quick-xml:src/reader/state.rs` -> `src/read/tokens.rs` -- an end tag held to the element open, an empty element's tag
- `quick-xml:src/utils.rs` -> `src/characters.rs` -- XML's whitespace
- own -> `src/canonical.rs` -- Exclusive XML Canonicalization 1.0 of a document as written (decision 0321)
- own -> `src/document.rs` -- the document as written, the second build of the reader's walk (decision 0321)
- own -> `src/lib.rs` -- the crate's description, its bounds, namespaces, elements and attributes, and the resolved tree of a document as written
- own -> `src/read/mod.rs` -- the tree built within the caller's bounds, each element and refusal at its line and column, by either build of the one walk
