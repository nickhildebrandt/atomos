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
by the owner's decision D-20261227-1953-2 (quick-xml goes, atomos has its
own XML; roadmap M3.331), restructured, cut down and held to every
well-formedness rule of XML 1.0 (fifth edition) and of Namespaces in XML
1.0 (third edition). The crate's own tree builder, bounds and refusals,
which read the events of quick-xml 0.41.0 as a dependency before, stay
atomos's own (`src/read/mod.rs`). quick-xml is named here as the origin
only; the code is atomos's own, held to atomos's whole standard, and
compatible with nothing upstream. The crate's origin is declared in its
manifest's `[package.metadata.atomos.origin]`, the upstream files it
follows are hashed in `ci/adopted/quick-xml.sha256` and its units listed
in `ci/adopted/quick-xml.units`, and stage 1's conformance rule
C-ORIGIN-1 holds the three equal.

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
of the crate says in the first paragraph of its documentation which files
of quick-xml it follows and what is atomos's own.

## What atomos changed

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

0.43.0 is the release followed; the two advisories against quick-xml that
the advisory database names were mended in 0.41.0, the release the crate
depended on before. The upstream watch (`upstream-watch`, decision 0125
section 6) makes a newer release that changes a file of `## Files` a work
item, and the `deps` stage fails where an advisory names the release
followed. quick-xml stays in the workspace's lock under `wayland-scanner`,
which `wayland-client` and `wayland-server` run at build time, until they
leave (roadmap M22.132); `ci/owners.tsv` refuses it to every other crate.

## Changes taken

None.

## Upstream tests

quick-xml 0.43.0's crate carries one file under `tests/`, `README.md`,
which describes the documents of its benchmarks in its repository; none is
a test. Its tests stand in its source files as `#[cfg(test)]` modules, each
written against its public `Reader`, `NsReader`, events and attribute
iterator, which atomos does not keep. The interface atomos keeps is the
reader's, and each upstream test module that exercises what it reads is
ported as a test of it.

- `quick-xml:src/reader/mod.rs` `test::read_bang_element` -> `src/read/tokens.rs` `what_a_production_forbids_is_refused_at_its_construct`, `src/read/tokens.rs` `a_document_is_cut_into_its_constructs_each_at_its_first_byte` -- unclosed and malformed sections, comments and declarations; a lower-case `<!doctype` refused, as XML writes it upper case
- `quick-xml:src/reader/mod.rs` `test::read_element` -> `src/read/tokens.rs` `a_document_is_cut_into_its_constructs_each_at_its_first_byte`, `tests/read.rs` -- tags open, self-closed and closed
- `quick-xml:src/reader/mod.rs` `test::read_text` -> `src/read/tokens.rs` `a_document_is_cut_into_its_constructs_each_at_its_first_byte`, `tests/read.rs` -- text up to markup, and the end
- `quick-xml:src/reader/mod.rs` `test::read_ref` -> `src/read/tokens.rs` `a_document_is_cut_into_its_constructs_each_at_its_first_byte`, `tests/read.rs` -- a reference
- `quick-xml:src/reader/slice_reader.rs` `test` -> `src/read/tokens.rs` `a_byte_order_mark_is_passed_over_and_no_character` -- the byte order mark
- `quick-xml:src/parser/element.rs` `parse` -> `src/read/tokens.rs` `a_greater_than_sign_in_a_value_or_an_instruction_ends_neither`, `src/read/tokens.rs` `what_a_production_forbids_is_refused_at_its_construct` -- a quoted `>` inside a value, an unclosed value
- `quick-xml:src/parser/pi.rs` `pi` -> `src/read/tokens.rs` `a_greater_than_sign_in_a_value_or_an_instruction_ends_neither`, `src/read/tokens.rs` `what_a_production_forbids_is_refused_at_its_construct` -- a `>` inside a processing instruction, its end
- `quick-xml:src/name.rs` `namespaces` -> `src/read/namespaces.rs` -- unprefixed names, a declared prefix and the built-in prefixes `xml` and `xmlns`, by all four of its tests
- `quick-xml:src/events/attributes.rs` `xml` -> `src/read/attributes.rs` `white_space_written_is_a_space_and_referred_to_is_itself`, `tests/read.rs` `an_attribute_given_twice_under_one_expanded_name_is_refused` -- `single`, `first`, `sparsed`, `duplicated` and `attribute_value_normalization`
- `quick-xml:src/events/attributes.rs` `html` -- not ported: atomos reads no HTML, and no attribute as a boolean (`as_bool`)
- `quick-xml:src/escape.rs` `normalization` -> `src/read/attributes.rs`, `src/read/references.rs` -- `eol::xml10` and `attribute`; its `xml11` module not ported: XML 1.1 is not read
- `quick-xml:src/events/mod.rs` `test` -> `src/read/declaration.rs` `a_declaration_is_its_version_then_its_encoding_then_whether_it_stands_alone` -- the declaration's version and encoding
- `quick-xml:src/utils.rs` `tests` -> `src/characters.rs` `a_name_is_what_its_production_allows_from_its_first_character` -- its byte-display helpers not taken
- `quick-xml:src/errors.rs` `serialize` -- not ported: serde's errors, which are not taken
- `quick-xml` documentation examples: 75 -- in the twelve files followed, 60 of them Rust (two marked `ignore`) and 15 listings of XML, a grammar or a diagram, which run nothing; each file's below

The examples, counted per file at 0.43.0: `src/errors.rs` and
`src/utils.rs` none. `src/escape.rs` 2: `resolve_xml_entity`'s five
predefined entities ported as `src/read/references.rs`
`the_five_predefined_entities_stand_for_their_characters`;
`unescape_with`'s entities a caller resolves declined, as no entity but
the five is read. `src/events/attributes.rs` 7 and 7 listings: the
attribute value's normalisation (the listings among them) ported as
`src/read/attributes.rs`
`white_space_written_is_a_space_and_referred_to_is_itself`; a prefixed
attribute's namespace by `NsReader` ported as the first example of
`read`; the other five, of `Attribute`'s and `Attributes`' methods,
declined, as neither type is kept. `src/events/mod.rs` 21 and 1 listing:
declined, each showing an event type (`BytesStart`, `BytesEnd`,
`BytesText`, `BytesCData`, `BytesComment`, `BytesPI`, `BytesDecl`,
`BytesRef`) or the writer, none of them kept; what the declaration's are
about -- its version, encoding and `standalone` -- is held by
`src/read/declaration.rs`
`a_declaration_is_its_version_then_its_encoding_then_whether_it_stands_alone`.
`src/name.rs` 11 and 1 listing: the resolver's binding, scope and
undeclaring ported as the three examples of `read` (`src/read/mod.rs`),
with XML 1.0's rule that a prefix is never bound to none; `QName`'s and
`LocalName`'s accessors and the resolver's level declined, as the types
are not kept, `src/read/namespaces.rs`
`a_qualified_name_is_one_colon_between_two_names_or_none` holding the
split. `src/parser/element.rs` 1: declined, as `ElementParser` fed in
chunks is not kept and the whole document is in memory; what it shows, a
`>` quoted in a value, ported as `src/read/tokens.rs`
`a_greater_than_sign_in_a_value_or_an_instruction_ends_neither`.
`src/parser/pi.rs` 1: declined, as `PiParser` is not kept; what it shows,
a `>` inside an instruction, ported as the same test. `src/reader/mod.rs`
4 and 4 listings: declined, as `Reader`'s configuration
(`allow_dangling_amp`), `read_event` and `read_to_end` are not kept; the
listings are its state diagrams and a grammar. `src/reader/ns_reader.rs`
9, one `ignore`: an element's namespace by prefix and by default, and the
scope of a declaration, ported as the first two examples of `read`;
`read_to_end` and the buffered readers declined.
`src/reader/slice_reader.rs` 4, one `ignore`: declined, as `Reader`'s
reading of a `&str` event by event, `read_to_end` and `read_text` are not
kept. `src/reader/state.rs` 2 listings and no example.

### Beyond upstream

`tests/conformance.rs` holds the W3C's XML Conformance Test Suite, release
2013-09-23 (`xmlts20130923.tar.gz` from <https://www.w3.org/XML/Test/>,
SHA-256 `9b61db9f5dbffa545f4b8d78422167083a8568c59bd1129f94138f936cf6fc1f`):
each case of XML 1.0's fifth edition and of Namespaces in XML 1.0 that
refers to no external entity, held to its verdict. Its contributors'
terms differ: the University of Edinburgh's cases "may be freely
redistributed provided copyright notice is retained", James Clark's,
Sun's, OASIS's and IBM's grant no redistribution in another form than
their own. The repository keeps the Edinburgh cases alone, their bytes as
published and their directories' notices with them, in
`tests/fixtures/xmlconf/eduni.tar.gz` -- the test every gate runs.
`tests/w3c_suite.rs` reads the whole of that release, every case of every
catalogue `xmlconf.xml` includes, from the store the stage lays
(atomos-suites' row `w3c-xml`, held to the same SHA-256; decision 0442),
never kept in the repository; measurement 0490 recorded its first run.
`tests/xmlconf/` reads the cases' catalogues and judges each case, shared
by the two. `tests/measured.rs` measures the reader's throughput and its
count of instructions, the same file run in a tree of the reader before it
(measurement 0490). `tests/read.rs` holds the reader's bounds, refusals
and places, and its properties over generated trees and arbitrary bytes;
the fuzz target `read_xml` reads arbitrary bytes.

## Names

Each item of a file followed whose name differs here, as quick-xml 0.43.0
declares it.

- `quick-xml:src/errors.rs` `SyntaxError` -> `src/error.rs` `Malformed` -- the syntax errors and the ill-formed ones are one enumeration, each by the production or the constraint it breaks
- `quick-xml:src/errors.rs` `IllFormedError` -> `src/error.rs` `Malformed`
- `quick-xml:src/errors.rs` `IllFormedError::MismatchedEndTag` -> `src/error.rs` `Malformed::Mismatched`
- `quick-xml:src/errors.rs` `IllFormedError::UnmatchedEndTag` -> `src/error.rs` `Malformed::Unopened`
- `quick-xml:src/escape.rs` `normalize_xml10_attribute_value` -> `src/read/attributes.rs` `normalised`
- `quick-xml:src/escape.rs` `resolve_xml_entity` -> `src/read/references.rs` `predefined`
- `quick-xml:src/escape.rs` `parse_number` -> `src/read/references.rs` `numbered`
- `quick-xml:src/name.rs` `NamespaceResolver` -> `src/read/namespaces.rs` `Namespaces`
- `quick-xml:src/name.rs` `NamespaceResolver::push` -> `src/read/namespaces.rs` `Namespaces::bind` -- one declaration at a time, at the depth of the element that makes it
- `quick-xml:src/name.rs` `NamespaceResolver::pop` -> `src/read/namespaces.rs` `Namespaces::ended` -- the declarations of every element at or below the depth ended
- `quick-xml:src/name.rs` `NamespaceResolver::resolve_element` -> `src/read/namespaces.rs` `Namespaces::element`
- `quick-xml:src/name.rs` `NamespaceResolver::resolve_attribute` -> `src/read/namespaces.rs` `Namespaces::attribute`
- `quick-xml:src/name.rs` `PrefixDeclaration` -> `src/read/namespaces.rs` `Declared`
- `quick-xml:src/name.rs` `PrefixDeclaration::Named` -> `src/read/namespaces.rs` `Declared::Prefix`
- `quick-xml:src/name.rs` `QName::decompose` -> `src/read/namespaces.rs` `qualified` -- a free function that refuses a name of more than one colon or an empty part
- `quick-xml:src/utils.rs` `is_whitespace` -> `src/characters.rs` `is_whitespace_byte`
- `quick-xml:src/utils.rs` `name_len` -> `src/characters.rs` `name_length`

## Not taken

- `quick-xml:src/de/` -- serde's deserializer over XML; atomos reads into its own tree
- `quick-xml:src/encoding.rs` -- encodings but UTF-8, which the reader refuses
- `quick-xml:src/lib.rs` -- the crate's root and its re-exports; the root is atomos's own
- `quick-xml:src/se/` -- serde's serializer to XML; no member writes XML through serde
- `quick-xml:src/serde_helpers.rs` -- serde's helpers, with the two above
- `quick-xml:src/writer.rs` -- the writer; atomos-xml's writer is its own
- `quick-xml:src/writer/` -- the writer's asynchronous half, with the writer

## Files

- `quick-xml:src/errors.rs` -> `src/error.rs` -- the syntax errors and the ill-formed ones as one `Malformed`, each by the production or the constraint it breaks, beside atomos's own `Unread` for what is well-formed and not read, the place apart from the reason, a document's names quoted as another's text, with no I/O, encoding or serde errors: a document is refused at the construct it breaks, by its condition, and the reader reads no stream, no encoding but UTF-8 and nothing through serde
- `quick-xml:src/escape.rs` -> `src/read/attributes.rs` -- XML 1.0's normalisation of an attribute's value in one pass, its runs copied whole, with no XML 1.1 line ends and no entity resolver but the five predefined: XML 1.1 is not read, and no entity but the five is
- `quick-xml:src/escape.rs` -> `src/read/references.rs` -- a character's reference read with its number to a bound of digits, and the five predefined entities, with no HTML entities: no entity but the five is read, and a number of any length must not be read whole
- `quick-xml:src/events/attributes.rs` -> `src/read/attributes.rs` -- the value's normalisation alone: an attribute is read with its start tag (`src/read/tokens.rs`)
- `quick-xml:src/events/attributes.rs` -> `src/read/tokens.rs` -- the attributes read with their start tag in one pass, each after whitespace, `=` and a quoted value with no `<` in it: every production is read whole
- `quick-xml:src/events/mod.rs` -> `src/read/declaration.rs` -- the XML declaration's version, encoding and standalone read by their productions and in their order, and a document type declaration's name and external identifier: the declaration is held to XML 1.0's grammar, and no event type is kept
- `quick-xml:src/name.rs` -> `src/read/namespaces.rs` -- the resolver, its reserved prefixes and namespaces held both ways, a qualified name split, a declaration's namespace its normalised value and a prefix declared empty refused, its bound of declarations left to the reader's: Namespaces in XML 1.0 is held whole, and the reader's `Bounds` count every declaration in scope
- `quick-xml:src/parser/element.rs` -> `src/read/tokens.rs` -- a tag's end found past its quoted values over the whole text: the document is in memory, so nothing is fed in chunks
- `quick-xml:src/parser/pi.rs` -> `src/read/tokens.rs` -- a processing instruction's end over the whole text, its target never `xml` in another case: the document is in memory, and production 17 is held
- `quick-xml:src/reader/mod.rs` -> `src/read/tokens.rs` -- the markup told by the byte after `<`, a comment, CDATA section and document type declaration told apart, with no configuration and no event built: every production is read whole, and the tree is built from the tokens directly
- `quick-xml:src/reader/ns_reader.rs` -> `src/read/namespaces.rs` -- the declarations of an element bound at its start and out of scope at its end, by the element's depth: the reader keeps no stack of events
- `quick-xml:src/reader/slice_reader.rs` -> `src/read/tokens.rs` -- text up to the next `<` or `&`, a reference up to its `;`, over the document's text in memory, checked as UTF-8 whole before a byte is cut: every construct is a slice of the text
- `quick-xml:src/reader/state.rs` -> `src/read/tokens.rs` -- an end tag held to the element open, an empty element's tag, the names of the open elements kept as slices of the text: no name is copied into a buffer
- `quick-xml:src/utils.rs` -> `src/characters.rs` -- XML's whitespace and a name's length, with the productions of a name and of a character held and the escaping a text is written with: what the reader and a writer of XML ask of a character is answered once
- own -> `src/canonical.rs` -- Exclusive XML Canonicalization 1.0 of a document as written (decision 0321)
- own -> `src/document.rs` -- the document as written, the second build of the reader's walk (decision 0321)
- own -> `src/lib.rs` -- the crate's description, its bounds, namespaces, elements and attributes, and the resolved tree of a document as written
- own -> `src/read/mod.rs` -- the tree built within the caller's bounds, each element and refusal at its line and column, by either build of the one walk
