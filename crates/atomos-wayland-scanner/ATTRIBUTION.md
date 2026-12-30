# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| wayland-scanner | crates.io | 0.31.11 | 0.31.11 | MIT |
| wayland | git+https://gitlab.freedesktop.org/wayland/wayland | 1.26.0 | 1.26.0 | MIT |

This crate, the generator of the Wayland protocols' Rust code that
`atomos-wayland-protocols` checks in, is adopted from **wayland-scanner**
by Elinor Berger and the wayland-rs contributors
(<https://github.com/Smithay/wayland-rs>, the `.crate` of SHA-256
`338e30461b3a2b67d70eb30a6d89f8e0c93a833e07d2ae89085cd070c4a00ac0`),
restructured and held to atomos's standard, as roadmap row M22.74
records. It is atomos code: held to every rule of atomos's own, not
offered back, and not kept compatible with wayland-scanner. Its upstream
is watched all the same, as decision 0125 watches adopted code: a later
release that changes a file listed under `## Files` is read before it is
followed (`cargo xtask component verify`). The crate's origin is declared
in its manifest's `[package.metadata.atomos.origin]`, the upstream files
it follows are hashed in `ci/adopted/wayland-scanner.sha256` and
`ci/adopted/wayland.sha256`, and stage 1's conformance rule C-ORIGIN-1
holds them equal.

The rules a protocol is held to come from a second origin, the one
wayland-scanner leaves out: **libwayland**
(<https://gitlab.freedesktop.org/wayland/wayland>), at the release
`atomos-wayland-protocols`' `pins.yaml` pins and verifies -- its scanner,
`src/scanner.c`, and the protocols' grammar, `protocol/wayland.dtd`. Both
are kept by their SHA-256 in `ci/adopted/wayland.sha256`, so that a
release that changes either is read before it is followed, and the reader
holds what they allow.

## Licence

wayland-scanner is licensed MIT. Its notice, word for word from its
`LICENSE.txt` at that version:

    Copyright (c) 2015 Elinor Berger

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
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
    THE SOFTWARE.

libwayland is licensed MIT (X.org's form of the Expat licence). Its notice,
word for word from its `COPYING` at the release followed:

    Copyright © 2008-2012 Kristian Høgsberg
    Copyright © 2010-2012 Intel Corporation
    Copyright © 2011 Benjamin Franzke
    Copyright © 2012 Collabora, Ltd.

    Permission is hereby granted, free of charge, to any person obtaining a
    copy of this software and associated documentation files (the "Software"),
    to deal in the Software without restriction, including without limitation
    the rights to use, copy, modify, merge, publish, distribute, sublicense,
    and/or sell copies of the Software, and to permit persons to whom the
    Software is furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice (including the next
    paragraph) shall be included in all copies or substantial portions of the
    Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL
    THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
    FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
    DEALINGS IN THE SOFTWARE.

The crate as a whole is atomos's, under the workspace's Apache-2.0; each
file that follows an upstream file names it in its header.

## What atomos changed

The code is generated once, by `cargo xtask build generated`, into readable files
that are checked in and never edited by hand -- never at build time by a
procedural macro, which no reader of the repository can read and no review
can see change (decision 0112, roadmap M22.74). What differs from
wayland-scanner, each where it is made:

The reader refuses, where wayland-scanner panics or passes over it. It
reads through atomos-xml, the one XML reader of atomos, and holds the
whole of `wayland.dtd`: each element's content in the DTD's order and
multiplicity, and only the elements and attributes the DTD gives the
element they are in. It refuses what libwayland's `src/scanner.c` refuses
-- an empty enumeration, a `destroy` that is no destructor, a set of flags
an `int` takes, `frozen` on a version other than 1, a version past
2^31 - 1, a name that is no identifier -- and what that scanner only warns
of, a `since` lower than the one before it and a second `new_id` in one
message, whose code it does not write; and besides a value with a leading
zero, which C reads as octal, a repeated value of one enumeration, a name
that is a Rust keyword where it names a module, two names of one scope the
generated code would write as one identifier, and any character generated
Rust cannot carry. Every refusal names the file, the line and the column
of the element it was found at, and the element's path from the root.
`tests/reader.rs` carries the reference tool's rules as a table,
`the_reference_tool_s_rules`, one row a rule with the probe that breaks
it and the refusal rendered whole (roadmap M22.74); the reader's strictness
came with atomos's commit `7969447d6d7da49e7de4948b06f94cad1ca44a3e`
("protocols are read by the whole of their grammar"). The differential test
against libwayland's C scanner -- every pinned file and every fuzz input
given to both, the same accepted and the same refused -- is not built: it
runs where a build VM has that scanner (M22.74); until then the table's
rows, each read from `scanner.c`, stand for it.

What is generated is chosen: each side of each protocol, and of a side the
interfaces its pin lists (`pins`). A message that makes an object of an
interface it names only on the wire -- the registry's bind, which the
Wayland libraries serve and send themselves -- fails generation on a
generated side (`Error::Untyped`), since `wayland-backend` panics on one a
server receives. References are resolved across every protocol generated
together, to the one path each has; one that names nothing fails
generation (`scope`), where wayland-scanner leaves `super::name` to a glob.

Nothing is `#[non_exhaustive]`: a new message or value is found by every
`match` it matters to, the moment the code is generated again (CONTRIBUTING
§5d rule 26), and no enumeration carries a hidden variant for a lifetime it
does not need. No panic and no repair: a malformed message -- a string that
is not UTF-8 among them, which wayland-scanner repairs -- is the protocol's
`BadMessage`; a string to send is a `WireString`, which cannot hold the NUL
the wire cannot carry, so sending has no failure of its own. An
enumeration's versions are data: each value says the version it came in,
and whether a number is valid at a version is a function of the type, as
libwayland's `*_is_valid`. No C: no table for libwayland's C library, and
so nothing `unsafe`. The protocol's prose is plain text and stays it. The
tables are held to the XML: what each interface's table must say is worked
out from the model apart from the generator (`tables`), as is which
enumeration each argument's Rust type is of (`attribution`), and a test, a
property test and the fuzz target compare the two readings. One file an
interface and side, formatted by prettyplease.

atomos's own, with no line of an upstream's: the layout of the generated
tree, its imports and formatting (`tree`), the resolution of references
across protocols (`scope`), the pins (`pins`), the tables and the
enumerations as data held apart from the generator (`tables`,
`attribution`), the crate's root and the tests.

## Changes taken

None.

## Upstream tests

wayland-scanner's five tests stand in the files this crate follows and
read the fixtures of its `tests/scanner_assets/`; libwayland's scanner is
tested by `tests/scanner-test.sh` over the inputs and the C output of its
`tests/data/`.

- `wayland-scanner:src/client_gen.rs` `client_gen` -- not ported: it compares the client code generated from `test-protocol.xml` with upstream's own output in `test-client-code.rs`, which this generator does not write (no `#[non_exhaustive]`, no `bitflags`, its own layout and documentation); the code generated here is held to the files `atomos-wayland-protocols` checks in, byte for byte, by `cargo xtask build generated --check`, and its parts by `tests/generate.rs`
- `wayland-scanner:src/interfaces.rs` `interface_gen` -> `tests/tables.rs` `the_generated_tables_are_what_the_model_says` -- replaced: upstream compares its tables with its own output in `test-interfaces.rs`; here the tables generated for random protocols are held to what the model says
- `wayland-scanner:src/parse.rs` `xml_parse` -> `tests/reader.rs` `every_construct_of_the_dtd_is_read_as_written` -- replaced: upstream reads `test-protocol.xml` and asserts only that it does not panic; here every element and attribute of the DTD is read and each field asserted
- `wayland-scanner:src/parse.rs` `headerless_xml_parse` -> `tests/reader.rs` `a_since_that_rises_and_a_destroy_that_destroys_are_read` -- a protocol with no copyright and no description read, as the protocols these tests make by `protocol` and `interface` are
- `wayland-scanner:src/server_gen.rs` `server_gen` -- not ported: it compares the server code generated from `test-protocol.xml` with upstream's own output in `test-server-code.rs`, which this generator does not write; the code generated here is held to the files `atomos-wayland-protocols` checks in by `cargo xtask build generated --check`, and its parts by `tests/generate.rs`
- `wayland-scanner:tests/scanner_assets/test-protocol.xml` -- not ported: the input of upstream's four comparisons with its own output; the reader's tests write a probe for each construct instead, and every pinned protocol is read whenever `cargo xtask build generated --check` holds the checked-in code to it
- `wayland-scanner:tests/scanner_assets/test-headerless-protocol.xml` -- not ported: read by `headerless_xml_parse` alone, whose case the probes of `tests/reader.rs` hold
- `wayland-scanner:tests/scanner_assets/test-client-code.rs` -- not ported: upstream's own client output, which this generator does not write
- `wayland-scanner:tests/scanner_assets/test-interfaces.rs` -- not ported: upstream's own tables with libwayland's C tables, which this generator does not write (`## Not taken`: `wayland-scanner:src/c_interfaces.rs`)
- `wayland-scanner:tests/scanner_assets/test-server-code.rs` -- not ported: upstream's own server output, which this generator does not write
- `wayland-scanner` documentation examples: 1 -- `src/lib.rs`'s example of the procedural macros (`rust,ignore`), not ported: the macros are not taken (`## Not taken`: `wayland-scanner:src/lib.rs`)
- `wayland:tests/scanner-test.sh` -> `tests/reader.rs` `the_reference_tool_s_rules` -- its seven `verify_error` checks, a bad identifier refused at its line, are the table's model, each refusal asserted with its rendered place; its `generate_and_compare` checks of C output are not ported, since atomos generates no C (decision 0112)
- `wayland:tests/scanner-test-gen.sh` -- not ported: it writes the C references of `tests/data/` anew; atomos generates no C (decision 0112)
- `wayland:tests/data/bad-identifier-arg.xml` -- not ported: an argument's empty name; the reader asks every element's name of one function (`src/reader.rs`, `Attributes::name`), which the tests probe on a protocol's, an interface's and an entry's name, an empty one on an entry's, but no probe names an argument
- `wayland:tests/data/bad-identifier-entry.xml` -> `tests/reader.rs` `a_value_an_attribute_does_not_take_is_refused` -- an entry's name with a space (`a b`, as upstream's `invalid entry`) refused
- `wayland:tests/data/bad-identifier-enum.xml` -- not ported: an enumeration's name with a hyphen; the reader asks it of `Attributes::name` as every name, which no probe holds for an enumeration
- `wayland:tests/data/bad-identifier-event.xml` -- not ported: an event's name with a character that is not ASCII; the reader asks it of `Attributes::name` as every name, which no probe holds for an event
- `wayland:tests/data/bad-identifier-interface.xml` -> `tests/reader.rs` `the_reference_tool_s_rules` -- an interface's name that is no identifier (`a-b`, as upstream's `inter face`) refused at its place
- `wayland:tests/data/bad-identifier-protocol.xml` -> `tests/reader.rs` `a_value_an_attribute_does_not_take_is_refused` -- a protocol's name beginning with a digit (`1st`, as upstream's `1badprotocol`) refused
- `wayland:tests/data/bad-identifier-request.xml` -- not ported: a request's name with a hyphen; the reader asks it of `Attributes::name` as every name, which no probe holds for a request
- `wayland:tests/data/empty.xml` -- not ported: the input of `scanner-test.sh`'s C comparisons, which atomos does not make (decision 0112)
- `wayland:tests/data/example.xml` -- not ported: the input of `scanner-test.sh`'s C comparisons, which atomos does not make (decision 0112)
- `wayland:tests/data/small.xml` -- not ported: the input of `scanner-test.sh`'s C comparisons, which atomos does not make (decision 0112)
- `wayland:tests/data/empty-client.h` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland:tests/data/empty-code.c` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland:tests/data/empty-server.h` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland:tests/data/example-client.h` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland:tests/data/example-code.c` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland:tests/data/example-enum.h` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland:tests/data/example-server.h` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland:tests/data/small-client-core.h` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland:tests/data/small-client.h` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland:tests/data/small-code-core.c` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland:tests/data/small-code.c` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland:tests/data/small-private-code.c` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland:tests/data/small-server-core.h` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland:tests/data/small-server.h` -- not ported: libwayland's C output, which atomos does not make (decision 0112)
- `wayland` documentation examples: 0 -- `src/scanner.c` and `protocol/wayland.dtd` carry none

The table of `tests/reader.rs` (`the_reference_tool_s_rules`, 46 rows)
follows no test file of libwayland's: 31 rows are the `fail`s of
`src/scanner.c` a protocol's XML can reach and the `warn`s atomos refuses,
each named by its function and message; 14 are the content models of
`protocol/wayland.dtd` that libxml2's validation holds a protocol to under
`wayland-scanner --strict` (`is_dtd_valid`), which wayland-protocols' CI
runs on every XML; one is atomos's own, a repeated value of one
enumeration. `scanner.c`'s `fail` "no interface name given" has no row of
its own; the reader refuses an interface without a name by
`Attributes::name` all the same.

## Names

- `wayland-scanner:src/client_gen.rs` `generate_client_objects` -> `src/client.rs` `generated`
- `wayland-scanner:src/client_gen.rs` `gen_methods` -> `src/client.rs` `method` -- one request's method, called for each
- `wayland-scanner:src/common.rs` `generate_enums_for` -> `src/enumerations.rs` `generated`
- `wayland-scanner:src/common.rs` `gen_msg_constants` -> `src/messages.rs` `constants`
- `wayland-scanner:src/common.rs` `gen_message_enum` -> `src/messages.rs` `enumeration`
- `wayland-scanner:src/common.rs` `gen_parse_body` -> `src/messages.rs` `reading`
- `wayland-scanner:src/common.rs` `gen_write_body` -> `src/messages.rs` `write_body`
- `wayland-scanner:src/interfaces.rs` `generate` -> `src/interfaces.rs` `generated`
- `wayland-scanner:src/interfaces.rs` `generate_interface` -> `src/interfaces.rs` `table`
- `wayland-scanner:src/interfaces.rs` `build_messagedesc_list` -> `src/interfaces.rs` `descriptions`
- `wayland-scanner:src/parse.rs` `parse` -> `src/reader.rs` `read`
- `wayland-scanner:src/parse.rs` `parse_protocol` -> `src/reader.rs` `Reader::protocol`
- `wayland-scanner:src/parse.rs` `parse_interface` -> `src/reader.rs` `Reader::interface`
- `wayland-scanner:src/parse.rs` `parse_description` -> `src/reader.rs` `Reader::description`
- `wayland-scanner:src/parse.rs` `parse_request` -> `src/reader.rs` `Reader::message` -- one reader of requests and events
- `wayland-scanner:src/parse.rs` `parse_event` -> `src/reader.rs` `Reader::message` -- one reader of requests and events
- `wayland-scanner:src/parse.rs` `parse_arg` -> `src/reader.rs` `Reader::argument`
- `wayland-scanner:src/parse.rs` `parse_enum` -> `src/reader.rs` `Reader::enumeration`
- `wayland-scanner:src/parse.rs` `parse_entry` -> `src/reader.rs` `Reader::entry`
- `wayland:src/scanner.c` `location` -> `src/reader.rs` `Place` -- the element's line and column and its path from the root
- `wayland:src/scanner.c` `validate_identifier` -> `src/reader.rs` `identifier`
- `wayland:src/scanner.c` `strtouint` -> `src/reader.rs` `Attributes::version` -- a version from 1 to 2^31 - 1, with no sign and no leading zero
- `wayland:src/scanner.c` `version_from_since` -> `src/reader.rs` `versions` -- one check of `since` and `deprecated-since` against the interface's version
- `wayland:src/scanner.c` `version_from_deprecated_since` -> `src/reader.rs` `versions` -- one check of `since` and `deprecated-since` against the interface's version
- `wayland:src/scanner.c` `verify_arguments` -> `src/reader.rs` `Reader::flags` -- a set of flags taken by an `int` refused once the whole protocol is read
- `wayland-scanner:src/protocol.rs` `Interface::enums` -> `src/protocol.rs` `Interface::enumerations`
- `wayland-scanner:src/protocol.rs` `Message::args` -> `src/protocol.rs` `Message::arguments`
- `wayland-scanner:src/protocol.rs` `Message::typ` -> `src/protocol.rs` `Message::destructor` -- a truth value: a destructor is the one type a message has
- `wayland-scanner:src/protocol.rs` `Arg` -> `src/protocol.rs` `Argument`
- `wayland-scanner:src/protocol.rs` `Arg::typ` -> `src/protocol.rs` `Argument::kind`
- `wayland-scanner:src/protocol.rs` `Arg::allow_null` -> `src/protocol.rs` `Argument::nullable`
- `wayland-scanner:src/protocol.rs` `Arg::enum_` -> `src/protocol.rs` `Argument::enumeration`
- `wayland-scanner:src/protocol.rs` `Enum` -> `src/protocol.rs` `Enumeration`
- `wayland-scanner:src/protocol.rs` `Type` -> `src/protocol.rs` `Kind` -- without `Destructor`, which is no argument's kind
- `wayland-scanner:src/server_gen.rs` `generate_server_objects` -> `src/server.rs` `generated`
- `wayland-scanner:src/server_gen.rs` `gen_methods` -> `src/server.rs` `methods`
- `wayland-scanner:src/util.rs` `to_doc_attr` -> `src/documentation.rs` `outer`
- `wayland-scanner:src/util.rs` `description_to_doc_attr` -> `src/documentation.rs` `documented`
- `wayland-scanner:src/util.rs` `snake_to_camel` -> `src/naming.rs` `camel`

## Not taken

What of its upstreams the crate did not take, a unit each, and why; the
units are those of `ci/adopted/wayland-scanner.units` and
`ci/adopted/wayland.units`. Of libwayland, both units, `src/scanner.c`
and `protocol/wayland.dtd`, are followed.

- `wayland-scanner:src/c_interfaces.rs` -- libwayland's C interface tables: the atomos Desktop speaks Wayland through the pure-Rust `wayland-backend` alone (decision 0112), which reads the Rust tables `src/interfaces.rs` writes, so no C table is ever read
- `wayland-scanner:src/lib.rs` -- the procedural macros the upstream crate is used through: the code is generated once by `cargo xtask build generated` and checked in, never at build time (decision 0112, roadmap M22.74); the crate's root is atomos's own
- `wayland-scanner:src/token.rs` -- the reader of the string literals the macros were given: no macro reads a path here; `protocols/pins.yaml`, read by `src/pins.rs`, names each protocol's XML

## Files

- `wayland-scanner:src/client_gen.rs` -> `src/client.rs` -- the client side's type, its `Proxy` implementation and a method for each request, written against the paths `scope` resolves and failing generation, not panicking, where a reference names nothing; a sent string a `WireString`; no method of the registry's untyped bind: the code is checked in and held to atomos's rules, and `wayland-client` serves the registry itself
- `wayland-scanner:src/client_gen.rs` -> `src/object.rs` -- what the client's generator writes as the server's does -- the identity, the methods' parameters, the error of a malformed message, a method's documentation -- taken out into one module: one implementation where upstream wrote it twice
- `wayland-scanner:src/common.rs` -> `src/enumerations.rs` -- its `ToTokens for Enum`, an enumeration of values exhaustive, a set of flags written out instead of by the `bitflags` macro, and each value's version data of the type (`since`, `available`, `is_valid`): a new value is answered by every `match` (CONTRIBUTING §5d rule 26), the macro's expansion no reader sees and prettyplease cannot lay out, and a compositor holds what an older client is told to its version
- `wayland-scanner:src/common.rs` -> `src/messages.rs` -- the message constants, the message enumerations, and their reading and writing, with no panic and no repair: a string that is not UTF-8 is the protocol's `BadMessage` where upstream replaces it, a sent string is a `WireString` with no NUL where upstream panics, a lifetime only where a message carries a descriptor, and a secret argument withheld from `Debug` (§5d rule 48): nothing a client sends can panic the compositor, and no hidden variant must be answered
- `wayland-scanner:src/interfaces.rs` -> `src/interfaces.rs` -- each interface's table and the list of them all, `INTERFACES`, without libwayland's C tables and their raw pointers: the atomos Desktop speaks Wayland through the pure-Rust backend alone (decision 0112), so nothing is `unsafe`
- `wayland-scanner:src/parse.rs` -> `src/reader.rs` -- rewritten over atomos-xml, the one XML reader, to refuse at its file, line and column whatever `wayland.dtd` does not allow instead of panicking or passing over it: a newer XML that says something new is a failure to read and look at, never code generated as if it had not said it
- `wayland:protocol/wayland.dtd` -> `src/reader.rs` -- the grammar held whole in Rust -- each element's content in the DTD's order and multiplicity, and only the elements and attributes the DTD gives -- and every breach refused, where libwayland validates by libxml2 and refuses only under `--strict`: a reader of a published grammar holds the whole grammar (CONTRIBUTING §5d rule 47)
- `wayland:src/scanner.c` -> `src/reader.rs` -- the checks `scanner.c` makes of a protocol beyond the grammar, each a refusal of its own, those it only warns of refused too, and none of its C generation: the reader refuses at least what the grammar owner's reference tool refuses (§5d rule 47), and atomos generates Rust, never C (decision 0112)
- `wayland-scanner:src/protocol.rs` -> `src/protocol.rs` -- the model of a protocol with every element and attribute of `wayland.dtd` a field (`frozen`, `deprecated_since`, an entry's `hexadecimal`), a description a typed `Description` instead of a pair of strings, a destructor a truth value: the model is the XML's and no more, so nothing the XML says is lost before it is generated
- `wayland-scanner:src/server_gen.rs` -> `src/object.rs` -- what the server's generator writes as the client's does, taken out into one module: one implementation where upstream wrote it twice
- `wayland-scanner:src/server_gen.rs` -> `src/server.rs` -- the server side's type, its `Resource` implementation and a method for each event, written against the paths `scope` resolves and failing generation, not panicking, where a reference names nothing: the code is checked in and held to atomos's rules
- `wayland-scanner:src/util.rs` -> `src/documentation.rs` -- its documentation attributes rewritten: the protocol's prose kept as plain text in a fenced block, its summary one sentence with the names in it set as code and Markdown's characters escaped: the XML's descriptions are no Markdown, which rustdoc would read otherwise than they were written
- `wayland-scanner:src/util.rs` -> `src/naming.rs` -- names in Rust, a keyword told by `syn` and the 2024 edition (`gen`) instead of a list, and a snake-case keyword written with an underscore after it (`move_`) instead of before it: a list falls behind the language, and a leading underscore marks a binding unused, which Clippy refuses to see used
- own -> `src/attribution.rs` -- which enumeration each argument's Rust type is of, held to the model apart from the generator
- own -> `src/lib.rs`
- own -> `src/pins.rs`
- own -> `src/scope.rs`
- own -> `src/tables.rs` -- what a protocol's tables say, as data: the oracle the generated tables are held to
- own -> `src/tree.rs`
