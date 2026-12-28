# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| wayland-scanner | crates.io | 0.31.11 | 0.31.11 | MIT |
| wayland | git+https://gitlab.freedesktop.org/wayland/wayland | 1.26.0 | 1.26.0 | MIT |

This crate, the generator of the Wayland protocols' Rust code that
`atomos-wayland-protocols` checks in, is adopted from **wayland-scanner
0.31.11** by Elinor Berger and the wayland-rs contributors
(<https://github.com/Smithay/wayland-rs>, the `.crate` of SHA-256
`338e30461b3a2b67d70eb30a6d89f8e0c93a833e07d2ae89085cd070c4a00ac0`),
restructured and held to atomos's standard, as roadmap row M22.74 and the
owner's decision of 2026-12-21 record. It is atomos code: held to every
rule of atomos's own, not offered back, and not kept compatible with
wayland-scanner. Its upstream is watched all the same, as decision 0125
watches adopted code: the code follows wayland-scanner 0.31.11, read on
2026-12-21, and a later release that changes a file named below is a dated
work item until it is read. The crate's origin is declared in its
manifest's `[package.metadata.atomos.origin]`, the upstream files it
follows are hashed in `ci/adopted/wayland-scanner.sha256`, and stage 1's
conformance rule C-ORIGIN-1 holds the three equal.

The rules a protocol is held to come from a second origin, the one
wayland-scanner leaves out: **libwayland 1.26.0**
(<https://gitlab.freedesktop.org/wayland/wayland>), the release
`atomos-wayland-protocols`' `pins.yaml` pins and verifies -- its scanner,
`src/scanner.c`, and the protocols' grammar, `protocol/wayland.dtd`. Both are
kept by their SHA-256 in `ci/adopted/wayland.sha256`, so that a release that
changes either is read before it is followed (`cargo xtask component
verify`), and the reader holds what they allow. The checks of `scanner.c`
the reader does not hold yet are mapped onto the scanner's rule table by
07-scannerstrict.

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
word for word from its `COPYING` at 1.26.0:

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
file that follows one of wayland-scanner's says so in its header.

## What is atomos's own

The layout of the generated tree, its imports and formatting (`tree`), the
resolution of references across protocols (`scope`), the pins (`pins`) and
the tests.

## Not taken

What of its upstreams the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/<upstream>.units`:
wayland-scanner's `src/`, and of libwayland the two files the reader
follows, both taken).

- `wayland-scanner:src/c_interfaces.rs` -- libwayland's C interface tables; atomos's protocols are served by `wayland-server` in Rust
- `wayland-scanner:src/lib.rs` -- the procedural macros the upstream crate is used through; the code here is generated once and checked in (decision 0112)
- `wayland-scanner:src/token.rs` -- the reader of string literals the macros needed; no macro reads one here

## Files

- `wayland-scanner:src/client_gen.rs` -> `src/client.rs` -- the client side's object
- `wayland-scanner:src/client_gen.rs` -> `src/object.rs` -- what both sides' objects share: identity, method parameters, the error of a malformed message
- `wayland-scanner:src/common.rs` -> `src/enumerations.rs` -- its `ToTokens for Enum`: the enumerations of values and of flags, exhaustive and without the `bitflags` macro
- `wayland-scanner:src/common.rs` -> `src/messages.rs` -- the message constants, the message enumerations, and their reading and writing, without a panic
- `wayland-scanner:src/interfaces.rs` -> `src/interfaces.rs` -- each interface's table, without libwayland's C tables
- `wayland-scanner:src/parse.rs` -> `src/reader.rs` -- the XML read, rewritten to refuse whatever `wayland.dtd` does not allow instead of panicking or passing over it
- `wayland:protocol/wayland.dtd` -> `src/reader.rs` -- the grammar the reader holds strictly: an element, an attribute or a value it does not allow is refused
- `wayland:src/scanner.c` -> `src/reader.rs` -- the checks libwayland's scanner makes of a protocol beyond the grammar, the reader's standard; those it does not hold yet are 07-scannerstrict's rule table
- `wayland-scanner:src/protocol.rs` -> `src/protocol.rs` -- the model of a protocol
- `wayland-scanner:src/server_gen.rs` -> `src/object.rs` -- what both sides' objects share
- `wayland-scanner:src/server_gen.rs` -> `src/server.rs` -- the server side's object
- `wayland-scanner:src/util.rs` -> `src/documentation.rs` -- its documentation attributes, rewritten: the protocol's prose kept as plain text
- `wayland-scanner:src/util.rs` -> `src/naming.rs` -- names in Rust
- own -> `src/attribution.rs` -- which enumeration each argument's Rust type is of, held to the model apart from the generator
- own -> `src/lib.rs`
- own -> `src/pins.rs`
- own -> `src/scope.rs`
- own -> `src/tables.rs` -- what a protocol's tables say, as data: the oracle the generated tables are held to
- own -> `src/tree.rs`
