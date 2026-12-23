# Attribution

This crate, the generator of the Wayland protocols' Rust code that
`atomos-wayland-protocols` checks in, is adopted from **wayland-scanner
0.31.11** by Elinor Berger and the wayland-rs contributors
(<https://github.com/Smithay/wayland-rs>, the `.crate` of SHA-256
`338e30461b3a2b67d70eb30a6d89f8e0c93a833e07d2ae89085cd070c4a00ac0`),
restructured and held to atomos's standard, as roadmap row M22.74 and the
owner's decision of 2026-12-21 record. It is atomos code: held to every
rule of atomos's own, not offered back, and not kept compatible with
wayland-scanner. Its upstream is watched all the same, as decision 0125
watches adopted code (`ci/adopted.tsv`, `cargo xtask adopted`, `ci/adopted.py
watch`): the code follows wayland-scanner 0.31.11, read on 2026-12-21, and a
later release that changes a file named below is a dated work item until it
is read.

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

The crate as a whole is atomos's, under the workspace's Apache-2.0; each
file that follows one of wayland-scanner's says so in its header.

## The files followed

Each upstream file, and the atomos module that follows it:

- `src/protocol.rs` -> `protocol`: the model of a protocol.
- `src/parse.rs` -> `reader`: the XML read, rewritten to refuse whatever
  `wayland.dtd` does not allow instead of panicking or passing over it.
- `src/util.rs` -> `naming` and `documentation`: names in Rust, and the
  protocol's prose as documentation.
- `src/interfaces.rs` -> `interfaces`: each interface's table, without
  libwayland's C tables.
- `src/common.rs` -> `messages`, `enumerations` and `object`: the message
  enumerations, their reading and writing, the enumerations of values and
  of flags, and what both sides' objects share.
- `src/server_gen.rs` -> `server`, and `src/client_gen.rs` -> `client`:
  each side's object.

Left out: the procedural macros the upstream crate is used through (its
lib.rs), libwayland's C interface tables (c_interfaces.rs), and the reader
of string literals that macros needed (token.rs). The layout of the
generated tree, its imports and formatting (`tree`), the resolution of
references across protocols (`scope`), the pins (`pins`) and the tests are
atomos's own.
