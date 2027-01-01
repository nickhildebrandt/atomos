# Attribution

This crate, the one codec of hexadecimal text (decision 0053), is atomos's
own: both its files were written for atomos
(`[package.metadata.atomos.origin]` says `own`; it came in whole with
commit c9d474a1a72 of 2026-12-30, where it took the place of the `hex`
crate and of the codecs atomos's crates had written by hand, and has had no
other change), and no code of any other project is in it. It follows none
of `hex`'s code: its writing and reading are its own, and its property
tests hold them to the Rust standard library's formatting and parsing of a
byte, which they carry nothing of. It links `thiserror` alone, `MIT OR
Apache-2.0`.

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`): it is a shared part
the atomos Shell, conveyed under GPL-2.0-only, links for the digits it
reads and writes (the coordinator's word of 2026-12-31 05:5x), and the
GPL, version 2, takes in MIT, not Apache-2.0 (the owner's decision
D-20261230-0011-4; CONTRIBUTING §11, "A shared part offered under MIT as
well"). Before the offer, every file's origin was read, file by file
(D-20261230-0011-3), as above.

    Copyright (c) The atomos authors
