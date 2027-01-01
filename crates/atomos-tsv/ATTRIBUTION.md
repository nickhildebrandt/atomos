# Attribution

This crate, the one reader and writer of atomos's tab-separated tables, is
atomos's own: all eight of its source files were written for atomos
(`[package.metadata.atomos.origin]` says `own`), and no code of any other
project is in it. `src/declaration.rs` and `src/list.rs` were first written
as atomos-conformance's `src/lists/declaration.rs` and `src/lists/row.rs`
(commit 417bf392b6c of 2026-12-22, amended by f8a00dccdb6 and d80d4acbbd2,
atomos's own code there), and moved here with 6302e87f337 of 2026-12-27,
which wrote `src/form.rs` and `src/lib.rs` (`src/declaration.rs` amended
since by c56d70e7ffd); `src/escape.rs`,
`src/kinded.rs`, `src/line.rs` and `src/refusal.rs` came in with the one
escape and the kinded form (roadmap M0.579). What it follows of others is
formats, each restated, none of their code taken: IANA's
`text/tab-separated-values`, and the four escapes of the text formats of
PostgreSQL's `COPY` and MySQL's `LOAD DATA`, named as a form. It links
`atomos-text-location` and `thiserror`, both `MIT OR Apache-2.0`.

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`): `atomos-gettext`,
a shared part offered so, reads its list of messages not translated yet by
the one escape of a table's column, and a part offered so links no crate
offered under Apache-2.0 alone (the coordinator's word of 2027-01-01, under
the owner's decision D-20261230-0011-4; CONTRIBUTING §11, "A shared part
offered under MIT as well"). Before the offer, every file's origin was
read, file by file (D-20261230-0011-3), as above.

    Copyright (c) The atomos authors
