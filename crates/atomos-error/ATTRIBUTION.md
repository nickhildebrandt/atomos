# Attribution

This crate, the one error crate every crate of the workspace links, is
atomos's own: its files were written for atomos (`[package.metadata.atomos.origin]`
says `own`). `src/lib.rs` came in with commit 84cff5f49db of 2026-12-21,
where the CI's driver moved into Rust, and was changed since by atomos's
own commits alone; `src/made.rs`, `src/context.rs` and `tests/made.rs`
were written for atomos by the ownerrors block (decision 0455). The
macro and the command line's error take the interface of two other
projects as the workspace used it -- the marks of `thiserror`'s derive and
the `context` of `anyhow`, both MIT OR Apache-2.0 -- and no code of either,
nor of any other project, is in it. It links nothing but the Rust standard
library.

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`): it is a shared part
the atomos Shell, conveyed under GPL-2.0-only, links -- through
atomos-arguments, atomos-monotonic, atomos-syscall and
atomos-syscall-process, each of whose errors it makes -- and the GPL,
version 2, takes in MIT, not Apache-2.0 (the owner's decision
D-20261230-0011-4; CONTRIBUTING §11, "A shared part offered under MIT as
well"). Before the offer, every file's origin was read, file by file
(D-20261230-0011-3), as above.

    Copyright (c) The atomos authors
