# Attribution

This crate, the one reader of URI references and the one percent-encoding
(decision 0366), is atomos's own: every file was written for atomos
(`[package.metadata.atomos.origin]` says `own`), and no code of any other
project is in it. It came in with commit f3609aef64d of 2026-12-28 and
d1d6e99c60d of 2026-12-25, in the place of fourteen hand-written
percent-encodings; `src/authority.rs` was atomos-http's own, and
`src/query.rs` atomos-s3's own reader of a query, moved here whole with
622e79f8c92 -- s3s-sigv4, which atomos-s3 follows, has no reader of a
query, and the one test of s3s's that atomos-s3 ports for it stays there.
`src/file.rs` took the place of the Files model's `location`, which held
GLib's behaviour, not its code. It links `thiserror` alone, `MIT OR
Apache-2.0`.

What it reproduces of others is grammar and behaviour, each restated, none
of their code taken: RFC 3986 (its appendix A, sections 2 to 6), RFC 5952,
RFC 6874, RFC 8089, RFC 9110, RFC 9112 and RFC 1123, with their own
examples in its tests; the WHATWG URL Standard's reading of user
information and of a form body; GLib's `g_filename_to_uri` and
`g_filename_from_uri`, whose answers `tests/vectors.rs` records, run on
Debian 13, for paths and URIs atomos writes; and the readers of form
bodies whose answers `tests/fixtures/forms/` records, run on Debian 13.

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`): it is a shared part
the atomos Shell, conveyed under GPL-2.0-only, links for its thin layer of
URLs (the coordinator's word of 2026-12-31 05:41), and the GPL, version 2,
takes in MIT, not Apache-2.0 (the owner's decision D-20261230-0011-4;
CONTRIBUTING §11, "A shared part offered under MIT as well"). Before the
offer, every file's origin was read, file by file (D-20261230-0011-3), as
above; the paths and URIs of `tests/vectors.rs`' tables, which followed the
rows GLib's own tests write, were written anew by atomos, each answer
recorded from GLib again (the coordinator, 2026-12-31).

    Copyright (c) The atomos authors
