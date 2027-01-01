# Attribution

This crate, the one way a secret is held in memory (decision 0156), is
atomos's own: its five files were written for atomos
(`[package.metadata.atomos.origin]` says `own`; it came in with commit
38cb1c98539 of 2026-12-22, one secret type in a leaf crate, and took its
secret memory with fe260e03d0d of 2026-12-27, its open that follows no link
with 046e4cdc4b2 of 2026-12-28 and its hand-over between processes with
0eb843ffa19 of 2026-12-30), and no code of any other project is in it.
What it names of others is interface and behaviour, restated: the names of
its box -- `SecretBox`, `expose_secret`, `expose_secret_mut`,
`init_with_mut` -- are those the `secrecy` crate's interface gives
(`Apache-2.0 OR MIT`), whose place this crate took, none of its code; what
systemd hands a service as a credential and bounds it at, as systemd.exec(5)
and systemd's behaviour show it; and the flags, calls and files of the
kernel -- `openat(2)`, `fstat(2)`, `memfd_secret(2)`, proc(5) -- as their
manual pages declare them. It links `atomos-syscall-process`, itself a
shared part, `zeroize` and `thiserror`, both `MIT OR Apache-2.0`.

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`): it is a shared part
the atomos Shell links -- its test kit, conveyed under GPL-2.0-only, links
`atomos-json`, itself a shared part (the coordinator's ruling 4 of
2026-12-30), which wipes through it what its readers copy and drop -- and the GPL, version 2, takes
in MIT, not Apache-2.0 (the owner's decision D-20261230-0011-4; CONTRIBUTING
§11, "A shared part offered under MIT as well", a part permissive in its
whole graph). Before the offer, every file's origin was read, file by file
(D-20261230-0011-3), as above.

    Copyright (c) The atomos authors
