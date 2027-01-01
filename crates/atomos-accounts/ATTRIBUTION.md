# Attribution

This crate, the one reader of the account databases' lines (decision 0290),
is atomos's own: every file was written for atomos
(`[package.metadata.atomos.origin]` says `own`), and no code of any other
project is in it. It came in with commit 3f06e43b7c3 of 2026-12-23 in the
place of the readers of the account databases' lines that nine crates had
each written (decision 0290); what it shares with the two of them that were
GPL-3.0-or-later then, the polkit agent's and the System Monitor's models,
is an idiom -- a line split at its colons into seven fields, which each
wrote, and the first field of the GECOS taken as the name, which
atomos-login had written under Apache-2.0 before the polkit agent's model
(f4703e6ade2, 2026-12-21) -- and nothing of either was moved here.
`src/sysusers.rs` came in new with b62dc2ed53c of 2026-12-24,
`src/subid.rs`, `src/sssd.rs` and the recording with 863d54709be of
2026-12-28, and `src/name.rs` and `src/person.rs` with 64d1efd21a2 of
2026-12-29, from atomos's own Apache-2.0 crates. It links `thiserror`
alone, `MIT OR Apache-2.0`.

What it reproduces of others is formats, protocols and behaviour, each
restated, none of their code taken:

- **passwd(5), group(5), shadow(5), gshadow(5), subuid(5), subgid(5),
  sysusers.d(5) and nsswitch.conf(5)**, as their manual pages document
  them; the ranges of system and personal accounts are Debian's
  `login.defs` and systemd's `UIDS-GIDS.md`, numbers alone, and a name's
  rules Debian's `adduser.conf(5)` and systemd's `valid_user_group_name`,
  restated as rules.
- **systemd-sysusers' answers** (LGPL-2.1-or-later): `src/sysusers.rs`
  reads a line as it does, its defaults named by the places of systemd
  v263's sources that set them, its tests held to systemd 257's program
  run on atomos's own input; one of its refusals is cited in a comment in
  its words ("Lines of type 'g' don't take a GECOS field").
- **shadow's reading of subordinate ids** (shadow 4.17.5's `lib/nss.c`
  and `lib/subordinateio.c`, BSD-3-Clause): `src/subid.rs` grants what
  `newuidmap` and `newgidmap` grant, byte for byte, written in Rust from
  its behaviour, and cites one sentence of `nss.c`'s and one of its
  messages, each named as shadow's.
- **SSSD's NSS protocol** (SSSD 2.10.2; its client under
  LGPL-3.0-or-later, its responder under GPL-3.0-or-later): `src/sssd.rs`
  restates the packets its clients and responder exchange -- a header's
  four numbers, the commands' numbers and their bodies -- as SSSD's
  `sss_cli.h` declares them, an interface (CONTRIBUTING §11), the client's
  `common.c` and `sss_subid.c` and the responder's `nss_protocol_pwent.c`
  and `nss_protocol_subid.c` read for their behaviour; no C of SSSD's is
  translated. `data/sssd/debian-13.tsv` is atomos's own
  recording of Debian 13's SSSD (`sssd-common` 2.10.1-2+deb13u1) answering
  atomos's questions, made by `crates/atomos-cli/tests/qemu/sssd.rs`.

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`): it is a shared part
the atomos Shell, conveyed under GPL-2.0-only, links -- a user's home by
`~user` and a user's name completed are read through it, the one reader of
the account databases (the coordinator, 2026-12-31 10:3x) -- and the GPL,
version 2, takes in MIT, not Apache-2.0 (the owner's decision
D-20261230-0011-4, its parts the coordinator's to set; CONTRIBUTING §11,
"A shared part offered under MIT as well"). Before the offer, every
file's origin was read, file by file (D-20261230-0011-3), as above.

    Copyright (c) The atomos authors
