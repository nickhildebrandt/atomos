# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| libwacom | git+https://github.com/linuxwacom/libwacom | 2.20.1 | - | HPND-sell-variant |

The database this crate compiles in, `src/carried/tablets.rs` and
`src/carried/styli.rs`, is generated from the files of **libwacom 2.20.1**
(<https://github.com/linuxwacom/libwacom>), which this crate carries in
`data/libwacom/` byte for byte as the release's archive holds them: its
636 tablet files (`data/*.tablet`), its two stylus files (`data/*.stylus`),
its udev rules (`tools/65-libwacom.rules.in`) and its licence, `COPYING`.
The archive itself is carried as `data/libwacom.tar.xz`, for the oracle
test alone, which builds libwacom of it to hold the database to; nothing
built of it is shipped. The release's layouts (`data/layouts/*.svg`), its
programs and its library are not carried. `installed/65-libwacom.hwdb` is
libwacom's hardware database, written of the files by this crate as
libwacom's build writes it (`tools/libwacom-update-db.py`), its text
libwacom's; `installed/40-libwacom-aes.quirks` is atomos's own, for
libinput. `data/libwacom.release` records the release, where libwacom
publishes its archive and the archive's SHA-256 as GitHub publishes it
beside the release, which `cargo xtask tablets` checks an archive against
before it takes a file of it in; the archive's signature was checked by
hand when it was fetched (2026-12-28), by the key libwacom's release
manager signs with, `3C2C43D9447D5938EF4551EBE23B7E70B467F0BF`.
`data/libwacom.sha256` records each file's SHA-256, to which
`tests/carried.rs` holds it.

The files are Copyright © 2011 Red Hat, Inc., and libwacom's contributors,
and are used under libwacom's licence, the Historical Permission Notice and
Disclaimer in its sell variant (SPDX `HPND-sell-variant`; libwacom's
`meson.build` names it `HPND`), whose text is `data/libwacom/COPYING`: the
notice travels with the files, and with this attribution with the database
made of them. The crate's code is atomos's own, under Apache-2.0; it reads
the files as libwacom 2.20.1's `libwacom-database.c` reads them, and gives
what libinput 1.33.1 takes of them, without a line of either.
