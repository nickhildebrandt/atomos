# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| fish-shell | git+https://github.com/fish-shell/fish-shell | 4.10.0 | 4.10.0 | GPL-2.0-only AND LGPL-2.0-or-later AND MIT AND PSF-2.0 |

This crate is adopted code: fish's `crates/wgetopt`, part of fish 4.10.0 (released 2026-12-21; the release tarball
`https://github.com/fish-shell/fish-shell/releases/download/4.10.0/fish-4.10.0.tar.xz`,
SHA-256 `bb9e3147840f6160f0e45c495981ae78409e699df1f99df81f93f0b408482e98`),
"Copyright (C) 2005-2009 Axel Liljencrantz, Copyright (C) 2009- fish-shell
contributors", a
sub-crate of the atomos Shell (`atomos-aosh`), whose `ATTRIBUTION.md` says
what of fish was taken and cut, and why.

## Licence

fish is free software. Its `COPYING` says: "Most of fish is licensed
under the GNU General Public License version 2, and you can redistribute it
and/or modify it under the terms of the GNU GPL as published by the Free
Software Foundation. fish also includes software licensed under the Python
Software Foundation License version 2, the MIT license, and the GNU Library
General Public License version 2." The text of the GNU General Public
License, version 2, is kept word for word in the repository's
`LICENSES/GPL-2.0-only.txt`.

This crate is conveyed under the GNU Library General Public License,
version 2 or, at your option, any later version (`LGPL-2.0-or-later`).
Its source is the GNU C Library's getopt, rewritten in Rust, and keeps
that library's notice word for word at the head of `src/lib.rs`: "The GNU
C Library is free software; you can redistribute it and/or modify it
under the terms of the GNU Library General Public License as published by
the Free Software Foundation; either version 2 of the License, or (at
your option) any later version." It is the part of fish 4.10.0 its
`COPYING` names under the GNU Library General Public License version 2,
so the crate says that licence and not fish's GPL-2.0-only (the
coordinator's ruling of 2026-12-31 on the Shell's libraries). The text of
the GNU Library General Public License, version 2, is kept word for word
in the repository's `LICENSES/LGPL-2.0-or-later.txt`. The atomos Shell,
which links it, is conveyed under GPL-2.0-only, as section 3 of that
licence allows.

It links of atomos's crates, through atomos-aosh-widestring, only its
shared parts, each offered under MIT beside Apache-2.0 (D-20261223-0532
as D-20261230-0011-4 amends it), and nothing of atomos links it. Every
file atomos changed carries, as section 2(b) of that licence asks, a
notice that it was changed and the date; the list below marks each
changed file.

## What atomos changed

It is fish 4.10.0's `wgetopt` crate under atomos's name, its items named by
atomos's rules (C-NAMES-1), each renamed item in `## Names`; its errors
typed (§6); and what else changed, each file's line in `## Files` says.

## Changes taken

None.

## Upstream tests

- `fish-shell:crates/wgetopt/src/lib.rs` -> `src/lib.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `fish-shell` documentation examples: 0 -- upstream has none in these files

## Names

- `fish-shell:crates/wgetopt/src/lib.rs` `WGetopter::initialize` -> `src/lib.rs` `WGetopter::initialise`
- `fish-shell:crates/wgetopt/src/lib.rs` `WGetopter::initialized` -> `src/lib.rs` `WGetopter::initialised`
- `fish-shell:crates/wgetopt/src/lib.rs` `WGetopter::unrecognized_opt` -> `src/lib.rs` `WGetopter::unrecognised_opt`
- `fish-shell:crates/wgetopt/src/lib.rs` `test_exchange` -> `src/lib.rs` `exchanging_moves_the_skipped_non_options_after_the_options`
- `fish-shell:crates/wgetopt/src/lib.rs` `test_wgetopt` -> `src/lib.rs` `words_in_order_come_back_with_an_unknown_option_among_them`

## Not taken

None.

## Files

- `fish-shell:crates/wgetopt/src/lib.rs` -> `src/lib.rs` -- tests added of reading on after the options ended and of a bundle that goes on after an unknown option, and fish's test of words in order made to assert each option and word it reads: every line of the crate is held by a test; `#![forbid(unsafe_code)]` at its root, as a crate with no `unsafe` carries it (C-UNSAFE-1); `assert_matches!` replaced by `assert!(matches!(..))`: the crate drops the `assert_matches` dependency; its items documented and named in British spelling, `WGetopter`'s mixed fields kept, the scan's state private, under an `#[expect]` that says why, and its tests named as the sentences they prove, beside new tests of short and long options, the orderings and strict long options
