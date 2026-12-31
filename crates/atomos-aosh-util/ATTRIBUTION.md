# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| fish-shell | git+https://github.com/fish-shell/fish-shell | 4.10.0 | 4.10.0 | GPL-2.0-only AND LGPL-2.0-or-later AND MIT AND PSF-2.0 |

This crate is adopted code: fish's `crates/util`, part of fish 4.10.0 (released 2026-12-21; the release tarball
`https://github.com/fish-shell/fish-shell/releases/download/4.10.0/fish-4.10.0.tar.xz`,
SHA-256 `bb9e3147840f6160f0e45c495981ae78409e699df1f99df81f93f0b408482e98`),
"Copyright (C) 2005-2009 Axel Liljencrantz, Copyright (C) 2009- fish-shell
contributors", a
sub-crate of the atomos Shell (`atomos-aosh`), whose `ATTRIBUTION.md` says
what of fish was taken and cut, and why.

## Licence

fish is free software. Its `COPYING`, kept word for word in the
`atomos-aosh` crate, says: "Most of fish is licensed under the GNU General
Public License version 2, and you can redistribute it and/or modify it
under the terms of the GNU GPL as published by the Free Software
Foundation. fish also includes software licensed under the Python Software
Foundation License version 2, the MIT license, and the GNU Library General
Public License version 2." Its full licensing information,
`doc_src/license.rst`, is kept word for word beside it, with the text of the
GNU General Public License, version 2.

This crate is conveyed under the GNU General Public License, version 2
only (`GPL-2.0-only`), as fish is (decision D-20261223-0426: the atomos
Shell keeps fish's licence). It links of atomos's crates, through
atomos-aosh-widestring, only its shared parts, each offered under MIT
beside Apache-2.0 (D-20261223-0532 as D-20261230-0011-4 amends it), and
nothing of atomos links it. Every file atomos changed carries, as section
2(a) of that licence asks, a notice that it was changed and the date; the
list below marks each changed file.

## What atomos changed

It is fish 4.10.0's `util` crate under atomos's name, its items named by
atomos's rules (C-NAMES-1), each renamed item in `## Names`; its errors
typed (§6); and what else changed, each file's line in `## Files` says.

## Changes taken

- `fish-shell` issue 5634 -> `src/lib.rs` -- dashes sorted after Z in natural sort order

## Upstream tests

- `fish-shell:crates/util/src/lib.rs` -> `src/lib.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `fish-shell` documentation examples: 0 -- upstream has none in these files

## Names

- `fish-shell:crates/util/src/lib.rs` `test_wcsfilecmp` -> `src/lib.rs` `file_names_compare_with_digit_runs_as_numbers_and_case_last`

## Not taken

None.

## Files

- `fish-shell:crates/util/src/lib.rs` -> `src/lib.rs` -- `perror`'s text the standard library's of the last system error instead of `strerror(3)` through `libc` and `nix`, so the crate has no `unsafe` (`forbid`) and no `nix` (D-20261230-0011), its line read back by a test after a failed call; the Shell's one property-test helper `property` taken in from atomos-aosh's `src/tests/prelude.rs` with rand's generator named beside it, so that every crate of the Shell draws its cases from it (the coordinator's ruling of 2026-12-30); its items documented, `get_time`'s microseconds taken by `try_from` and bounded at `i64::MAX` past some 292,000 years rather than wrapped, and counted apart from the clock so that a test hands it times on either side of the epoch and beyond the bound, the case of a character taken without an `unwrap`, `perror`'s use of standard error stated in an `#[expect]`, its macro a function, and its test named as the sentence it proves, beside new tests of glob order and the clock: there is no `unwrap` or `expect` and no unchecked cast outside tests (§6), a lint is lifted only with its reason (§5d rule 23), and tests are named by what they show; not-forwarded: waits for the owner
