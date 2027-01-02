# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| fish-shell | git+https://github.com/fish-shell/fish-shell | 4.10.0 | 4.10.0 | GPL-2.0-only AND LGPL-2.0-or-later AND MIT AND PSF-2.0 |

This crate is adopted code: fish's `crates/common`, part of fish 4.10.0 (released 2026-12-21; the release tarball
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
Shell keeps fish's licence). It links nothing of atomos, whose own licence,
Apache-2.0, cannot be joined with it (D-20261223-0532), and nothing of
atomos links it. Every file atomos changed carries, as section 2(a) of that
licence asks, a notice that it was changed and the date; the list below
marks each changed file.

## What atomos changed

It is fish 4.10.0's `common` crate under atomos's name, its items named by
atomos's rules (C-NAMES-1), each renamed item in `## Names`; its errors
typed (§6); and what else changed, each file's line in `## Files` says.

## Changes taken

- `fish-shell` issue 1107 -> `src/lib.rs` -- a `\U` escape capped at the largest Unicode code point
- `fish-shell` issue 1614 -> `src/lib.rs` -- the any-character wildcard escaped as `?`
- `fish-shell` issue 4632 -> `src/lib.rs` -- a brace with zero or one items taken as literal input
- `fish-shell` issue 4954 -> `src/lib.rs` -- an unbalanced closing brace in a partial token tolerated
- `fish-shell` issue 7060 -> `src/lib.rs` -- the terminal not stolen from another process group on exit

## Upstream tests

- `fish-shell:crates/common/src/lib.rs` -> `src/lib.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `fish-shell` documentation examples: 6 -- kept in the files that carry them

## Names

None.

## Not taken

None.

## Files

- `fish-shell:crates/common/src/lib.rs` -> `src/lib.rs` -- the Apple exception of `is_console_session` cut and `help_sections` read from the Shell crate's `share/`: every other platform's code is cut, and the Shell's `share/` lives in its own crate
