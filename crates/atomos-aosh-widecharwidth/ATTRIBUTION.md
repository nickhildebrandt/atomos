# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| fish-shell | git+https://github.com/fish-shell/fish-shell | 4.10.0 | 4.10.0 | GPL-2.0-only AND LGPL-2.0-or-later AND MIT AND PSF-2.0 |

This crate is adopted code: fish's `crates/widecharwidth`, part of fish 4.10.0 (released 2026-12-21; the release tarball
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

### Its own licence

Its own licence, kept in `LICENSE` beside this file, is CC0-1.0
(widecharwidth's table generator); it is conveyed here as part of the
atomos Shell under GPL-2.0-only.

## What atomos changed

It is fish 4.10.0's `widecharwidth` crate under atomos's name, its items named by
atomos's rules (C-NAMES-1), each renamed item in `## Names`; its errors
typed (§6); and what else changed, each file's line in `## Files` says.

## Changes taken

None.

## Upstream tests

- `fish-shell:crates/widecharwidth/src/widechar_width.rs` -> `src/widechar_width.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `fish-shell` documentation examples: 0 -- upstream has none in these files

## Names

None.

## Not taken

None.

## Files

- `fish-shell:crates/widecharwidth/LICENSE` -> `LICENSE` -- unchanged, digest `be1a271c6228efd8855c612e2800360c8acd6c02a3c51d2a33c73ef132976704`
- `fish-shell:crates/widecharwidth/src/lib.rs` -> `src/lib.rs` -- unchanged but for format
- `fish-shell:crates/widecharwidth/src/widechar_width.rs` -> `src/widechar_width.rs` -- unchanged but for format
