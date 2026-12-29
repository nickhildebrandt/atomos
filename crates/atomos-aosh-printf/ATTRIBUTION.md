# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| fish-shell | git+https://github.com/fish-shell/fish-shell | 4.10.0 | 4.10.0 | GPL-2.0-only AND LGPL-2.0-or-later AND MIT AND PSF-2.0 |

This crate is adopted code: fish's `crates/printf`, part of fish 4.10.0 (released 2026-12-21; the release tarball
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

## Its own licence

Its own licence, kept in `LICENSE` beside this file, is the MIT licence of
the musl code it derives from; it is conveyed here as part of the atomos
Shell under GPL-2.0-only, which MIT permits, the notice travelling with it.

## Files

- `fish-shell:crates/printf/LICENSE` -> `LICENSE`
- `fish-shell:crates/printf/src/arg.rs` -> `src/arg.rs` -- changed for atomos, the change notice in the file
- `fish-shell:crates/printf/src/fmt_fp/decimal.rs` -> `src/fmt_fp/decimal.rs` -- changed for atomos, the change notice in the file
- `fish-shell:crates/printf/src/fmt_fp/mod.rs` -> `src/fmt_fp/mod.rs` -- changed for atomos, the change notice in the file
- `fish-shell:crates/printf/src/fmt_fp/tests.rs` -> `src/fmt_fp/tests.rs` -- changed for atomos, the change notice in the file
- `fish-shell:crates/printf/src/lib.rs` -> `src/lib.rs` -- changed for atomos, the change notice in the file
- `fish-shell:crates/printf/src/locale.rs` -> `src/locale.rs` -- changed for atomos, the change notice in the file
- `fish-shell:crates/printf/src/printf_impl.rs` -> `src/printf_impl.rs` -- changed for atomos, the change notice in the file
- `fish-shell:crates/printf/src/tests.rs` -> `src/tests.rs` -- changed for atomos, the change notice in the file
