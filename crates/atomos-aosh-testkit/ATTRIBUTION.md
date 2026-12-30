# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| fish-shell | git+https://github.com/fish-shell/fish-shell | 4.10.0 | 4.10.0 | GPL-2.0-only AND LGPL-2.0-or-later AND MIT AND PSF-2.0 |

This crate is the test kit of the atomos Shell (`atomos-aosh`). What of it
runs fish's own checks follows fish's own test runner and driver,
`tests/littlecheck.py` and `tests/test_driver.py` of fish 4.10.0 (released
2026-12-21; the release tarball
`https://github.com/fish-shell/fish-shell/releases/download/4.10.0/fish-4.10.0.tar.xz`,
SHA-256 `bb9e3147840f6160f0e45c495981ae78409e699df1f99df81f93f0b408482e98`),
"Copyright (C) 2005-2009 Axel Liljencrantz, Copyright (C) 2009- fish-shell
contributors", written anew in Rust; the Shell's `ATTRIBUTION.md` says
what became of fish's checks themselves.

## Licence

fish is free software. Its `COPYING`, kept word for word in the
`atomos-aosh` crate, says: "Most of fish is licensed under the GNU General
Public License version 2, and you can redistribute it and/or modify it
under the terms of the GNU GPL as published by the Free Software
Foundation. fish also includes software licensed under the Python Software
Foundation License version 2, the MIT license, and the GNU Library General
Public License version 2." Neither file this crate follows names a licence
of its own, so both are fish's GPL-2.0.

This crate is conveyed under the GNU General Public License, version 2
only (`GPL-2.0-only`), as fish is: what follows fish's runner keeps fish's
licence and stays in a crate that says so, and nothing of it goes into
atomos-testkit (the coordinator's ruling 4 of 2026-12-30). Every file that
follows one of fish's carries, as section 2(a) of that licence asks, a
notice that it was changed and the date. It is never shipped, and no crate
depends on it.

## What atomos changed

- fish's runner and driver are Python, which no atomos check is written in
  (decision 0200): the notation, the matching and the home they lay are
  written in Rust, the checks run on atomos's one harness of
  `harness = false` targets, each a test of its own.
- The expressions within `{{` and `}}` are the regex crate's, which has no
  look-around and no back-references; none of the kept checks uses either.
- Every check of behaviour the Shell keeps runs in every run: a `REQUIRES`
  that does not hold is a failure, not a skip, and `CI` is unset in each
  check's environment (REQ-SHELL-446).
- Its refusals are typed (§6), and its tests are named by what they show
  and laid out as atomos's are.

## Changes taken

None.

## Upstream tests

- `fish-shell` documentation examples: 0 -- upstream has none in these files

## Names

None.

## Not taken

None.

## Files

- `fish-shell:tests/littlecheck.py` -> `src/littlecheck.rs` -- its notation and its matching written in Rust, the regex crate's expressions in place of Python's, a `REQUIRES` that does not hold a failure rather than a skip, and its refusals typed: no atomos check is written in Python (decision 0200), and every check of behaviour the Shell keeps runs (REQ-SHELL-446)
- `fish-shell:tests/test_driver.py` -> `src/home.rs` -- the home its `makeenv` lays, written in Rust, with `CI` unset as well: no atomos check is written in Python (decision 0200), and every check of behaviour the Shell keeps runs (REQ-SHELL-446)
- `fish-shell:tests/test_driver.py` -> `tests/checks.rs` -- the run of each check written in Rust on atomos's one harness of `harness = false` targets, standard input an empty pipe and a check without `RUN` refused: no atomos check is written in Python (decision 0200)
- own -> `src/built.rs`
- own -> `src/lib.rs`
