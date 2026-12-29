# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| rust-pcre2 | git+https://github.com/fish-shell/rust-pcre2 | 0.2.9-utf32 | 85b7afba1a9d9bd445779800e5bcafeb732e4421 | Unlicense OR MIT |

This crate is adopted code: fish's fork of Andrew Gallant's `pcre2`
binding, `rust-pcre2` at tag `0.2.9-utf32` (commit
`85b7afba1a9d9bd445779800e5bcafeb732e4421`), which adds matching on
UTF-32 text, the code unit the Shell holds its text in. No release of the
binding on crates.io matches UTF-32 text (`pcre2` 0.2.11 and `pcre2-sys`
0.2.10 have no such API), so the fork is taken in rather than depended on
(CONTRIBUTING §5d rule 47: no Git dependency, no fork). Its `pcre2-sys`
part is the module `sys`. PCRE2 itself is linked dynamically, the base
line's `libpcre2-32` (CONTRIBUTING §3, decision 0300); the bundled C
sources of PCRE2 and the 8-bit API are not taken.

## Licence

This crate is conveyed under the GNU General Public License, version 2
only (`GPL-2.0-only`), as part of the atomos Shell (D-20261223-0426), whose
`atomos-aosh` crate keeps fish's `COPYING` and licence text. It links
nothing of atomos, whose own licence, Apache-2.0, cannot be joined with it
(D-20261223-0532), and nothing of atomos links it. Every file atomos
changed carries a notice that it was changed and the date; the list below
marks each changed file.

## Its own licence

The binding is dual-licensed under the Unlicense and the MIT licence
("You may use this code under the terms of either license", its `COPYING`);
its `LICENSE-MIT`, `UNLICENSE` and `COPYING` are kept word for word beside
this file ("Copyright (c) 2017 Andrew Gallant"). atomos takes it under the
MIT licence and conveys it as part of the atomos Shell under GPL-2.0-only,
which MIT permits, the notice travelling with it.

## Not taken

What of its upstream the crates of the atomos Shell did not take, a unit
each, and why (CONTRIBUTING §5d rule 47; the units are
`ci/adopted/rust-pcre2.units`).

- `rust-pcre2:Cargo.toml` -- fish's manifest; the crates' manifests are atomos's
- `rust-pcre2:README.md` -- the binding's introduction
- `rust-pcre2:pcre2-sys/.gitignore` -- Git's ignore list
- `rust-pcre2:pcre2-sys/COPYING` -- the same text as the kept COPYING
- `rust-pcre2:pcre2-sys/Cargo.toml` -- the -sys crate's manifest; the binding is a module of this crate
- `rust-pcre2:pcre2-sys/LICENSE-MIT` -- the same text as the kept LICENSE-MIT
- `rust-pcre2:pcre2-sys/README.md` -- the -sys crate's introduction
- `rust-pcre2:pcre2-sys/UNLICENSE` -- the same text as the kept UNLICENSE
- `rust-pcre2:pcre2-sys/generate-bindings` -- a shell script that ran bindgen; the bindings are kept as generated
- `rust-pcre2:pcre2-sys/update-pcre2` -- a shell script that copied PCRE2's C sources in
- `rust-pcre2:pcre2-sys/upstream/` -- PCRE2's C sources; PCRE2 is linked dynamically, the base line's (CONTRIBUTING §3)
- `rust-pcre2:rustfmt.toml` -- the binding's formatting settings; atomos's rustfmt applies

## Files

- `rust-pcre2:COPYING` -> `COPYING`
- `rust-pcre2:LICENSE-MIT` -> `LICENSE-MIT`
- `rust-pcre2:UNLICENSE` -> `UNLICENSE`
- `rust-pcre2:pcre2-sys/build.rs` -> `build.rs` -- changed for atomos, the change notice in the file
- `rust-pcre2:src/error.rs` -> `src/error.rs` -- changed for atomos, the change notice in the file
- `rust-pcre2:src/ffi.rs` -> `src/ffi.rs` -- changed for atomos, the change notice in the file
- `rust-pcre2:src/lib.rs` -> `src/lib.rs` -- changed for atomos, the change notice in the file
- `rust-pcre2:src/pool.rs` -> `src/pool.rs` -- changed for atomos, the change notice in the file
- `rust-pcre2:src/regex_impl.rs` -> `src/regex_impl.rs` -- changed for atomos, the change notice in the file
- `rust-pcre2:pcre2-sys/src/bindings.rs` -> `src/sys/bindings.rs` -- changed for atomos, the change notice in the file
- `rust-pcre2:pcre2-sys/src/lib.rs` -> `src/sys/mod.rs` -- changed for atomos, the change notice in the file
- `rust-pcre2:pcre2-sys/src/tests.rs` -> `src/sys/tests.rs` -- changed for atomos, the change notice in the file
- `rust-pcre2:src/utf32.rs` -> `src/utf32.rs` -- changed for atomos, the change notice in the file
