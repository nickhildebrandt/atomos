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

### Its own licence

The binding is dual-licensed under the Unlicense and the MIT licence
("You may use this code under the terms of either license", its `COPYING`);
its `LICENSE-MIT`, `UNLICENSE` and `COPYING` are kept word for word beside
this file ("Copyright (c) 2017 Andrew Gallant"). atomos takes it under the
MIT licence and conveys it as part of the atomos Shell under GPL-2.0-only,
which MIT permits, the notice travelling with it.

## What atomos changed

It is fish's fork of rust-pcre2 under atomos's name: the 32-bit library
alone, which the Shell's regular expressions use; its `bytes` module and its
8- and 16-bit declarations are not taken; `pcre2-sys`'s binding is a module
of the crate; and what else changed, each file's line in `## Files` says.

## Changes taken

None.

## Upstream tests

- `rust-pcre2:pcre2-sys/src/tests.rs` -> `src/sys/tests.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `rust-pcre2:src/pool.rs` -> `src/pool.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `rust-pcre2:src/utf32.rs` -> `src/utf32.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `rust-pcre2` documentation examples: 7 -- kept in the files that carry them

## Names

None.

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

- `rust-pcre2:COPYING` -> `COPYING` -- unchanged, digest `e8e010edc29075f5e1be3e4d4b9113c65e2d189e37ad52b68b49be8d361d1228`
- `rust-pcre2:LICENSE-MIT` -> `LICENSE-MIT` -- unchanged, digest `8207de9b092b8117e075180993b64206b80b4790de501bbfd9bf954f9f2e5aca`
- `rust-pcre2:UNLICENSE` -> `UNLICENSE` -- unchanged, digest `d0bf49b69d60e1c32b3c1f9c054c2074b2d5311c7dd4fa62a24de6fe9bafcd53`
- `rust-pcre2:pcre2-sys/build.rs` -> `build.rs` -- the static build from bundled sources, its options and the 8-bit library cut, the base line's libpcre2-32 found by pkg-config alone: PCRE2 is linked dynamically and never built from bundled sources (CONTRIBUTING §3, decision 0300), and the Shell matches its text in 32-bit code units
- `rust-pcre2:pcre2-sys/src/bindings.rs` -> `src/sys/bindings.rs` -- unchanged but for format
- `rust-pcre2:pcre2-sys/src/lib.rs` -> `src/sys/mod.rs` -- unchanged but for names
- `rust-pcre2:pcre2-sys/src/tests.rs` -> `src/sys/tests.rs` -- the test moved from the 8-bit to the 32-bit library, its pattern and subject as UTF-32 code units: the 32-bit library is the one linked
- `rust-pcre2:src/error.rs` -> `src/error.rs` -- the error message read through the 32-bit library and decoded with a replacement character in place of `expect`: the 32-bit library is the one linked, and there is no `expect` outside tests
- `rust-pcre2:src/ffi.rs` -> `src/ffi.rs` -- the 8-bit code unit's `CodeUnitWidth8` and `name_table_entry_8` cut: the Shell matches UTF-32 text alone, so only the 32-bit library is linked
- `rust-pcre2:src/lib.rs` -> `src/lib.rs` -- the `bytes` module and the `utf32` feature's gate cut and the `pcre2-sys` binding taken in as the `sys` module: the Shell matches UTF-32 text alone, so only the 32-bit code unit is built and linked
- `rust-pcre2:src/pool.rs` -> `src/pool.rs` -- unchanged but for format
- `rust-pcre2:src/regex_impl.rs` -> `src/regex_impl.rs` -- the debug log of a failed JIT compilation cut: the crate drops the `log` dependency, and without the JIT the interpreter matches the same
- `rust-pcre2:src/utf32.rs` -> `src/utf32.rs` -- unchanged but for format
