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
Shell keeps fish's licence). Of atomos it links only shared parts offered
under MIT beside Apache-2.0 -- `atomos-syscall` and `atomos-syscall-process`,
its calls of the system -- since atomos's own licence, Apache-2.0, cannot
be joined with it (D-20261223-0532, as D-20261230-0011-4 amends it), and
nothing of atomos links it. Every file atomos changed carries, as section 2(a) of that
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

- `fish-shell:crates/common/src/lib.rs` `assert_sorted_by_name!::cmp_slice` -> `src/lib.rs` `compare_char_slices`
- `fish-shell:crates/common/src/lib.rs` `test_scope_guard` -> `src/lib.rs` `a_scope_guard_calls_its_callback_once_when_dropped`
- `fish-shell:crates/common/src/lib.rs` `test_scoped_cell` -> `src/lib.rs` `a_scoped_cell_change_ends_with_its_guard`
- `fish-shell:crates/common/src/lib.rs` `test_scoped_refcell` -> `src/lib.rs` `a_scoped_ref_cell_restores_a_field_and_a_whole_value`
- `fish-shell:crates/common/src/lib.rs` `test_truncate_at_nul` -> `src/lib.rs` `a_text_ends_at_its_first_nul`
- `fish-shell:crates/common/src/lib.rs` `control` -> `src/lib.rs` `a_control_escape_names_the_control_character_of_its_letter`

## Not taken

None.

## Files

- `fish-shell:crates/common/src/lib.rs` -> `src/lib.rs` -- the standard streams' borrowed descriptors (`STDIN_FD`, `STDOUT_FD`, `STDERR_FD`) cut for std's own streams, the terminal's foreground group kept and given back through atomos-syscall-process's calls, the console's terminal named by its link in `/proc/self/fd` as `ttyname` reads it, and `read_blocked` made atomos-syscall's `read` asked again by its `retry_on_intr`; the positions of the separators and variables of `unescape_string_internal` counted in the result as its braces' are, where fish counts them in the input, so that a comma of an outer brace pair is not taken for an inner pair's where escapes or `**` make the result shorter (a fault fish has too, mended; found by fuzzing, 2026-12-31); `escape_string_for_double_quotes` made in one pass of pushes, where fish inserts each backslash into the copy, quadratic in its length, so that a quoted command substitution's large output is escaped in linear time (a fault fish has too, mended; the Shell's security review S2, finding S2-06, 2026-12-31); `write_loop`'s retries parted from their call so that a test hands them the answers of a signal and of a full descriptor, `timef`'s count from the clock so that a test hands it a time before the epoch, and `is_console_session`'s answer from the standard input and the environment so that a test hands it each kind of terminal, a property test of every escape's round trip added; the Apple exception of `is_console_session` cut, and `help_section_exists` and `help_section!` cut: every other platform's code is cut, and the Shell's help is its commands' pages compiled into it, with no sections of a manual to name (D-20261227-1912-7); its items documented, its `Result`s written with both parameters, the escape styles' word refused by the typed `UnknownStyle`, derived by `thiserror` (§5d rule 22), in place of a bare text, its `unwrap`s made constructions that cannot fail (a byte's hexadecimal digits from `byte_to_hex`, a conversion's fallback that is never taken), the comparison of `assert_sorted_by_name!` the `const fn` `compare_char_slices` (its `cmp_i32` cut), a `Debug` for its scoped values, `#[expect]` on its three long functions and two flag records, the Shell's property-test helper `property`, moved from atomos-aosh-util (03-aoshrandleaf), named at its root from `src/properties.rs`, so that the crates of the Shell's tests draw their cases from it until 03-aoshu1rand moves them onto atomos-testkit, and its tests named as the sentences they prove, beside new tests of its escapes' round trips and documented forms, wildcards, braces, numeric and letter escapes, descriptors, the console's terminal, and the foreground group kept and given back; `is_console_session`'s terminal named by its link in `/proc/self/fd` alone, where `ttyname(3)` searches `/dev` when it cannot read that link (a machine of atomos's always has `/proc`); not-forwarded: waits for the owner
- own -> `src/properties.rs`
