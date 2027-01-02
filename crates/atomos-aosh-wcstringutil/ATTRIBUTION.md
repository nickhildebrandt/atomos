# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| fish-shell | git+https://github.com/fish-shell/fish-shell | 4.10.0 | 4.10.0 | GPL-2.0-only AND LGPL-2.0-or-later AND MIT AND PSF-2.0 |

This crate is adopted code: fish's `crates/wcstringutil`, part of fish 4.10.0 (released 2026-12-21; the release tarball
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

It is fish 4.10.0's `wcstringutil` crate under atomos's name, its items named by
atomos's rules (C-NAMES-1), each renamed item in `## Names`; its errors
typed (§6); and what else changed, each file's line in `## Files` says.

## Changes taken

- `fish-shell` issue 3584 -> `src/lib.rs` -- fuzzy matching that treats symbolic characters such as `-` and `_` as equal; `-` and `_` treated as equal in fuzzy matching
- `fish-shell` issue 3978 -> `src/lib.rs` -- a smartcase match ranked the same as a samecase match

## Upstream tests

- `fish-shell:crates/wcstringutil/src/lib.rs` -> `src/lib.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `fish-shell` documentation examples: 0 -- upstream has none in these files

## Names

- `fish-shell:crates/wcstringutil/src/lib.rs` `fuzzy_canonicalize` -> `src/lib.rs` `fuzzy_canonicalise`
- `fish-shell:crates/wcstringutil/src/lib.rs` `test_count_newlines` -> `src/lib.rs` `each_newline_counts_once`
- `fish-shell:crates/wcstringutil/src/lib.rs` `test_fuzzy_match` -> `src/lib.rs` `a_fuzzy_match_names_its_kind_and_its_case_folding`
- `fish-shell:crates/wcstringutil/src/lib.rs` `test_ifind_fuzzy` -> `src/lib.rs` `a_fuzzy_search_takes_dash_and_underscore_as_one`
- `fish-shell:crates/wcstringutil/src/lib.rs` `test_ifind` -> `src/lib.rs` `a_case_insensitive_search_finds_the_first_occurrence`
- `fish-shell:crates/wcstringutil/src/lib.rs` `test_join_strings` -> `src/lib.rs` `joining_puts_the_separator_between_each_two_strings`
- `fish-shell:crates/wcstringutil/src/lib.rs` `test_line_iterator` -> `src/lib.rs` `lines_are_the_stretches_between_newlines`
- `fish-shell:crates/wcstringutil/src/lib.rs` `test_split_string_tok` -> `src/lib.rs` `splitting_by_separator_runs_keeps_the_rest_in_the_last_field`
- `fish-shell:crates/wcstringutil/src/lib.rs` `test_string_prefixes_string_case_insensitive` -> `src/lib.rs` `a_case_insensitive_prefix_compares_full_lowercase_mappings`
- `fish-shell:crates/wcstringutil/src/lib.rs` `test_string_suffixes_string_case_insensitive` -> `src/lib.rs` `a_case_insensitive_suffix_compares_full_lowercase_mappings`
- `fish-shell:crates/wcstringutil/src/lib.rs` `test_trim` -> `src/lib.rs` `trimming_removes_the_given_characters_from_both_ends`

## Not taken

None.

## Files

- `fish-shell:crates/wcstringutil/src/lib.rs` -> `src/lib.rs` -- tests added that run every line (the prefix and suffix tests, the subsequence, the fuzzy match's kinds, the reading of a switch, the split's fields and limits, the cut with an ellipsis), and `truncate` to a length of nought answering no character where fish subtracted one from nought and panicked (a fault fish has too, mended): every line of the crate is held by a test; `#![forbid(unsafe_code)]` at its root, as a crate with no `unsafe` carries it (C-UNSAFE-1); `strip_executable_suffix` cut: it serves only Cygwin, and every other platform's code is cut; its items documented and named in British spelling, its `expect` and `unwrap` made constructions that cannot fail (`fish_wcwidth_visible` bounded at `isize::MAX`), `#[inline(always)]` made `#[inline]`, and its tests named as the sentences they prove, their macros functions, beside new tests of ranks, backslashes, visible widths and prefixes; not-forwarded: waits for the owner
