# Attribution

`atomos-scan` is atomos's own. One part of it is taken from another
project: the data of CVSS 4.0's scoring in `src/cvss.rs`.

## The scoring of CVSS 4.0

The score of each of CVSS 4.0's 270 MacroVectors (`MACRO_VECTORS`), the most
severe vectors of each equivalence class (`EQ1_HIGHEST` to `EQ4_HIGHEST`)
and the depth of each class (`EQ1_DEPTH` to `EQ4_DEPTH`) are those of
FIRST's reference implementation of the specification,
<https://github.com/FIRSTdotorg/cvss-v4-calculator> -- `cvss_lookup.js`,
`max_composed.js` and `max_severity.js` of its main branch of 2026-12-22 --
written as Rust's constants of tenths. The computation that uses them is
atomos's, written from the specification and the reference's
`cvss_score.js` (decision 0287).

Those files carry the notice:

    Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
    SPDX-License-Identifier: BSD-2-Clause

and are licensed under the BSD 2-Clause licence, whose conditions and
disclaimer are in `LICENSES/BSD-2-Clause.txt`.

## The scores the tests hold it to

`data/cvss/scored.tsv` is vectors of OSV's archive of `crates.io` --
RustSec's (CC0-1.0) and the GitHub Advisory Database's (CC-BY-4.0) -- and
vectors drawn at random, each with the score Red Hat's `cvss` library
(LGPL-3.0-or-later) gives it, run apart and not taken in
(`data/cvss/make-scored.py`).
