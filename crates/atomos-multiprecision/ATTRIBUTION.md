# Attribution

This crate, GNU GMP, MPFR and MPC behind a safe interface for the
Calculator of the atomos Desktop, is adopted from two crates by Trevor
Spiteri: **rug 1.28.1** (<https://gitlab.com/tspiteri/rug>, the `.crate`
of SHA-256 `de190ec858987c79cad4da30e19e546139b3339331282832af004d0ea7829639`)
and **gmp-mpfr-sys 1.6.8** (<https://gitlab.com/tspiteri/gmp-mpfr-sys>,
SHA-256 `60f8970a75c006bb2f8ae79c6768a116dd215fa8346a87aed99bf9d82ca43394`),
trimmed to what the Calculator counts with and restructured, as decision
0131 records. It is atomos code: held to every rule of atomos's own, not
offered back, and not kept compatible with either crate. Their upstream is
watched all the same, as decision 0125 watches adopted code
(`ci/adopted.tsv`, `cargo xtask adopted`, `ci/adopted.py watch`): the code follows rug 1.30.0,
read on 2026-12-20, and gmp-mpfr-sys 1.7.2, read on 2026-12-26 (see
[Releases read](#releases-read)); an advisory against either fails
the `deps` stage, and a later release is a dated work item, to be read for
what changed in the files named below.

## Releases read

rug 1.29.0 and 1.30.0 and gmp-mpfr-sys 1.7.0 and 1.7.1 were read on
2026-12-20, with nothing to take over (decision 0131, point 7).

**gmp-mpfr-sys 1.7.2** (read 2026-12-26) changes all three files named
below; none changes what this crate took, so nothing was taken over:

- `src/mpfr.rs` adds the constants `FLAGS_UNDERFLOW` to `FLAGS_DIVBY0`
  and `FLAGS_ALL` (MPFR's `MPFR_FLAGS_*`: 1, 2, 4, 8, 16 and 32, and
  their union) and a test of the flag functions: this crate declares no
  flag function and neither reads nor sets MPFR's flags (precondition
  MP-8), so a constant of them would be unused here.
- `src/gmp.rs`, `src/mpc.rs` and `src/mpfr.rs` mend links of their
  documentation to the libraries' manuals (`mpf_set_d`, `mpf_cmp`,
  `mpf_cmp_z`, `mpn_sub_n`, `mpn_mod_1`, `mpc_sub`, the `mpcr_` and
  `mpcb_` functions' section, `mpfr_fpif_export` and `mpfr_fpif_import`,
  `mpfr_flags_test`, `mpfr_exp_t`), and `src/mpc.rs` drops an unused
  import from its example: these change no declaration, layout or
  constant. Of those functions and types this crate declares `mpc_sub`,
  without such a link, and takes `mpfr_exp_t` as `c_long`, whose
  definition the release does not change; the rest it does not use.

## Licence

Both crates are licensed LGPL-3.0-or-later. Their notices, word for word
from the headers of their files at those versions:

    Copyright © 2016–2026 Trevor Spiteri        (rug 1.28.1)
    Copyright © 2017–2025 Trevor Spiteri        (gmp-mpfr-sys 1.6.8)

    This program is free software: you can redistribute it and/or modify it under
    the terms of the GNU Lesser General Public License as published by the Free
    Software Foundation, either version 3 of the License, or (at your option) any
    later version.

    This program is distributed in the hope that it will be useful, but WITHOUT
    ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
    FOR A PARTICULAR PURPOSE. See the GNU General Public License for more
    details.

    You should have received a copy of the GNU Lesser General Public License and
    a copy of the GNU General Public License along with this program. If not, see
    <https://www.gnu.org/licenses/>.

The LGPL version 3 is the GPL version 3 with additional permissions, and
section 7 of the GPL lets whoever conveys a copy remove them: this crate
conveys the code under the GPL-3.0-or-later alone, the licence of every
crate that links it (the Calculator's, decision 0103), and the licence's
text is in `LICENSES/GPL-3.0-or-later.txt`. The libraries themselves --
GNU GMP (LGPL-3.0-or-later or GPL-2.0-or-later), GNU MPFR and GNU MPC
(both LGPL-3.0-or-later) -- are Debian's, linked as shared objects and
never built or copied here.

## What was taken, file by file

Nothing was copied whole. What was taken is the knowledge of each type's
layout and of which library function each operation is, and the meaning of
each method the Calculator called; the code was written anew, to atomos's
names and rules, and checked against the libraries' manuals and headers.

- gmp-mpfr-sys `src/gmp.rs`, `src/mpfr.rs`, `src/mpc.rs` -> `raw`: the
  layouts of `mpz_t`, `mpq_t`, `mpfr_t` and `mpc_t` and the declarations
  of the 131 functions called, for Debian's amd64 (no build script: the
  header values the crate's build script found are constants, held by the
  tests of precondition MP-1).
- rug `src/ext/xmpz.rs`, `src/ext/xmpq.rs`, `src/ext/xmpfr.rs`,
  `src/ext/xmpc.rs` -> `raw`: which
  function an operation calls and how it is called in place.
- rug `src/integer/big.rs`, `src/integer/arith.rs` -> `integer`: reading
  and writing in a radix, the conversions, the operators' truncating
  division, the combinatorial and number-theoretic functions.
- rug `src/rational/big.rs`, `src/rational/arith.rs` -> `rational`.
- rug `src/float/big.rs`, `src/float/arith.rs` -> `float`: the integer
  parts as `mpfr_rint_*`, the conversions, the exponent, the root as
  `mpfr_rootn_ui`; the operators with a primitive operand
  (`mpfr_add_ui` and its kin) became exact operands of the general
  functions, which give the same result to the bit but for the sign of a
  zero result made with a zero integer (`mpfr_add_ui(-0, 0)` is -0, the
  general sum of -0 and +0 is +0).
- rug `src/complex/big.rs`, `src/complex/arith.rs` -> `complex`: MPC's
  functions of an integer or a real operand (`mpc_mul_si` and its kin)
  kept, as they treat the special values part by part.

Left out: everything the Calculator does not use -- random numbers,
`serde` and `borsh`, the `Mini` and `Small` types, the incomplete-value
types of rug's lazy evaluation (every operation here computes at the
precision it is given), the conversions through `az`, every rounding but to
the nearest (and toward minus infinity, where a float's floor is read as an
integer), and gmp-mpfr-sys's build of the libraries from its bundled
sources. The error, the text form of a float
(`Float::to_hexadecimal`), the reading of a text checked before a library
reads it, and the tests are atomos's own.
