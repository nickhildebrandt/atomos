# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gmp-mpfr-sys | crates.io | 1.6.8 | 1.7.2 | LGPL-3.0+ |
| rug | crates.io | 1.28.1 | 1.30.0 | LGPL-3.0+ |

This crate, GNU GMP, MPFR and MPC behind a safe interface for the
Calculator of the atomos Desktop, is adopted from two crates by Trevor
Spiteri: **rug 1.28.1** (<https://gitlab.com/tspiteri/rug>, the `.crate`
of SHA-256 `de190ec858987c79cad4da30e19e546139b3339331282832af004d0ea7829639`)
and **gmp-mpfr-sys 1.6.8** (<https://gitlab.com/tspiteri/gmp-mpfr-sys>,
SHA-256 `60f8970a75c006bb2f8ae79c6768a116dd215fa8346a87aed99bf9d82ca43394`),
trimmed to what the Calculator counts with and restructured, as decision
0131 records. It is atomos code: held to every rule of atomos's own, not
offered back, and not kept compatible with either crate. Their upstream is
watched all the same, as decision 0125 watches adopted code (`cargo xtask
adopted`): the code follows rug 1.30.0, read on 2026-12-20, and
gmp-mpfr-sys 1.7.2, read on 2026-12-26 (see
[Releases read](#releases-read)); an advisory against either fails the `deps` stage, and a later
release is a dated work item, to be read for what changed in the files
named below. The crate's origin is declared in its manifest's
`[package.metadata.atomos.origin]`, the upstream files it follows are
hashed in `ci/adopted/gmp-mpfr-sys.sha256` and `ci/adopted/rug.sha256`, and
stage 1's conformance rule C-ORIGIN-1 holds the three equal.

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

## What was taken

Nothing was copied whole. What was taken is the knowledge of each type's
layout and of which library function each operation is, and the meaning of
each method the Calculator called; the code was written anew, to atomos's
names and rules, and checked against the libraries' manuals and headers.

Left out: everything the Calculator does not use -- random numbers,
`serde` and `borsh`, the `Mini` and `Small` types, the incomplete-value
types of rug's lazy evaluation (every operation here computes at the
precision it is given), the conversions through `az`, every rounding but to
the nearest (and toward minus infinity, where a float's floor is read as an
integer), and gmp-mpfr-sys's build of the libraries from its bundled
sources. The error, the text form of a float
(`Float::to_hexadecimal`), the reading of a text checked before a library
reads it, and the tests are atomos's own.

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/<upstream>.units`).

- `gmp-mpfr-sys:src/C.rs` -- the C libraries' manuals, rendered as the crate's documentation; no code
- `gmp-mpfr-sys:src/internal_fields.md` -- the crate's note on the libraries' internal fields; no code
- `gmp-mpfr-sys:src/lib.rs` -- gmp-mpfr-sys's root and the header values its build script found; the crate's root is atomos's own, the header values constants held by the tests of precondition MP-1
- `rug:src/lib.rs` -- rug's root; the crate's root is atomos's own
- `rug:src/macros.rs` -- the macros rug writes its operator implementations with; the code taken was written anew without them
- `rug:src/misc.rs` -- rug's helpers of its own reading of text and of its conversions; the reading of a text here is atomos's own
- `rug:src/ops.rs` -- rug's traits of operations in place and from the left (`NegAssign`, `AddFrom` and their kin); the Calculator calls none
- `rug:src/ops_prim.rs` -- the operators between primitives and rug's traits; the Calculator calls none
- `rug:src/rand.rs` -- random numbers; the Calculator does not use them
- `rug:src/serdeize/` -- `serde` both ways; the Calculator does not use it

## Files

- `gmp-mpfr-sys:src/gmp.rs` -> `src/raw.rs` -- the layouts of `mpz_t` and `mpq_t` and the declarations of the GMP functions called (`raw`'s `extern` blocks, one for each library), for Debian's amd64; no build script: the header values the crate's build script found are constants, held by the tests of precondition MP-1
- `gmp-mpfr-sys:src/mpc.rs` -> `src/raw.rs` -- the layout of `mpc_t` and the declarations of the MPC functions called
- `gmp-mpfr-sys:src/mpfr.rs` -> `src/raw.rs` -- the layout of `mpfr_t` and the declarations of the MPFR functions called
- `rug:src/complex/arith.rs` -> `src/complex.rs` -- MPC's functions of an integer or a real operand (`mpc_mul_si` and its kin) kept, as they treat the special values part by part
- `rug:src/complex/big.rs` -> `src/complex.rs`
- `rug:src/ext/xmpc.rs` -> `src/raw.rs` -- which function an operation calls and how it is called in place
- `rug:src/ext/xmpfr.rs` -> `src/raw.rs` -- which function an operation calls and how it is called in place
- `rug:src/ext/xmpq.rs` -> `src/raw.rs` -- which function an operation calls and how it is called in place
- `rug:src/ext/xmpz.rs` -> `src/raw.rs` -- which function an operation calls and how it is called in place
- `rug:src/float/arith.rs` -> `src/float.rs` -- the operators with a primitive operand (`mpfr_add_ui` and its kin) became exact operands of the general functions, which give the same result to the bit but for the sign of a zero result made with a zero integer (`mpfr_add_ui(-0, 0)` is -0, the general sum of -0 and +0 is +0)
- `rug:src/float/big.rs` -> `src/float.rs` -- the integer parts as `mpfr_rint_*`, the conversions, the exponent, the root as `mpfr_rootn_ui`
- `rug:src/integer/arith.rs` -> `src/integer.rs` -- the operators' truncating division
- `rug:src/integer/big.rs` -> `src/integer.rs` -- reading and writing in a radix, the conversions, the combinatorial and number-theoretic functions
- `rug:src/rational/arith.rs` -> `src/rational.rs`
- `rug:src/rational/big.rs` -> `src/rational.rs`
- own -> `src/error.rs` -- what reading a number's text fails with
- own -> `src/hyperbola.rs` -- the inverse sine and its kin on the unit hyperbola, where MPC's loop never ends: their closed forms
- own -> `src/inverse_tangent.rs` -- the angle of the inverse tangent and its hyperbolic kin beyond the unit strip, which MPC misrounds: half an argument by MPFR in a loop of Ziv's
- own -> `src/lib.rs`
- own -> `src/logarithm.rs` -- the real part of the complex logarithm, `ln |z|`, by a loop of Ziv's, where MPC misrounds it
- own -> `src/power.rs` -- the complex powers whose modulus lies far beyond the exponent range or far below it, where MPC's loop never ends below it
