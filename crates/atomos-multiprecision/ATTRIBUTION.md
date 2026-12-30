# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gmp-mpfr-sys | crates.io | 1.6.8 | 1.7.3 | LGPL-3.0+ |
| rug | crates.io | 1.28.1 | 1.31.1 | LGPL-3.0+ |

This crate, GNU GMP, MPFR and MPC behind a safe interface for the
Calculator of the atomos Desktop, is adopted from two crates by Trevor
Spiteri: **rug 1.28.1** (<https://gitlab.com/tspiteri/rug>, the `.crate`
of SHA-256 `de190ec858987c79cad4da30e19e546139b3339331282832af004d0ea7829639`)
and **gmp-mpfr-sys 1.6.8** (<https://gitlab.com/tspiteri/gmp-mpfr-sys>,
SHA-256 `60f8970a75c006bb2f8ae79c6768a116dd215fa8346a87aed99bf9d82ca43394`),
trimmed to what the Calculator counts with and restructured, as decision
0131 records. It is atomos code: held to every rule of atomos's own, not
offered back, and not kept compatible with either crate.

Their upstream is watched all the same, as decision 0125 watches adopted
code (`cargo xtask __adopted`): the code follows rug 1.31.1 and
gmp-mpfr-sys 1.7.3, each read for what it changes in the files named
below (`## What atomos changed`); an advisory against either fails the
`deps` stage, and a later release is a work item of the watch, read for
what it changes in those files. The crate's origin is declared in its
manifest's `[package.metadata.atomos.origin]`, the upstream files it
follows are hashed in `ci/adopted/gmp-mpfr-sys.sha256` and
`ci/adopted/rug.sha256`, and stage 1's conformance rule C-ORIGIN-1 holds
the three equal.

## Licence

Both crates are licensed LGPL-3.0-or-later. Their notices, word for word
from the headers of their files at the versions taken and followed:

    Copyright © 2016–2026 Trevor Spiteri        (rug 1.28.1 and 1.31.1)
    Copyright © 2017–2025 Trevor Spiteri        (gmp-mpfr-sys 1.6.8)
    Copyright © 2017–2026 Trevor Spiteri        (gmp-mpfr-sys 1.7.3)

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

## What atomos changed

Nothing is copied whole. What is taken is the knowledge of each type's
layout and of which library function each operation is, and the meaning of
each method the Calculator calls; the code is written anew, to atomos's
names and rules, and checked against the libraries' manuals and headers.
Every call into the libraries is in `src/raw.rs`, safe to call, under the
preconditions MP-1 to MP-9 its documentation names, each with a test
(decision 0131, point 2); every other module says no `unsafe`. A thread
that made a float frees MPFR's caches as it ends (`mpfr_free_cache2`),
which rug leaves to its user, and a thread's first float refuses an MPFR
built without thread-local storage or with caches shared between threads.

Left out: everything the Calculator does not use -- random numbers,
`serde` and `borsh`, the `Mini` and `Small` types, the incomplete-value
types of rug's lazy evaluation (every operation here computes at the
precision it is given), the conversions through `az`, every rounding but to
the nearest (and toward minus infinity, where a float's floor is read as an
integer), MPFR's exception flags, and gmp-mpfr-sys's build of the libraries
from its bundled sources. The error, the text form of a float
(`Float::to_hexadecimal`), the reading of a text checked before a library
reads it, and the tests are atomos's own.

### Releases read after the ones taken

- rug 1.29.0 and 1.30.0 and gmp-mpfr-sys 1.7.0 and 1.7.1 are read, with
  nothing to take over (decision 0131, point 7).
- **gmp-mpfr-sys 1.7.2** changes all three files named below, none of it
  in what this crate took. `src/mpfr.rs` adds the constants
  `FLAGS_UNDERFLOW` to `FLAGS_DIVBY0` and `FLAGS_ALL` (MPFR's
  `MPFR_FLAGS_*`: 1, 2, 4, 8, 16 and 32, and their union) and a test of
  the flag functions: this crate declares no flag function and neither
  reads nor sets MPFR's flags (precondition MP-8), so a constant of them
  would be unused here. `src/gmp.rs`, `src/mpc.rs` and `src/mpfr.rs` mend
  links of their documentation to the libraries' manuals (`mpf_set_d`,
  `mpf_cmp`, `mpf_cmp_z`, `mpn_sub_n`, `mpn_mod_1`, `mpc_sub`, the `mpcr_`
  and `mpcb_` functions' section, `mpfr_fpif_export` and
  `mpfr_fpif_import`, `mpfr_flags_test`, `mpfr_exp_t`), and `src/mpc.rs`
  drops an unused import from its example: these change no declaration,
  layout or constant. Of those functions and types this crate declares
  `mpc_sub`, without such a link, and takes `mpfr_exp_t` as `c_long`,
  whose definition the release does not change; the rest it does not use.
- **gmp-mpfr-sys 1.7.3** changes only the formatting of the documentation
  it embeds: in the files named below, the links of the documentation of
  `mpq_numref_const`, `mpq_denref_const` (`src/gmp.rs`), `realref_const`
  and `imagref_const` (`src/mpc.rs`), functions this crate does not
  declare; no declaration, layout or constant changes.
- **rug 1.31.0** adds the `FloatExt64` trait, MPFR's flags as
  `float::Flags`, and mends the `Mini` types' pointers, all in files this
  crate does not follow (`src/float/long64.rs`, `src/float/mod.rs`,
  `src/*/mini.rs`); in the files named below it only writes `az`'s
  conversions as functions (`strict_cast(x)` for `x.strict_cast()`, one
  expression of `src/float/big.rs` reflowed with it), and this crate
  converts without `az`.
- **rug 1.31.1** mends `Float::as_shr` and `FloatExt64::as_shr_64`, which
  gave infinity on underflow and zero on overflow (`src/float/big.rs` and
  `src/float/long64.rs`): they shift a borrowed float by writing its
  exponent field. This crate has no such shift:
  `Float::scaled_by_power_of_two` is MPFR's `mpfr_mul_2si` (`raw::float_scale`), which rounds to zero or
  to infinity past the exponent range as MPFR does, so the class of the
  defect does not arise here and nothing is taken over.

## Changes taken

None.

## Upstream tests

rug's tests are `#[test]` functions in its `src/`: 160 in 41 files at
1.31.1, the version followed -- the 151 of 1.28.1, the version taken, and
nine since (`check_mini_ops` of the four `arith.rs` files in 1.30.0,
and in `src/float/tests.rs` `check_flags` in 1.31.0 and the four
`as_shl`/`as_shr` overflow checks in 1.31.1). gmp-mpfr-sys's are nine
`#[test]` functions in the three files followed. Each is listed with its
fate below: ported, replaced by the atomos test named, or not ported and
why; the property tests inside `proptest!` blocks, which a line cannot
name, are named by their file.

### rug

- `rug:src/complex/arith.rs` `check_neg` -> `tests/complex.rs` `the_arithmetic_of_exact_cases_is_exact` -- replaced: negation part by part, by exact cases
- `rug:src/complex/arith.rs` `check_ref_op` -- not ported: rug's operators by value and by reference; the crate's `Complex` has no operators, each operation a method naming its precision (decision 0131, point 3)
- `rug:src/complex/arith.rs` `check_arith_others` -> `tests/complex.rs` `a_special_value_is_treated_part_by_part_by_the_real_operations` -- replaced: of rug's operators with a primitive or real operand the crate keeps MPC's functions of one as methods (`product_by_integer` and its kin), held here to their part-by-part special values
- `rug:src/complex/arith.rs` `check_pow` -> `tests/complex.rs` `the_arithmetic_of_exact_cases_is_exact` -- replaced: a power by a complex, an integer and a real exponent, by exact cases
- `rug:src/complex/arith.rs` `check_pow_int` -> `tests/complex.rs` `the_arithmetic_of_exact_cases_is_exact` -- replaced: a power by an integer exponent, positive and negative, by exact cases
- `rug:src/complex/arith.rs` `check_shift_u_s` -- not ported: shifts by a power of two, which the crate's `Complex` does not have; the Calculator scales no complex number
- `rug:src/complex/arith.rs` `check_mini_ops` -- not ported: operators with `MiniComplex`, a type the crate does not keep
- `rug:src/complex/borsh.rs` -- not ported: `borsh` serialisation, not kept (`## Not taken`: `rug:src/serdeize/`, and the Calculator stores a float as the text of `Float::to_hexadecimal`)
- `rug:src/complex/cmp.rs` -- not ported: a complex number compared with primitives; the crate's `Complex` compares with nothing, the Calculator compares its parts as `Float`s
- `rug:src/complex/mini.rs` -- not ported: `MiniComplex`, not kept
- `rug:src/complex/ord.rs` -- not ported: `OrdComplex`, rug's total order of complex numbers, not kept
- `rug:src/complex/serde.rs` -- not ported: `serde`, not kept (`## Not taken`: `rug:src/serdeize/`)
- `rug:src/complex/small.rs` -- not ported: `SmallComplex`, not kept
- `rug:src/complex/tests.rs` `check_from_str` -- not ported: reading a complex number's text, which the crate does not do; the Calculator reads its parts as `Float`s
- `rug:src/complex/tests.rs` `check_formatting` -- not ported: rug's `Display` and radix formats of a complex number; the crate writes a complex number by `Debug` alone and its parts by `Float::to_hexadecimal`
- `rug:src/complex/tests.rs` `check_nanflag` -- not ported: MPFR's NaN flag, which the crate neither reads nor sets (precondition MP-8)
- `rug:src/complex/tests.rs` `check_sum_dot` -- not ported: rug's `Sum` and dot product over iterators, not kept
- `rug:src/complex/tests.rs` `check_unwind_safety` -- not ported: rug's `mutate_real_imag`, which lends both parts to a closure; the crate's parts are moved in whole and out whole, held by `tests/complex.rs` `parts_moved_in_keep_their_precisions_and_move_out_whole`
- `rug:src/complex/traits.rs` `check_assign` -- not ported: rug's `Assign` trait, not kept; a value is made by its constructor
- `rug:src/complex/traits.rs` `check_from` -> `tests/complex.rs` `parts_moved_in_keep_their_precisions_and_move_out_whole` -- replaced: a complex number of a real part and of two parts
- `rug:src/ext/xmpq.rs` -- not ported: its eight tests check rug's functions of a fraction and an integer or a primitive (`mpq_add_z` and its kin); the crate keeps the operations of two fractions alone (decision 0131, point 4), held by `tests/rational.rs`'s property `arithmetic_is_that_of_fractions_of_i128`
- `rug:src/float/arith.rs` `check_ref_op` -- not ported: rug's operators by value and by reference; the crate's `Float` has no arithmetic operator but negation, each operation a method naming its precision (decision 0131, point 3)
- `rug:src/float/arith.rs` `check_arith_others` -> `src/raw.rs` `a_zero_integer_operand_is_unsigned_in_mpfr_and_plus_zero_here` -- replaced: the mixed functions rug reaches by operators with a primitive operand, here an exact operand of the general function; `src/raw.rs`'s property `an_exact_operand_gives_what_mpfr_s_integer_and_double_functions_give` holds the two equal to the bit
- `rug:src/float/arith.rs` `check_shift_u_s` -- not ported: shifts by operators; the crate scales by `Float::scaled_by_power_of_two`, held by `tests/rounding.rs` `every_row_of_the_independent_oracle_holds`
- `rug:src/float/arith.rs` `check_mini_ops` -- not ported: operators with `MiniFloat`, not kept
- `rug:src/float/arith.rs` `check_issue_85` -- not ported: a `Rational` divided by a `Float`, an operation of two types the crate does not have; a fraction is made a float first (`Float::with_rational`)
- `rug:src/float/big.rs` `check_ieee_storage_bits` -- not ported: the storage width of IEEE 754's interchange formats, for rug's `subnormalize_ieee`, which the crate does not keep
- `rug:src/float/borsh.rs` -- not ported: `borsh`, not kept
- `rug:src/float/casts.rs` -- not ported: its three tests check rug's conversions through `az` (to and from every primitive, `f16` among them); the crate converts by `From` and `to_f64`, `to_f32` and `to_integer`, held by `tests/float.rs` `the_primitive_numbers_convert_exactly_at_their_own_precision`
- `rug:src/float/cmp.rs` -- not ported: a float compared with primitives; the crate compares two floats alone, a primitive made a float exactly by `From`
- `rug:src/float/mini.rs` -- not ported: `MiniFloat`, not kept
- `rug:src/float/ord.rs` -- not ported: `OrdFloat`, rug's total order and hash of floats, not kept
- `rug:src/float/serde.rs` -- not ported: `serde`, not kept
- `rug:src/float/small.rs` -- not ported: `SmallFloat`, not kept
- `rug:src/float/tests.rs` `check_from_str` -> `tests/float.rs` `a_hexadecimal_text_of_another_form_is_refused_before_mpfr_reads_it`, `tests/float.rs` `a_text_beyond_the_exponent_range_is_refused_and_one_within_it_read` -- replaced: the crate reads the hexadecimal text `Float::to_hexadecimal` writes, and refuses every other form before MPFR reads it (decision 0131, point 5)
- `rug:src/float/tests.rs` `check_clamping` -- not ported: `Float::clamp`, not kept
- `rug:src/float/tests.rs` `check_clamping_panic` -- not ported: `Float::clamp`, not kept
- `rug:src/float/tests.rs` `check_formatting` -> `tests/float.rs` `the_hexadecimal_text_is_mpfr_s_digits_with_the_exponent_of_sixteen` -- replaced: the crate's one text of a float (decision 0131, point 6), not rug's formats
- `rug:src/float/tests.rs` `check_assumptions` -> `src/raw.rs` `the_structures_are_laid_out_as_the_headers_lay_them_mp_1` -- replaced: the sizes the crate assumes of the libraries' structures (precondition MP-1)
- `rug:src/float/tests.rs` `check_i_pow_u` -- not ported: `Float::i_pow_u`, not kept; a power is `Float::power_by_integer`, held by `tests/rounding.rs` `every_row_of_the_independent_oracle_holds`
- `rug:src/float/tests.rs` `check_nanflag` -- not ported: MPFR's NaN flag, which the crate neither reads nor sets (precondition MP-8)
- `rug:src/float/tests.rs` `check_nan_random_bits` -- not ported: random floats, not kept
- `rug:src/float/tests.rs` `check_sum_dot` -- not ported: rug's `Sum` and dot product over iterators, not kept
- `rug:src/float/tests.rs` `check_issue_56` -- not ported: `to_f32_round` with a rounding other than the nearest; the crate's `to_f32` rounds to the nearest alone
- `rug:src/float/tests.rs` `check_remainder_quo31` -- not ported: `Float::remainder_quo31`, not kept
- `rug:src/float/tests.rs` `check_subnormalize_tiny` -- not ported: `Float::subnormalize`, not kept; the crate's floats have MPFR's exponent range, not IEEE 754's
- `rug:src/float/tests.rs` `check_flags` -- not ported: MPFR's exception flags, which the crate neither reads nor sets (precondition MP-8)
- `rug:src/float/tests.rs` `check_as_shl_overflow_underflow` -- not ported: `Float::as_shl`, a borrowed shift the crate does not keep (`## What atomos changed`, rug 1.31.1)
- `rug:src/float/tests.rs` `check_as_shr_overflow_underflow` -- not ported: `Float::as_shr`, a borrowed shift the crate does not keep (`## What atomos changed`, rug 1.31.1)
- `rug:src/float/tests.rs` `check_as_shl_64_overflow_underflow` -- not ported: `FloatExt64`, not kept
- `rug:src/float/tests.rs` `check_as_shr_64_overflow_underflow` -- not ported: `FloatExt64`, not kept
- `rug:src/float/traits.rs` `check_assign` -- not ported: rug's `Assign` trait, not kept
- `rug:src/float/traits.rs` `check_fallible_conversions` -- not ported: `TryFrom` of a float into primitives through `az`, not kept; the crate's `to_integer` and `floor_to_u32` answer none where no value is, held by `tests/float.rs` `a_floor_to_u32_saturates_and_refuses_nan`
- `rug:src/integer/arith.rs` `check_arith` -> `tests/integer.rs` -- replaced: the property `arithmetic_is_that_of_i128` holds every operator to the primitive's
- `rug:src/integer/arith.rs` `check_arith_u_s` -- not ported: operators between an integer and a primitive; the crate makes a primitive an `Integer` by `From` (decision 0131, point 4)
- `rug:src/integer/arith.rs` `check_ref_op` -> `tests/integer.rs` `every_form_of_an_operator_gives_the_same_value` -- replaced: the four forms of each operator, by value and by reference
- `rug:src/integer/arith.rs` `check_shift_u_s` -- not ported: shifts by operators, which the crate's `Integer` does not have; a power of two is `Integer::power_of_two`
- `rug:src/integer/arith.rs` `check_mini_ops` -- not ported: operators with `MiniInteger`, not kept
- `rug:src/integer/arith.rs` `check_addmul` -- not ported: rug's fused multiply-add of incomplete values, not kept
- `rug:src/integer/arith.rs` `check_submul` -- not ported: rug's fused multiply-subtract of incomplete values, not kept
- `rug:src/integer/borsh.rs` -- not ported: `borsh`, not kept
- `rug:src/integer/casts.rs` -- not ported: its four tests check rug's conversions through `az`; the crate converts by `From` and `to_i64`, `to_u64` and `to_u32`, held by `tests/integer.rs` `the_primitive_integers_convert_exactly`
- `rug:src/integer/cmp.rs` `check_cmp_u_s` -> `tests/integer.rs` `an_integer_compares_with_an_i64` -- replaced: the one primitive an integer compares with is `i64`
- `rug:src/integer/cmp.rs` `check_cmp_f` -- not ported: an integer compared with a float, which the crate does not do; the Calculator compares two floats
- `rug:src/integer/division.rs` -- not ported: its five tests check rug's divisions rounding toward zero, up, down and Euclid's, and of a primitive divisor; the crate's division is the operators' alone, truncating as the primitive integers', held by `tests/integer.rs`'s property `arithmetic_is_that_of_i128`
- `rug:src/integer/mini.rs` -- not ported: `MiniInteger`, not kept
- `rug:src/integer/serde.rs` -- not ported: `serde`, not kept
- `rug:src/integer/small.rs` -- not ported: `SmallInteger`, not kept
- `rug:src/integer/tests.rs` `check_int_conversions` -> `tests/integer.rs` `the_primitive_integers_convert_exactly` -- replaced: the crate's conversions are exact or answer none, without rug's wrapping ones
- `rug:src/integer/tests.rs` `check_option_conversion` -- not ported: rug's conversions of an `Option` of a primitive, not kept
- `rug:src/integer/tests.rs` `check_float_conversions` -- not ported: an integer to and from a primitive float; the crate makes an integer of a float by `Float::to_integer`, held by `tests/float.rs` `the_primitive_numbers_convert_exactly_at_their_own_precision`
- `rug:src/integer/tests.rs` `check_from_str` -> `tests/integer.rs` `a_text_is_read_in_its_radix_with_an_optional_sign`, `tests/integer.rs` `a_radix_beyond_thirty_six_panics_as_the_primitive_integers_do` -- replaced: `Integer::read`, its sign and alphabet checked before GMP reads it (decision 0131, point 5)
- `rug:src/integer/tests.rs` `check_formatting` -> `tests/integer.rs` -- replaced: `Display` and `to_string_radix`, by the property `a_text_written_in_any_radix_reads_back`
- `rug:src/integer/tests.rs` `check_to_digits_bool` -- not ported: `Integer::to_digits`, not kept
- `rug:src/integer/tests.rs` `check_from_digits_bool` -- not ported: `Integer::from_digits`, not kept
- `rug:src/integer/tests.rs` `check_to_digits_u8` -- not ported: `Integer::to_digits`, not kept
- `rug:src/integer/tests.rs` `check_from_digits_u8` -- not ported: `Integer::from_digits`, not kept
- `rug:src/integer/tests.rs` `check_from_digits_resize` -- not ported: `Integer::from_digits`, not kept
- `rug:src/integer/tests.rs` `check_to_digits_u16` -- not ported: `Integer::to_digits`, not kept
- `rug:src/integer/tests.rs` `check_from_digits_u16` -- not ported: `Integer::from_digits`, not kept
- `rug:src/integer/tests.rs` `check_to_digits_u128` -- not ported: `Integer::to_digits`, not kept; an integer of a `u128` is `From`, held by `tests/integer.rs` `the_primitive_integers_convert_exactly`
- `rug:src/integer/tests.rs` `check_from_digits_u128` -- not ported: `Integer::from_digits`, not kept
- `rug:src/integer/tests.rs` `check_sum_dot_product` -- not ported: rug's `Sum`, `Product` and dot product over iterators, not kept
- `rug:src/integer/tests.rs` `check_shrink` -- not ported: `Integer::capacity` and `shrink_to`, not kept; the crate does not expose GMP's allocation
- `rug:src/integer/tests.rs` `incomplete_issue_69` -- not ported: rug's incomplete values, not kept (decision 0131, point 3)
- `rug:src/integer/tests.rs` `incomplete_issue_69_rand` -- not ported: rug's incomplete values and random numbers, not kept
- `rug:src/integer/traits.rs` `check_assign` -- not ported: rug's `Assign` trait, not kept
- `rug:src/integer/traits.rs` `check_fallible_conversions` -> `tests/integer.rs` `the_primitive_integers_convert_exactly` -- replaced: `to_i64`, `to_u64` and `to_u32` answer none beyond the type's range
- `rug:src/rand.rs` -- not ported: random numbers, not kept (`## Not taken`: `rug:src/rand.rs`)
- `rug:src/rational/arith.rs` `check_ref_op` -> `tests/rational.rs` `every_form_of_an_operator_gives_the_same_value` -- replaced: the four forms of each operator, by value and by reference
- `rug:src/rational/arith.rs` `check_arith_int` -- not ported: operators between a fraction and an `Integer`; the crate makes an integer a fraction by `From` first (decision 0131, point 4)
- `rug:src/rational/arith.rs` `check_neg_pow` -> `tests/rational.rs` `a_power_and_a_reciprocal_stay_in_their_lowest_terms` -- replaced: the crate's `Rational::power` takes a natural exponent, a negative one being its `reciprocal`
- `rug:src/rational/arith.rs` `check_arith_u_s` -- not ported: operators between a fraction and a primitive, not kept (decision 0131, point 4)
- `rug:src/rational/arith.rs` `check_mini_ops` -- not ported: operators with `MiniRational`, not kept
- `rug:src/rational/arith.rs` `check_shift_u_s` -- not ported: shifts by operators, which the crate's `Rational` does not have
- `rug:src/rational/borsh.rs` -- not ported: `borsh`, not kept
- `rug:src/rational/casts.rs` -- not ported: its five tests check a fraction's conversions to and from primitives and floats through `az`; the crate's `Rational` converts from integers by `From` alone, and to a float by `Float::with_rational`, held by `tests/float.rs` `an_integer_and_a_fraction_are_rounded_to_the_nearest`
- `rug:src/rational/cmp.rs` -- not ported: a fraction compared with primitives, tuples and floats; the crate compares two fractions alone
- `rug:src/rational/mini.rs` -- not ported: `MiniRational`, not kept
- `rug:src/rational/serde.rs` -- not ported: `serde`, not kept
- `rug:src/rational/small.rs` -- not ported: `SmallRational`, not kept
- `rug:src/rational/tests.rs` `check_fract_trunc` -- not ported: a fraction's integer and fractional parts, which the crate's `Rational` does not have; the Calculator takes them of a `Float`
- `rug:src/rational/tests.rs` `check_fract_ceil` -- not ported: as `check_fract_trunc`
- `rug:src/rational/tests.rs` `check_fract_floor` -- not ported: as `check_fract_trunc`
- `rug:src/rational/tests.rs` `check_fract_round` -- not ported: as `check_fract_trunc`
- `rug:src/rational/tests.rs` `check_from_str` -> `tests/rational.rs` `a_text_is_read_as_display_writes_it` -- replaced: `Rational::read`, decimal alone (decision 0131, point 5)
- `rug:src/rational/tests.rs` `check_formatting` -> `tests/rational.rs` `a_fraction_is_made_and_written_in_its_lowest_terms` -- replaced: `Display`, in decimal alone
- `rug:src/rational/tests.rs` `check_sum_dot_product` -- not ported: rug's `Sum`, `Product` and dot product over iterators, not kept
- `rug:src/rational/tests.rs` `check_issue_47_unwind_safety` -- not ported: rug's `mutate_numer_denom`, which lends both parts to a closure, not kept; a fraction is made whole, held by `src/raw.rs` `a_rational_is_kept_in_its_lowest_terms_with_a_positive_denominator_mp_9`
- `rug:src/rational/tests.rs` `check_issue_49_unwind_safety` -- not ported: as `check_issue_47_unwind_safety`
- `rug:src/rational/traits.rs` `check_assign` -- not ported: rug's `Assign` trait, not kept
- `rug:src/rational/traits.rs` `check_fallible_conversions` -- not ported: `TryFrom` of a fraction into primitives, not kept
- `rug` documentation examples: 974 -- not ported: the examples of the four files followed that carry them (`src/complex/big.rs` 179, `src/float/big.rs` 480, `src/integer/big.rs` 219, `src/rational/big.rs` 96, at 1.31.1) show rug's interface -- `with_val`, incomplete values, operators with primitives, `Assign` -- which the crate does not keep; the crate documents its own interface by one example, in `src/lib.rs`, and each function it keeps is held by the tests above and by `tests/rounding.rs`'s independent oracle

### gmp-mpfr-sys

- `gmp-mpfr-sys:src/gmp.rs` `check_mpq_num_den_offsets` -> `src/raw.rs` `the_structures_are_laid_out_as_the_headers_lay_them_mp_1` -- replaced: the layout of `mpq_t`, its two integers, as `gmp.h` lays it out
- `gmp-mpfr-sys:src/gmp.rs` `check_limb_size` -> `src/raw.rs` `the_structures_are_laid_out_as_the_headers_lay_them_mp_1` -- replaced: a limb of 64 bits, Debian's amd64
- `gmp-mpfr-sys:src/gmp.rs` `check_version` -> `src/raw.rs` `the_libraries_are_the_major_versions_whose_abi_is_declared_mp_1` -- replaced: the linked library's major version, where gmp-mpfr-sys checks the one it built
- `gmp-mpfr-sys:src/mpc.rs` `check_real_imag_offsets` -> `src/raw.rs` `the_structures_are_laid_out_as_the_headers_lay_them_mp_1` -- replaced: the layout of `mpc_t`, its two floats
- `gmp-mpfr-sys:src/mpc.rs` `check_version` -> `src/raw.rs` `the_libraries_are_the_major_versions_whose_abi_is_declared_mp_1` -- replaced: the linked library's major version
- `gmp-mpfr-sys:src/mpfr.rs` `check_version` -> `src/raw.rs` `the_libraries_are_the_major_versions_whose_abi_is_declared_mp_1` -- replaced: the linked library's major version
- `gmp-mpfr-sys:src/mpfr.rs` `check_round_nearest_away` -- not ported: MPFR's rounding to the nearest away from zero (`mpfr_round_nearest_away`), not kept; the crate rounds to the nearest, ties to even, alone
- `gmp-mpfr-sys:src/mpfr.rs` `check_decl_init` -- not ported: `MPFR_DECL_INIT`, a float in storage of the caller's, not kept; every float of the crate is made by `mpfr_init2` and cleared once (precondition MP-2)
- `gmp-mpfr-sys:src/mpfr.rs` `check_flags` -- not ported: MPFR's exception flags, which the crate neither reads nor sets (precondition MP-8)
- `gmp-mpfr-sys` documentation examples: 4 -- not ported: the module documentation's examples of `src/gmp.rs` (1), `src/mpfr.rs` (2) and `src/mpc.rs` (1) call the libraries through gmp-mpfr-sys's `unsafe` interface, which the crate does not hand out; its one example, in `src/lib.rs`, shows the safe interface

## Names

The renames of the files below. gmp-mpfr-sys declares MPFR's and MPC's
functions without their prefix (`mpfr::init2`); the crate declares them by
`mpfr.h`'s and `mpc.h`'s own names, the symbols it links. GMP's it declares
by `gmp.h`'s names, as gmp-mpfr-sys does, which atomos's naming would
spell out in words were they not the C ABI's. The safe types' methods are
named in words (decision 0131).

### gmp-mpfr-sys

- `gmp-mpfr-sys:src/gmp.rs` `mpz_t` -> `src/raw.rs` `Integer`
- `gmp-mpfr-sys:src/gmp.rs` `mpz_t::alloc` -> `src/raw.rs` `Integer::allocated` -- the field `gmp.h`'s `_mp_alloc`
- `gmp-mpfr-sys:src/gmp.rs` `mpz_t::d` -> `src/raw.rs` `Integer::limbs` -- the field `gmp.h`'s `_mp_d`
- `gmp-mpfr-sys:src/gmp.rs` `mpq_t` -> `src/raw.rs` `Rational`
- `gmp-mpfr-sys:src/gmp.rs` `mpq_t::num` -> `src/raw.rs` `Rational::numerator` -- the field `gmp.h`'s `_mp_num`
- `gmp-mpfr-sys:src/gmp.rs` `mpq_t::den` -> `src/raw.rs` `Rational::denominator` -- the field `gmp.h`'s `_mp_den`
- `gmp-mpfr-sys:src/gmp.rs` `limb_t` -> `src/raw.rs` `Limb`
- `gmp-mpfr-sys:src/mpfr.rs` `mpfr_t` -> `src/raw.rs` `Float`
- `gmp-mpfr-sys:src/mpfr.rs` `mpfr_t::prec` -> `src/raw.rs` `Float::precision` -- the field `mpfr.h`'s `_mpfr_prec`
- `gmp-mpfr-sys:src/mpfr.rs` `mpfr_t::exp` -> `src/raw.rs` `Float::exponent` -- the field `mpfr.h`'s `_mpfr_exp`
- `gmp-mpfr-sys:src/mpfr.rs` `mpfr_t::d` -> `src/raw.rs` `Float::limbs` -- the field `mpfr.h`'s `_mpfr_d`
- `gmp-mpfr-sys:src/mpfr.rs` `rnd_t::RNDN` -> `src/raw.rs` `NEAREST` -- `MPFR_RNDN`, a `c_int` here
- `gmp-mpfr-sys:src/mpfr.rs` `rnd_t::RNDD` -> `src/raw.rs` `DOWNWARD` -- `MPFR_RNDD`, a `c_int` here
- `gmp-mpfr-sys:src/mpc.rs` `mpc_t` -> `src/raw.rs` `Complex`
- `gmp-mpfr-sys:src/mpc.rs` `mpc_t::re` -> `src/raw.rs` `Complex::real`
- `gmp-mpfr-sys:src/mpc.rs` `mpc_t::im` -> `src/raw.rs` `Complex::imaginary`
- `gmp-mpfr-sys:src/mpc.rs` `RNDNN` -> `src/raw.rs` `NEAREST_BOTH` -- `MPC_RNDNN`
- `gmp-mpfr-sys:src/gmp.rs` `mpz_init` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_init` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_init_set` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_init_set` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_clear` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_clear` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_set_si` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_set_si` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_set_ui` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_set_ui` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_import` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_import` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_set_str` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_set_str` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_get_str` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_get_str` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_sizeinbase` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_sizeinbase` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_fits_slong_p` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_fits_slong_p` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_get_si` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_get_si` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_get_ui` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_get_ui` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_cmp` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_cmp` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_cmp_si` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_cmp_si` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_add` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_add` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_sub` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_sub` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_mul` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_mul` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_tdiv_q` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_tdiv_q` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_tdiv_r` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_tdiv_r` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_and` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_and` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_ior` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_ior` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_xor` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_xor` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_mul_2exp` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_mul_2exp` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_neg` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_neg` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_abs` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_abs` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_gcd` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_gcd` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_lcm` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_lcm` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_pow_ui` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_pow_ui` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_ui_pow_ui` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_ui_pow_ui` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_bin_ui` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_bin_ui` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_fac_ui` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_fac_ui` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_invert` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_invert` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_powm` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_powm` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_probab_prime_p` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_probab_prime_p` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpz_remove` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpz_remove` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpq_init` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpq_init` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpq_set` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpq_set` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpq_set_z` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpq_set_z` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpq_set_num` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpq_set_num` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpq_set_den` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpq_set_den` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpq_canonicalize` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpq_canonicalize` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpq_cmp` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpq_cmp` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpq_add` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpq_add` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpq_sub` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpq_sub` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpq_mul` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpq_mul` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpq_div` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpq_div` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpq_neg` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpq_neg` linked
- `gmp-mpfr-sys:src/gmp.rs` `mpq_inv` -- kept: the C ABI, `gmp.h`'s name of the symbol `__gmpq_inv` linked
- `gmp-mpfr-sys:src/mpfr.rs` `buildopt_tls_p` -> `src/raw.rs` `mpfr_buildopt_tls_p` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `buildopt_sharedcache_p` -> `src/raw.rs` `mpfr_buildopt_sharedcache_p` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `free_cache2` -> `src/raw.rs` `mpfr_free_cache2` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `init2` -> `src/raw.rs` `mpfr_init2` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `clear` -> `src/raw.rs` `mpfr_clear` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `set` -> `src/raw.rs` `mpfr_set` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `set_si` -> `src/raw.rs` `mpfr_set_si` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `set_ui` -> `src/raw.rs` `mpfr_set_ui` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `set_d` -> `src/raw.rs` `mpfr_set_d` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `set_flt` -> `src/raw.rs` `mpfr_set_flt` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `set_z` -> `src/raw.rs` `mpfr_set_z` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `set_q` -> `src/raw.rs` `mpfr_set_q` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `set_ui_2exp` -> `src/raw.rs` `mpfr_set_ui_2exp` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `const_pi` -> `src/raw.rs` `mpfr_const_pi` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `strtofr` -> `src/raw.rs` `mpfr_strtofr` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `get_str_ndigits` -> `src/raw.rs` `mpfr_get_str_ndigits` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `get_str` -> `src/raw.rs` `mpfr_get_str` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `get_d` -> `src/raw.rs` `mpfr_get_d` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `get_flt` -> `src/raw.rs` `mpfr_get_flt` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `get_z` -> `src/raw.rs` `mpfr_get_z` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `get_ui` -> `src/raw.rs` `mpfr_get_ui` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `get_exp` -> `src/raw.rs` `mpfr_get_exp` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `regular_p` -> `src/raw.rs` `mpfr_regular_p` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `zero_p` -> `src/raw.rs` `mpfr_zero_p` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `number_p` -> `src/raw.rs` `mpfr_number_p` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `nan_p` -> `src/raw.rs` `mpfr_nan_p` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `integer_p` -> `src/raw.rs` `mpfr_integer_p` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `signbit` -> `src/raw.rs` `mpfr_signbit` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `unordered_p` -> `src/raw.rs` `mpfr_unordered_p` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `cmp` -> `src/raw.rs` `mpfr_cmp` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `can_round` -> `src/raw.rs` `mpfr_can_round` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `abs` -> `src/raw.rs` `mpfr_abs` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `neg` -> `src/raw.rs` `mpfr_neg` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `sqrt` -> `src/raw.rs` `mpfr_sqrt` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `rootn_ui` -> `src/raw.rs` `mpfr_rootn_ui` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `exp` -> `src/raw.rs` `mpfr_exp` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `log` -> `src/raw.rs` `mpfr_log` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `log2` -> `src/raw.rs` `mpfr_log2` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `log10` -> `src/raw.rs` `mpfr_log10` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `log1p` -> `src/raw.rs` `mpfr_log1p` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `gamma` -> `src/raw.rs` `mpfr_gamma` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `lgamma` -> `src/raw.rs` `mpfr_lgamma` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `rint_floor` -> `src/raw.rs` `mpfr_rint_floor` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `rint_ceil` -> `src/raw.rs` `mpfr_rint_ceil` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `rint_round` -> `src/raw.rs` `mpfr_rint_round` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `rint_trunc` -> `src/raw.rs` `mpfr_rint_trunc` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `frac` -> `src/raw.rs` `mpfr_frac` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `add` -> `src/raw.rs` `mpfr_add` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `sub` -> `src/raw.rs` `mpfr_sub` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `mul` -> `src/raw.rs` `mpfr_mul` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `div` -> `src/raw.rs` `mpfr_div` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `pow` -> `src/raw.rs` `mpfr_pow` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `pow_si` -> `src/raw.rs` `mpfr_pow_si` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpfr.rs` `mul_2si` -> `src/raw.rs` `mpfr_mul_2si` -- `mpfr.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `neg` -> `src/raw.rs` `mpc_neg` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `conj` -> `src/raw.rs` `mpc_conj` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `abs` -> `src/raw.rs` `mpc_abs` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `arg` -> `src/raw.rs` `mpc_arg` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `log` -> `src/raw.rs` `mpc_log` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `exp` -> `src/raw.rs` `mpc_exp` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `sin` -> `src/raw.rs` `mpc_sin` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `cos` -> `src/raw.rs` `mpc_cos` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `tan` -> `src/raw.rs` `mpc_tan` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `asin` -> `src/raw.rs` `mpc_asin` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `acos` -> `src/raw.rs` `mpc_acos` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `atan` -> `src/raw.rs` `mpc_atan` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `sinh` -> `src/raw.rs` `mpc_sinh` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `cosh` -> `src/raw.rs` `mpc_cosh` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `tanh` -> `src/raw.rs` `mpc_tanh` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `asinh` -> `src/raw.rs` `mpc_asinh` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `acosh` -> `src/raw.rs` `mpc_acosh` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `atanh` -> `src/raw.rs` `mpc_atanh` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `add` -> `src/raw.rs` `mpc_add` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `sub` -> `src/raw.rs` `mpc_sub` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `mul` -> `src/raw.rs` `mpc_mul` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `div` -> `src/raw.rs` `mpc_div` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `pow` -> `src/raw.rs` `mpc_pow` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `mul_si` -> `src/raw.rs` `mpc_mul_si` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `mul_fr` -> `src/raw.rs` `mpc_mul_fr` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `div_ui` -> `src/raw.rs` `mpc_div_ui` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `pow_si` -> `src/raw.rs` `mpc_pow_si` -- `mpc.h`'s name, the symbol linked
- `gmp-mpfr-sys:src/mpc.rs` `pow_fr` -> `src/raw.rs` `mpc_pow_fr` -- `mpc.h`'s name, the symbol linked

### rug

- `rug:src/complex/big.rs` `Complex::prec` -> `src/complex.rs` `Complex::precision`
- `rug:src/complex/big.rs` `Complex::conj` -> `src/complex.rs` `Complex::conjugate`
- `rug:src/complex/big.rs` `Complex::ln` -> `src/complex.rs` `Complex::natural_logarithm`
- `rug:src/complex/big.rs` `Complex::exp` -> `src/complex.rs` `Complex::exponential`
- `rug:src/complex/big.rs` `Complex::sin` -> `src/complex.rs` `Complex::sine`
- `rug:src/complex/big.rs` `Complex::cos` -> `src/complex.rs` `Complex::cosine`
- `rug:src/complex/big.rs` `Complex::tan` -> `src/complex.rs` `Complex::tangent`
- `rug:src/complex/big.rs` `Complex::asin` -> `src/complex.rs` `Complex::inverse_sine`
- `rug:src/complex/big.rs` `Complex::acos` -> `src/complex.rs` `Complex::inverse_cosine`
- `rug:src/complex/big.rs` `Complex::atan` -> `src/complex.rs` `Complex::inverse_tangent`
- `rug:src/complex/big.rs` `Complex::sinh` -> `src/complex.rs` `Complex::hyperbolic_sine`
- `rug:src/complex/big.rs` `Complex::cosh` -> `src/complex.rs` `Complex::hyperbolic_cosine`
- `rug:src/complex/big.rs` `Complex::tanh` -> `src/complex.rs` `Complex::hyperbolic_tangent`
- `rug:src/complex/big.rs` `Complex::asinh` -> `src/complex.rs` `Complex::inverse_hyperbolic_sine`
- `rug:src/complex/big.rs` `Complex::acosh` -> `src/complex.rs` `Complex::inverse_hyperbolic_cosine`
- `rug:src/complex/big.rs` `Complex::atanh` -> `src/complex.rs` `Complex::inverse_hyperbolic_tangent`
- `rug:src/complex/big.rs` `Complex::abs` -> `src/complex.rs` `Complex::absolute`
- `rug:src/complex/big.rs` `Complex::arg` -> `src/complex.rs` `Complex::argument`
- `rug:src/complex/big.rs` `Complex::recip` -> `src/complex.rs` `Complex::reciprocal`
- `rug:src/float/big.rs` `Float::cmp0` -> `src/float.rs` `Float::sign`
- `rug:src/float/big.rs` `Float::get_exp` -> `src/float.rs` `Float::exponent`
- `rug:src/float/big.rs` `Float::to_u32_saturating_round` -> `src/float.rs` `Float::floor_to_u32` -- rounding down alone, and none for NaN
- `rug:src/float/big.rs` `Float::abs` -> `src/float.rs` `Float::absolute`
- `rug:src/float/big.rs` `Float::sqrt` -> `src/float.rs` `Float::square_root`
- `rug:src/float/big.rs` `Float::exp` -> `src/float.rs` `Float::exponential`
- `rug:src/float/big.rs` `Float::ln` -> `src/float.rs` `Float::natural_logarithm`
- `rug:src/float/big.rs` `Float::log2` -> `src/float.rs` `Float::binary_logarithm`
- `rug:src/float/big.rs` `Float::log10` -> `src/float.rs` `Float::decimal_logarithm`
- `rug:src/float/big.rs` `Float::ln_1p` -> `src/float.rs` `Float::logarithm_of_one_plus`
- `rug:src/float/big.rs` `Float::ln_abs_gamma` -> `src/float.rs` `Float::logarithm_of_absolute_gamma`
- `rug:src/float/big.rs` `Float::ceil` -> `src/float.rs` `Float::ceiling`
- `rug:src/float/big.rs` `Float::round` -> `src/float.rs` `Float::nearest_integer`
- `rug:src/float/big.rs` `Float::trunc` -> `src/float.rs` `Float::truncation`
- `rug:src/float/big.rs` `Float::fract` -> `src/float.rs` `Float::fractional_part`
- `rug:src/float/big.rs` `Float::recip` -> `src/float.rs` `Float::reciprocal`
- `rug:src/integer/big.rs` `Integer::cmp0` -> `src/integer.rs` `Integer::sign`
- `rug:src/integer/big.rs` `Integer::abs` -> `src/integer.rs` `Integer::absolute`
- `rug:src/integer/big.rs` `Integer::u_pow_u` -> `src/integer.rs` `Integer::natural_power`
- `rug:src/integer/big.rs` `Integer::gcd` -> `src/integer.rs` `Integer::greatest_common_divisor`
- `rug:src/integer/big.rs` `Integer::lcm` -> `src/integer.rs` `Integer::least_common_multiple`
- `rug:src/integer/big.rs` `Integer::pow_mod` -> `src/integer.rs` `Integer::power_modulo`
- `rug:src/rational/big.rs` `Rational::recip` -> `src/rational.rs` `Rational::reciprocal`
## Not taken

What of each upstream's `src/` the crate does not take, a unit each, and
why (CONTRIBUTING §5d rule 47); the units are those of
`ci/adopted/gmp-mpfr-sys.units` and `ci/adopted/rug.units`.

- `gmp-mpfr-sys:src/C.rs` -- the C libraries' manuals, rendered as gmp-mpfr-sys's documentation, and no code; the crate's `src/raw.rs` names each function and precondition as the manuals do, and the manuals are the libraries' own
- `gmp-mpfr-sys:src/internal_fields.md` -- gmp-mpfr-sys's note on the structures' internal fields, and no code; the crate's structures keep their fields private, read by `src/raw.rs` alone (precondition MP-2)
- `gmp-mpfr-sys:src/lib.rs` -- gmp-mpfr-sys's root and the header values its build script found; the crate's root is atomos's own (`src/lib.rs`), and runs no build script: the header values are constants of `src/raw.rs`, held by the tests of precondition MP-1 (decision 0131, point 1)
- `rug:src/lib.rs` -- rug's root; the crate's root is atomos's own (`src/lib.rs`)
- `rug:src/macros.rs` -- the macros rug writes its operator implementations with; the crate writes its operators anew without them, those of `Integer` and `Rational` by its own `integer_operator!` and `rational_operator!`
- `rug:src/misc.rs` -- rug's helpers of its own reading of text and of its conversions; the crate checks a text's alphabet before the library reads its form (`Integer::read`, `Rational::read`, `Float::read`; decision 0131, point 5) and converts by `From` and the standard library's conversions
- `rug:src/ops.rs` -- rug's traits of operations in place and from the left (`NegAssign`, `AddFrom` and their kin); the crate's `Float` and `Complex` operations are methods naming the precision of their result, and `Integer` and `Rational` have the standard library's operators (decision 0131, point 3)
- `rug:src/ops_prim.rs` -- the operators between primitives and rug's traits; the crate makes a primitive an exact operand by `From` instead (decision 0131, point 4)
- `rug:src/rand.rs` -- random numbers; the crate holds what the Calculator counts with (decision 0131), and no function of the Calculator draws one: a function that does is the point to take it
- `rug:src/serdeize/` -- `serde` both ways; the Calculator stores a float as the text `Float::to_hexadecimal` writes and `Float::read` reads (decision 0131, point 6), and no other number is stored

## Files

- `gmp-mpfr-sys:src/gmp.rs` -> `src/raw.rs` -- the layouts of `mpz_t` and `mpq_t` and the declarations of the GMP functions called, written anew in `raw`'s `extern` block for GMP from `gmp.h` for Debian's amd64, with no build script, and `mpz_neg`, `mpz_abs`, `mpz_get_ui`, `mpz_fits_ulong_p` and `mpq_neg`, which gmp-mpfr-sys writes out in Rust as `gmp.h` inlines them, declared as the library's own functions: the libraries are Debian's, linked and never built, every call into them is in this one module under its named preconditions, and the header values gmp-mpfr-sys's build script found are constants held by the tests of precondition MP-1 (decision 0131, points 1 and 2)
- `gmp-mpfr-sys:src/mpc.rs` -> `src/raw.rs` -- the layout of `mpc_t` and the declarations of the MPC functions called, under `mpc.h`'s names, in `raw`'s `extern` block for MPC: as for GMP, the library linked and never built, under the module's named preconditions (decision 0131, points 1 and 2)
- `gmp-mpfr-sys:src/mpfr.rs` -> `src/raw.rs` -- the layout of `mpfr_t` and the declarations of the MPFR functions called, under `mpfr.h`'s names, and `mpfr_set`, `mpfr_get_exp`, `mpfr_regular_p`, `mpfr_zero_p`, `mpfr_number_p`, `mpfr_nan_p`, `mpfr_signbit`, `mpfr_cmp` and `mpfr_abs`, which gmp-mpfr-sys writes out in Rust as `mpfr.h`'s macros, declared as the library's own functions; no flags and no rounding but to the nearest and downward: as for GMP, the library linked and never built, and the crate neither reads nor sets MPFR's flags (decision 0131, points 1 and 2; precondition MP-8)
- `rug:src/complex/arith.rs` -> `src/complex.rs` -- MPC's functions of an integer or a real operand (`mpc_mul_si` and its kin) kept as methods, where rug reaches them by operators: they treat the special values part by part, unlike the general product (decision 0131, point 4)
- `rug:src/complex/big.rs` -> `src/complex.rs` -- the functions the Calculator calls, each a method naming the precision of its result and rounding both parts to the nearest (`MPC_RNDNN`), named in words; no incomplete values and no other rounding: the Calculator names every precision it counts at (decision 0131, point 3)
- `rug:src/ext/xmpc.rs` -> `src/raw.rs` -- which function an operation calls and how it is called in place, as a function of the operation's enum (`ComplexFunction`, `ComplexOperation`, `ComplexMeasure`) in place of rug's wrappers of each: one place dispatches each operation, under the module's named preconditions (decision 0131, point 2)
- `rug:src/ext/xmpfr.rs` -> `src/raw.rs` -- which function an operation calls and how it is called in place, as a function of the operation's enum (`FloatFunction`) in place of rug's wrappers of each, and MPFR's thread caches freed as a thread ends: one place dispatches each operation, under the module's named preconditions, and rug leaves the caches to its user (decision 0131, point 2)
- `rug:src/ext/xmpq.rs` -> `src/raw.rs` -- which function an operation calls and how it is called in place, as a function of the operation's enum (`RationalOperation`), without rug's operations of a fraction and an integer or a primitive: one place dispatches each operation, and the crate's operands are exact values of one type (decision 0131, points 2 and 4)
- `rug:src/ext/xmpz.rs` -> `src/raw.rs` -- which function an operation calls and how it is called in place, as a function of the operation's enum (`IntegerOperation`), with a zero divisor asserted away before each call that divides: one place dispatches each operation, and GMP raises `SIGFPE` on a zero divisor (decision 0131, point 2; precondition MP-5)
- `rug:src/float/arith.rs` -> `src/float.rs` -- the operators with a primitive operand (`mpfr_add_ui` and its kin) became exact operands of the general functions, which give the same result to the bit but for the sign of a zero result made with a zero integer (`mpfr_add_ui(-0, 0)` is -0, the general sum of -0 and +0 is +0): one function for each operation keeps the crate to one type of operand, and the Calculator's integer operands are never zero (decision 0131, point 4)
- `rug:src/float/big.rs` -> `src/float.rs` -- the integer parts as `mpfr_rint_*`, the conversions, the exponent, the root as `mpfr_rootn_ui`, each method naming the precision of its result and rounding to the nearest; the text MPFR's hexadecimal alone, its alphabet checked before MPFR reads it; no incomplete values, no other rounding and no borrowed shift: the Calculator names every precision it counts at, and stores a float as one text (decision 0131, points 3, 5 and 6)
- `rug:src/integer/arith.rs` -> `src/integer.rs` -- the operators of two integers alone, division truncating, and a zero divisor a panic before GMP is called: the primitive integers' operators are the model, and GMP raises `SIGFPE` on a zero divisor (decision 0131, point 3; precondition MP-5)
- `rug:src/integer/big.rs` -> `src/integer.rs` -- reading and writing in a radix, the conversions, the combinatorial and number-theoretic functions; a text's sign and alphabet checked before GMP reads it, and a sized operation answering none beyond its bound: GMP reads a second sign and white space, and ends the process where a size overflows what its structure counts (decision 0131, points 2 and 5)
- `rug:src/rational/arith.rs` -> `src/rational.rs` -- the four operators of two fractions alone, and a zero divisor a panic before GMP is called: GMP raises `SIGFPE` on one (decision 0131, point 3; precondition MP-5)
- `rug:src/rational/big.rs` -> `src/rational.rs` -- a fraction made, read and written in decimal, its power and reciprocal, always in its lowest terms with a positive denominator, a zero denominator and the reciprocal of zero a panic: as the primitive integers' division by zero panics, and GMP's operations ask a canonical fraction (preconditions MP-5 and MP-9)
- own -> `src/error.rs` -- what reading a number's text fails with
- own -> `src/hyperbola.rs` -- the inverse sine and its kin on the unit hyperbola, where MPC's loop never ends: their closed forms
- own -> `src/inverse_tangent.rs` -- the angle of the inverse tangent and its hyperbolic kin beyond the unit strip, which MPC misrounds: half an argument by MPFR in a loop of Ziv's
- own -> `src/lib.rs`
- own -> `src/logarithm.rs` -- the real part of the complex logarithm, `ln |z|`, by a loop of Ziv's, where MPC misrounds it
- own -> `src/power.rs` -- the complex powers whose modulus lies far beyond the exponent range or far below it, where MPC's loop never ends below it
