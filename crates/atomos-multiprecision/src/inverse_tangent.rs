// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The angle part of the inverse tangent and of the inverse hyperbolic
//! tangent beyond the unit strip, where MPC's error bound does not hold,
//! taken by the crate's own way.
//!
//! `mpc_atan` computes its real part as `(atan2(x, 1 - y) - atan2(-x, 1 +
//! y)) / 2` in a loop of Ziv's (`src/atan.c` of MPC 1.3.1; 1.4.1 and its
//! master of 2026 have the same error analysis, and only the loop's growth
//! of precision differs). Its bound takes the rounding of each `atan2` into
//! the term `|x / (1 - y)|` by the step `|atan u| <= |u|`, which holds only
//! where `1 - y` and `1 + y` are above zero. Where `|y| > 1` one of them is
//! below zero, that `atan2` lies between `pi/2` and `pi`, and its own
//! rounding drops out of the bound wherever `|x|` is small against `|1 -
//! y|`; at `|y| = 1`, where one of them is zero, the bound counts that
//! `atan2`, `pi/2`, by a stand-in exponent, and drops it alike for small
//! `|x|`. MPC then decides a rounding the error has not decided: at 7 bits
//! of `-18.33 + 194i` (the 17-bit operand `-0x1.254ap+4 + 0xc.1ffp+4 i`)
//! its working value at 12 bits is off by 2.0022 units where it claims
//! less than 2, and the real part comes out `-0x1.9p+0` where it is
//! `-0x1.94p+0` (`-1.5703135...`, a millionth beyond the midpoint
//! `-1.5703125`). `mpc_atanh(z)` is `-i atan(iz)`, so its imaginary part is
//! that real part, for `|Re z| > 1`. Where `|y| < 1` the step and the bound
//! hold, and MPC's value stands; the crate takes the part where `|y| >= 1`
//! and both parts are finite ([`beyond_the_unit_strip`]), where it costs
//! about a quarter to two fifths more instructions than MPC's call alone,
//! 1.24 to 1.42 times from 7 to 16,000 bits (measurement 0465).
//!
//! Both are half the argument of one number, which MPFR gives correctly
//! rounded: for `z = x + yi` and `h = (1 - x^2 - y^2) / 2`,
//!
//! - `Im atanh z = atan2(y, h) / 2`, the argument of `(1 + z)(1 - conj z)
//!   / 2 = h + yi`,
//! - `Re atan z = atan2(x, h) / 2`, the same of `iz`, whose `h` is `z`'s:
//!   the argument of `h + xi`.
//!
//! `h` is the only rounded operand: its terms are exact and its sum
//! rounded once ([`raw::float_argument_of_complement`]), within `2^-w`
//! relatively at `w` bits. For `t = atan2(u, h)`, `|dt/dh| = |u| / (u^2 +
//! h^2)`, so a relative change `e` of `h` changes `t` by at most `|sin t
//! cos t| e / (1 - e)^2 <= 2|t| e` -- a relative error of the angle,
//! whatever its size. With `atan2`'s own rounding, the angle at `w` bits is
//! within `2^(1 - w)|t| + 2^(EXP - w - 1) < 2^(EXP - (w - 3))`, `EXP` its
//! exponent, which decides the rounding to `p` bits where Ziv's test says
//! so ([`Float::decides_rounding`]). The loop ends: for `u` and `h` other
//! than zero the angle is `atan` of a rational other than zero, give or
//! take `pi`, never a float (Lindemann-Weierstrass), so the test decides it
//! at some precision. Where `u` is zero the angle is `0` or `pi` by `h`'s
//! sign alone, whose rounding to any precision is exact in sign, and one
//! call at `p` bits answers -- the test, which decides nothing of a zero,
//! would never end there; where `h` came out exact, one call at `p` bits
//! answers too, a shortcut.
//!
//! The half is exact but at the bottom of the exponent range, where it
//! rounds as the exact half would: the angle is at least `|u|`, at least
//! `2^(emin - 1)`, or `pi/4` (the raw function's bound), so a half below
//! the least float lies above half of it and is that float, both of the
//! angle at `p` bits and of the exact one. Beyond the unit strip, where the
//! crate asks for it, `h` is at most zero and the angle at least `pi/2`.
//!
//! Infinities and NaN keep MPC's special values, ISO C99's Annex G.

use crate::raw::{self, ComplexPart};
use crate::{Complex, Float};

/// The bits the loop works with beyond the precision asked, at its first
/// round.
const GUARD_BITS: u32 = 32;

/// Whether `z` lies beyond the unit strip of its function, its edges
/// included: both parts finite, and the part `across` from the angle's --
/// `Im z` for `atan z`, `Re z` for `atanh z` -- at least one in magnitude.
/// There MPC's bound for the angle may not hold (the module's account).
pub(crate) fn beyond_the_unit_strip(z: &Complex, across: ComplexPart) -> bool {
    let part = z.part(across);
    z.real().is_finite()
        && z.imaginary().is_finite()
        && part.absolute(part.precision()) >= Float::from(1u32)
}

/// `atan2(u, (1 - |z|^2) / 2) / 2` of a finite `z`, `u` its part `along`,
/// correctly rounded to `precision` bits: the real part of `atan z` along
/// the real part, the imaginary part of `atanh z` along the imaginary part.
pub(crate) fn half_argument(z: &Complex, along: ComplexPart, precision: u32) -> Float {
    half_argument_from(z, along, precision, GUARD_BITS)
}

/// [`half_argument`], its loop begun `guard` bits above the precision and
/// widened by half until the rounding is decided.
fn half_argument_from(z: &Complex, along: ComplexPart, precision: u32, guard: u32) -> Float {
    let zero_part = z.part(along).is_zero();
    let mut working = precision.saturating_add(guard).max(3);
    loop {
        let mut angle = Float::not_a_number(working);
        let exact = raw::float_argument_of_complement(&mut angle, z, along, working);
        if exact || zero_part {
            let mut angle = Float::not_a_number(precision);
            raw::float_argument_of_complement(&mut angle, z, along, working);
            return angle.scaled_by_power_of_two(-1, precision);
        }
        if angle.decides_rounding(i64::from(working) - 3, precision) {
            return angle
                .rounded(precision)
                .scaled_by_power_of_two(-1, precision);
        }
        working = working.saturating_add(working / 2);
    }
}

#[cfg(test)]
mod tests {
    use super::{beyond_the_unit_strip, half_argument, half_argument_from};
    use crate::raw::ComplexPart;
    use crate::{Complex, Float};

    /// A float of the hexadecimal text, at `precision` bits.
    fn float(text: &str, precision: u32) -> Float {
        Float::read(text, precision)
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    }

    /// The property test's case of 2026-12-27 (foldtrainf's affected run),
    /// `193.996 + 18.33i` at 17 bits.
    fn found() -> Complex {
        Complex::from_parts(float("c.1ff@1", 17), float("1.254a@1", 17))
    }

    /// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
    ///
    /// The found case's angle: `Im atanh z` is `1.5703135560...` (mpmath at
    /// 2,000 bits), a millionth above the midpoint `1.5703125` of
    /// `0x1.90p+0` and `0x1.94p+0`, so at 7 bits it rounds up, where MPC's
    /// `atanh` rounds it down; at 8, 20, 27 and 53 bits as mpmath rounds it
    /// by Ziv's rule (`make-fixtures.py`'s `analytic_value`).
    #[test]
    fn the_found_angle_rounds_past_its_midpoint_as_mpmath_rounds_it() {
        let z = found();
        for (precision, expected) in [
            (7, "1.94@0"),
            (8, "1.92@0"),
            (20, "1.92002@0"),
            (27, "1.920011c@0"),
            (53, "1.920011b7b9942@0"),
        ] {
            let angle = half_argument(&z, ComplexPart::Imaginary, precision);
            assert_eq!(angle.to_hexadecimal(), expected, "{precision} bits");
            assert_eq!(angle.precision(), precision);
        }
    }

    /// Verifies: REQ-NUM-1. Technique: boundary. Oracle: relation.
    ///
    /// From no guard bit the first rounds cannot decide the found case's
    /// rounding, a millionth from a midpoint: the loop widens until it
    /// does, and answers as from the guard of 32 bits.
    #[test]
    fn a_loop_begun_without_guard_widens_until_it_decides() {
        let z = found();
        for precision in [1, 7, 8, 20, 27, 53] {
            let narrow = half_argument_from(&z, ComplexPart::Imaginary, precision, 0);
            let guarded = half_argument(&z, ComplexPart::Imaginary, precision);
            assert_eq!(
                narrow.to_hexadecimal(),
                guarded.to_hexadecimal(),
                "{precision} bits"
            );
        }
    }

    /// Verifies: REQ-NUM-1. Technique: partition. Oracle: specification.
    ///
    /// The angle where `h` comes out exact -- `1/2 + 1/2 i` has `h = 1/4`,
    /// its angle `atan2(1/2, 1/4) / 2 = atan(2) / 2` (mpmath) -- and where
    /// the part is zero, `h` of 53-bit parts not exact at the working
    /// precision: the angle is then zero or `pi` by `h`'s sign, its half
    /// `pi/2` of the real axis beyond one, of the zero's sign, and a zero of
    /// its sign within the unit circle, as ISO C99's `catanh` gives them
    /// (G.6.2.3).
    #[test]
    fn an_exact_complement_and_a_zero_part_give_the_angles_c99_and_mpmath_give() {
        let half = Float::power_of_two(53, -1);
        let z = Complex::from_parts(half.clone(), half);
        let angle = half_argument(&z, ComplexPart::Imaginary, 53);
        assert_eq!(angle.to_hexadecimal(), "8.db70c975df220@-1");
        let quarter_turn = "1.921fb54442d18@0";
        let beyond = float("1.5555555555555@0", 53);
        let within = float("a.aaaaaaaaaaaa8@-1", 53);
        for (real, zero, expected) in [
            (&beyond, Float::new(53), quarter_turn.to_owned()),
            (&beyond, -Float::new(53), format!("-{quarter_turn}")),
            (&within, Float::new(53), "0".to_owned()),
            (&within, -Float::new(53), "-0".to_owned()),
        ] {
            let z = Complex::from_parts(real.clone(), zero);
            let angle = half_argument(&z, ComplexPart::Imaginary, 53);
            assert_eq!(angle.to_hexadecimal(), expected);
        }
    }

    /// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
    ///
    /// The crate takes the angle where the part across from it is one or
    /// more in magnitude, either sign, and both parts are finite; MPC keeps
    /// it within the unit strip, a unit of the last place below one, and
    /// for an infinity or NaN in either part -- across the real part and
    /// across the imaginary part alike.
    #[test]
    fn the_crate_takes_the_angle_from_the_unit_strip_s_edges_on_and_mpc_within() {
        let one = Float::from(1u32);
        let below = float("f.ffffffffffff8@-1", 53);
        let finite = Float::power_of_two(53, -3);
        let infinity = float("@Inf@", 53);
        let not_a_number = float("@NaN@", 53);
        for (across, other, taken) in [
            (one.clone(), finite.clone(), true),
            (-one.clone(), finite.clone(), true),
            (Float::from(3u32), finite.clone(), true),
            (below.clone(), finite.clone(), false),
            (-below, finite.clone(), false),
            (Float::new(53), finite.clone(), false),
            (one.clone(), infinity.clone(), false),
            (one, not_a_number, false),
            (infinity, finite, false),
        ] {
            let z = Complex::from_parts(across.clone(), other.clone());
            assert_eq!(
                beyond_the_unit_strip(&z, ComplexPart::Real),
                taken,
                "{z:?} across its real part"
            );
            let turned = Complex::from_parts(other, across);
            assert_eq!(
                beyond_the_unit_strip(&turned, ComplexPart::Imaginary),
                taken,
                "{turned:?} across its imaginary part"
            );
        }
    }

    /// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
    ///
    /// Parts whose squares lie beyond MPFR's default exponent range, above
    /// and below: `2^(2^29 + 1) + i` has the angle `pi - 2^-(2^29)` or so
    /// along either part, its half `pi/2` rounded; `w(1 + i)` of `w =
    /// 2^-(2^29 + 1)` the angle `2w + 4w^3 / 3` or so, its half `w` rounded
    /// -- each within `2^-(2^29)` relatively of a float of 53 bits, far
    /// within its rounding.
    #[test]
    fn parts_whose_squares_leave_the_default_range_are_answered() {
        let huge = Complex::from_parts(Float::power_of_two(53, (1 << 29) + 1), Float::from(1u32));
        for along in [ComplexPart::Real, ComplexPart::Imaginary] {
            let angle = half_argument(&huge, along, 53);
            assert_eq!(angle.to_hexadecimal(), "1.921fb54442d18@0");
        }
        let tiny = Float::power_of_two(53, -(1 << 29) - 1);
        let small = Complex::from_parts(tiny.clone(), tiny.clone());
        let angle = half_argument(&small, ComplexPart::Imaginary, 53);
        assert_eq!(angle.to_hexadecimal(), tiny.to_hexadecimal());
    }
}
