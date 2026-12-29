// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! GNU GMP, MPFR and MPC, Debian's, behind a safe interface: exact integers
//! and fractions, and binary floating-point and complex numbers of any
//! precision, correctly rounded -- the numbers the Calculator of the atomos
//! Desktop counts with (decision 0106), and no more of the libraries than
//! it uses.
//!
//! The crate is adopted (decision 0131): it began as `rug` 1.28.1 and
//! `gmp-mpfr-sys` 1.6.8, both by Trevor Spiteri, and is atomos code now,
//! trimmed, restructured and held to every rule (`ATTRIBUTION.md` says what
//! came from where). It is the fourth crate CONTRIBUTING §3 lets say
//! `unsafe`: every call into the libraries is in its `raw` module, under
//! the preconditions that module names (MP-1 to MP-10) and its tests hold.
//! The libraries are linked, never built: `libgmp.so.10`, `libmpfr.so.6`
//! and `libmpc.so.3`, so that Debian's security updates reach them, and no
//! C is compiled and no build script runs.
//!
//! Two kinds of number, two kinds of arithmetic:
//!
//! - [`Integer`] and [`Rational`] are exact. Their arithmetic is the
//!   operators, with the meaning the primitive integers give them; a
//!   division by zero panics, as theirs does.
//! - [`Float`] and [`Complex`] are rounded. Every operation names the
//!   precision of its result, in bits, as each of MPFR's functions writes
//!   a target of a precision of its own, and the result is the exact one
//!   rounded once to the nearest, ties to even. Nothing is rounded twice
//!   and nothing is rounded to a precision nobody named.
//!
//! ```
//! use atomos_multiprecision::{Complex, Float, Integer, Rational};
//!
//! let third = Rational::fraction(1, 3);
//! assert_eq!(&third + &third + &third, Rational::from(1));
//! let doubled = Integer::from(2) * Integer::power_of_two(100);
//! assert_eq!(doubled, Integer::from(1u128 << 100) * Integer::from(2));
//!
//! let precision = 200;
//! let pi = Float::pi(precision);
//! let two = Float::from(2).rounded(precision);
//! let quarter_turn = Complex::with_rounded_parts(precision, &Float::new(precision), &pi.quotient(&two, precision));
//! let i = quarter_turn.exponential(precision);
//! assert!(i.real().absolute(precision) < Float::power_of_two(precision, -190));
//! assert_eq!(i.imaginary(), &Float::from(1));
//! # Ok::<(), atomos_multiprecision::Error>(())
//! ```

#![deny(unsafe_code)]

mod complex;
mod error;
mod float;
mod hyperbola;
mod integer;
mod inverse_tangent;
mod logarithm;
mod power;
mod rational;
mod raw;

/// The bits each of the crate's own loops of Ziv's works with beyond the
/// precision asked, at its first round: `hyperbola`'s, `inverse_tangent`'s,
/// `logarithm`'s and `complex`'s for `3pi/4`.
const GUARD_BITS: u32 = 32;

pub use error::Error;
pub use raw::{Complex, Float, Integer, Rational};
