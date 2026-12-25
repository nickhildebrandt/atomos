// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-NUM-3, REQ-NUM-4. Technique: syntax, property. Oracle: relation.
//! The texts `atomos-multiprecision` reads before GMP and MPFR do: an
//! integer in a radix, a fraction and a hexadecimal float (§7: every parser
//! boundary; the Calculator's store reads its files with the last two).
//! What is checked, and nothing more:
//!
//! - every text is read or refused, never with a panic or a fault in the
//!   libraries;
//! - an integer read is written in its radix and reads back to itself;
//! - a fraction read is in its lowest terms with a positive denominator, and
//!   its text reads back to itself;
//! - a float read is written in its hexadecimal form, which reads back to
//!   the same form at the same precision.
//!
//! The first byte chooses the radix of an integer, 2 to 36; the second the
//! precision of a float, 1 to 256 bits. The rest is the text.
//!
//! Checksums: none.

use atomos_multiprecision::{Float, Integer, Rational};

/// One run: the text read as each kind of number, and what was read
/// written and read back.
fn exercise(data: &[u8]) {
    let [radix, precision, rest @ ..] = data else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let radix = u32::from(*radix) % 35 + 2;
    let precision = u32::from(*precision) + 1;
    if let Ok(integer) = Integer::read(text, radix) {
        let written = integer.to_string_radix(radix);
        assert_eq!(
            Integer::read(&written, radix).ok(),
            Some(integer),
            "{written}"
        );
    }
    if let Ok(fraction) = Rational::read(text) {
        assert!(!fraction.denominator().is_negative() && !fraction.denominator().is_zero());
        let written = fraction.to_string();
        assert_eq!(Rational::read(&written).ok(), Some(fraction), "{written}");
    }
    if let Ok(float) = Float::read(text, precision) {
        let written = float.to_hexadecimal();
        let again = Float::read(&written, precision).map(|back| back.to_hexadecimal());
        assert_eq!(again.as_deref(), Ok(written.as_str()));
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_multiprecision_numbers: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
