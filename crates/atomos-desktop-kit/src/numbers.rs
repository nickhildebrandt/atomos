// SPDX-License-Identifier: Apache-2.0

//! The locale's numbers and the program's notation of quantities: the
//! locale's radix and digit group separator, as the C library holds them
//! and GNOME reads them with `nl_langinfo (RADIXCHAR)` and `nl_langinfo
//! (THOUSEP)` -- GNOME Calculator's `mp-serializer.vala` -- read once for
//! the program by `atomos-textdomain` (decision 0331); and the [`notation`]
//! every size, rate, share, temperature and count of an app is written in
//! (CONTRIBUTING §5d rule 55): `atomos-quantity-notation`'s, its messages
//! looked up in that crate's own domain, which [`crate::translation::bind`]
//! binds beside the app's.

use atomos_quantity_notation::{DOMAIN, Notation};

use crate::translation::Domain;

/// The locale's radix: `.` in English, `,` in German.
#[must_use]
pub fn radix() -> char {
    crate::conventions::read().numbers.radix
}

/// The locale's separator of digit groups: `,` in English, `.` in German;
/// none where the locale groups no digits, as the C locale does.
#[must_use]
pub fn group_separator() -> Option<char> {
    crate::conventions::read().numbers.group_separator
}

/// The locale's measurement system (decision 0206 §6), which a
/// temperature, a paper's dimensions and the Weather's units are written
/// in.
#[must_use]
pub fn measurement() -> atomos_quantity_notation::Measurement {
    crate::conventions::read().measurement
}

/// The program's notation of quantities: the person's language and the
/// locale's numbers.
#[must_use]
pub fn notation() -> Notation<'static> {
    Notation {
        translation: &Domain(DOMAIN),
        numbers: crate::conventions::read().numbers,
    }
}
