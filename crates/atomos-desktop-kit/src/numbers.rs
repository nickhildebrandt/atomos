// SPDX-License-Identifier: Apache-2.0

//! A number written as the person's locale writes it: the locale's radix
//! and digit group separator, as the C library holds them and GNOME reads
//! them with `nl_langinfo (RADIXCHAR)` and `nl_langinfo (THOUSEP)` --
//! GNOME Calculator's `mp-serializer.vala` -- read once for the program by
//! `atomos-textdomain` (decision 0331); and a number with one decimal,
//! where a GNOME program wrote one with `printf(3)`'s `%.1f`.

/// The locale's radix: `.` in English, `,` in German.
#[must_use]
pub fn radix() -> char {
    crate::conventions::read().radix
}

/// The locale's separator of digit groups: `,` in English, `.` in German;
/// none where the locale groups no digits, as the C locale does.
#[must_use]
pub fn group_separator() -> Option<char> {
    crate::conventions::read().group_separator
}

/// `value` with one digit after the radix, in the locale's radix: `12.5`
/// in English, `12,5` in German.
#[must_use]
pub fn one_decimal(value: f64) -> String {
    with_radix(&format!("{value:.1}"), radix())
}

/// `written`, a number Rust wrote, with `radix` in place of its full stop.
fn with_radix(written: &str, radix: char) -> String {
    written.replacen('.', &radix.to_string(), 1)
}

#[cfg(test)]
mod tests {
    use super::with_radix;

    #[test]
    fn a_number_takes_the_radix_given() {
        assert_eq!(with_radix("12.5", ','), "12,5");
        assert_eq!(with_radix("12", ','), "12");
    }
}
