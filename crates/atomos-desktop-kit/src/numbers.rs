// SPDX-License-Identifier: Apache-2.0

//! A number written as the person's locale writes it, where a GNOME
//! program wrote it with `printf(3)`'s `%.1f`: the locale's radix in place
//! of the full stop. GLib names no radix, so it is read from a size GLib
//! writes in the long format -- `1.5 kB (1,500 bytes)` in English, `1,5 kB
//! (1.500 Bytes)` in German -- which uses the locale's: the character
//! between the `1` and the `5`, a full stop where there is none.

/// `value` with one digit after the radix, in the locale's radix: `12.5`
/// in English, `12,5` in German.
#[must_use]
pub fn one_decimal(value: f64) -> String {
    with_radix(&format!("{value:.1}"), radix())
}

/// The locale's radix, as GLib writes a size.
#[must_use]
pub fn radix() -> char {
    radix_of(&glib::format_size_full(
        1500,
        glib::FormatSizeFlags::LONG_FORMAT,
    ))
}

/// The radix of `written`, a size as GLib writes it in the long format.
fn radix_of(written: &str) -> char {
    let characters: Vec<char> = written.chars().collect();
    characters
        .windows(3)
        .find(|window| window[0] == '1' && window[2] == '5' && !window[1].is_ascii_digit())
        .map_or('.', |window| window[1])
}

/// `written`, a number Rust wrote, with `radix` in place of its full stop.
fn with_radix(written: &str, radix: char) -> String {
    written.replacen('.', &radix.to_string(), 1)
}

#[cfg(test)]
mod tests {
    use super::{one_decimal, radix, radix_of, with_radix};

    #[test]
    fn the_radix_is_the_character_between_one_and_five() {
        assert_eq!(radix_of("1.5 kB (1,500 bytes)"), '.');
        assert_eq!(radix_of("1,5 kB (1.500 Bytes)"), ',');
        assert_eq!(radix_of("1500 bytes"), '.');
    }

    #[test]
    fn a_number_takes_the_radix_given() {
        assert_eq!(with_radix("12.5", ','), "12,5");
        assert_eq!(with_radix("12", ','), "12");
    }

    #[test]
    fn the_c_locale_writes_a_full_stop() {
        // The tests run in the C locale, whose GLib writes a full stop.
        assert_eq!(radix(), '.');
        assert_eq!(one_decimal(12.25), "12.2");
        assert_eq!(one_decimal(0.06), "0.1");
    }
}
