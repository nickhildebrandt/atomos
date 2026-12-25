// SPDX-License-Identifier: Apache-2.0

//! A number as the record spells it: decimal, without a sign or a leading
//! zero, so that a number has one text.

use std::str::FromStr;

/// The number `text` spells in decimal without a sign or a leading zero;
/// `None` for any other text, or one too large for `T`.
#[must_use]
pub fn decimal<T: FromStr>(text: &str) -> Option<T> {
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::decimal;

    #[test]
    fn a_number_has_one_spelling() {
        // Partition and boundary: zero, the largest u8, one past it, a
        // leading zero, a sign, nothing, a letter.
        assert_eq!(decimal::<u8>("0"), Some(0));
        assert_eq!(decimal::<u8>("255"), Some(255));
        for text in ["256", "00", "07", "+7", "-1", "", "7a"] {
            assert_eq!(decimal::<u8>(text), None, "{text:?}");
        }
    }
}
