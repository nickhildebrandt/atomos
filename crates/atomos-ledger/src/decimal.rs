// SPDX-License-Identifier: Apache-2.0

//! A non-negative integer in decimal, as C2SP writes one -- a checkpoint's
//! size, a tile's level and width: ASCII digits, no sign and no leading
//! zero, `0` for nought; the release index's numbers are written so too
//! (`atomos-release-index`).

/// The number `text` writes, in that form and no other.
#[must_use]
pub fn read(text: &str) -> Option<u64> {
    let canonical = !text.is_empty()
        && text.bytes().all(|digit| digit.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use super::read;

    #[test]
    fn a_decimal_is_read_in_its_one_form_alone() {
        assert_eq!(read("0"), Some(0));
        assert_eq!(read("20852163"), Some(20_852_163));
        assert_eq!(read("18446744073709551615"), Some(u64::MAX));
        for text in [
            "",
            "00",
            "01",
            "+1",
            "-1",
            "1 ",
            "1a",
            "18446744073709551616",
        ] {
            assert_eq!(read(text), None, "{text:?}");
        }
    }
}
