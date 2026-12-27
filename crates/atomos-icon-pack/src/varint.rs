// SPDX-License-Identifier: GPL-3.0-or-later AND LGPL-3.0-only

//! The pack's two numbers of variable length: a count as unsigned LEB128,
//! and a coordinate's difference as LEB128 of its zigzag form, each in at
//! most five bytes and in its shortest form, so that every value has one
//! encoding.

/// The most bytes a number takes: 32 bits, seven to a byte.
pub(crate) const LONGEST: usize = 5;

/// `value` appended to `bytes` as unsigned LEB128.
pub(crate) fn put(bytes: &mut Vec<u8>, mut value: u32) {
    while value >= 0x80 {
        // The low seven bits, with the bit that says more follow.
        bytes.push(u8::try_from(value & 0x7f).unwrap_or_default() | 0x80);
        value >>= 7;
    }
    bytes.push(u8::try_from(value).unwrap_or_default());
}

/// `value` appended to `bytes` in its zigzag form: 0, -1, 1, -2, ...
/// as 0, 1, 2, 3, ..., so that a small difference of either sign is short.
pub(crate) fn put_signed(bytes: &mut Vec<u8>, value: i32) {
    put(bytes, zigzag(value));
}

/// The unsigned LEB128 number at the start of `bytes`, and the bytes it
/// took; `None` where `bytes` end inside it, where it takes more than
/// [`LONGEST`] bytes or more than 32 bits, or where a shorter form says the
/// same.
pub(crate) fn take(bytes: &[u8]) -> Option<(u32, usize)> {
    let mut value: u64 = 0;
    for (place, &byte) in bytes.iter().take(LONGEST).enumerate() {
        value |= u64::from(byte & 0x7f) << (7 * place);
        if byte & 0x80 == 0 {
            // A last byte of nought after another says what the shorter
            // form says.
            let shortest = place == 0 || byte != 0;
            return u32::try_from(value)
                .ok()
                .filter(|_| shortest)
                .map(|value| (value, place + 1));
        }
    }
    None
}

/// The zigzag number at the start of `bytes`, as [`take`] reads it.
pub(crate) fn take_signed(bytes: &[u8]) -> Option<(i32, usize)> {
    take(bytes).map(|(value, length)| (unzigzag(value), length))
}

/// `value`'s zigzag form.
fn zigzag(value: i32) -> u32 {
    (value.cast_unsigned() << 1) ^ (value >> 31).cast_unsigned()
}

/// The value whose zigzag form is `value`.
fn unzigzag(value: u32) -> i32 {
    (value >> 1).cast_signed() ^ -((value & 1).cast_signed())
}

#[cfg(test)]
mod tests {
    use super::{put, put_signed, take, take_signed, unzigzag, zigzag};

    #[test]
    fn small_differences_of_either_sign_are_small_numbers() {
        assert_eq!(
            [0, -1, 1, -2, 2, i32::MIN, i32::MAX].map(zigzag),
            [0, 1, 2, 3, 4, u32::MAX, u32::MAX - 1]
        );
        for value in [0, -1, 1, -2, 2, i32::MIN, i32::MAX, 1024, -1024] {
            assert_eq!(unzigzag(zigzag(value)), value);
        }
    }

    #[test]
    fn a_number_is_written_in_its_shortest_form_and_read_back() {
        for (value, length) in [
            (0, 1),
            (127, 1),
            (128, 2),
            (16_383, 2),
            (16_384, 3),
            (u32::MAX, 5),
        ] {
            let mut bytes = Vec::new();
            put(&mut bytes, value);
            assert_eq!(bytes.len(), length, "{value}");
            assert_eq!(take(&bytes), Some((value, length)));
        }
        let mut bytes = Vec::new();
        put_signed(&mut bytes, -70_000);
        assert_eq!(take_signed(&bytes), Some((-70_000, 3)));
    }

    #[test]
    fn a_number_cut_short_too_long_or_not_in_its_shortest_form_is_none() {
        // Cut short: the bit that says more follow, and nothing after it.
        assert_eq!(take(&[0x80]), None);
        assert_eq!(take(&[]), None);
        // Six bytes.
        assert_eq!(take(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00]), None);
        // Past 32 bits in five bytes.
        assert_eq!(take(&[0xff, 0xff, 0xff, 0xff, 0x1f]), None);
        // Nought said in two bytes.
        assert_eq!(take(&[0x80, 0x00]), None);
        // One said in two bytes.
        assert_eq!(take(&[0x81, 0x00]), None);
        assert_eq!(take_signed(&[0x80]), None);
    }
}
