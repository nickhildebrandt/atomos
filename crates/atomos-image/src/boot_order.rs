// SPDX-License-Identifier: Apache-2.0

//! The firmware's boot order and the boot entries it names (UEFI 2.10,
//! section 3.3): `BootOrder`, the numbers of the entries the boot manager
//! tries, first to last, each a little-endian `u16`; and `Boot####`, the
//! variable an entry is kept in ([`crate::load_option`]), its number in
//! four hexadecimal digits of upper case. Both are `EFI_GLOBAL_VARIABLE`'s,
//! [`VENDOR`].
//!
//! What `atomos install --beside` and `atomos test` put first in it is
//! atomos's entry where the fallback path is another system's (decision
//! 0061): taken again where an entry already names atomos's loader, else
//! the first number no entry has.

/// The variable the boot order is kept in.
pub const VARIABLE: &str = "BootOrder";

/// `EFI_GLOBAL_VARIABLE`, the vendor of the boot order and every boot
/// entry, as efivarfs writes it after a variable's name.
pub const VENDOR: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// Why bytes are no boot order.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A byte left over after the last whole number.
    #[error("the boot order is {length} bytes long, and a boot order is two bytes a number")]
    Odd {
        /// How long it is.
        length: usize,
    },
}

/// The boot order `input` holds: the numbers of the entries, first to last.
///
/// # Errors
///
/// [`Error::Odd`] where a byte is left over.
pub fn read(input: &[u8]) -> Result<Vec<u16>, Error> {
    let (numbers, rest) = input.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(Error::Odd {
            length: input.len(),
        });
    }
    Ok(numbers
        .iter()
        .map(|number| u16::from_le_bytes(*number))
        .collect())
}

/// `order` as the variable holds it.
#[must_use]
pub fn bytes(order: &[u16]) -> Vec<u8> {
    order
        .iter()
        .flat_map(|number| number.to_le_bytes())
        .collect()
}

/// `order` with `numbers` first, in their order, and every other number
/// after them in the order it had: each once, wherever it stood before.
#[must_use]
pub fn with_first(order: &[u16], numbers: &[u16]) -> Vec<u16> {
    let mut first = Vec::new();
    for number in numbers.iter().chain(order) {
        if !first.contains(number) {
            first.push(*number);
        }
    }
    first
}

/// The variable of the boot entry numbered `number`: `Boot0003`.
#[must_use]
pub fn entry(number: u16) -> String {
    format!("Boot{number:04X}")
}

/// The number of the boot entry whose variable is `name`: nothing for a
/// name that is not `Boot` and four hexadecimal digits of upper case --
/// `BootOrder`, `BootCurrent`, `Boot000a` are none.
#[must_use]
pub fn number(name: &str) -> Option<u16> {
    let digits = name.strip_prefix("Boot")?;
    if digits.len() != 4
        || !digits
            .bytes()
            .all(|digit| digit.is_ascii_digit() || (b'A'..=b'F').contains(&digit))
    {
        return None;
    }
    u16::from_str_radix(digits, 16).ok()
}

/// The lowest number of an entry that `taken` does not name: nothing where
/// every one from `Boot0000` to `BootFFFF` is taken.
#[must_use]
pub fn free(taken: &[u16]) -> Option<u16> {
    let taken: std::collections::BTreeSet<u16> = taken.iter().copied().collect();
    (0..=u16::MAX).find(|number| !taken.contains(number))
}

#[cfg(test)]
mod tests {
    use super::{Error, bytes, entry, free, number, read, with_first};

    /// Verifies: REQ-BOOT-41. Technique: partition, boundary. Oracle: specification (UEFI 2.10,
    /// section 3.3: little-endian `u16` numbers).
    #[test]
    fn a_boot_order_reads_as_its_numbers_and_writes_back_as_it_was() {
        // This machine's, as efivarfs says it after its attributes.
        let held = [0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00];
        let order = read(&held).expect("a boot order");
        assert_eq!(order, [1, 2, 3, 4, 5]);
        assert_eq!(bytes(&order), held);
        assert_eq!(read(&[]).expect("empty"), Vec::<u16>::new());
        assert_eq!(read(&held[..3]), Err(Error::Odd { length: 3 }));
        assert_eq!(
            read(&held[..3]).expect_err("odd").to_string(),
            "the boot order is 3 bytes long, and a boot order is two bytes a number"
        );
    }

    /// Verifies: REQ-BOOT-41. Technique: partition. Oracle: specification.
    #[test]
    fn an_entry_put_first_stands_once_and_the_rest_keep_their_order() {
        assert_eq!(with_first(&[1, 2, 3], &[6]), [6, 1, 2, 3]);
        assert_eq!(with_first(&[1, 6, 3, 6], &[6]), [6, 1, 3]);
        assert_eq!(with_first(&[], &[0]), [0]);
        assert_eq!(with_first(&[0, 1, 2], &[2, 1]), [2, 1, 0]);
        assert_eq!(with_first(&[3], &[]), [3]);
    }

    #[test]
    fn an_entry_s_variable_is_its_number_in_four_digits_of_upper_case() {
        assert_eq!(entry(3), "Boot0003");
        assert_eq!(entry(0xbeef), "BootBEEF");
        assert_eq!(number("Boot0003"), Some(3));
        assert_eq!(number("BootBEEF"), Some(0xbeef));
        for none in [
            "BootOrder",
            "BootCurrent",
            "Boot000a",
            "Boot03",
            "Boot00003",
            "Driver0001",
        ] {
            assert_eq!(number(none), None, "{none}");
        }
    }

    /// Verifies: REQ-BOOT-41. Technique: boundary. Oracle: specification (no entry's number is
    /// taken; none where every number is).
    #[test]
    fn the_first_free_number_is_the_lowest_no_entry_has() {
        assert_eq!(free(&[]), Some(0));
        assert_eq!(free(&[0, 1, 3]), Some(2));
        let every: Vec<u16> = (0..=u16::MAX).collect();
        assert_eq!(free(&every), None);
    }
}
