// SPDX-License-Identifier: Apache-2.0

//! The firmware's boot order and the boot entries it names (UEFI 2.11,
//! section 3.3): `BootOrder`, the numbers of the entries the boot manager
//! tries, first to last, each a little-endian `u16`; and `Boot####`, the
//! variable an entry is kept in ([`crate::load_option`]), its number in
//! four hexadecimal digits of upper case. Both are `EFI_GLOBAL_VARIABLE`'s;
//! their names and vendor are `atomos-uefi-variables`', the one place of
//! the firmware's variables (D-20261226-2153).
//!
//! What `atomos install --beside` and `atomos test` put first in it is
//! atomos's entry where the fallback path is another system's (decision
//! 0061): taken again where an entry already names atomos's loader, else
//! the first number no entry has.

atomos_error::error! {
    /// Why bytes are no boot order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A byte left over after the last whole number.
        #[error("the boot order is {length} bytes long, and a boot order is two bytes a number")]
        Odd {
            /// How long it is.
            length: usize,
        },
    }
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

/// The lowest number of an entry that `taken` does not name: nothing where
/// every one from `Boot0000` to `BootFFFF` is taken.
#[must_use]
pub fn free(taken: &[u16]) -> Option<u16> {
    let taken: std::collections::BTreeSet<u16> = taken.iter().copied().collect();
    (0..=u16::MAX).find(|number| !taken.contains(number))
}

#[cfg(test)]
mod tests {
    use super::{Error, bytes, free, read, with_first};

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

    #[test]
    fn an_entry_put_first_stands_once_and_the_rest_keep_their_order() {
        assert_eq!(with_first(&[1, 2, 3], &[6]), [6, 1, 2, 3]);
        assert_eq!(with_first(&[1, 6, 3, 6], &[6]), [6, 1, 3]);
        assert_eq!(with_first(&[], &[0]), [0]);
        assert_eq!(with_first(&[0, 1, 2], &[2, 1]), [2, 1, 0]);
        assert_eq!(with_first(&[3], &[]), [3]);
    }

    #[test]
    fn the_first_free_number_is_the_lowest_no_entry_has() {
        assert_eq!(free(&[]), Some(0));
        assert_eq!(free(&[0, 1, 3]), Some(2));
        let every: Vec<u16> = (0..=u16::MAX).collect();
        assert_eq!(free(&every), None);
    }
}
