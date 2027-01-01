// SPDX-License-Identifier: Apache-2.0

//! A variable's value -- its attributes and its data -- in the form
//! efivarfs reads and writes it: the attributes' four bytes, little-endian,
//! then the data; and the forms of data the variables atomos reads hold.

bitflags::bitflags! {
    /// A variable's attributes (UEFI 2.10 section 8.2.1,
    /// `EFI_VARIABLE_*`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Attributes: u32 {
        /// Kept across a restart.
        const NON_VOLATILE = 0x0000_0001;
        /// Read and written while the firmware's boot services run: by the
        /// firmware and the boot loader.
        const BOOTSERVICE_ACCESS = 0x0000_0002;
        /// Read and written by the running system too; never without
        /// [`Attributes::BOOTSERVICE_ACCESS`].
        const RUNTIME_ACCESS = 0x0000_0004;
        /// A hardware error record.
        const HARDWARE_ERROR_RECORD = 0x0000_0008;
        /// Written only with an authentication by counter, which UEFI
        /// deprecates.
        const AUTHENTICATED_WRITE_ACCESS = 0x0000_0010;
        /// Written only with an authentication by time stamp,
        /// `EFI_VARIABLE_AUTHENTICATION_2`, signed by a key the firmware
        /// holds for it: the platform key, the key exchange keys and the
        /// signature databases.
        const TIME_BASED_AUTHENTICATED_WRITE_ACCESS = 0x0000_0020;

        // A set the firmware hands back keeps the bits it set.
        const _ = !0;
    }
}

impl Attributes {
    /// Kept across a restart, and read by the firmware, the boot loader
    /// and the running system: a boot entry's, the boot order's, systemd's
    /// variables' and Secure Boot's.
    pub const PERSISTENT_RUNTIME: Self = Self::NON_VOLATILE
        .union(Self::BOOTSERVICE_ACCESS)
        .union(Self::RUNTIME_ACCESS);
}

/// `EFI_VARIABLE_APPEND_WRITE`: a write's flag that adds its data to the
/// variable's, never an attribute a variable has.
pub(crate) const APPEND_WRITE: u32 = 0x0000_0040;

/// How many bytes of a variable's file are its attributes.
const ATTRIBUTES: usize = 4;

atomos_error::error! {
    /// Bytes too few to be a variable's file: fewer than its attributes'.
    #[error("{0} bytes, fewer than a variable's four bytes of attributes")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Truncated(pub usize);
}

/// A variable's value: its attributes and its data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    attributes: Attributes,
    data: Vec<u8>,
}

impl Value {
    /// `data` under `attributes`.
    #[must_use]
    pub const fn new(attributes: Attributes, data: Vec<u8>) -> Self {
        Self { attributes, data }
    }

    /// `text` as systemd writes its variables' text: UTF-16, little-endian,
    /// ended by a nought.
    #[must_use]
    pub fn text_of(attributes: Attributes, text: &str) -> Self {
        Self::new(
            attributes,
            text.encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect(),
        )
    }

    /// The value `file` holds, as efivarfs reads a variable: its
    /// attributes, then its data. Nothing for an empty file, which is how
    /// efivarfs shows a variable made and not yet written.
    ///
    /// # Errors
    ///
    /// A file shorter than the attributes.
    pub fn read(file: &[u8]) -> Result<Option<Self>, Truncated> {
        if file.is_empty() {
            return Ok(None);
        }
        let (attributes, data) = file
            .split_first_chunk::<ATTRIBUTES>()
            .ok_or(Truncated(file.len()))?;
        Ok(Some(Self::new(
            Attributes::from_bits_retain(u32::from_le_bytes(*attributes)),
            data.to_vec(),
        )))
    }

    /// The value as efivarfs reads and takes it: its attributes, then its
    /// data.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        written(self.attributes.bits(), &self.data)
    }

    /// Its attributes.
    #[must_use]
    pub const fn attributes(&self) -> Attributes {
        self.attributes
    }

    /// Its data.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Its data, kept.
    #[must_use]
    pub fn into_data(self) -> Vec<u8> {
        self.data
    }

    /// The text the data holds as systemd writes it ([`Value::text_of`]),
    /// to its first nought or its end; nothing where that is no UTF-16.
    #[must_use]
    pub fn text(&self) -> Option<String> {
        String::from_utf16(
            &self
                .units()
                .take_while(|unit| *unit != 0)
                .collect::<Vec<_>>(),
        )
        .ok()
    }

    /// The texts the data holds one after another, each ended by a nought,
    /// as systemd-boot writes `LoaderEntries`; nothing where one is no
    /// UTF-16.
    #[must_use]
    pub fn texts(&self) -> Option<Vec<String>> {
        let units: Vec<u16> = self.units().collect();
        let mut texts: Vec<&[u16]> = units.split(|unit| *unit == 0).collect();
        if texts.last().is_some_and(|last| last.is_empty()) {
            texts.pop();
        }
        texts
            .into_iter()
            .map(|text| String::from_utf16(text).ok())
            .collect()
    }

    /// The switch the data is, one byte, 1 on and 0 off, as `SecureBoot`
    /// and `SetupMode` hold it; nothing for any other data.
    #[must_use]
    pub fn switch(&self) -> Option<bool> {
        match self.data[..] {
            [0] => Some(false),
            [1] => Some(true),
            _ => None,
        }
    }

    /// The data's 16-bit units, little-endian; a last odd byte left out.
    fn units(&self) -> impl Iterator<Item = u16> {
        self.data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
    }
}

/// `attributes` -- a variable's, with a write's flag -- and `data` as one
/// write of efivarfs takes them.
pub(crate) fn written(attributes: u32, data: &[u8]) -> Vec<u8> {
    let mut bytes = attributes.to_le_bytes().to_vec();
    bytes.extend(data);
    bytes
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{APPEND_WRITE, Attributes, Truncated, Value};

    #[test]
    fn the_attributes_are_uefi_s_bits_and_a_write_s_flag_is_none_of_them() {
        // Oracle: UEFI 2.10 section 8.2.1, the kernel's EFI_VARIABLE_MASK
        // (include/linux/efi.h), whose last bit is the write's flag.
        assert_eq!(Attributes::PERSISTENT_RUNTIME.bits(), 7);
        let named = Attributes::NON_VOLATILE
            | Attributes::BOOTSERVICE_ACCESS
            | Attributes::RUNTIME_ACCESS
            | Attributes::HARDWARE_ERROR_RECORD
            | Attributes::AUTHENTICATED_WRITE_ACCESS
            | Attributes::TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
        assert_eq!(named.bits() | APPEND_WRITE, 0x7f);
        assert_eq!(named.bits() & APPEND_WRITE, 0);
    }

    #[test]
    fn a_file_is_the_attributes_then_the_data_and_an_empty_one_no_variable_yet() {
        // Technique: boundary values of the file's length. Oracle:
        // efivarfs_file_read, which hands an uncommitted variable's file
        // as empty and every other as attributes and data.
        assert_eq!(Value::read(&[]), Ok(None));
        for short in [&[7][..], &[7, 0, 0]] {
            assert_eq!(Value::read(short), Err(Truncated(short.len())));
        }
        assert_eq!(
            Truncated(3).to_string(),
            "3 bytes, fewer than a variable's four bytes of attributes"
        );
        let bare = Value::read(&[6, 0, 0, 0]).expect("read").expect("there");
        assert_eq!(
            bare.attributes(),
            Attributes::BOOTSERVICE_ACCESS | Attributes::RUNTIME_ACCESS
        );
        assert_eq!(bare.data(), b"");
        // The firmware's bits kept as it set them.
        let odd = Value::read(&[0x27, 0, 0, 0x80, 1])
            .expect("read")
            .expect("there");
        assert_eq!(odd.attributes().bits(), 0x8000_0027);
        assert_eq!(odd.bytes(), [0x27, 0, 0, 0x80, 1]);
        assert_eq!(odd.clone().into_data(), [1]);
    }

    #[test]
    fn systemd_s_text_is_utf_16_ended_by_a_nought_and_a_switch_one_byte() {
        // Oracle: systemd's efi_set_variable_string (UTF-16LE with its
        // nought) and the Boot Loader Interface; UEFI 2.10 section 3.3 for
        // SecureBoot and SetupMode.
        let value = Value::text_of(Attributes::PERSISTENT_RUNTIME, "atomos_1.efi@setup");
        assert_eq!(value.data()[..4], [b'a', 0, b't', 0]);
        assert_eq!(value.data()[value.data().len() - 2..], [0, 0]);
        assert_eq!(value.text().as_deref(), Some("atomos_1.efi@setup"));
        assert_eq!(value.texts(), Some(vec!["atomos_1.efi@setup".to_owned()]));
        let at = |data: &[u8]| Value::new(Attributes::PERSISTENT_RUNTIME, data.to_vec());
        // Without its nought, and with an odd byte at its end.
        assert_eq!(at(&[b'a', 0, b'b', 0, 7]).text().as_deref(), Some("ab"));
        // A lone surrogate is no UTF-16.
        assert_eq!(at(&[0x00, 0xd8]).text(), None);
        assert_eq!(at(&[0x00, 0xd8, 0, 0]).texts(), None);
        // Each entry ended by its nought, as LoaderEntries holds them.
        assert_eq!(
            at(&[b'a', 0, 0, 0, b'b', 0, 0, 0]).texts(),
            Some(vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(at(&[]).texts(), Some(Vec::new()));
        assert_eq!(at(&[1]).switch(), Some(true));
        assert_eq!(at(&[0]).switch(), Some(false));
        for other in [&[2][..], &[1, 0], &[]] {
            assert_eq!(at(other).switch(), None, "{other:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn every_value_written_reads_as_itself(
            attributes in any::<u32>(),
            data in proptest::collection::vec(any::<u8>(), 0..64),
            text in "\\PC{0,24}",
        ) {
            // Technique: property, write then read. Oracle: the round trip.
            let value = Value::new(Attributes::from_bits_retain(attributes), data);
            prop_assert_eq!(Value::read(&value.bytes()), Ok(Some(value.clone())));
            let texted = Value::text_of(Attributes::PERSISTENT_RUNTIME, &text);
            let read = Value::read(&texted.bytes()).expect("read").expect("there");
            // `\PC` holds no control character, a nought among them.
            prop_assert_eq!(read.text(), Some(text));
        }
    }
}
