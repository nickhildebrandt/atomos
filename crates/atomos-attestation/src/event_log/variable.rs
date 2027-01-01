// SPDX-License-Identifier: Apache-2.0

//! A UEFI variable as an event measures it: `UEFI_VARIABLE_DATA` (PFP
//! section 10.2.6, table 14) -- the variable's vendor GUID, the length of
//! its name in UTF-16 units, the length of its data in bytes, its name
//! without a terminating nought, and its data, packed, every number
//! little-endian. What an `EV_EFI_VARIABLE_DRIVER_CONFIG` event holds of
//! `SecureBoot`, PK, KEK, db and dbx, and an `EV_EFI_VARIABLE_AUTHORITY`
//! event of the entry of db that verified an image (PFP section 3.3.4.8).
//! A variable the firmware did not find is measured with data of no bytes.

use atomos_image::gpt::Guid;

/// How many bytes come before the name: the GUID and the two lengths.
const FIXED: usize = 16 + 8 + 8;

atomos_error::error! {
    /// Why an event's data is no `UEFI_VARIABLE_DATA`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The data end inside the GUID or the two lengths.
        #[error("a measured variable ends inside its GUID and lengths")]
        CutShort,
        /// The two lengths say more than the data hold after them, or fewer.
        #[error(
            "a measured variable's lengths say {said} bytes of name and data, and {held} bytes follow \
             them"
        )]
        Sized {
            /// What the lengths say, in bytes, or `u64::MAX` where more than
            /// that.
            said: u64,
            /// What follows them.
            held: usize,
        },
    }
}

/// A variable as an event measures it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variable {
    /// Its vendor's GUID, `VariableName` in the PFP's words.
    pub vendor: Guid,
    /// Its name, in UTF-16 units, with no terminating nought.
    pub name: Vec<u16>,
    /// Its data, as `GetVariable()` gives it: no bytes for a variable the
    /// firmware did not find.
    pub data: Vec<u8>,
}

impl Variable {
    /// The variable `name` of `vendor`, holding `data`.
    #[must_use]
    pub fn new(vendor: Guid, name: &str, data: Vec<u8>) -> Self {
        Self {
            vendor,
            name: name.encode_utf16().collect(),
            data,
        }
    }

    /// Whether it is the variable `name` of `vendor`.
    #[must_use]
    pub fn is(&self, vendor: Guid, name: &str) -> bool {
        self.vendor == vendor && self.name.iter().copied().eq(name.encode_utf16())
    }

    /// The variable as the firmware measures it, as [`read`] reads it.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FIXED + 2 * self.name.len() + self.data.len());
        out.extend(self.vendor.bytes());
        out.extend(length(self.name.len()).to_le_bytes());
        out.extend(length(self.data.len()).to_le_bytes());
        for unit in &self.name {
            out.extend(unit.to_le_bytes());
        }
        out.extend(&self.data);
        out
    }
}

/// `count` as an eight-byte length.
fn length(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// The variable an event's data, `input`, measures: its GUID, its name and
/// its data, which end where the data end.
///
/// # Errors
///
/// [`Error::CutShort`] for data shorter than the GUID and the lengths, and
/// [`Error::Sized`] where the lengths say other than what follows them.
pub fn read(input: &[u8]) -> Result<Variable, Error> {
    let fixed = input.get(..FIXED).ok_or(Error::CutShort)?;
    let mut vendor = [0; 16];
    vendor.copy_from_slice(&fixed[..16]);
    let number = |at: usize| {
        let mut field = [0; 8];
        field.copy_from_slice(&fixed[at..at + 8]);
        u64::from_le_bytes(field)
    };
    let (units, size) = (number(16), number(24));
    let rest = &input[FIXED..];
    let said = units
        .checked_mul(2)
        .and_then(|name| name.checked_add(size))
        .unwrap_or(u64::MAX);
    if said != length(rest.len()) {
        return Err(Error::Sized {
            said,
            held: rest.len(),
        });
    }
    let (name, data) = rest.split_at(rest.len() - usize::try_from(size).unwrap_or(usize::MAX));
    Ok(Variable {
        vendor: Guid::stored(vendor),
        name: name
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit))
            .collect(),
        data: data.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use atomos_image::signature_list::{GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE};

    use super::{Error, Variable, read};

    #[test]
    fn a_variable_is_its_guid_its_lengths_its_name_and_its_data_packed() {
        // Oracle: PFP table 14, written out by hand for SecureBoot = 1.
        let mut expected = GLOBAL_VARIABLE.bytes().to_vec();
        expected.extend(10u64.to_le_bytes());
        expected.extend(1u64.to_le_bytes());
        for unit in "SecureBoot".encode_utf16() {
            expected.extend(unit.to_le_bytes());
        }
        expected.push(1);
        let variable = Variable::new(GLOBAL_VARIABLE, "SecureBoot", vec![1]);
        assert_eq!(variable.bytes(), expected);
        assert_eq!(read(&expected), Ok(variable.clone()));
        assert!(variable.is(GLOBAL_VARIABLE, "SecureBoot"));
        assert!(!variable.is(GLOBAL_VARIABLE, "SecureBootX"));
        assert!(!variable.is(IMAGE_SECURITY_DATABASE, "SecureBoot"));
    }

    #[test]
    fn a_variable_shorter_than_its_fixed_fields_is_cut_short() {
        assert_eq!(read(&[0; 31]), Err(Error::CutShort));
    }

    #[test]
    fn lengths_that_say_more_or_less_than_follows_are_refused() {
        let mut bytes = Variable::new(GLOBAL_VARIABLE, "PK", vec![1, 2]).bytes();
        bytes.push(0);
        assert_eq!(read(&bytes), Err(Error::Sized { said: 6, held: 7 }));
        bytes.truncate(bytes.len() - 2);
        assert_eq!(read(&bytes), Err(Error::Sized { said: 6, held: 5 }));
        // A name length whose bytes overflow is said as the most there is.
        let mut huge = GLOBAL_VARIABLE.bytes().to_vec();
        huge.extend(u64::MAX.to_le_bytes());
        huge.extend(0u64.to_le_bytes());
        assert_eq!(
            read(&huge),
            Err(Error::Sized {
                said: u64::MAX,
                held: 0
            })
        );
    }
}
