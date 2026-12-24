// SPDX-License-Identifier: Apache-2.0

//! The configuration options a Configure-Request, -Ack, -Nak and -Reject
//! carry (RFC 1661 section 6): a type, a length that counts both, and the
//! value, read and written. A list one option of which does not fit is no
//! list: the packet is discarded whole, as RFC 1661 section 5 has it for a
//! malformed packet.

/// One configuration option: its type and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigurationOption<'a> {
    /// Its type: the protocol's numbering.
    pub kind: u8,
    /// Its value.
    pub value: &'a [u8],
}

/// A list of options that cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// An option whose length is shorter than its type and length, or runs
    /// past the list.
    #[error("a PPP option of type {kind} says {said} bytes, and {left} are left")]
    Length {
        /// Its type.
        kind: u8,
        /// The length it says.
        said: usize,
        /// What was left of the list, its type included.
        left: usize,
    },
    /// One byte after the last option, where a type and a length belong.
    #[error("a list of PPP options ends in a byte that is no option")]
    Trailing,
}

/// The options `data` lists.
///
/// # Errors
///
/// [`Error`], for an option that does not fit.
pub fn read(data: &[u8]) -> Result<Vec<ConfigurationOption<'_>>, Error> {
    let mut options = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let [kind, length] = *rest.first_chunk::<2>().ok_or(Error::Trailing)?;
        let said = usize::from(length);
        let value = rest.get(2..said).ok_or(Error::Length {
            kind,
            said,
            left: rest.len(),
        })?;
        options.push(ConfigurationOption { kind, value });
        rest = &rest[said..];
    }
    Ok(options)
}

/// The option `kind` with `value`, written.
///
/// # Panics
///
/// Where `value` is longer than an option's length can say: the options
/// atomos writes are a few bytes each.
#[must_use]
pub fn write(kind: u8, value: &[u8]) -> Vec<u8> {
    let length = u8::try_from(value.len() + 2)
        .unwrap_or_else(|_| unreachable!("an option atomos writes is a few bytes long"));
    let mut written = Vec::with_capacity(value.len() + 2);
    written.extend([kind, length]);
    written.extend(value);
    written
}

/// The options `options`, written one after the other.
#[must_use]
pub fn write_all(options: &[ConfigurationOption<'_>]) -> Vec<u8> {
    options
        .iter()
        .flat_map(|option| write(option.kind, option.value))
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::u8 as byte;

    use super::{ConfigurationOption, Error, read, write, write_all};

    #[test]
    fn an_option_too_short_or_too_long_or_a_stray_byte_spoils_the_whole_list() {
        assert_eq!(
            read(&[1, 4, 0x05, 0xd4, 3, 1]),
            Err(Error::Length {
                kind: 3,
                said: 1,
                left: 2
            })
        );
        assert_eq!(
            read(&[1, 4, 0x05, 0xd4, 5, 6, 0]),
            Err(Error::Length {
                kind: 5,
                said: 6,
                left: 3
            })
        );
        assert_eq!(read(&[1, 4, 0x05, 0xd4, 7]), Err(Error::Trailing));
        assert_eq!(
            Error::Length {
                kind: 5,
                said: 6,
                left: 3
            }
            .to_string(),
            "a PPP option of type 5 says 6 bytes, and 3 are left"
        );
        assert_eq!(
            Error::Trailing.to_string(),
            "a list of PPP options ends in a byte that is no option"
        );
        assert_eq!(read(&[]), Ok(Vec::new()));
    }

    #[test]
    #[should_panic(expected = "an option atomos writes is a few bytes long")]
    fn an_option_longer_than_its_length_says_is_never_written() {
        let _ = write(1, &[0; 254]);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// What is written is read back as it was written, and whatever
        /// arrives is read or refused, never a panic.
        #[test]
        fn a_list_written_is_read_back(
            written in vec((byte::ANY, vec(byte::ANY, 0..30)), 0..8),
            noise in vec(byte::ANY, 0..60),
        ) {
            let options: Vec<ConfigurationOption<'_>> = written
                .iter()
                .map(|(kind, value)| ConfigurationOption { kind: *kind, value })
                .collect();
            let written = write_all(&options);
            proptest::prop_assert_eq!(read(&written), Ok(options));
            let _ = read(&noise);
        }
    }
}
