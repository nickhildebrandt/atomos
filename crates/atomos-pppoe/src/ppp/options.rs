// SPDX-License-Identifier: Apache-2.0

//! The configuration options a Configure-Request, -Ack, -Nak and -Reject
//! carry (RFC 1661 section 6): a type, a length that counts both, and the
//! value, read and written. A list one option of which does not fit is no
//! list: the packet is discarded whole, as RFC 1661 section 5 has it for a
//! malformed packet.

use crate::bounded::Bounded;

/// The most bytes an option's value carries: its Length byte counts the
/// type and itself besides (RFC 1661 section 6).
pub const LONGEST_VALUE: usize = 255 - 2;

/// An option's value, held in `B`: at most [`LONGEST_VALUE`] bytes.
pub type Value<B> = Bounded<B, 0, LONGEST_VALUE>;

/// One configuration option: its type and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigurationOption<'a> {
    /// Its type: the protocol's numbering.
    pub kind: u8,
    /// Its value.
    pub value: Value<&'a [u8]>,
}

atomos_error::error! {
    /// A list of options that cannot be read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        let (value, next) = Value::counted::<2>(length, rest).ok_or(Error::Length {
            kind,
            said: usize::from(length),
            left: rest.len(),
        })?;
        options.push(ConfigurationOption { kind, value });
        rest = next;
    }
    Ok(options)
}

/// The option `kind` with `value`, written: its Length the value's and 2.
#[must_use]
pub fn write(kind: u8, value: Value<&[u8]>) -> Vec<u8> {
    let mut written = Vec::with_capacity(value.slice().len() + 2);
    written.extend([kind, value.length_byte() + 2]);
    written.extend(value.slice());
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

    use super::{ConfigurationOption, Error, LONGEST_VALUE, Value, read, write, write_all};
    use crate::bounded;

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
    fn a_value_holds_what_its_option_s_length_byte_can_say_beside_the_type_and_itself() {
        // Requirement: an option's Length counts its Type, itself and the
        // value (RFC 1661 section 6), so a value is 253 bytes at the most.
        // Technique: boundary (0, 253, 254); oracle: specification.
        let bytes = [9; 254];
        for length in [0, LONGEST_VALUE] {
            let value = Value::new(&bytes[..length]).expect("within an option");
            let written = write(7, value);
            assert_eq!(written[..2], [7, u8::try_from(length + 2).expect("a byte")]);
            assert_eq!(
                read(&written),
                Ok(vec![ConfigurationOption { kind: 7, value }])
            );
        }
        assert_eq!(
            Value::new(&bytes[..]),
            Err(bounded::Error {
                length: 254,
                least: 0,
                most: 253
            })
        );
        assert_eq!(write(1, Value::fixed(&[0x05, 0xd4])), [1, 4, 0x05, 0xd4]);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// What is written is read back as it was written, and whatever
        /// arrives is read or refused, never a panic. Requirement: RFC
        /// 1661 section 6's options, written and read by one grammar.
        /// Technique: property, over every length of a value; oracle:
        /// relation (the round trip).
        #[test]
        fn a_list_written_is_read_back(
            written in vec((byte::ANY, vec(byte::ANY, 0..=LONGEST_VALUE)), 0..8),
            noise in vec(byte::ANY, 0..60),
        ) {
            let options: Vec<ConfigurationOption<'_>> = written
                .iter()
                .map(|(kind, value)| ConfigurationOption {
                    kind: *kind,
                    value: Value::new(value.as_slice()).expect("within an option"),
                })
                .collect();
            let written = write_all(&options);
            proptest::prop_assert_eq!(read(&written), Ok(options));
            let _ = read(&noise);
        }
    }
}
