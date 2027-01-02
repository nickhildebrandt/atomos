// SPDX-License-Identifier: Apache-2.0

//! CHAP's packets (RFC 1994 section 4): the Challenge and the Response,
//! each a value after its size and a name, and the Success or Failure
//! that ends it with a message, read and written -- inside a control
//! packet's data ([`super::control`]).

use std::num::NonZeroU8;

use super::control;
use super::lcp::PPPOE_MRU;
use crate::bounded::Bounded;

/// The codes (RFC 1994 section 4).
pub mod code {
    use crate::ppp::control::Code;

    /// Challenge.
    pub const CHALLENGE: Code = Code::new(1);
    /// Response.
    pub const RESPONSE: Code = Code::new(2);
    /// Success.
    pub const SUCCESS: Code = Code::new(3);
    /// Failure.
    pub const FAILURE: Code = Code::new(4);
}

/// The most bytes a Value carries: what its size byte says at the most
/// (RFC 1994 section 4.1).
pub const LONGEST_VALUE: usize = 255;

/// The most bytes a Name atomos writes carries. It has no length of its
/// own -- it is the rest of the packet (RFC 1994 section 4.1) -- so it is
/// held to what the MRU every peer of a PPPoE session must receive,
/// [`super::lcp::PPPOE_MRU`], leaves beside a control packet's four-byte header
/// (Code, Identifier, Length; RFC 1661 section 5), the size byte and the
/// longest Value: a Challenge or a Response atomos writes reaches any peer
/// whole, whatever MRU it asked for.
pub const LONGEST_NAME: usize = PPPOE_MRU as usize - control::HEADER - 1 - LONGEST_VALUE;

/// A Challenge's random value or a Response's digest, held in `B`: from 1
/// to [`LONGEST_VALUE`] bytes.
pub type Value<B> = Bounded<B, 1, LONGEST_VALUE>;

/// The Name a Challenge or a Response atomos writes carries, held in `B`:
/// at most [`LONGEST_NAME`] bytes.
pub type Name<B> = Bounded<B, 0, LONGEST_NAME>;

/// What a Challenge or a Response says, read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exchange<'a> {
    /// The challenge's random value, or the response's digest.
    pub value: Value<&'a [u8]>,
    /// Who sends it: the authenticator's name, or the account -- as long
    /// as the packet that carries it.
    pub name: &'a [u8],
}

atomos_error::error! {
    /// A Challenge's or a Response's data that cannot be read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// No value: RFC 1994 has at least one byte of it.
        #[error("a CHAP packet without a value")]
        Empty,
        /// A value that runs past the data.
        #[error("a CHAP value says {said} bytes, and {left} are left")]
        Length {
            /// The size it says.
            said: usize,
            /// What was left.
            left: usize,
        },
    }
}

/// The challenge or the response `data` is.
///
/// # Errors
///
/// [`Error`], for a value of no bytes, or one that runs past the data.
pub fn read(data: &[u8]) -> Result<Exchange<'_>, Error> {
    let (size, rest) = data.split_first().ok_or(Error::Empty)?;
    let said = NonZeroU8::new(*size).ok_or(Error::Empty)?;
    let (value, name) = Value::sized(said, rest).ok_or(Error::Length {
        said: usize::from(*size),
        left: rest.len(),
    })?;
    Ok(Exchange { value, name })
}

/// A Challenge's or a Response's data: `value` after its size, then
/// `name`.
#[must_use]
pub fn write(value: Value<&[u8]>, name: Name<&[u8]>) -> Vec<u8> {
    let mut data = Vec::with_capacity(1 + value.slice().len() + name.slice().len());
    data.push(value.length_byte());
    data.extend(value.slice());
    data.extend(name.slice());
    data
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::u8 as byte;

    use super::{Error, Exchange, LONGEST_NAME, LONGEST_VALUE, Name, Value, code, read, write};
    use crate::bounded;
    use crate::ppp::control;

    #[test]
    fn a_value_of_no_bytes_or_one_that_does_not_fit_is_refused() {
        assert_eq!(read(&[]), Err(Error::Empty));
        assert_eq!(read(&[0, b'n']), Err(Error::Empty));
        assert_eq!(read(&[4, 1, 2]), Err(Error::Length { said: 4, left: 2 }));
        assert_eq!(Error::Empty.to_string(), "a CHAP packet without a value");
        assert_eq!(
            Error::Length { said: 4, left: 2 }.to_string(),
            "a CHAP value says 4 bytes, and 2 are left"
        );
    }

    #[test]
    fn a_value_holds_what_its_size_byte_can_say_and_never_nothing() {
        // Requirement: a Value follows a size byte and is one octet or
        // more (RFC 1994 section 4.1). Technique: boundary (0, 1, 255,
        // 256); oracle: specification.
        let bytes = [7; 256];
        for length in [0, 256] {
            assert_eq!(
                Value::new(&bytes[..length]),
                Err(bounded::Error {
                    length,
                    least: 1,
                    most: 255
                })
            );
        }
        for length in [1, LONGEST_VALUE] {
            let value = Value::new(&bytes[..length]).expect("within a size byte");
            let written = write(value, Name::fixed(b"BNG"));
            assert_eq!(usize::from(written[0]), length);
            assert_eq!(&written[1 + length..], b"BNG");
        }
    }

    #[test]
    fn a_name_fits_beside_the_longest_value_in_what_every_pppoe_peer_receives() {
        // Requirement: a Challenge or Response atomos writes, as the
        // control packet that carries it, is no longer than the 1492 bytes
        // every peer of a PPPoE session receives whatever MRU it asked for
        // (RFC 2516 section 7, RFC 1661 section 6.1). Technique: boundary
        // (the longest Name and Value, and one byte more); oracle:
        // specification -- the 1492 bytes, measured on the control packet
        // the codec writes around the data.
        assert_eq!(LONGEST_NAME, 1232);
        let name = vec![b'n'; LONGEST_NAME + 1];
        let longest = Name::new(&name[..LONGEST_NAME]).expect("the longest name");
        let value = Value::new(&name[..LONGEST_VALUE]).expect("the longest value");
        let packet = control::write(code::RESPONSE, 1, &write(value, longest));
        assert_eq!(packet.len(), 1492);
        assert_eq!(
            Name::new(name.as_slice()),
            Err(bounded::Error {
                length: 1233,
                least: 0,
                most: 1232
            })
        );
        assert_eq!(
            bounded::Error {
                length: 1233,
                least: 0,
                most: 1232
            }
            .to_string(),
            "1233 bytes, where the field carries 0 to 1232"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// What is written is read back, and whatever arrives is read or
        /// refused, never a panic. Requirement: RFC 1994 section 4.1's
        /// Challenge and Response. Technique: property, over every length
        /// of a value and of a name atomos writes; oracle: relation (the
        /// round trip).
        #[test]
        fn an_exchange_written_is_read_back(
            value in vec(byte::ANY, 1..=LONGEST_VALUE),
            name in vec(byte::ANY, 0..=LONGEST_NAME),
        ) {
            let bounded = Value::new(value.as_slice()).expect("a value");
            let written = write(bounded, Name::new(name.as_slice()).expect("a name"));
            proptest::prop_assert_eq!(
                read(&written),
                Ok(Exchange { value: bounded, name: &name })
            );
            let _ = read(&name);
        }
    }
}
