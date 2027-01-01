// SPDX-License-Identifier: Apache-2.0

//! PAP's packets (RFC 1334 section 2.2, PAP's one definition): the Authenticate-Request that
//! carries the account and the password, and the Authenticate-Ack or -Nak
//! that answers it with a message, read and written -- inside a control
//! packet's data ([`super::control`]).

use super::Unfitting;
use crate::bounded::Bounded;

/// The codes (RFC 1334 section 2.2).
pub mod code {
    use crate::ppp::control::Code;

    /// Authenticate-Request.
    pub const REQUEST: Code = Code::new(1);
    /// Authenticate-Ack.
    pub const ACK: Code = Code::new(2);
    /// Authenticate-Nak.
    pub const NAK: Code = Code::new(3);
}

/// The most bytes a Peer-ID or a Password carries: what its length byte
/// says at the most (RFC 1334 section 2.2.1).
pub const LONGEST: usize = 255;

/// A Peer-ID, a Password or an Ack's or Nak's message, held in `B`: at
/// most [`LONGEST`] bytes, what the length byte before each says.
pub type Field<B> = Bounded<B, 0, LONGEST>;

/// What an Authenticate-Request says. Its `Debug` withholds the password,
/// which a [`Field`] borrowed from it would print.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    /// The account (the Peer-ID).
    pub account: Field<&'a [u8]>,
    /// The password.
    pub password: Field<&'a [u8]>,
}

/// The account and the password's length: never the password, which a
/// request carries in the clear (RFC 1334 section 2.2.1) and a failed test
/// or a log line would print (CONTRIBUTING §5d rule 48).
impl std::fmt::Debug for Request<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Request {{ account: {:?}, password: {} bytes withheld }}",
            self.account.bytes(),
            self.password.bytes().len()
        )
    }
}

atomos_error::error! {
    /// A PAP packet's data that cannot be read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// A field that runs past the data.
        #[error("a PAP packet's field says {said} bytes, and {left} are left")]
        Length {
            /// The length it says.
            said: usize,
            /// What was left.
            left: usize,
        },
        /// Data that is not one request.
        #[error("a PAP request ends in {left} bytes that are no field")]
        Trailing {
            /// How many.
            left: usize,
        },
    }
}

/// One field: its length byte and as many bytes, and what follows.
fn field(data: &[u8]) -> Result<(Field<&[u8]>, &[u8]), Error> {
    let (length, rest) = data
        .split_first()
        .ok_or(Error::Length { said: 1, left: 0 })?;
    Field::counted::<0>(*length, rest).ok_or(Error::Length {
        said: usize::from(*length),
        left: rest.len(),
    })
}

/// The request `data` is: an Authenticate-Request's data.
///
/// # Errors
///
/// [`Error`], for a field that does not fit or bytes after the password.
pub fn read(data: &[u8]) -> Result<Request<'_>, Error> {
    let (account, rest) = field(data)?;
    let (password, rest) = field(rest)?;
    if !rest.is_empty() {
        return Err(Error::Trailing { left: rest.len() });
    }
    Ok(Request { account, password })
}

/// The message an Authenticate-Ack's or -Nak's `data` carries, as much of
/// it as there is: a provider's words about the attempt, to be said, never
/// acted on.
#[must_use]
pub fn message(data: &[u8]) -> &[u8] {
    match data.split_first() {
        Some((length, rest)) => rest.get(..usize::from(*length)).unwrap_or(rest),
        None => &[],
    }
}

/// How long an Authenticate-Request's data is that carries `request`: each
/// field after its length byte.
#[must_use]
pub fn length(request: Request<'_>) -> usize {
    2 + request.account.slice().len() + request.password.slice().len()
}

/// `request`'s account and password, each after its length, written over
/// `data` as far as it goes: the one writer of a request, which both forms
/// hand a slice of its length.
fn fill(request: Request<'_>, data: &mut [u8]) {
    let written = [request.account, request.password]
        .into_iter()
        .flat_map(|field| {
            std::iter::once(field.length_byte()).chain(field.slice().iter().copied())
        });
    for (slot, byte) in data.iter_mut().zip(written) {
        *slot = byte;
    }
}

/// An Authenticate-Request's data, `request`'s account and password each
/// after its length, written into `data`, which is as long as it
/// ([`length`]): the form that writes the password once, into a buffer the
/// caller holds -- the one it sends, and wipes.
///
/// # Errors
///
/// [`Unfitting`], for a slice of another length, which is left as it was.
pub fn write_into(request: Request<'_>, data: &mut [u8]) -> Result<(), Unfitting> {
    let length = length(request);
    if data.len() != length {
        return Err(Unfitting {
            length: data.len(),
            least: length,
            most: length,
        });
    }
    fill(request, data);
    Ok(())
}

/// An Authenticate-Request's data: `request`'s account and password, each
/// after its length, in a `Vec` of its own -- for a reader's round trip and
/// a test's oracle, as nothing wipes it; a request that is sent is written
/// by [`write_into`].
#[must_use]
pub fn write(request: Request<'_>) -> Vec<u8> {
    let mut data = vec![0; length(request)];
    fill(request, &mut data);
    data
}

/// An Authenticate-Ack's or -Nak's data: `text`, after its length.
#[must_use]
pub fn write_message(text: Field<&[u8]>) -> Vec<u8> {
    let mut data = Vec::with_capacity(1 + text.slice().len());
    data.push(text.length_byte());
    data.extend(text.slice());
    data
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::u8 as byte;

    use super::{
        Error, Field, LONGEST, Request, length, message, read, write, write_into, write_message,
    };
    use crate::bounded;
    use crate::ppp::Unfitting;

    #[test]
    fn a_request_is_never_printed_with_its_password() {
        // Requirement: a password is never printed (decision 0156).
        // Technique: error guessing on Debug; oracle: the password is in
        // neither printing, the account and the password's length are.
        let request = Request {
            account: Field::fixed(b"me"),
            password: Field::fixed(b"hunter2"),
        };
        for printed in [format!("{request:?}"), format!("{request:#?}")] {
            assert_eq!(
                printed,
                "Request { account: [109, 101], password: 7 bytes withheld }"
            );
        }
    }

    #[test]
    fn a_request_whose_fields_do_not_fit_is_refused() {
        assert_eq!(read(&[]), Err(Error::Length { said: 1, left: 0 }));
        assert_eq!(read(&[3, b'a']), Err(Error::Length { said: 3, left: 1 }));
        assert_eq!(read(&[1, b'a']), Err(Error::Length { said: 1, left: 0 }));
        assert_eq!(read(&[1, b'a', 0, 9]), Err(Error::Trailing { left: 1 }));
        assert_eq!(
            Error::Length { said: 3, left: 1 }.to_string(),
            "a PAP packet's field says 3 bytes, and 1 are left"
        );
        assert_eq!(
            Error::Trailing { left: 1 }.to_string(),
            "a PAP request ends in 1 bytes that are no field"
        );
    }

    #[test]
    fn a_message_is_what_its_length_says_or_what_there_is() {
        assert_eq!(message(b"\x07welcome"), b"welcome");
        assert_eq!(message(b"\x09welcome"), b"welcome");
        assert_eq!(message(b"\x03welcome"), b"wel");
        assert_eq!(message(b""), b"");
        assert_eq!(write_message(Field::fixed(b"wrong")), b"\x05wrong");
    }

    #[test]
    fn a_field_holds_what_its_length_byte_can_say_and_no_more() {
        // Requirement: a Peer-ID and a Password are each written after a
        // length byte (RFC 1334 section 2.2.1), so a field holds 255 bytes
        // at the most. Technique: boundary (0, 255, 256); oracle:
        // specification -- the RFC's one-byte length field.
        let longest = [b'p'; 255];
        for long in [0, LONGEST] {
            let field = Field::new(&longest[..long]).expect("within a length byte");
            let request = Request {
                account: field,
                password: field,
            };
            let mut written = vec![0; length(request)];
            write_into(request, &mut written).expect("a slice of its length");
            assert_eq!(written.len(), 2 + 2 * long);
            assert_eq!(usize::from(written[0]), long);
            assert_eq!(usize::from(written[1 + long]), long);
            assert_eq!(read(&written), Ok(request));
        }
        assert_eq!(
            Field::new(&[b'p'; 256][..]),
            Err(bounded::Error {
                length: 256,
                least: 0,
                most: 255
            })
        );
        assert_eq!(
            write_message(Field::fixed(&[b'm'; 255]))[0],
            255,
            "a message's length byte says its 255 bytes"
        );
    }

    /// Verifies: REQ-NET-113, REQ-NET-151. Technique: boundary. Oracle:
    /// specification. The password is written once, into a slice the
    /// caller holds, and only into one of the request's length: a slice
    /// empty, one byte too short and one byte too long is refused and left
    /// as it was (RFC 1334 section 2.2.1: two fields, each after its length
    /// byte).
    #[test]
    fn a_request_is_written_into_a_slice_of_its_length_and_no_other() {
        let request = Request {
            account: Field::fixed(b"me"),
            password: Field::fixed(b"hunter2"),
        };
        assert_eq!(length(request), 11);
        for wrong in [0, 10, 12] {
            let mut data = vec![0xee; wrong];
            assert_eq!(
                write_into(request, &mut data),
                Err(Unfitting {
                    length: wrong,
                    least: 11,
                    most: 11
                })
            );
            assert!(data.iter().all(|byte| *byte == 0xee), "left as it was");
        }
        let mut data = [0; 11];
        assert_eq!(write_into(request, &mut data), Ok(()));
        assert_eq!(&data, b"\x02me\x07hunter2");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// What is written is read back, and whatever arrives is read or
        /// refused, never a panic. Requirement: RFC 1334 section 2.2.1's
        /// request, written and read by its one grammar. Technique:
        /// property, over every length a field holds; oracle: relation
        /// (the round trip).
        #[test]
        fn a_request_written_is_read_back(
            account in vec(byte::ANY, 0..=LONGEST),
            password in vec(byte::ANY, 0..=LONGEST),
        ) {
            let request = Request {
                account: Field::new(account.as_slice()).expect("within a length byte"),
                password: Field::new(password.as_slice()).expect("within a length byte"),
            };
            let mut written = vec![0; length(request)];
            write_into(request, &mut written).expect("a slice of its length");
            proptest::prop_assert_eq!(&written, &write(request));
            proptest::prop_assert_eq!(read(&written), Ok(request));
            let _ = read(&account);
            let _ = message(&account);
        }
    }
}
