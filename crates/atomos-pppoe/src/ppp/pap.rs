// SPDX-License-Identifier: Apache-2.0

//! PAP's packets (RFC 1334 section 2.2): the Authenticate-Request that
//! carries the account and the password, and the Authenticate-Ack or -Nak
//! that answers it with a message, read and written -- inside a control
//! packet's data ([`super::control`]).

/// The codes (RFC 1334 section 2.2).
pub mod code {
    /// Authenticate-Request.
    pub const REQUEST: u8 = 1;
    /// Authenticate-Ack.
    pub const ACK: u8 = 2;
    /// Authenticate-Nak.
    pub const NAK: u8 = 3;
}

/// What an Authenticate-Request says.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    /// The account (the Peer-ID).
    pub account: &'a [u8],
    /// The password.
    pub password: &'a [u8],
}

/// The account and the password's length: never the password, which a
/// request carries in the clear (RFC 1334 section 2.2.1) and a failed test
/// or a log line would print (CONTRIBUTING §5d rule 48).
impl std::fmt::Debug for Request<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Request {{ account: {:?}, password: {} bytes withheld }}",
            self.account,
            self.password.len()
        )
    }
}

/// A PAP packet's data that cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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

/// One field: its length byte and as many bytes, and what follows.
fn field(data: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let (length, rest) = data
        .split_first()
        .ok_or(Error::Length { said: 1, left: 0 })?;
    let said = usize::from(*length);
    rest.split_at_checked(said).ok_or(Error::Length {
        said,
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

/// An Authenticate-Request's data: `request`'s account and password, each
/// after its length.
///
/// # Panics
///
/// Where either is longer than a length byte can say, which the settings a
/// session is made from refuse.
#[must_use]
pub fn write(request: Request<'_>) -> Vec<u8> {
    let mut data = Vec::with_capacity(2 + request.account.len() + request.password.len());
    for value in [request.account, request.password] {
        let length = u8::try_from(value.len())
            .unwrap_or_else(|_| unreachable!("a session's account and password fit PAP"));
        data.push(length);
        data.extend(value);
    }
    data
}

/// An Authenticate-Ack's or -Nak's data: `text`, after its length.
#[must_use]
pub fn write_message(text: &[u8]) -> Vec<u8> {
    let text = &text[..text.len().min(255)];
    let mut data = vec![u8::try_from(text.len()).unwrap_or(u8::MAX)];
    data.extend(text);
    data
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::u8 as byte;

    use super::{Error, Request, message, read, write, write_message};

    #[test]
    fn a_request_is_never_printed_with_its_password() {
        // Requirement: a password is never printed (decision 0156).
        // Technique: error guessing on Debug; oracle: the password is in
        // neither printing, the account and the password's length are.
        let request = Request {
            account: b"me",
            password: b"hunter2",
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
        assert_eq!(write_message(b"wrong"), b"\x05wrong");
        assert_eq!(write_message(&[b'x'; 300]).len(), 256);
    }

    #[test]
    #[should_panic(expected = "a session's account and password fit PAP")]
    fn an_account_longer_than_pap_holds_is_never_written() {
        let _ = write(Request {
            account: &[0; 256],
            password: b"",
        });
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// What is written is read back, and whatever arrives is read or
        /// refused, never a panic.
        #[test]
        fn a_request_written_is_read_back(
            account in vec(byte::ANY, 0..255),
            password in vec(byte::ANY, 0..255),
        ) {
            let request = Request { account: &account, password: &password };
            let written = write(request);
            proptest::prop_assert_eq!(read(&written), Ok(request));
            let _ = read(&account);
            let _ = message(&account);
        }
    }
}
