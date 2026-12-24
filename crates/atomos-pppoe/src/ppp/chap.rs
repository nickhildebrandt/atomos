// SPDX-License-Identifier: Apache-2.0

//! CHAP's packets (RFC 1994 section 4): the Challenge and the Response,
//! each a value after its size and a name, and the Success or Failure
//! that ends it with a message, read and written -- inside a control
//! packet's data ([`super::control`]).

/// The codes (RFC 1994 section 4).
pub mod code {
    /// Challenge.
    pub const CHALLENGE: u8 = 1;
    /// Response.
    pub const RESPONSE: u8 = 2;
    /// Success.
    pub const SUCCESS: u8 = 3;
    /// Failure.
    pub const FAILURE: u8 = 4;
}

/// What a Challenge or a Response says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exchange<'a> {
    /// The challenge's random value, or the response's digest.
    pub value: &'a [u8],
    /// Who sends it: the authenticator's name, or the account.
    pub name: &'a [u8],
}

/// A Challenge's or a Response's data that cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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

/// The challenge or the response `data` is.
///
/// # Errors
///
/// [`Error`], for a value of no bytes, or one that runs past the data.
pub fn read(data: &[u8]) -> Result<Exchange<'_>, Error> {
    let (size, rest) = data.split_first().ok_or(Error::Empty)?;
    let said = usize::from(*size);
    if said == 0 {
        return Err(Error::Empty);
    }
    let (value, name) = rest.split_at_checked(said).ok_or(Error::Length {
        said,
        left: rest.len(),
    })?;
    Ok(Exchange { value, name })
}

/// A Challenge's or a Response's data: `exchange`'s value after its size,
/// then its name.
///
/// # Panics
///
/// Where the value is empty or longer than a size byte says: a challenge
/// atomos makes is 16 bytes, and a response is an MD5 digest.
#[must_use]
pub fn write(exchange: Exchange<'_>) -> Vec<u8> {
    let size = u8::try_from(exchange.value.len())
        .ok()
        .filter(|size| *size > 0)
        .unwrap_or_else(|| unreachable!("a CHAP value atomos writes is 16 bytes"));
    let mut data = Vec::with_capacity(1 + exchange.value.len() + exchange.name.len());
    data.push(size);
    data.extend(exchange.value);
    data.extend(exchange.name);
    data
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::u8 as byte;

    use super::{Error, Exchange, read, write};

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
    #[should_panic(expected = "a CHAP value atomos writes is 16 bytes")]
    fn an_empty_value_is_never_written() {
        let _ = write(Exchange {
            value: b"",
            name: b"atomos",
        });
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// What is written is read back, and whatever arrives is read or
        /// refused, never a panic.
        #[test]
        fn an_exchange_written_is_read_back(
            value in vec(byte::ANY, 1..=255),
            name in vec(byte::ANY, 0..60),
        ) {
            let exchange = Exchange { value: &value, name: &name };
            let written = write(exchange);
            proptest::prop_assert_eq!(read(&written), Ok(exchange));
            let _ = read(&name);
        }
    }
}
