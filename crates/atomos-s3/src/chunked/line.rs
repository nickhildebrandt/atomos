// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-chunked`: `crates/s3s-chunked/src/meta.rs`; a size of up to
//! sixteen digits and a signature in lower-case hexadecimal only.
//!
//! A chunk's size line: its size in hexadecimal, and in a signed body its
//! `chunk-signature` extension, ended by CRLF: at most sixteen digits, so
//! that a size is read without overflow and the whole line has a longest
//! length ([`LONGEST`]) the decoder holds in a fixed array; no extension
//! but the signature, given at most once; a signature in lower-case
//! hexadecimal only, as a signer writes one.

use crate::chunked::Error;
use crate::signature::Signature;

/// The most hexadecimal digits of a size: sixteen, a size of 64 bits.
const DIGITS: usize = 16;

/// The extension a signed chunk's size carries its signature in.
const EXTENSION: &[u8] = b";chunk-signature=";

/// How long a signature is in hexadecimal.
const SIGNATURE: usize = 64;

/// The longest a size line may be, its CRLF counted: sixteen digits, the
/// extension and a signature. Anything longer is no size line.
pub(crate) const LONGEST: usize = DIGITS + EXTENSION.len() + SIGNATURE + 2;

/// A size line read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SizeLine {
    /// The chunk's size in bytes.
    pub(crate) size: u64,
    /// Its signature, where it carries one.
    pub(crate) signature: Option<Signature>,
}

/// The size line `line`, its CRLF included.
///
/// # Errors
///
/// [`Error::SizeLine`] where it is not one: no digit or more than
/// [`DIGITS`], a character that is no hexadecimal digit, an extension but
/// the signature, a signature that is not 64 lower-case hexadecimal
/// characters, or no CRLF at its end.
pub(crate) fn read(line: &[u8]) -> Result<SizeLine, Error> {
    let line = line.strip_suffix(b"\r\n").ok_or(Error::SizeLine)?;
    let digits = line
        .iter()
        .position(|&byte| byte == b';')
        .unwrap_or(line.len());
    let (size, extension) = line.split_at(digits);
    if size.is_empty() || size.len() > DIGITS {
        return Err(Error::SizeLine);
    }
    let mut read_size = 0_u64;
    for &digit in size {
        let value = char::from(digit).to_digit(16).ok_or(Error::SizeLine)?;
        // Sixteen digits at most: a shift that loses no bit.
        read_size = (read_size << 4) | u64::from(value);
    }
    let signature = if extension.is_empty() {
        None
    } else {
        let hex = extension.strip_prefix(EXTENSION).ok_or(Error::SizeLine)?;
        Some(Signature::read(hex).map_err(|_| Error::SizeLine)?)
    };
    Ok(SizeLine {
        size: read_size,
        signature,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{LONGEST, SizeLine, read};
    use crate::chunked::Error;
    use crate::signature::Signature;

    /// A signature's 64 characters: `ab` 32 times.
    const HEX: &str = "abababababababababababababababababababababababababababababababab";

    // Partition, the size line's grammar (AWS's "Signature calculations
    // for the Authorization header: transferring payload in multiple
    // chunks"): a bare size, a signed size, either case of digit.
    #[test]
    fn a_bare_size_and_a_signed_size_are_read_in_either_case_of_digit() {
        assert_eq!(
            read(b"10000\r\n").ok(),
            Some(SizeLine {
                size: 0x10000,
                signature: None
            })
        );
        assert_eq!(read(b"1F\r\n").ok().map(|line| line.size), Some(31));
        assert_eq!(read(b"0\r\n").ok().map(|line| line.size), Some(0));
        let signed = read(format!("400;chunk-signature={HEX}\r\n").as_bytes()).expect("signed");
        assert_eq!(signed.size, 0x400);
        assert_eq!(signed.signature, Signature::read(HEX.as_bytes()).ok());
    }

    // Boundary: sixteen digits are the most, and the longest line is
    // exactly LONGEST bytes.
    #[test]
    fn sixteen_digits_are_read_and_seventeen_are_refused() {
        assert_eq!(
            read(b"ffffffffffffffff\r\n").ok().map(|line| line.size),
            Some(u64::MAX)
        );
        assert_eq!(
            read(b"0000000000000001\r\n").ok().map(|line| line.size),
            Some(1)
        );
        assert!(matches!(
            read(b"00000000000000001\r\n"),
            Err(Error::SizeLine)
        ));
        let longest = format!("ffffffffffffffff;chunk-signature={HEX}\r\n");
        assert_eq!(longest.len(), LONGEST);
        assert!(read(longest.as_bytes()).is_ok());
    }

    // Partition of the malformed: every way a line is not the grammar.
    #[test]
    fn a_line_outside_the_grammar_is_refused() {
        let upper = HEX.to_uppercase();
        for line in [
            &b""[..],
            b"\r\n",
            b"5\n",
            b"5\r",
            b"5",
            b"+5\r\n",
            b"-5\r\n",
            b" 5\r\n",
            b"5 \r\n",
            b"zz\r\n",
            b"5;\r\n",
            b";chunk-signature=\r\n",
            b"5;chunk-signature=abc\r\n",
            b"5;other=1\r\n",
            format!("5;chunk-signature={upper}\r\n").as_bytes(),
            format!("5;chunk-signature={HEX}a\r\n").as_bytes(),
            format!("5;chunk-signature={HEX};chunk-signature={HEX}\r\n").as_bytes(),
            b"5\r\n\r\n",
        ] {
            assert!(matches!(read(line), Err(Error::SizeLine)), "{line:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Property: a size written as SigV4 writes it, in lower-case
        // hexadecimal with or without a signature, reads as itself.
        #[test]
        fn a_size_written_reads_as_itself(size in any::<u64>(), signed in any::<bool>()) {
            let line = if signed {
                format!("{size:x};chunk-signature={HEX}\r\n")
            } else {
                format!("{size:x}\r\n")
            };
            let read_line = read(line.as_bytes()).expect("a line written is read");
            prop_assert_eq!(read_line.size, size);
            prop_assert_eq!(read_line.signature.is_some(), signed);
        }

        // Property: no input makes the reader panic, and what it reads is
        // no longer than LONGEST.
        #[test]
        fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..120)) {
            if read(&bytes).is_ok() {
                prop_assert!(bytes.len() <= LONGEST);
            }
        }
    }
}
