// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/string.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! A string OpenSSL allocated for its caller: the text of a big number
//! (`BN_bn2hex`, `BN_bn2dec`), read as a `str` and given back to OpenSSL
//! (`OPENSSL_free`) when it is dropped.

use core::ffi::{c_char, c_void};
use std::ffi::CStr;
use std::fmt;
use std::ops::Deref;
use std::str;

use crate::raw::foreign::{ForeignTypeRef, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;

foreign_type_and_impl_send_sync! {
    type CType = c_char;
    fn drop = free;

    /// A string OpenSSL allocated, owned: freed with `OPENSSL_free` when it
    /// is dropped.
    ///
    /// It holds the ASCII text of a big number, made by `BN_bn2hex` or
    /// `BN_bn2dec` (`BigNumRef::to_hex_str`, `BigNumRef::to_dec_str`), the
    /// only calls this crate makes one from; it dereferences to that text.
    pub struct OpensslString;
    /// A borrowed [`OpensslString`], which dereferences to its text.
    pub struct OpensslStringRef;
}

impl fmt::Debug for OpensslString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl Deref for OpensslStringRef {
    type Target = str;

    fn deref(&self) -> &str {
        // SAFETY: OS-3, OS-7: `self` is a live string, held by its owner for
        // the borrow; the two calls that make one, `BN_bn2hex` and
        // `BN_bn2dec`, end it in its only NUL.
        let bytes = unsafe { CStr::from_ptr(self.as_ptr()) }.to_bytes();
        // SAFETY: OS-7: `BN_bn2hex` and `BN_bn2dec`, the string's only
        // makers, write a sign, digits and the letters A to F: ASCII, which
        // is UTF-8 (the tests below hold every number's text to that).
        unsafe { str::from_utf8_unchecked(bytes) }
    }
}

impl fmt::Debug for OpensslStringRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

/// Gives a string back to OpenSSL: the drop of [`OpensslString`].
///
/// # Safety
///
/// `string` is a string OpenSSL allocated, not freed before and not used
/// after.
// SAFETY: OS-5: the caller's contract; the owner calls it once, when it is
// dropped.
unsafe fn free(string: *mut c_char) {
    // SAFETY: OS-5: by the caller's contract `string` is OpenSSL's allocation,
    // freed here once.
    unsafe { ffi::OPENSSL_free(string.cast::<c_void>()) }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use crate::bn::BigNum;

    /// Verifies: OS-7, REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn a_number_s_text_reads_as_the_string_and_prints_quoted() {
        let number = BigNum::from_hex_str("-FFF").expect("a number");
        let hex = number.to_hex_str().expect("its hexadecimal text");
        let decimal = number.to_dec_str().expect("its decimal text");
        assert_eq!(&**hex, "-0FFF");
        assert_eq!(&**decimal, "-4095");
        assert_eq!(format!("{hex:?}"), "\"-0FFF\"");
        let borrowed: &super::OpensslStringRef = &hex;
        assert_eq!(format!("{borrowed:?}"), "\"-0FFF\"");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: OS-7, REQ-CRYPTO-268. Technique: property, differential. Oracle: reference.
        ///
        /// Pins OS-7 for `Deref`: every number's text, either base, is
        /// ASCII, and it is the number written in that base -- the decimal
        /// one as the long division of `written_in_decimal` writes it.
        #[test]
        fn every_number_s_text_is_ascii_and_the_number(
            bytes in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let number = BigNum::from_slice(&bytes).expect("a number");
            let hex = number.to_hex_str().expect("its hexadecimal text");
            let decimal = number.to_dec_str().expect("its decimal text");
            prop_assert!(hex.is_ascii() && decimal.is_ascii());
            let significant: Vec<u8> = bytes.iter().copied().skip_while(|&byte| byte == 0).collect();
            let digits = atomos_hexadecimal::encode_upper(significant);
            let expected = if digits.is_empty() { "0".to_owned() } else { digits };
            prop_assert_eq!(&**hex, expected.as_str());
            let worked_out = written_in_decimal(&bytes);
            prop_assert_eq!(&**decimal, worked_out.as_str());
        }
    }

    /// The number of the unsigned big-endian `bytes` written in decimal,
    /// worked out apart from OpenSSL: each byte multiplies the digits so far
    /// by 256 and adds itself, the digits kept least significant first.
    fn written_in_decimal(bytes: &[u8]) -> String {
        let mut digits: Vec<u32> = Vec::new();
        for &byte in bytes {
            let mut carry = u32::from(byte);
            for digit in &mut digits {
                let value = *digit * 256 + carry;
                *digit = value % 10;
                carry = value / 10;
            }
            while carry > 0 {
                digits.push(carry % 10);
                carry /= 10;
            }
        }
        if digits.is_empty() {
            return "0".to_owned();
        }
        digits
            .iter()
            .rev()
            .map(|&digit| char::from_digit(digit, 10).expect("a decimal digit"))
            .collect()
    }
}
