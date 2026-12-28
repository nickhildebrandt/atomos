// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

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
        let number = BigNum::from_dec_str("-4095").expect("a number");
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
        /// ASCII, and it is the number written in that base.
        #[test]
        fn every_number_s_text_is_ascii_and_the_number(
            bytes in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let number = BigNum::from_slice(&bytes).expect("a number");
            let hex = number.to_hex_str().expect("its hexadecimal text");
            let decimal = number.to_dec_str().expect("its decimal text");
            prop_assert!(hex.is_ascii() && decimal.is_ascii());
            let significant: Vec<u8> = bytes.iter().copied().skip_while(|&byte| byte == 0).collect();
            let digits = hex::encode_upper(significant);
            let expected = if digits.is_empty() { "0".to_owned() } else { digits };
            prop_assert_eq!(&**hex, expected.as_str());
            let back = BigNum::from_dec_str(&decimal).expect("the decimal text read back");
            prop_assert_eq!(back.to_vec(), number.to_vec());
        }
    }
}
