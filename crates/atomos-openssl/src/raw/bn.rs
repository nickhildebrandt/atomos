// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Integers of any size (`BIGNUM`) and the scratch space OpenSSL computes
//! with them in (`BN_CTX`).
//!
//! A number that holds a secret is made with [`BigNum::new_secure`], on
//! OpenSSL's secure heap, and set to constant-time computation with
//! [`BigNumRef::set_const_time`]; its `Debug` shows nothing of its value.
//!
//! # Examples
//!
//! ```
//! use atomos_openssl::bn::{BigNum, BigNumContext};
//! use atomos_openssl::error::ErrorStack;
//!
//! fn main() -> Result<(), ErrorStack> {
//!     let a = BigNum::from_u32(6)?;
//!     let b = BigNum::from_dec_str("7")?;
//!     let m = BigNum::from_u32(100)?;
//!     let mut context = BigNumContext::new()?;
//!     let mut product = BigNum::new()?;
//!     product.mod_mul(&a, &b, &m, &mut context)?;
//!     assert_eq!(product.to_vec(), [42]);
//!     Ok(())
//! }
//! ```

use core::ffi::c_int;
use std::cmp::Ordering;
use std::ffi::CString;
use std::fmt;
use std::ptr;

use crate::asn1::Asn1Integer;
use crate::error::{ErrorStack, Refusal};
use crate::raw::foreign::{ForeignType, ForeignTypeRef, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::string::OpensslString;
use crate::{LenType, cvt, cvt_p};

/// What a random number's most significant bit is (`BN_rand`'s `top`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MsbOption(c_int);

impl MsbOption {
    /// The most significant bit may be 0: the number is uniform below
    /// `2^bits`.
    pub const MAYBE_ZERO: MsbOption = MsbOption(-1);
}

impl fmt::Debug for MsbOption {
    /// The name the crate gives the value (`MsbOption::MAYBE_ZERO`), or the
    /// number OpenSSL gives one the crate names not.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MAYBE_ZERO => f.write_str("MsbOption::MAYBE_ZERO"),
            Self(other) => f.debug_tuple("MsbOption").field(&other).finish(),
        }
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::BN_CTX;
    fn drop = ffi::BN_CTX_free;

    /// The scratch space OpenSSL computes with numbers in, owned.
    pub struct BigNumContext;
    /// The scratch space OpenSSL computes with numbers in, borrowed.
    pub struct BigNumContextRef;
}

impl BigNumContext {
    /// `BN_CTX_new()` (`openssl/bn.h`): a new scratch space.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot allocate it.
    #[doc(alias = "BN_CTX_new")]
    pub fn new() -> Result<BigNumContext, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over.
        let made = cvt_p(unsafe { ffi::BN_CTX_new() })?;
        // SAFETY: OS-4: checked for null above, and the call hands its one
        // reference over to the owner made here.
        Ok(unsafe { BigNumContext::from_ptr(made) })
    }

    /// `BN_CTX_secure_new()` (`openssl/bn.h`): a new scratch space on OpenSSL's
    /// secure heap, for computing with secrets.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot allocate it.
    #[doc(alias = "BN_CTX_secure_new")]
    pub fn new_secure() -> Result<BigNumContext, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over.
        let made = cvt_p(unsafe { ffi::BN_CTX_secure_new() })?;
        // SAFETY: OS-4: checked for null above, and the call hands its one
        // reference over to the owner made here.
        Ok(unsafe { BigNumContext::from_ptr(made) })
    }
}

impl fmt::Debug for BigNumContextRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BigNumContext").finish_non_exhaustive()
    }
}

impl fmt::Debug for BigNumContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::BIGNUM;
    fn drop = ffi::BN_free;

    /// An integer of any size, owned.
    pub struct BigNum;
    /// An integer of any size, borrowed.
    pub struct BigNumRef;
}

impl BigNumRef {
    /// `BN_add_word()` (`openssl/bn.h`): adds the word `word` to the number.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot allocate the result.
    #[doc(alias = "BN_add_word")]
    pub fn add_word(&mut self, word: u32) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the number is live and reached through `&mut`.
        cvt(unsafe { ffi::BN_add_word(self.as_ptr(), ffi::BN_ULONG::from(word)) })?;
        Ok(())
    }

    /// `BN_add()` (`openssl/bn.h`): sets the number to `a + b`.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot allocate the result.
    #[doc(alias = "BN_add")]
    pub fn checked_add(&mut self, a: &BigNumRef, b: &BigNumRef) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the three numbers are live for the call, the result
        // reached through `&mut`; OpenSSL allows it to be an operand too.
        cvt(unsafe { ffi::BN_add(self.as_ptr(), a.as_ptr(), b.as_ptr()) })?;
        Ok(())
    }

    /// `BN_mul()` (`openssl/bn.h`): sets the number to `a * b`, computing in
    /// `ctx`.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot allocate the result.
    #[doc(alias = "BN_mul")]
    pub fn checked_mul(
        &mut self,
        a: &BigNumRef,
        b: &BigNumRef,
        ctx: &mut BigNumContextRef,
    ) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the numbers and the scratch space are live for the
        // call, the result and the scratch space reached through `&mut`.
        cvt(unsafe { ffi::BN_mul(self.as_ptr(), a.as_ptr(), b.as_ptr(), ctx.as_ptr()) })?;
        Ok(())
    }

    /// `BN_sub()` (`openssl/bn.h`): sets the number to `a - b`.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot allocate the result.
    #[doc(alias = "BN_sub")]
    pub fn checked_sub(&mut self, a: &BigNumRef, b: &BigNumRef) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the three numbers are live for the call, the result
        // reached through `&mut`; OpenSSL allows it to be an operand too.
        cvt(unsafe { ffi::BN_sub(self.as_ptr(), a.as_ptr(), b.as_ptr()) })?;
        Ok(())
    }

    /// `BN_ucmp()` (`openssl/bn.h`): the order of the number's absolute value
    /// and `other`'s.
    #[doc(alias = "BN_ucmp")]
    #[must_use]
    pub fn ucmp(&self, other: &BigNumRef) -> Ordering {
        // SAFETY: OS-3: both numbers are live for the call.
        unsafe { ffi::BN_ucmp(self.as_ptr(), other.as_ptr()) }.cmp(&0)
    }

    /// `BN_is_negative()` (`openssl/bn.h`): whether the number is below zero.
    #[doc(alias = "BN_is_negative")]
    #[must_use]
    pub fn is_negative(&self) -> bool {
        // SAFETY: OS-3: the number is live for the call.
        unsafe { ffi::BN_is_negative(self.as_ptr()) == 1 }
    }

    /// `BN_num_bits()` (`openssl/bn.h`): the number of significant bits of the
    /// number's absolute value; 0 for zero.
    #[doc(alias = "BN_num_bits")]
    #[must_use]
    pub fn num_bits(&self) -> i32 {
        // SAFETY: OS-3: the number is live for the call.
        unsafe { ffi::BN_num_bits(self.as_ptr()) }
    }

    /// The number of bytes of the number's absolute value; 0 for zero.
    #[must_use]
    pub(crate) fn num_bytes(&self) -> i32 {
        (self.num_bits() + 7) / 8
    }

    /// `BN_rand()` (`openssl/bn.h`): sets the number to a random one of `bits`
    /// bits, from OpenSSL's cryptographically secure generator, its most
    /// significant bit as `msb` says and odd if `odd`.
    ///
    /// # Errors
    ///
    /// If `bits` is negative, or the generator fails.
    #[doc(alias = "BN_rand")]
    pub fn rand(&mut self, bits: i32, msb: MsbOption, odd: bool) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the number is live and reached through `&mut`.
        cvt(unsafe { ffi::BN_rand(self.as_ptr(), bits, msb.0, c_int::from(odd)) })?;
        Ok(())
    }

    /// `BN_nnmod()` (`openssl/bn.h`): sets the number to `a mod m`, never
    /// negative.
    ///
    /// # Errors
    ///
    /// If `m` is zero.
    #[doc(alias = "BN_nnmod")]
    pub fn nnmod(
        &mut self,
        a: &BigNumRef,
        m: &BigNumRef,
        ctx: &mut BigNumContextRef,
    ) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the numbers and the scratch space are live for the
        // call, the result and the scratch space reached through `&mut`.
        cvt(unsafe { ffi::BN_nnmod(self.as_ptr(), a.as_ptr(), m.as_ptr(), ctx.as_ptr()) })?;
        Ok(())
    }

    /// `BN_mod_add()` (`openssl/bn.h`): sets the number to `(a + b) mod m`.
    ///
    /// # Errors
    ///
    /// If `m` is zero.
    #[doc(alias = "BN_mod_add")]
    pub fn mod_add(
        &mut self,
        a: &BigNumRef,
        b: &BigNumRef,
        m: &BigNumRef,
        ctx: &mut BigNumContextRef,
    ) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the numbers and the scratch space are live for the
        // call, the result and the scratch space reached through `&mut`.
        cvt(unsafe {
            ffi::BN_mod_add(
                self.as_ptr(),
                a.as_ptr(),
                b.as_ptr(),
                m.as_ptr(),
                ctx.as_ptr(),
            )
        })?;
        Ok(())
    }

    /// `BN_mod_sub()` (`openssl/bn.h`): sets the number to `(a - b) mod m`.
    ///
    /// # Errors
    ///
    /// If `m` is zero.
    #[doc(alias = "BN_mod_sub")]
    pub fn mod_sub(
        &mut self,
        a: &BigNumRef,
        b: &BigNumRef,
        m: &BigNumRef,
        ctx: &mut BigNumContextRef,
    ) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the numbers and the scratch space are live for the
        // call, the result and the scratch space reached through `&mut`.
        cvt(unsafe {
            ffi::BN_mod_sub(
                self.as_ptr(),
                a.as_ptr(),
                b.as_ptr(),
                m.as_ptr(),
                ctx.as_ptr(),
            )
        })?;
        Ok(())
    }

    /// `BN_mod_mul()` (`openssl/bn.h`): sets the number to `(a * b) mod m`.
    ///
    /// # Errors
    ///
    /// If `m` is zero.
    #[doc(alias = "BN_mod_mul")]
    pub fn mod_mul(
        &mut self,
        a: &BigNumRef,
        b: &BigNumRef,
        m: &BigNumRef,
        ctx: &mut BigNumContextRef,
    ) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the numbers and the scratch space are live for the
        // call, the result and the scratch space reached through `&mut`.
        cvt(unsafe {
            ffi::BN_mod_mul(
                self.as_ptr(),
                a.as_ptr(),
                b.as_ptr(),
                m.as_ptr(),
                ctx.as_ptr(),
            )
        })?;
        Ok(())
    }

    /// Sets the number to `a^p mod m` (`BN_mod_exp`), in constant time
    /// where `a` or `p` is set to it.
    ///
    /// # Errors
    ///
    /// If `m` is zero.
    pub(crate) fn mod_exp(
        &mut self,
        a: &BigNumRef,
        p: &BigNumRef,
        m: &BigNumRef,
        ctx: &mut BigNumContextRef,
    ) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the numbers and the scratch space are live for the
        // call, the result and the scratch space reached through `&mut`.
        cvt(unsafe {
            ffi::BN_mod_exp(
                self.as_ptr(),
                a.as_ptr(),
                p.as_ptr(),
                m.as_ptr(),
                ctx.as_ptr(),
            )
        })?;
        Ok(())
    }

    /// `BN_mod_inverse()` (`openssl/bn.h`): sets the number to the inverse of
    /// `a` modulo `n`.
    ///
    /// # Errors
    ///
    /// If `a` has no inverse modulo `n`.
    #[doc(alias = "BN_mod_inverse")]
    pub fn mod_inverse(
        &mut self,
        a: &BigNumRef,
        n: &BigNumRef,
        ctx: &mut BigNumContextRef,
    ) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the numbers and the scratch space are live for the
        // call, the result and the scratch space reached through `&mut`;
        // the pointer answered is the result's own, which stays owned by
        // `self`, and is only checked for null.
        cvt_p(unsafe { ffi::BN_mod_inverse(self.as_ptr(), a.as_ptr(), n.as_ptr(), ctx.as_ptr()) })?;
        Ok(())
    }

    /// `BN_num_bits()` and `BN_bn2bin()` (`openssl/bn.h`): the number's
    /// absolute value as big-endian bytes, without leading zero bytes;
    /// [`BigNum::from_slice`] reads it back.
    #[doc(alias = "BN_num_bits")]
    #[doc(alias = "BN_bn2bin")]
    #[must_use]
    pub fn to_vec(&self) -> Vec<u8> {
        // `BN_num_bytes` is never negative.
        let mut bytes = vec![0; self.num_bytes().unsigned_abs() as usize];
        // SAFETY: OS-3: the number is live for the call. OS-6: OpenSSL
        // writes `BN_num_bytes` bytes, the buffer's length.
        unsafe { ffi::BN_bn2bin(self.as_ptr(), bytes.as_mut_ptr()) };
        bytes
    }

    /// `BN_bn2binpad()` (`openssl/bn.h`): the number's absolute value as
    /// big-endian bytes, padded with zero bytes in front to `pad_to` bytes.
    ///
    /// # Errors
    ///
    /// If `pad_to` is negative or shorter than the number.
    #[doc(alias = "BN_bn2binpad")]
    pub fn to_vec_padded(&self, pad_to: i32) -> Result<Vec<u8>, ErrorStack> {
        let length = usize::try_from(pad_to).map_err(|_| {
            ErrorStack::refused(Refusal::OutOfRange("a negative length to pad a number to"))
        })?;
        let mut bytes = vec![0; length];
        // SAFETY: OS-3: the number is live for the call. OS-6: the buffer is
        // `pad_to` bytes, the length OpenSSL is given, and it writes no more.
        let written = unsafe { ffi::BN_bn2binpad(self.as_ptr(), bytes.as_mut_ptr(), pad_to) };
        if written < 0 {
            return Err(ErrorStack::refused(Refusal::ShortBuffer(
                "a number longer than the length to pad it to",
            )));
        }
        Ok(bytes)
    }

    /// The number in decimal (`BN_bn2dec`).
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot allocate the string.
    pub(crate) fn to_dec_str(&self) -> Result<OpensslString, ErrorStack> {
        // SAFETY: OS-3: the number is live for the call. OS-4: the pointer
        // is checked for null, and OpenSSL hands the string over. OS-7: the
        // string ends in its NUL, as `BN_bn2dec` documents.
        let text = cvt_p(unsafe { ffi::BN_bn2dec(self.as_ptr()) })?;
        // SAFETY: OS-4, OS-7: checked for null above, a string ended by its
        // NUL that OpenSSL hands over to the owner made here.
        Ok(unsafe { OpensslString::from_ptr(text) })
    }

    /// The number in hexadecimal, upper case (`BN_bn2hex`).
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot allocate the string.
    pub(crate) fn to_hex_str(&self) -> Result<OpensslString, ErrorStack> {
        // SAFETY: OS-3: the number is live for the call. OS-4: the pointer
        // is checked for null, and OpenSSL hands the string over. OS-7: the
        // string ends in its NUL, as `BN_bn2hex` documents.
        let text = cvt_p(unsafe { ffi::BN_bn2hex(self.as_ptr()) })?;
        // SAFETY: OS-4, OS-7: checked for null above, a string ended by its
        // NUL that OpenSSL hands over to the owner made here.
        Ok(unsafe { OpensslString::from_ptr(text) })
    }

    /// `BN_to_ASN1_INTEGER()` (`openssl/asn1.h`): the number as an ASN.1
    /// INTEGER.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot allocate it.
    #[doc(alias = "BN_to_ASN1_INTEGER")]
    pub fn to_asn1_integer(&self) -> Result<Asn1Integer, ErrorStack> {
        // SAFETY: OS-3: the number is live for the call; a null second
        // argument asks for a new INTEGER. OS-4: the pointer is checked for
        // null, and OpenSSL hands it over.
        let integer = cvt_p(unsafe { ffi::BN_to_ASN1_INTEGER(self.as_ptr(), ptr::null_mut()) })?;
        // SAFETY: OS-4: checked for null above, and the call hands its one
        // reference over to the owner made here.
        Ok(unsafe { Asn1Integer::from_ptr(integer) })
    }

    /// `BN_set_flags()` (`openssl/bn.h`): sets the number to constant-time
    /// computation (`BN_FLG_CONSTTIME`), for a number that holds a secret.
    #[doc(alias = "BN_set_flags")]
    pub fn set_const_time(&mut self) {
        // SAFETY: OS-3: the number is live and reached through `&mut`.
        unsafe { ffi::BN_set_flags(self.as_ptr(), ffi::BN_FLG_CONSTTIME) };
    }

    /// `BN_get_flags()` (`openssl/bn.h`): whether the number is set to
    /// constant-time computation (`BN_get_flags` of `BN_FLG_CONSTTIME`): the
    /// one observer of [`BigNumRef::set_const_time`], which nothing OpenSSL
    /// returns shows.
    #[doc(alias = "BN_get_flags")]
    #[must_use]
    pub fn is_const_time(&self) -> bool {
        // SAFETY: OS-3: the number is live for the call.
        let flags = unsafe { ffi::BN_get_flags(self.as_ptr(), ffi::BN_FLG_CONSTTIME) };
        flags == ffi::BN_FLG_CONSTTIME
    }
}

impl BigNum {
    /// `BN_new()` (`openssl/bn.h`): a new number, zero.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot allocate it.
    #[doc(alias = "BN_new")]
    pub fn new() -> Result<BigNum, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over.
        let made = cvt_p(unsafe { ffi::BN_new() })?;
        // SAFETY: OS-4: checked for null above, and the call hands its one
        // reference over to the owner made here.
        Ok(unsafe { BigNum::from_ptr(made) })
    }

    /// `BN_secure_new()` (`openssl/bn.h`): a new number, zero, on OpenSSL's
    /// secure heap, for a secret.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot allocate it.
    #[doc(alias = "BN_secure_new")]
    pub fn new_secure() -> Result<BigNum, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over.
        let made = cvt_p(unsafe { ffi::BN_secure_new() })?;
        // SAFETY: OS-4: checked for null above, and the call hands its one
        // reference over to the owner made here.
        Ok(unsafe { BigNum::from_ptr(made) })
    }

    /// `BN_new()` and `BN_set_word()` (`openssl/bn.h`): a new number of the
    /// value `n`.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot allocate it.
    #[doc(alias = "BN_new")]
    #[doc(alias = "BN_set_word")]
    pub fn from_u32(n: u32) -> Result<BigNum, ErrorStack> {
        let number = BigNum::new()?;
        // SAFETY: OS-3: the number is live, owned above.
        cvt(unsafe { ffi::BN_set_word(number.as_ptr(), ffi::BN_ULONG::from(n)) })?;
        Ok(number)
    }

    /// `BN_dec2bn()` (`openssl/bn.h`): the number written in decimal in `text`,
    /// a `-` in front for a negative one.
    ///
    /// # Errors
    ///
    /// If `text` is not wholly such a number: empty, holding a NUL, or
    /// with anything but digits after the sign.
    #[doc(alias = "BN_dec2bn")]
    pub fn from_dec_str(text: &str) -> Result<BigNum, ErrorStack> {
        Self::parsed(text, ffi::BN_dec2bn)
    }

    /// `BN_hex2bn()` (`openssl/bn.h`): the number written in hexadecimal in
    /// `text`, a `-` in front for a negative one.
    ///
    /// # Errors
    ///
    /// If `text` is not wholly such a number: empty, holding a NUL, or
    /// with anything but hexadecimal digits after the sign.
    #[doc(alias = "BN_hex2bn")]
    pub fn from_hex_str(text: &str) -> Result<BigNum, ErrorStack> {
        Self::parsed(text, ffi::BN_hex2bn)
    }

    /// The number `parse` (`BN_dec2bn` or `BN_hex2bn`) reads from the whole
    /// of `text`: OpenSSL reads the longest number at its start and says
    /// how many characters that took, so a number followed by anything is
    /// refused here.
    fn parsed(
        text: &str,
        // SAFETY: OS-1: one of the two functions of this signature the
        // headers declare; it is called below under its preconditions.
        parse: unsafe extern "C" fn(*mut *mut ffi::BIGNUM, *const core::ffi::c_char) -> c_int,
    ) -> Result<BigNum, ErrorStack> {
        crate::init();
        let text = CString::new(text).map_err(|_| {
            ErrorStack::refused(Refusal::InteriorNul("a number's text that holds a NUL"))
        })?;
        let mut number = ptr::null_mut();
        // SAFETY: OS-2: initialised above. OS-7: the text is a C string,
        // ending in its only NUL; OpenSSL writes the number it made to
        // `number`.
        let read = unsafe { parse(&raw mut number, text.as_ptr()) };
        if read <= 0 {
            return Err(ErrorStack::get());
        }
        // SAFETY: OS-4: OpenSSL read a number, so it made one and handed it
        // over; it is checked for null.
        let number = unsafe { BigNum::from_ptr(cvt_p(number)?) };
        if read.unsigned_abs() as usize != text.as_bytes().len() {
            return Err(ErrorStack::refused(Refusal::Malformed(
                "a number's text followed by what is no digit",
            )));
        }
        Ok(number)
    }

    /// `BN_bin2bn()` (`openssl/bn.h`): the number of the unsigned big-endian
    /// bytes `n`; [`BigNumRef::to_vec`] writes it.
    ///
    /// # Errors
    ///
    /// If `n` is longer than a C `int` counts, or OpenSSL cannot allocate
    /// the number.
    #[doc(alias = "BN_bin2bn")]
    pub fn from_slice(n: &[u8]) -> Result<BigNum, ErrorStack> {
        crate::init();
        let length = slice_length(n)?;
        // SAFETY: OS-2: initialised above. OS-6: OpenSSL reads `length`
        // bytes, the slice's own length; a null third argument asks for a
        // new number. OS-4: the pointer is checked for null, and OpenSSL
        // hands the number over.
        let made = cvt_p(unsafe { ffi::BN_bin2bn(n.as_ptr(), length, ptr::null_mut()) })?;
        // SAFETY: OS-4: checked for null above, and the call hands its one
        // reference over to the owner made here.
        Ok(unsafe { BigNum::from_ptr(made) })
    }

    /// `BN_bin2bn()` (`openssl/bn.h`): sets the number to the unsigned
    /// big-endian bytes `n`, in place: a secure number stays on the secure
    /// heap.
    ///
    /// # Errors
    ///
    /// If `n` is longer than a C `int` counts, or OpenSSL cannot allocate
    /// the number.
    #[doc(alias = "BN_bin2bn")]
    pub fn copy_from_slice(&mut self, n: &[u8]) -> Result<(), ErrorStack> {
        let length = slice_length(n)?;
        // SAFETY: OS-3: the number is live and reached through `&mut`, and
        // OpenSSL writes into it and answers its own pointer, which stays
        // owned by `self` and is only checked for null. OS-6: OpenSSL reads
        // `length` bytes, the slice's own length.
        cvt_p(unsafe { ffi::BN_bin2bn(n.as_ptr(), length, self.as_ptr()) })?;
        Ok(())
    }
}

/// The length of `bytes` as the C `int` `BN_bin2bn` takes.
fn slice_length(bytes: &[u8]) -> Result<LenType, ErrorStack> {
    LenType::try_from(bytes.len()).map_err(|_| {
        ErrorStack::refused(Refusal::TooLong(
            "a number's bytes longer than OpenSSL counts",
        ))
    })
}

impl fmt::Debug for BigNumRef {
    /// The type's name alone: a number may be a secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BigNum").finish_non_exhaustive()
    }
}

impl fmt::Debug for BigNum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl PartialEq<BigNumRef> for BigNumRef {
    fn eq(&self, other: &BigNumRef) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for BigNumRef {}

impl PartialOrd<BigNumRef> for BigNumRef {
    fn partial_cmp(&self, other: &BigNumRef) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BigNumRef {
    fn cmp(&self, other: &BigNumRef) -> Ordering {
        // SAFETY: OS-3: both numbers are live for the call.
        unsafe { ffi::BN_cmp(self.as_ptr(), other.as_ptr()) }.cmp(&0)
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use proptest::collection::vec;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{BigNum, BigNumContext, MsbOption};

    /// The number `value`.
    fn number(value: u32) -> BigNum {
        BigNum::from_u32(value).expect("a number")
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn sums_and_differences_are_computed_and_signs_kept() {
        let mut sum = number(40);
        sum.add_word(2).expect("a sum");
        assert_eq!(sum.to_vec(), [42]);
        sum.add_word(258).expect("a sum");
        assert_eq!(sum.to_vec(), [1, 44]);

        let mut difference = BigNum::new().expect("zero");
        difference
            .checked_sub(&number(2), &number(9))
            .expect("a difference");
        assert!(difference.is_negative());
        assert!(!number(9).is_negative());
        assert_eq!(difference.to_vec(), [7], "the absolute value");
        assert_eq!(difference.ucmp(&number(7)), Ordering::Equal);
        assert_eq!(difference.cmp(&number(7)), Ordering::Less);
        assert!(*difference < *number(0));
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn products_residues_powers_and_inverses_are_computed_modulo() {
        let mut context = BigNumContext::new().expect("a context");
        let mut result = BigNum::new().expect("zero");
        let mut negative = BigNum::new().expect("zero");
        negative.checked_sub(&number(0), &number(8)).expect("-8");
        result
            .nnmod(&negative, &number(5), &mut context)
            .expect("a residue");
        assert_eq!(*result, *number(2), "never negative");
        result
            .mod_add(&number(4), &number(5), &number(7), &mut context)
            .expect("a sum");
        assert_eq!(*result, *number(2));
        result
            .mod_sub(&number(4), &number(5), &number(7), &mut context)
            .expect("a difference");
        assert_eq!(*result, *number(6));
        result
            .mod_mul(&number(4), &number(5), &number(7), &mut context)
            .expect("a product");
        assert_eq!(*result, *number(6));
        result
            .mod_exp(&number(3), &number(4), &number(7), &mut context)
            .expect("a power");
        assert_eq!(*result, *number(4));
        result
            .mod_inverse(&number(3), &number(7), &mut context)
            .expect("an inverse");
        assert_eq!(*result, *number(5));
    }

    /// Verifies: REQ-CRYPTO-268. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_modulus_of_zero_and_a_missing_inverse_are_refused() {
        let mut context = BigNumContext::new_secure().expect("a context");
        let mut result = BigNum::new_secure().expect("zero");
        let zero = number(0);
        assert!(result.nnmod(&number(3), &zero, &mut context).is_err());
        assert!(
            result
                .mod_add(&number(3), &number(1), &zero, &mut context)
                .is_err()
        );
        assert!(
            result
                .mod_sub(&number(3), &number(1), &zero, &mut context)
                .is_err()
        );
        assert!(
            result
                .mod_mul(&number(3), &number(1), &zero, &mut context)
                .is_err()
        );
        assert!(
            result
                .mod_exp(&number(3), &number(1), &zero, &mut context)
                .is_err()
        );
        assert!(
            result
                .mod_inverse(&number(2), &number(4), &mut context)
                .is_err()
        );
    }

    /// Verifies: REQ-CRYPTO-268. Technique: boundary. Oracle: invariant.
    #[test]
    fn a_random_number_has_no_more_bits_than_asked_for_and_a_negative_count_is_refused() {
        let mut random = BigNum::new().expect("zero");
        random
            .rand(159, MsbOption::MAYBE_ZERO, true)
            .expect("random");
        assert!(random.num_bits() <= 159);
        assert!(random.num_bytes() <= 20);
        assert_eq!(random.to_vec().last().map(|byte| byte & 1), Some(1), "odd");
        assert!(random.rand(-2, MsbOption::MAYBE_ZERO, false).is_err());
    }

    /// Verifies: REQ-CRYPTO-268. Technique: boundary. Oracle: specification.
    #[test]
    fn zero_has_no_bits_and_no_bytes() {
        let zero = BigNum::new().expect("zero");
        assert_eq!(zero.num_bits(), 0);
        assert_eq!(zero.num_bytes(), 0);
        assert_eq!(zero.to_vec(), Vec::<u8>::new());
        assert_eq!(zero.to_vec_padded(0).expect("empty"), [0_u8; 0]);
    }

    /// Verifies: REQ-CRYPTO-268, REQ-CRYPTO-275, OS-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_number_is_padded_to_the_length_asked_for_and_never_cut() {
        let value = number(0x4543);
        assert_eq!(value.to_vec_padded(4).expect("padded"), [0, 0, 0x45, 0x43]);
        let refused = value.to_vec_padded(1).expect_err("too short");
        assert_eq!(
            refused.errors()[0].data(),
            Some("a number longer than the length to pad it to")
        );
        let refused = value.to_vec_padded(-1).expect_err("negative");
        assert_eq!(
            refused.errors()[0].data(),
            Some("a negative length to pad a number to")
        );
    }

    /// Verifies: REQ-CRYPTO-268, REQ-CRYPTO-275, OS-7. Technique: syntax. Oracle: specification.
    #[test]
    fn decimal_and_hexadecimal_text_is_read_whole_and_written_back() {
        let read = BigNum::from_dec_str("-12345").expect("a number");
        assert_eq!(&**read.to_dec_str().expect("decimal"), "-12345");
        let read = BigNum::from_hex_str("-99ff").expect("a number");
        assert_eq!(&**read.to_hex_str().expect("hexadecimal"), "-99FF");
        assert!(BigNum::from_dec_str("").is_err());
        assert!(BigNum::from_dec_str("x1").is_err());
        let refused = BigNum::from_dec_str("12ab").expect_err("trailing letters");
        assert_eq!(
            refused.errors()[0].data(),
            Some("a number's text followed by what is no digit")
        );
        let refused = BigNum::from_hex_str("1\u{0}2").expect_err("a NUL");
        assert_eq!(
            refused.errors()[0].data(),
            Some("a number's text that holds a NUL")
        );
    }

    /// Verifies: OS-6, REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    #[test]
    fn bytes_longer_than_a_c_int_are_refused_before_openssl_reads_them() {
        // Zeroed and never touched: the pages are mapped, not filled.
        let long = vec![0u8; usize::try_from(core::ffi::c_int::MAX).expect("fits") + 1];
        let refused = BigNum::from_slice(&long).expect_err("too long");
        assert_eq!(
            refused.errors()[0].data(),
            Some("a number's bytes longer than OpenSSL counts")
        );
        assert!(BigNum::new().expect("zero").copy_from_slice(&long).is_err());
    }

    /// Verifies: REQ-CRYPTO-274. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_secure_number_is_set_in_place_and_to_constant_time() {
        let mut secret = BigNum::new_secure().expect("zero");
        assert!(!secret.is_const_time());
        secret.set_const_time();
        assert!(secret.is_const_time());
        secret.copy_from_slice(&[0x12, 0x00, 0x34]).expect("set");
        assert_eq!(*secret, *number(0x0012_0034));
        assert!(secret.is_const_time(), "kept by a copy into it");
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: relation.
    #[test]
    fn a_number_is_an_asn1_integer_of_its_value() {
        let integer = number(300).to_asn1_integer().expect("an INTEGER");
        assert_eq!(*integer.to_bn().expect("read back"), *number(300));
    }

    /// Verifies: REQ-CRYPTO-274. Technique: partition. Oracle: specification.
    #[test]
    fn debug_shows_nothing_of_a_number_or_a_context() {
        assert_eq!(format!("{:?}", number(12_345_678)), "BigNum { .. }");
        let context = BigNumContext::new().expect("a context");
        assert_eq!(format!("{context:?}"), "BigNumContext { .. }");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CRYPTO-268. Technique: property. Oracle: relation.
        #[test]
        fn a_number_written_in_decimal_reads_back_as_itself(bytes in vec(any::<u8>(), 0..64)) {
            let number = BigNum::from_slice(&bytes).expect("a number");
            let decimal = number.to_dec_str().expect("decimal");
            prop_assert_eq!(&*BigNum::from_dec_str(&decimal).expect("read"), &*number);
            let hexadecimal = number.to_hex_str().expect("hexadecimal");
            prop_assert_eq!(&*BigNum::from_hex_str(&hexadecimal).expect("read"), &*number);
        }
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_bit_option_shows_its_name() {
        assert_eq!(
            format!("{:?}", MsbOption::MAYBE_ZERO),
            "MsbOption::MAYBE_ZERO"
        );
        assert_eq!(format!("{:?}", MsbOption(1)), "MsbOption(1)");
    }
}
