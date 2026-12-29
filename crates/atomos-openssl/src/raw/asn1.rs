// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/asn1.rs`; a time held to the years 0 to 9999.
//!
//! The ASN.1 values a certificate is made of, as OpenSSL holds them: a
//! time, a string, an integer, an octet string and an object identifier.
//!
//! ASN.1 (ITU-T X.680) describes a value by its type; DER (X.690) encodes
//! it. OpenSSL keeps all but an object identifier in one structure,
//! `ASN1_STRING`, its type a field of it; this module wraps each as the
//! type a certificate's builder and reader name.

use core::ffi::{c_int, c_long};
use std::cmp::Ordering;
use std::ffi::{CStr, CString};
use std::fmt;
use std::ptr;

use libc::time_t;

use crate::bio::MemBio;
use crate::bn::{BigNum, BigNumRef};
use crate::error::{ErrorStack, Refusal};
use crate::nid::Nid;
use crate::raw::foreign::{ForeignType, ForeignTypeRef, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::stack::Stackable;
use crate::{cvt, cvt_p, util};

/// The first second a certificate's time can name: 0000-01-01T00:00:00Z.
const EARLIEST: time_t = -62_167_219_200;

/// The last second a certificate's time can name: 9999-12-31T23:59:59Z.
const LATEST: time_t = 253_402_300_799;

/// The difference between two times, as `ASN1_TIME_diff` answers it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TimeDiff {
    /// Whole days.
    pub days: c_int,
    /// Seconds beyond the whole days, of the same sign, less than a day's.
    pub secs: c_int,
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::ASN1_TIME;
    fn drop = ffi::ASN1_TIME_free;

    /// A time as a certificate holds it: ASN.1's `UTCTime` for the years
    /// 1950 to 2049 and `GeneralizedTime` for the others, in UTC, to the second.
    pub struct Asn1Time;
    /// A borrowed [`Asn1Time`]: one of ours, or a certificate's own.
    pub struct Asn1TimeRef;
}

impl Asn1TimeRef {
    /// `ASN1_TIME_diff()` (`openssl/asn1.h`): how much later `compare` is
    /// than `self`.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where either time is no valid time.
    #[doc(alias = "ASN1_TIME_diff")]
    pub fn diff(&self, compare: &Self) -> Result<TimeDiff, ErrorStack> {
        let mut days = 0;
        let mut secs = 0;
        // SAFETY: OS-3, OS-6: both times are live for their borrows; the two
        // integers are ours, borrowed for the call alone.
        cvt(unsafe {
            ffi::ASN1_TIME_diff(
                &raw mut days,
                &raw mut secs,
                self.as_ptr(),
                compare.as_ptr(),
            )
        })?;
        Ok(TimeDiff { days, secs })
    }

    /// `ASN1_TIME_diff()` (`openssl/asn1.h`): whether `self` is earlier
    /// than, the same as or later than `other`.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where either time is no valid time.
    #[doc(alias = "ASN1_TIME_diff")]
    pub fn compare(&self, other: &Self) -> Result<Ordering, ErrorStack> {
        let difference = self.diff(other)?;
        Ok((0, 0).cmp(&(difference.days, difference.secs)))
    }
}

impl PartialEq<Asn1Time> for &Asn1TimeRef {
    fn eq(&self, other: &Asn1Time) -> bool {
        self.compare(other)
            .is_ok_and(|ordering| ordering == Ordering::Equal)
    }
}

impl PartialOrd<Asn1Time> for &Asn1TimeRef {
    fn partial_cmp(&self, other: &Asn1Time) -> Option<Ordering> {
        self.compare(other).ok()
    }
}

impl fmt::Display for Asn1TimeRef {
    /// The time as `ASN1_TIME_print` writes it (`Jan  1 00:00:00 1970
    /// GMT`), or a note where OpenSSL cannot print it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let printed = MemBio::new().and_then(|bio| {
            // SAFETY: OS-3: the memory BIO and the time are live for the call.
            cvt(unsafe { ffi::ASN1_TIME_print(bio.as_ptr(), self.as_ptr()) })?;
            Ok(String::from_utf8_lossy(bio.bytes()).into_owned())
        });
        f.write_str(
            printed
                .as_deref()
                .unwrap_or("(a time OpenSSL cannot print)"),
        )
    }
}

impl fmt::Debug for Asn1TimeRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Debug for Asn1Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&**self, f)
    }
}

impl Asn1Time {
    /// The time `period` seconds from now (`X509_gmtime_adj`).
    fn from_period(period: c_long) -> Result<Asn1Time, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2, OS-4: OpenSSL is initialised; a null time asks for a
        // new one, checked for null before it is owned.
        let time = cvt_p(unsafe { ffi::X509_gmtime_adj(ptr::null_mut(), period) })?;
        // SAFETY: OS-4, OS-5: the new time's one reference is ours.
        Ok(unsafe { Asn1Time::from_ptr(time) })
    }

    /// `X509_gmtime_adj()` (`openssl/x509.h`): the time `days` days from
    /// now.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where the time falls after the year 9999, which no
    /// certificate can hold.
    #[doc(alias = "X509_gmtime_adj")]
    pub fn days_from_now(days: u32) -> Result<Asn1Time, ErrorStack> {
        Asn1Time::from_period(c_long::from(days) * 86_400)
    }

    /// `ASN1_TIME_set()` (`openssl/asn1.h`): the time `time` seconds after
    /// the Unix epoch.
    ///
    /// # Errors
    ///
    /// An error where the time falls outside the years 0 to 9999, which no
    /// certificate can hold -- OpenSSL 3.5's `ASN1_TIME_set` would make a
    /// time of a fifth digit of year or a sign, which it then cannot read
    /// --, and OpenSSL's where it cannot allocate the time.
    #[doc(alias = "ASN1_TIME_set")]
    pub fn from_unix(time: time_t) -> Result<Asn1Time, ErrorStack> {
        if !(EARLIEST..=LATEST).contains(&time) {
            return Err(ErrorStack::refused(Refusal::OutOfRange(
                "a time outside the years 0 to 9999, which no certificate can hold",
            )));
        }
        ffi::init();
        // SAFETY: OS-2, OS-4: OpenSSL is initialised; a null time asks for a
        // new one, checked for null before it is owned.
        let made = cvt_p(unsafe { ffi::ASN1_TIME_set(ptr::null_mut(), time) })?;
        // SAFETY: OS-4, OS-5: the new time's one reference is ours.
        Ok(unsafe { Asn1Time::from_ptr(made) })
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::ASN1_STRING;
    fn drop = ffi::ASN1_STRING_free;

    /// An ASN.1 string of one of its types, made to be handed to an object
    /// that takes it over (an alternative name's).
    pub(crate) struct Asn1String;
    /// A borrowed ASN.1 string of any of its types -- `UTF8String`,
    /// `PrintableString`, `IA5String`, `BMPString` and the rest -- as a
    /// certificate's name or alternative name holds it.
    pub struct Asn1StringRef;
}

impl Asn1String {
    /// A string of the ASN.1 type `kind` (`V_ASN1_IA5STRING`, ...) holding a
    /// copy of `value` (`ASN1_STRING_type_new`, `ASN1_STRING_set`).
    ///
    /// # Errors
    ///
    /// An error where `value` is longer than OpenSSL counts (an `int`), or
    /// OpenSSL's where it cannot allocate the string.
    pub(crate) fn new(kind: c_int, value: &[u8]) -> Result<Self, ErrorStack> {
        let length = c_int::try_from(value.len()).map_err(|_| {
            ErrorStack::refused(Refusal::TooLong("a string longer than OpenSSL counts"))
        })?;
        ffi::init();
        // SAFETY: OS-2, OS-4: OpenSSL is initialised; the new string is
        // checked for null before it is owned.
        let string = cvt_p(unsafe { ffi::ASN1_STRING_type_new(kind) })?;
        // SAFETY: OS-4, OS-5: its one reference is ours, freed on every path
        // from here on.
        let string = unsafe { Self::from_ptr(string) };
        // SAFETY: OS-3, OS-6: the string is ours; `value` is `length` bytes,
        // which OpenSSL copies.
        cvt(unsafe { ffi::ASN1_STRING_set(string.as_ptr(), value.as_ptr().cast(), length) })?;
        Ok(string)
    }
}

impl Asn1StringRef {
    /// `ASN1_STRING_to_UTF8()` (`openssl/asn1.h`): the string's text in
    /// UTF-8, converted from its type's encoding; inner NUL bytes are kept,
    /// and what is no UTF-8 after the conversion becomes U+FFFD.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where the string is no valid text of its type (a
    /// `BMPString` of an odd number of bytes).
    #[doc(alias = "ASN1_STRING_to_UTF8")]
    pub fn to_string(&self) -> Result<String, ErrorStack> {
        let mut text = ptr::null_mut();
        // SAFETY: OS-3, OS-6: the string is live for the borrow; OpenSSL
        // allocates the text, stores it in `text` and answers its length, or
        // a negative number and nothing allocated.
        let length = unsafe { ffi::ASN1_STRING_to_UTF8(&raw mut text, self.as_ptr()) };
        let length = usize::try_from(length).map_err(|_| ErrorStack::get())?;
        // SAFETY: OS-6: `text` holds the `length` bytes OpenSSL wrote, and
        // stays allocated until it is freed below, after the copy.
        let written = unsafe { util::from_raw_parts(text, length) };
        let converted = String::from_utf8_lossy(written).into_owned();
        // SAFETY: OS-5: the text is OpenSSL's allocation for us, freed once.
        unsafe { ffi::OPENSSL_free(text.cast()) };
        Ok(converted)
    }

    /// The string's bytes, in its type's own encoding.
    #[must_use]
    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: OS-3: the string is live for the borrow, and with it its
        // data, which `ASN1_STRING_length` measures.
        let data = unsafe { ffi::ASN1_STRING_get0_data(self.as_ptr()) };
        // SAFETY: OS-6: `data` holds the string's length in bytes, borrowed
        // with the string.
        unsafe { util::from_raw_parts(data, self.length()) }
    }

    /// The number of bytes in the string.
    fn length(&self) -> usize {
        // SAFETY: OS-3: the string is live for the borrow.
        let length = unsafe { ffi::ASN1_STRING_length(self.as_ptr()) };
        // A string's length is never negative; OpenSSL answers -1 only for
        // a null string, which a borrowed one never is.
        usize::try_from(length).unwrap_or(0)
    }
}

impl fmt::Debug for Asn1StringRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_string() {
            Ok(text) => fmt::Debug::fmt(&text, f),
            Err(_) => f.write_str("(a string OpenSSL cannot read as text)"),
        }
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::ASN1_INTEGER;
    fn drop = ffi::ASN1_INTEGER_free;

    /// An ASN.1 INTEGER of any size: a certificate's serial number.
    pub struct Asn1Integer;
    /// A borrowed [`Asn1Integer`].
    pub struct Asn1IntegerRef;
}

impl Asn1Integer {
    /// `BN_to_ASN1_INTEGER()` (`openssl/asn1.h`): the integer of the value
    /// `number`.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot allocate the integer.
    #[doc(alias = "BN_to_ASN1_INTEGER")]
    pub fn from_bn(number: &BigNumRef) -> Result<Self, ErrorStack> {
        number.to_asn1_integer()
    }
}

impl Asn1IntegerRef {
    /// `ASN1_INTEGER_to_BN()` (`openssl/asn1.h`): the integer as a big
    /// number.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot allocate the number.
    #[doc(alias = "ASN1_INTEGER_to_BN")]
    pub fn to_bn(&self) -> Result<BigNum, ErrorStack> {
        // SAFETY: OS-3, OS-4: the integer is live for the borrow; a null
        // number asks for a new one, checked for null before it is owned.
        let number = cvt_p(unsafe { ffi::ASN1_INTEGER_to_BN(self.as_ptr(), ptr::null_mut()) })?;
        // SAFETY: OS-4, OS-5: the new number's one reference is ours.
        Ok(unsafe { BigNum::from_ptr(number) })
    }
}

impl fmt::Debug for Asn1IntegerRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_bn().and_then(|number| number.to_dec_str()) {
            Ok(decimal) => f.write_str(&decimal),
            Err(_) => f.write_str("(an integer OpenSSL cannot write)"),
        }
    }
}

impl fmt::Debug for Asn1Integer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::ASN1_OCTET_STRING;
    fn drop = ffi::ASN1_OCTET_STRING_free;

    /// An ASN.1 OCTET STRING: bytes, as an extension's value is held.
    pub struct Asn1OctetString;
    /// A borrowed [`Asn1OctetString`].
    pub struct Asn1OctetStringRef;
}

impl Asn1OctetString {
    /// `ASN1_OCTET_STRING_new()` and `ASN1_OCTET_STRING_set()`
    /// (`openssl/asn1.h`): an octet string of a copy of `value`.
    ///
    /// # Errors
    ///
    /// An error where `value` is longer than OpenSSL counts (an `int`), or
    /// OpenSSL's where it cannot allocate the string.
    #[doc(alias = "ASN1_OCTET_STRING_new")]
    #[doc(alias = "ASN1_OCTET_STRING_set")]
    pub fn new_from_bytes(value: &[u8]) -> Result<Self, ErrorStack> {
        let length = c_int::try_from(value.len()).map_err(|_| {
            ErrorStack::refused(Refusal::TooLong(
                "an octet string longer than OpenSSL counts",
            ))
        })?;
        ffi::init();
        // SAFETY: OS-2, OS-4: OpenSSL is initialised; the new string is
        // checked for null before it is owned.
        let string = cvt_p(unsafe { ffi::ASN1_OCTET_STRING_new() })?;
        // SAFETY: OS-4, OS-5: its one reference is ours, freed on every path
        // from here on.
        let string = unsafe { Self::from_ptr(string) };
        // SAFETY: OS-3, OS-6: the string is ours; `value` is `length` bytes,
        // which OpenSSL copies.
        cvt(unsafe { ffi::ASN1_OCTET_STRING_set(string.as_ptr(), value.as_ptr(), length) })?;
        Ok(string)
    }

    /// `d2i_ASN1_OCTET_STRING()` (`openssl/asn1.h`): the OCTET STRING `der`
    /// encodes, and nothing after it -- the value of an extension whose type
    /// is itself an OCTET STRING, as FIDO's AAGUID is (WebAuthn Level 3
    /// section 8.2.1).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where `der` begins with no OCTET STRING it reads, and
    /// [`Refusal::TrailingBytes`] where a byte follows it.
    #[doc(alias = "d2i_ASN1_OCTET_STRING")]
    pub fn from_der(der: &[u8]) -> Result<Self, ErrorStack> {
        ffi::init();
        // A slice is never longer than `isize::MAX`, which is
        // `c_long::MAX` on every target atomos builds for.
        let length = c_long::try_from(der.len()).unwrap_or(c_long::MAX);
        let mut read = der.as_ptr();
        // SAFETY: OS-2: initialised above. OS-6: OpenSSL reads at most
        // `length` bytes, which the slice holds, through `read`, a copy of
        // its pointer that it advances past what it read. OS-4: a null
        // answer is refused by `cvt_p` before the string is owned.
        let answer = unsafe { ffi::d2i_ASN1_OCTET_STRING(ptr::null_mut(), &raw mut read, length) };
        let string = cvt_p(answer)?;
        // SAFETY: OS-4, OS-5: the string's one reference is ours, freed on
        // every path from here on.
        let string = unsafe { Self::from_ptr(string) };
        if read != der.as_ptr_range().end {
            return Err(ErrorStack::refused(Refusal::TrailingBytes));
        }
        Ok(string)
    }
}

impl Asn1OctetStringRef {
    /// `ASN1_STRING_get0_data()` and `ASN1_STRING_length()`
    /// (`openssl/asn1.h`): the string's bytes, borrowed with it.
    #[doc(alias = "ASN1_STRING_get0_data")]
    #[doc(alias = "ASN1_STRING_length")]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: OS-3: an octet string is an `ASN1_STRING` (asn1.h:
        // `typedef struct asn1_string_st ASN1_OCTET_STRING`), live for the
        // borrow.
        unsafe { Asn1StringRef::from_ptr(self.as_ptr()) }.as_slice()
    }
}

impl fmt::Debug for Asn1OctetStringRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Asn1OctetString")
            .field(&self.as_slice())
            .finish()
    }
}

impl fmt::Debug for Asn1OctetString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::ASN1_OBJECT;
    fn drop = ffi::ASN1_OBJECT_free;
    fn clone = ffi::OBJ_dup;

    /// An ASN.1 OBJECT IDENTIFIER: an algorithm's, an extension's, a name's
    /// attribute's, or a key purpose's, which OpenSSL may also know by a
    /// [`Nid`] and a name.
    pub struct Asn1Object;
    /// A borrowed [`Asn1Object`].
    pub struct Asn1ObjectRef;
}

impl Stackable for Asn1Object {
    type StackType = ffi::stack_st_ASN1_OBJECT;
}

impl Asn1Object {
    /// `OBJ_txt2obj()` (`openssl/objects.h`): the object a name of OpenSSL's
    /// table (`serverAuth`) or a dotted identifier (`2.5.29.19`) names.
    ///
    /// # Errors
    ///
    /// An error where `text` holds a NUL, and OpenSSL's where it is no
    /// name it knows and no dotted identifier.
    #[doc(alias = "OBJ_txt2obj")]
    #[expect(
        clippy::should_implement_trait,
        reason = "rust-openssl's name, which atomos-cryptography calls without importing `FromStr`; the error is OpenSSL's stack, not a parse error of the text alone"
    )]
    pub fn from_str(text: &str) -> Result<Asn1Object, ErrorStack> {
        let text = CString::new(text).map_err(|_| {
            ErrorStack::refused(Refusal::InteriorNul("an object's name holds a NUL"))
        })?;
        ffi::init();
        // SAFETY: OS-2, OS-4, OS-7: OpenSSL is initialised; `text` ends in
        // its only NUL; the object is checked for null before it is owned.
        let object = cvt_p(unsafe { ffi::OBJ_txt2obj(text.as_ptr(), 0) })?;
        // SAFETY: OS-4, OS-5: the object's one reference is ours.
        Ok(unsafe { Asn1Object::from_ptr(object) })
    }
}

impl Asn1ObjectRef {
    /// `OBJ_obj2nid()` (`openssl/objects.h`): the identifier OpenSSL numbers
    /// this object by, or `NID_undef` for one its table does not hold.
    #[doc(alias = "OBJ_obj2nid")]
    #[must_use]
    pub fn nid(&self) -> Nid {
        // SAFETY: OS-3: the object is live for the borrow.
        Nid::from_raw(unsafe { ffi::OBJ_obj2nid(self.as_ptr()) })
    }

    /// The object's long name, or its dotted identifier where OpenSSL's
    /// table has no name for it (`OBJ_obj2txt`); `None` where OpenSSL
    /// cannot write it (an identifier of more than 586 bytes, the bound of
    /// RFC 2578 OpenSSL holds to).
    fn text(&self) -> Option<String> {
        // SAFETY: OS-3, OS-6: the object is live for the borrow; a null
        // buffer of no length asks for the text's length alone.
        let length = unsafe { ffi::OBJ_obj2txt(ptr::null_mut(), 0, self.as_ptr(), 0) };
        let length = usize::try_from(length).ok()?;
        let mut text = vec![0_u8; length + 1];
        let size = c_int::try_from(text.len()).ok()?;
        // SAFETY: OS-3, OS-6: `text` is `size` bytes, one more than the
        // length OpenSSL asked for, for its NUL; OpenSSL writes at most that.
        unsafe { ffi::OBJ_obj2txt(text.as_mut_ptr().cast(), size, self.as_ptr(), 0) };
        let text = CStr::from_bytes_until_nul(&text).ok()?;
        text.to_str().ok().map(ToOwned::to_owned)
    }
}

impl fmt::Display for Asn1ObjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            self.text()
                .as_deref()
                .unwrap_or("(an object OpenSSL cannot write)"),
        )
    }
}

impl fmt::Debug for Asn1ObjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Debug for Asn1Object {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&**self, f)
    }
}

impl PartialEq for Asn1ObjectRef {
    /// Whether the two are one identifier, its encoded arcs alike
    /// (`OBJ_cmp`), whatever name OpenSSL's table gives either.
    fn eq(&self, other: &Self) -> bool {
        // SAFETY: OS-3: both objects are live for the borrow.
        unsafe { ffi::OBJ_cmp(self.as_ptr(), other.as_ptr()) == 0 }
    }
}

impl Eq for Asn1ObjectRef {}

#[cfg(test)]
mod tests {
    use core::ffi::c_int;
    use std::cmp::Ordering;

    use proptest::prelude::*;

    use super::{
        Asn1Integer, Asn1IntegerRef, Asn1Object, Asn1OctetString, Asn1String, Asn1StringRef,
        Asn1Time, EARLIEST, LATEST, TimeDiff,
    };
    use crate::bn::BigNum;
    use crate::error::Refusal;
    use crate::nid::Nid;
    use crate::raw::foreign::ForeignTypeRef;
    use crate::raw::sys as ffi;

    /// ASN.1's universal tag of a `UTF8String` (X.680, 8.6), the number
    /// OpenSSL names its string type by.
    const UTF8_STRING: c_int = 12;

    /// ASN.1's universal tag of a `BMPString` (X.680, 8.6).
    const BMP_STRING: c_int = 30;

    /// Hands `check` a string of OpenSSL's of the type `kind` holding
    /// `data`, freed after.
    fn with_string(kind: c_int, data: &[u8], check: impl FnOnce(&Asn1StringRef)) {
        check(&Asn1String::new(kind, data).expect("a string"));
    }

    /// Verifies: REQ-CRYPTO-278, OS-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_string_is_read_whole_with_its_inner_nul_bytes() {
        with_string(UTF8_STRING, b"foo\0bar.com", |string| {
            assert_eq!(string.as_slice(), b"foo\0bar.com");
            assert_eq!(string.to_string().expect("UTF-8"), "foo\0bar.com");
            assert_eq!(format!("{string:?}"), "\"foo\\0bar.com\"");
        });
        with_string(ffi::V_ASN1_IA5STRING, b"foo\0bar.com", |string| {
            assert_eq!(string.to_string().expect("IA5"), "foo\0bar.com");
        });
        with_string(BMP_STRING, b"\0f\0\0\0o", |string| {
            assert_eq!(string.to_string().expect("BMP"), "f\0o");
        });
        with_string(UTF8_STRING, b"", |string| {
            assert_eq!(string.as_slice(), b"");
            assert_eq!(string.to_string().expect("empty"), "");
        });
    }

    /// Verifies: OS-6, REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    ///
    /// Pins OS-6 for `ASN1_STRING_to_UTF8`: its negative answer is an
    /// error, never a length read from.
    #[test]
    fn a_string_that_is_no_text_of_its_type_is_refused() {
        with_string(BMP_STRING, b"\0f\0", |string| {
            assert!(string.to_string().is_err());
            assert_eq!(
                format!("{string:?}"),
                "(a string OpenSSL cannot read as text)"
            );
        });
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn the_epoch_is_printed_as_openssl_prints_a_time() {
        let epoch = Asn1Time::from_unix(0).expect("the epoch");
        assert_eq!(epoch.to_string(), "Jan  1 00:00:00 1970 GMT");
        assert_eq!(format!("{epoch:?}"), "Jan  1 00:00:00 1970 GMT");
        assert_eq!(format!("{:?}", *epoch), "Jan  1 00:00:00 1970 GMT");
    }

    /// Verifies: REQ-CRYPTO-278. Technique: boundary. Oracle: specification.
    #[test]
    fn times_compare_by_the_second_they_name() {
        let earlier = Asn1Time::from_unix(1_000).expect("a time");
        let same = Asn1Time::from_unix(1_000).expect("a time");
        let later = Asn1Time::from_unix(1_001).expect("a time");
        assert_eq!(earlier.compare(&same).expect("compared"), Ordering::Equal);
        assert_eq!(
            later.compare(&earlier).expect("compared"),
            Ordering::Greater
        );
        assert_eq!(earlier.compare(&later).expect("compared"), Ordering::Less);
        assert_eq!(&*earlier, same);
        assert_ne!(&*earlier, later);
        assert!(&*earlier < later);
        assert_eq!((&*later).partial_cmp(&earlier), Some(Ordering::Greater));
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn a_difference_is_days_and_the_seconds_beyond_them() {
        let start = Asn1Time::from_unix(0).expect("the epoch");
        let end = Asn1Time::from_unix(86_400 + 61).expect("a day and a minute later");
        assert_eq!(
            start.diff(&end).expect("a difference"),
            TimeDiff { days: 1, secs: 61 }
        );
        assert_eq!(
            end.diff(&start).expect("a difference"),
            TimeDiff {
                days: -1,
                secs: -61
            }
        );
    }

    /// Verifies: OS-6, REQ-CRYPTO-270. Technique: boundary. Oracle: specification.
    ///
    /// Pins OS-6 for `ASN1_TIME_set`: a second outside the years 0 to 9999
    /// is refused, never written as a time OpenSSL cannot read back.
    #[test]
    fn a_time_outside_the_years_0_to_9999_is_refused() {
        assert!(Asn1Time::from_unix(LATEST + 1).is_err());
        assert!(Asn1Time::from_unix(EARLIEST - 1).is_err());
        assert_eq!(
            Asn1Time::from_unix(LATEST)
                .expect("the last second")
                .to_string(),
            "Dec 31 23:59:59 9999 GMT"
        );
        assert_eq!(
            Asn1Time::from_unix(EARLIEST)
                .expect("the first second")
                .to_string(),
            "Jan  1 00:00:00 0 GMT"
        );
        assert!(Asn1Time::days_from_now(u32::MAX).is_err());
        let tomorrow = Asn1Time::days_from_now(1).expect("tomorrow");
        let now = Asn1Time::days_from_now(0).expect("now");
        let difference = now.diff(&tomorrow).expect("a difference");
        assert_eq!(difference.days, 1);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CRYPTO-278. Technique: property. Oracle: relation.
        ///
        /// A time made from any second OpenSSL holds is that second: its
        /// difference from the epoch, in days and seconds, adds back up to
        /// it.
        #[test]
        fn a_time_from_any_second_openssl_holds_differs_from_the_epoch_by_it(
            seconds in EARLIEST..=LATEST,
        ) {
            let epoch = Asn1Time::from_unix(0).expect("the epoch");
            let time = Asn1Time::from_unix(seconds).expect("a time OpenSSL holds");
            let difference = epoch.diff(&time).expect("a difference");
            let total = i64::from(difference.days) * 86_400 + i64::from(difference.secs);
            prop_assert_eq!(total, seconds);
            prop_assert!(difference.secs.abs() < 86_400);
            prop_assert!(difference.days.signum() * difference.secs.signum() >= 0);
        }
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: relation.
    #[test]
    fn an_integer_is_the_number_it_was_made_of() {
        let small = Asn1Integer::from_bn(&BigNum::from_u32(7).expect("7")).expect("an integer");
        let large = Asn1Integer::from_bn(
            &BigNum::from_dec_str("-123456789012345678901234567890").expect("a number"),
        )
        .expect("an integer");
        assert_eq!(small.to_bn().expect("its number").to_vec(), [7]);
        assert_eq!(format!("{small:?}"), "7");
        assert_eq!(format!("{large:?}"), "-123456789012345678901234567890");
        assert_eq!(format!("{:?}", *large), "-123456789012345678901234567890");
    }

    /// Verifies: OS-4, REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    ///
    /// An integer whose type is no INTEGER, which `ASN1_INTEGER_to_BN`
    /// refuses, is shown as one OpenSSL cannot write.
    #[test]
    fn an_integer_of_another_type_is_refused_as_a_number() {
        with_string(ffi::V_ASN1_OCTET_STRING, b"\x07", |string| {
            // SAFETY: OS-3: an integer is an `ASN1_STRING` (asn1.h), and the
            // string is live for the call.
            let integer = unsafe { Asn1IntegerRef::from_ptr(string.as_ptr()) };
            assert!(integer.to_bn().is_err());
            assert_eq!(format!("{integer:?}"), "(an integer OpenSSL cannot write)");
        });
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: relation.
    #[test]
    fn an_octet_string_holds_a_copy_of_its_bytes() {
        let string = Asn1OctetString::new_from_bytes(b"\x30\x03\x01\x01\xff").expect("a string");
        assert_eq!(format!("{string:?}"), "Asn1OctetString([48, 3, 1, 1, 255])");
    }

    /// Verifies: OS-6. Technique: boundary. Oracle: specification.
    ///
    /// Pins OS-6 for `ASN1_OCTET_STRING_set`: a value longer than its
    /// `int` length counts is refused, never cut to what the cast leaves.
    #[test]
    fn an_octet_string_longer_than_openssl_counts_is_refused() {
        // Zeroed pages the allocator maps and nothing touches: no memory is
        // used, and OpenSSL is never handed the slice.
        let long = vec![0_u8; usize::try_from(c_int::MAX).expect("int fits") + 1];
        assert!(Asn1OctetString::new_from_bytes(&long).is_err());
    }

    /// Pins OS-6 for `d2i_ASN1_OCTET_STRING`: an OCTET STRING is read from
    /// its DER (X.690 section 8.7) as its bytes, within the slice, and DER
    /// that is no OCTET STRING, is cut short or has a byte after it is
    /// refused.
    #[test]
    fn an_octet_string_is_read_from_its_der_and_nothing_after_it() {
        let read = Asn1OctetString::from_der(b"\x04\x03\x01\x02\x03").expect("an OCTET STRING");
        assert_eq!(read.as_slice(), [1, 2, 3]);
        assert_eq!(format!("{read:?}"), "Asn1OctetString([1, 2, 3])");
        let empty = Asn1OctetString::from_der(b"\x04\x00").expect("an empty OCTET STRING");
        assert_eq!(empty.as_slice(), [0_u8; 0]);
        let after = Asn1OctetString::from_der(b"\x04\x01\x07\x00").expect_err("refused");
        assert_eq!(after.refusal(), Some(Refusal::TrailingBytes));
        for (refused, what) in [
            (&b"\x04\x03\x01\x02"[..], "cut short"),
            (&b"\x05\x00"[..], "a NULL"),
            (&b"\x02\x01\x07"[..], "an INTEGER"),
            (&b""[..], "nothing"),
        ] {
            assert!(Asn1OctetString::from_der(refused).is_err(), "{what}");
        }
    }

    /// Two objects are equal by their identifier alone, named by OpenSSL's
    /// table or by their dotted arcs (`OBJ_cmp`).
    #[test]
    fn an_object_equals_the_same_identifier_however_it_was_named() {
        let dotted = Asn1Object::from_str("1.3.14.3.2.26").expect("SHA-1's identifier");
        let named = Asn1Object::from_str("sha1").expect("SHA-1's name");
        let other = Asn1Object::from_str("1.3.14.3.2.27").expect("an identifier");
        assert_eq!(*dotted, *named);
        assert_ne!(*dotted, *other);
        assert_eq!(*other, *other.clone());
    }

    /// Verifies: REQ-CRYPTO-278, REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn an_object_is_named_by_a_name_or_a_dotted_identifier() {
        let sha1 = Asn1Object::from_str("1.3.14.3.2.26").expect("SHA-1's identifier");
        assert_eq!(sha1.nid(), Nid::SHA1);
        assert_eq!(sha1.to_string(), "sha1");
        assert_eq!(format!("{sha1:?}"), "sha1");
        assert_eq!(format!("{:?}", sha1.clone()), "sha1");
        let unnamed = Asn1Object::from_str("1.2.3.4").expect("an identifier");
        assert_eq!(unnamed.to_string(), "1.2.3.4");
        let fifty = "1.".repeat(49) + "1";
        assert_eq!(
            Asn1Object::from_str(&fifty)
                .expect("a long identifier")
                .to_string(),
            fifty
        );
    }

    /// Verifies: OS-7, REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn text_that_names_no_object_is_refused() {
        assert!(Asn1Object::from_str("NOT AN OID").is_err());
        assert!(Asn1Object::from_str("1.2\0.3").is_err());
    }

    /// Verifies: OS-6. Technique: boundary. Oracle: specification.
    ///
    /// Pins OS-6 for `OBJ_obj2txt`: an identifier OpenSSL will not write
    /// (more than 586 bytes) is shown as such, never read from a buffer it
    /// left unwritten.
    #[test]
    fn an_identifier_too_long_to_write_is_shown_as_such() {
        let long = "1.".repeat(700) + "1";
        let object = Asn1Object::from_str(&long).expect("a long identifier");
        assert_eq!(object.to_string(), "(an object OpenSSL cannot write)");
    }
}
