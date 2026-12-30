// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! OpenSSL 3's parameters (`OSSL_PARAM`), within this crate: an array of
//! named values, ended by an entry with a null name, that an algorithm of
//! a provider reads its settings from (a KDF's key and salt, a key's
//! seed), built with `OSSL_PARAM_BLD`.

use std::ffi::CStr;
use std::marker::PhantomData;

use libc::{c_int, c_uint};

use crate::bn::BigNumRef;
use crate::error::ErrorStack;
use crate::raw::foreign::{ForeignType, ForeignTypeRef, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

foreign_type_and_impl_send_sync! {
    type CType = ffi::OSSL_PARAM;
    fn drop = clear_free;

    /// An array of parameters a builder made, owned: dropped, it wipes the
    /// copies of the values it holds -- a KDF's key and password, a key's
    /// seed -- and frees the array whole (`clear_free`).
    pub(crate) struct OsslParamArray;
    /// An array of parameters, borrowed.
    pub(crate) struct OsslParamArrayRef;
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::OSSL_PARAM_BLD;
    fn drop = ffi::OSSL_PARAM_BLD_free;

    /// OpenSSL's builder of an array of parameters, owned.
    pub(crate) struct OsslParamBuilderInternal;
    /// OpenSSL's builder of an array of parameters, borrowed.
    pub(crate) struct OsslParamBuilderRefInternal;
}

/// Wipes the value of every parameter of `params` (`OPENSSL_cleanse`).
///
/// # Safety
///
/// `params` is a live array `OSSL_PARAM_BLD_to_param` made, reached through
/// no other reference meanwhile.
// SAFETY: OS-6: the `# Safety` above is the caller's to keep; `clear_free`
// and the tests keep it.
unsafe fn wipe(params: *mut ffi::OSSL_PARAM) {
    let mut param = params;
    loop {
        // SAFETY: OS-6: `param` is an entry of the array, which ends with an
        // entry whose name is null; the walk stops at that one.
        let entry = unsafe { param.read() };
        if entry.key.is_null() {
            break;
        }
        // SAFETY: OS-6: an entry before the last points to `data_size` bytes
        // of its value, which the array owns.
        unsafe { ffi::OPENSSL_cleanse(entry.data, entry.data_size) };
        // SAFETY: OS-6: the entry is not the last, so the next one is in the
        // array.
        param = unsafe { param.add(1) };
    }
}

/// Wipes every value of `params`, then frees the array
/// (`OSSL_PARAM_free`), which OpenSSL 3.5 does without wiping more than its
/// secure heap's part: the values a builder copies into the array are on
/// the ordinary heap.
///
/// # Safety
///
/// `params` is an array `OSSL_PARAM_BLD_to_param` made, owned and freed
/// once here: what the owner's drop guarantees.
// SAFETY: OS-5: the `# Safety` above is the owner's drop to keep, the one
// caller.
unsafe fn clear_free(params: *mut ffi::OSSL_PARAM) {
    // SAFETY: OS-5: the array is live until it is freed below; OS-6: it is
    // one `OSSL_PARAM_BLD_to_param` made, which `wipe` asks.
    unsafe { wipe(params) };
    // SAFETY: OS-5: the array, wiped, is freed once, here.
    unsafe { ffi::OSSL_PARAM_free(params) };
}

/// A builder of an array of parameters that borrows each name and value it
/// is given until the array is made: OpenSSL's builder keeps pointers to
/// them, and copies them only into the array.
pub(crate) struct OsslParamBuilder<'a> {
    /// OpenSSL's builder.
    builder: OsslParamBuilderInternal,
    /// The borrow of the names and values the builder points to.
    borrowed: PhantomData<&'a ()>,
}

impl<'a> OsslParamBuilder<'a> {
    /// An empty builder (`OSSL_PARAM_BLD_new`).
    pub(crate) fn new() -> Result<OsslParamBuilder<'a>, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over.
        let made = cvt_p(unsafe { ffi::OSSL_PARAM_BLD_new() })?;
        // SAFETY: OS-4, OS-5: the builder's one reference, owned once.
        let builder = unsafe { OsslParamBuilderInternal::from_ptr(made) };
        Ok(OsslParamBuilder {
            builder,
            borrowed: PhantomData,
        })
    }

    /// The array of the parameters pushed so far (`OSSL_PARAM_BLD_to_param`),
    /// which copies their values; the builder is emptied.
    pub(crate) fn finish(&mut self) -> Result<OsslParamArray, ErrorStack> {
        // SAFETY: OS-3: the builder is live and reached through `&mut`, and
        // the names and values it points to are borrowed for `'a`. OS-4: the
        // pointer is checked for null.
        let array = cvt_p(unsafe { ffi::OSSL_PARAM_BLD_to_param(self.as_ptr()) })?;
        // SAFETY: OS-4, OS-5: OpenSSL hands the array over, owned once.
        Ok(unsafe { OsslParamArray::from_ptr(array) })
    }

    /// Pushes the UTF-8 string `value` under the name `key`.
    pub(crate) fn add_utf8_string(
        &mut self,
        key: &'a CStr,
        value: &'a [u8],
    ) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the builder is live and reached through `&mut`; it
        // keeps the name's and the value's pointers, borrowed for `'a`.
        // OS-7: the name is a C string. OS-6: the value is passed with its
        // own length.
        cvt(unsafe {
            ffi::OSSL_PARAM_BLD_push_utf8_string(
                self.as_ptr(),
                key.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
            )
        })?;
        Ok(())
    }

    /// Pushes the octet string `value` under the name `key`.
    pub(crate) fn add_octet_string(
        &mut self,
        key: &'a CStr,
        value: &'a [u8],
    ) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the builder is live and reached through `&mut`; it
        // keeps the name's and the value's pointers, borrowed for `'a`.
        // OS-7: the name is a C string. OS-6: the value is passed with its
        // own length.
        cvt(unsafe {
            ffi::OSSL_PARAM_BLD_push_octet_string(
                self.as_ptr(),
                key.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
            )
        })?;
        Ok(())
    }

    /// Pushes the unsigned integer `value` under the name `key`.
    pub(crate) fn add_bn(&mut self, key: &'a CStr, value: &'a BigNumRef) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the builder is live and reached through `&mut`; it
        // keeps the name's and the number's pointers, borrowed for `'a`, and
        // reads the number when the array is made. OS-7: the name is a C
        // string.
        cvt(unsafe { ffi::OSSL_PARAM_BLD_push_BN(self.as_ptr(), key.as_ptr(), value.as_ptr()) })?;
        Ok(())
    }

    /// Pushes the C `int` `value` under the name `key`.
    pub(crate) fn add_int(&mut self, key: &'a CStr, value: c_int) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the builder is live and reached through `&mut`; it
        // keeps the name's pointer, borrowed for `'a`. OS-7: the name is a
        // C string.
        cvt(unsafe { ffi::OSSL_PARAM_BLD_push_int(self.as_ptr(), key.as_ptr(), value) })?;
        Ok(())
    }

    /// Pushes the C `unsigned int` `value` under the name `key`.
    pub(crate) fn add_uint(&mut self, key: &'a CStr, value: c_uint) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the builder is live and reached through `&mut`; it
        // keeps the name's pointer, borrowed for `'a`. OS-7: the name is a
        // C string.
        cvt(unsafe { ffi::OSSL_PARAM_BLD_push_uint(self.as_ptr(), key.as_ptr(), value) })?;
        Ok(())
    }

    /// OpenSSL's builder.
    fn as_ptr(&mut self) -> *mut ffi::OSSL_PARAM_BLD {
        self.builder.as_ptr()
    }
}

#[cfg(test)]
mod tests {
    use super::OsslParamBuilder;
    use crate::raw::foreign::ForeignType;

    #[test]
    fn an_array_is_made_of_every_kind_of_value_and_the_builder_is_emptied() {
        let mut builder = OsslParamBuilder::new().expect("a builder");
        builder
            .add_utf8_string(c"digest", b"SHA256")
            .expect("pushed");
        builder
            .add_octet_string(c"key", &[1, 2, 3])
            .expect("pushed");
        builder.add_int(c"mode", -1).expect("pushed");
        builder.add_uint(c"lanes", 4).expect("pushed");
        let array = builder.finish().expect("an array");
        assert!(!array.as_ptr().is_null());
        assert!(builder.finish().is_ok(), "an empty array after");
    }

    /// The values an array holds are wiped before it is freed: the copy of
    /// a secret is not left on the heap.
    #[test]
    fn every_value_of_an_array_is_wiped() {
        let mut builder = OsslParamBuilder::new().expect("a builder");
        builder
            .add_octet_string(c"key", b"a secret key")
            .expect("pushed");
        builder
            .add_utf8_string(c"pass", b"a password")
            .expect("pushed");
        builder.add_uint(c"lanes", 4).expect("pushed");
        let array = builder.finish().expect("an array");
        let values = |array: &super::OsslParamArray| -> Vec<Vec<u8>> {
            (0..3)
                .map(|index| {
                    // SAFETY: OS-6: the array holds 3 entries before its
                    // end, so the place of entry `index` is inside it.
                    let place = unsafe { array.as_ptr().add(index) };
                    // SAFETY: OS-6: that entry, live while `array` is.
                    let param = unsafe { &*place };
                    // SAFETY: OS-6: the entry points to `data_size` bytes it
                    // owns, live while `array` is.
                    unsafe { std::slice::from_raw_parts(param.data.cast::<u8>(), param.data_size) }
                        .to_vec()
                })
                .collect()
        };
        assert_eq!(values(&array)[0], b"a secret key");
        assert_eq!(values(&array)[1], b"a password");
        // SAFETY: OS-3: the array is live and reached through nothing else.
        unsafe { super::wipe(array.as_ptr()) };
        for value in values(&array) {
            assert!(value.iter().all(|&byte| byte == 0), "{value:?}");
        }
    }
}
