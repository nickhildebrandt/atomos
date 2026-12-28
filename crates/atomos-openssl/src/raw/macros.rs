// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! The readers and writers of an object's DER and PEM encodings, declared
//! once for every type that has them: each macro writes the method or
//! function over the one OpenSSL call it is given (`d2i_X509`,
//! `PEM_read_bio_X509`, `i2d_X509`, `PEM_write_bio_X509`, ...).
//!
//! The caller's doc comment is the declared function's whole doc, its
//! `# Errors` among it.

/// A private key's three readers from PEM: as it is, under a passphrase,
/// and under a passphrase a callback supplies. `$f` is the reader, of
/// `PEM_read_bio_PrivateKey`'s type.
macro_rules! private_key_from_pem {
    ($(#[$m:meta])* $n:ident, $(#[$m2:meta])* $n2:ident, $(#[$m3:meta])* $n3:ident, $t:ty, $f:path) => {
        crate::raw::macros::from_pem!($(#[$m])* pub $n, $t, $f);

        $(#[$m2])*
        pub fn $n2(pem: &[u8], passphrase: &[u8]) -> Result<$t, crate::error::ErrorStack> {
            // Written straight into OpenSSL's buffer, which OpenSSL
            // cleanses, so that no copy of ours is left behind.
            Self::$n3(pem, |buffer| {
                buffer
                    .get_mut(..passphrase.len())
                    .ok_or_else(|| {
                        crate::error::ErrorStack::refused(crate::error::Refusal::TooLong(
                            "a passphrase longer than OpenSSL's buffer",
                        ))
                    })?
                    .copy_from_slice(passphrase);
                Ok(passphrase.len())
            })
        }

        $(#[$m3])*
        pub(crate) fn $n3<F>(pem: &[u8], callback: F) -> Result<$t, crate::error::ErrorStack>
        where
            F: FnOnce(&mut [u8]) -> Result<usize, crate::error::ErrorStack>,
        {
            crate::raw::sys::init();
            let mut state = crate::util::CallbackState::new(callback);
            let bio = crate::bio::MemBioSlice::new(pem)?;
            // SAFETY: OS-2: initialised above. OS-3: `bio` lives to the end
            // of the call. OS-8: `invoke_passphrase_callback::<F>` is a
            // `pem_password_cb` as the header declares it, and the state it
            // reads through OpenSSL's pointer is `state`, a `CallbackState<F>`
            // on this stack until after the call has returned; a panic in the
            // callback is caught there and resumed when `state` is dropped,
            // after OpenSSL has returned. OS-4: a null answer is refused by
            // `cvt_p` before the owner takes the key the read hands over.
            unsafe {
                crate::cvt_p($f(
                    bio.as_ptr(),
                    ::std::ptr::null_mut(),
                    Some(crate::util::invoke_passphrase_callback::<F>),
                    ::std::ptr::from_mut(&mut state).cast(),
                ))
                .map(|pointer| crate::raw::foreign::ForeignType::from_ptr(pointer))
            }
        }
    };
}

/// A private key's two writers to PEM: as it is, and encrypted under a
/// cipher and a passphrase. `$f` is the writer, of
/// `PEM_write_bio_PKCS8PrivateKey`'s type.
macro_rules! private_key_to_pem {
    ($(#[$m:meta])* $n:ident, $(#[$m2:meta])* $n2:ident, $f:path) => {
        $(#[$m])*
        pub fn $n(&self) -> Result<atomos_secret::Bytes, crate::error::ErrorStack> {
            let bio = crate::bio::MemBio::new_secret()?;
            // SAFETY: OS-3: `bio` and the key `self` borrows live for the
            // call. With no cipher, no passphrase and no callback (all null,
            // the passphrase's length unset), OpenSSL writes the key as it is
            // into the memory BIO, which grows as it is written: no buffer of
            // ours is written (OS-6 does not arise).
            unsafe {
                crate::cvt($f(
                    bio.as_ptr(),
                    self.as_ptr(),
                    ::std::ptr::null(),
                    ::std::ptr::null_mut(),
                    -1,
                    None,
                    ::std::ptr::null_mut(),
                ))?;
            }
            Ok(bio.secret())
        }

        $(#[$m2])*
        pub fn $n2(
            &self,
            cipher: crate::symm::Cipher,
            passphrase: &[u8],
        ) -> Result<Vec<u8>, crate::error::ErrorStack> {
            let bio = crate::bio::MemBio::new()?;
            let Ok(length) = ::core::ffi::c_int::try_from(passphrase.len()) else {
                return Err(crate::error::ErrorStack::refused(
                    crate::error::Refusal::TooLong(
                        "a passphrase of more bytes than OpenSSL counts in a C int",
                    ),
                ));
            };
            // SAFETY: OS-3: `bio`, the key `self` borrows and the cipher,
            // fetched once and kept for the program, live for the call. OS-6: the
            // passphrase is read as `length` bytes, which the slice holds;
            // OpenSSL only reads it, through a pointer its header declares
            // without `const`. The memory BIO grows as it is written.
            unsafe {
                crate::cvt($f(
                    bio.as_ptr(),
                    self.as_ptr(),
                    cipher.as_ptr(),
                    passphrase.as_ptr().cast_mut().cast(),
                    length,
                    None,
                    ::std::ptr::null_mut(),
                ))?;
            }
            Ok(bio.bytes().to_owned())
        }
    };
}

/// An object's writer to PEM; `$f` is of `PEM_write_bio_X509`'s type.
macro_rules! to_pem {
    ($(#[$m:meta])* $n:ident, $f:path) => {
        $(#[$m])*
        pub fn $n(&self) -> Result<Vec<u8>, crate::error::ErrorStack> {
            let bio = crate::bio::MemBio::new()?;
            // SAFETY: OS-3: `bio` and the object `self` borrows live for the
            // call; the memory BIO grows as it is written (OS-6 does not
            // arise).
            unsafe {
                crate::cvt($f(bio.as_ptr(), self.as_ptr()))?;
            }
            Ok(bio.bytes().to_owned())
        }
    };
}

/// An object's writer to DER; `$f` is of `i2d_X509`'s type, which answers
/// the length it would write when given no buffer.
macro_rules! to_der {
    ($(#[$m:meta])* $n:ident, $f:path) => {
        $(#[$m])*
        pub fn $n(&self) -> Result<Vec<u8>, crate::error::ErrorStack> {
            let object = crate::raw::foreign::ForeignTypeRef::as_ptr(self);
            // SAFETY: OS-3: the object `self` borrows lives for the call.
            // OS-6: a null output asks only for the encoding's length.
            let length = unsafe { crate::cvt($f(object, ::std::ptr::null_mut()))? };
            #[expect(clippy::cast_sign_loss, reason = "`cvt` passes only a length above zero")]
            let mut buffer = vec![0; length as usize];
            // SAFETY: OS-3: as above. OS-6: the buffer holds the `length`
            // bytes OpenSSL said it writes, and OpenSSL advances a copy of
            // its pointer, not the vector's own.
            unsafe {
                crate::cvt($f(object, &mut buffer.as_mut_ptr()))?;
            }
            Ok(buffer)
        }
    };
}

/// An object's reader from DER; `$f` is of `d2i_X509`'s type. The whole
/// of `der` is the one encoding read: bytes after it are refused, never
/// left unread (DER is one value, X.690 section 10).
macro_rules! from_der {
    ($(#[$m:meta])* $v:vis $n:ident, $t:ty, $f:path) => {
        $(#[$m])*
        $v fn $n(der: &[u8]) -> Result<$t, crate::error::ErrorStack> {
            crate::raw::sys::init();
            // A slice is never longer than `isize::MAX`, which is
            // `c_long::MAX` on every target atomos builds for.
            let length = ::core::ffi::c_long::try_from(der.len()).unwrap_or(::core::ffi::c_long::MAX);
            let mut cursor = der.as_ptr();
            // SAFETY: OS-2: initialised above. OS-6: OpenSSL reads at most
            // `length` bytes, which the slice holds, through `cursor`, a
            // copy of its pointer that it advances past what it read. OS-4:
            // a null answer is refused by `cvt_p` before the owner takes the
            // new object, which frees it on every path from here on.
            let object: $t = unsafe {
                crate::cvt_p($f(::std::ptr::null_mut(), &mut cursor, length))
                    .map(|pointer| crate::raw::foreign::ForeignType::from_ptr(pointer))?
            };
            // What OpenSSL read: the distance its cursor moved, at most the
            // slice's length.
            let read = cursor.addr().wrapping_sub(der.as_ptr().addr());
            if read != der.len() {
                return Err(crate::error::ErrorStack::refused(crate::error::Refusal::TrailingBytes));
            }
            Ok(object)
        }
    };
}

/// An object's reader from PEM; `$f` is of `PEM_read_bio_X509`'s type.
macro_rules! from_pem {
    ($(#[$m:meta])* $v:vis $n:ident, $t:ty, $f:path) => {
        $(#[$m])*
        $v fn $n(pem: &[u8]) -> Result<$t, crate::error::ErrorStack> {
            crate::raw::sys::init();
            let bio = crate::bio::MemBioSlice::new(pem)?;
            // SAFETY: OS-2: initialised above. OS-3: `bio` lives for the
            // call. OS-8: `refuse_passphrase` is a `pem_password_cb` as the
            // header declares it, and reads nothing through OpenSSL's
            // pointer, which is null: an encrypted PEM is refused, never
            // asked for on the terminal as with no callback. OS-4: a null
            // answer is refused by `cvt_p` before the owner takes the new
            // object.
            unsafe {
                crate::cvt_p($f(
                    bio.as_ptr(),
                    ::std::ptr::null_mut(),
                    Some(crate::util::refuse_passphrase),
                    ::std::ptr::null_mut(),
                ))
                .map(|pointer| crate::raw::foreign::ForeignType::from_ptr(pointer))
            }
        }
    };
}

// Each macro by its path, after the last of them: a `use` of a macro
// defined later in the file finds none.
pub(crate) use from_der;
pub(crate) use from_pem;
pub(crate) use private_key_from_pem;
pub(crate) use private_key_to_pem;
pub(crate) use to_der;
pub(crate) use to_pem;
