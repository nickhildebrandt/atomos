// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Memory BIOs: the in-memory sources and sinks OpenSSL's PEM readers and
//! writers run over.

use std::ffi::c_int;
use std::marker::PhantomData;
use std::ptr;

use crate::cvt_p;
use crate::error::{ErrorStack, Refusal};
use crate::raw::sys as ffi;
use crate::util;

/// A read-only memory BIO over borrowed bytes (`BIO_new_mem_buf`): OpenSSL
/// reads them in place, so the BIO borrows them for as long as it lives.
pub(crate) struct MemBioSlice<'a>(*mut ffi::BIO, PhantomData<&'a [u8]>);

impl Drop for MemBioSlice<'_> {
    /// Frees the BIO.
    fn drop(&mut self) {
        // SAFETY: OS-5: the BIO is this owner's alone, from
        // `BIO_new_mem_buf`, and freed once, here; nothing of it is used
        // after.
        unsafe {
            ffi::BIO_free_all(self.0);
        }
    }
}

impl std::fmt::Debug for MemBioSlice<'_> {
    /// By its name alone: what it reads is its owner's to show.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MemBioSlice")
    }
}

impl<'a> MemBioSlice<'a> {
    /// A BIO that reads `bytes`.
    ///
    /// # Errors
    ///
    /// Where `bytes` are more than OpenSSL counts in a C `int`, or OpenSSL
    /// cannot make the BIO.
    pub(crate) fn new(bytes: &'a [u8]) -> Result<MemBioSlice<'a>, ErrorStack> {
        ffi::init();
        let Ok(length) = c_int::try_from(bytes.len()) else {
            return Err(ErrorStack::refused(Refusal::TooLong(
                "more bytes than a memory BIO counts in a C int",
            )));
        };
        // SAFETY: OS-2: initialised above. OS-6: the BIO reads `length`
        // bytes, all the slice's, in place; OS-3: the lifetime `'a` keeps
        // the slice alive and unchanged for as long as the BIO lives. OS-4:
        // a null answer is refused by `cvt_p`.
        let bio = unsafe { cvt_p(ffi::BIO_new_mem_buf(bytes.as_ptr().cast(), length))? };
        Ok(MemBioSlice(bio, PhantomData))
    }

    /// The BIO, for a call that reads from it.
    pub(crate) fn as_ptr(&self) -> *mut ffi::BIO {
        self.0
    }
}

/// A memory BIO that a writer fills and that grows as it is written
/// (`BIO_s_mem`).
pub(crate) struct MemBio(*mut ffi::BIO);

impl Drop for MemBio {
    /// Frees the BIO and what was written into it.
    fn drop(&mut self) {
        // SAFETY: OS-5: the BIO is this owner's alone, from `BIO_new`, and
        // freed once, here; nothing of it is used after.
        unsafe {
            ffi::BIO_free_all(self.0);
        }
    }
}

impl std::fmt::Debug for MemBio {
    /// By its name alone: what was written into it is its writer's to show.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MemBio")
    }
}

impl MemBio {
    /// An empty BIO.
    ///
    /// # Errors
    ///
    /// Where OpenSSL cannot make the BIO.
    pub(crate) fn new() -> Result<MemBio, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2: initialised above. `BIO_s_mem` takes nothing and
        // answers a static method table, never null.
        let method = unsafe { ffi::BIO_s_mem() };
        // SAFETY: OS-2: initialised above; OS-3: `method` is that static
        // table, which lives for the program. OS-4: a null BIO is refused by
        // `cvt_p`.
        let bio = cvt_p(unsafe { ffi::BIO_new(method) })?;
        Ok(MemBio(bio))
    }

    /// An empty BIO whose memory OpenSSL cleanses when it frees it, from
    /// its secure heap where one is set up (`BIO_s_secmem`): for private
    /// key material, of which no copy is left in freed memory.
    ///
    /// # Errors
    ///
    /// Where OpenSSL cannot make the BIO.
    pub(crate) fn new_secret() -> Result<MemBio, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2: initialised above; `BIO_s_secmem` takes nothing and
        // answers a static method table, never null.
        let method = unsafe { ffi::BIO_s_secmem() };
        // SAFETY: OS-2: initialised above; the method is OpenSSL's static
        // table. OS-4: a null BIO is refused by `cvt_p`.
        let bio = cvt_p(unsafe { ffi::BIO_new(method) })?;
        Ok(MemBio(bio))
    }

    /// What was written into the BIO so far, copied into a box that wipes
    /// it when it goes.
    pub(crate) fn secret(&self) -> atomos_secret::Bytes {
        atomos_secret::bytes(self.bytes())
    }

    /// The BIO, for a call that writes into it.
    pub(crate) fn as_ptr(&self) -> *mut ffi::BIO {
        self.0
    }

    /// What was written into the BIO so far.
    pub(crate) fn bytes(&self) -> &[u8] {
        let mut data = ptr::null_mut();
        // SAFETY: OS-3: the BIO is this owner's, live; it is a memory BIO,
        // which `BIO_get_mem_data` asks for its data and their length.
        let length = unsafe { ffi::BIO_get_mem_data(self.0, &raw mut data) };
        // A memory BIO's length is never negative; were it, nothing is read.
        let length = usize::try_from(length).unwrap_or(0);
        // SAFETY: OS-6: OpenSSL holds `length` bytes at `data` (null where
        // there are none); OS-3: they live and stay unchanged while `self`
        // is borrowed, since writing into the BIO takes `as_ptr` and a call
        // of the caller's in between.
        unsafe { util::from_raw_parts(data.cast_const().cast::<u8>(), length) }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_int;

    use super::{MemBio, MemBioSlice};
    use crate::pkey::PKey;

    /// Verifies: OS-6. Technique: boundary. Oracle: specification.
    #[test]
    fn an_empty_memory_bio_holds_no_bytes() {
        let bio = MemBio::new().expect("a memory BIO");
        assert_eq!(bio.bytes(), b"");
        assert_eq!(format!("{bio:?}"), "MemBio");
        let slice = MemBioSlice::new(b"").expect("a memory BIO over no bytes");
        assert_eq!(format!("{slice:?}"), "MemBioSlice");
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: relation.
    #[test]
    fn what_a_writer_writes_into_a_memory_bio_is_what_it_holds_and_reads_back() {
        let key = PKey::generate_ed25519().expect("an Ed25519 key");
        let pem = key.public_key_to_pem().expect("its public key in PEM");
        assert!(pem.starts_with(b"-----BEGIN PUBLIC KEY-----\n"), "{pem:?}");
        let read = PKey::public_key_from_pem(&pem).expect("read back from a memory BIO");
        assert!(read.public_eq(&key));
    }

    /// Verifies: OS-6, REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    #[test]
    fn more_bytes_than_a_c_int_counts_are_refused_before_openssl_sees_them() {
        // Zeroed, so the pages are mapped and never written.
        let bytes = vec![0_u8; usize::try_from(c_int::MAX).expect("a C int") + 1];
        let refused = MemBioSlice::new(&bytes).expect_err("refused");
        assert!(
            refused
                .to_string()
                .contains("more bytes than a memory BIO counts"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
