// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Digest algorithms as OpenSSL's newer interfaces take them: a borrowed
//! `EVP_MD`, [`MdRef`], of one of OpenSSL's static objects.

use std::fmt;

use crate::nid::Nid;
use crate::raw::foreign::{ForeignTypeRef, Opaque};
use crate::raw::sys as ffi;

/// The digest algorithms OpenSSL holds as static objects, each borrowed
/// for the program's lifetime: no digest object is ever owned here, so the
/// type has no values.
#[expect(
    clippy::empty_enums,
    reason = "a namespace of OpenSSL's static digests, of which none is made or owned"
)]
#[derive(Debug)]
pub enum Md {}

impl Md {
    /// SHA-256 (`EVP_sha256`).
    #[must_use]
    pub fn sha256() -> &'static MdRef {
        // SAFETY: OS-1: the call takes nothing and answers a static object,
        // not null.
        let md = unsafe { ffi::EVP_sha256() };
        // SAFETY: OS-3: the object lives as long as the program, and the
        // borrowed form only reads it.
        unsafe { MdRef::from_ptr(md.cast_mut()) }
    }

    /// SHA-384 (`EVP_sha384`).
    #[must_use]
    pub fn sha384() -> &'static MdRef {
        // SAFETY: OS-1: the call takes nothing and answers a static object,
        // not null.
        let md = unsafe { ffi::EVP_sha384() };
        // SAFETY: OS-3: the object lives as long as the program, and the
        // borrowed form only reads it.
        unsafe { MdRef::from_ptr(md.cast_mut()) }
    }

    /// SHA-512 (`EVP_sha512`).
    #[must_use]
    pub fn sha512() -> &'static MdRef {
        // SAFETY: OS-1: the call takes nothing and answers a static object,
        // not null.
        let md = unsafe { ffi::EVP_sha512() };
        // SAFETY: OS-3: the object lives as long as the program, and the
        // borrowed form only reads it.
        unsafe { MdRef::from_ptr(md.cast_mut()) }
    }
}

/// A digest algorithm, borrowed (`EVP_MD`).
pub struct MdRef(Opaque);

impl ForeignTypeRef for MdRef {
    type CType = ffi::EVP_MD;
}

// SAFETY: OS-9: the object is one of OpenSSL's static `EVP_MD`s, never
// changed, which any thread may read, and several at once.
unsafe impl Send for MdRef {}
// SAFETY: OS-9: as for `Send`: a static object only ever read.
unsafe impl Sync for MdRef {}

impl MdRef {
    /// The length of the algorithm's digest in bytes (`EVP_MD_get_size`).
    #[must_use]
    pub fn size(&self) -> usize {
        // SAFETY: OS-3: the borrowed object is live for the call.
        let size = unsafe { ffi::EVP_MD_size(self.as_ptr()) };
        // A digest's size is never negative; were it, it is none.
        usize::try_from(size).unwrap_or(0)
    }

    /// The algorithm's [`Nid`] (`EVP_MD_get_type`).
    #[must_use]
    pub fn type_(&self) -> Nid {
        // SAFETY: OS-3: the borrowed object is live for the call.
        Nid::from_raw(unsafe { ffi::EVP_MD_type(self.as_ptr()) })
    }
}

impl fmt::Debug for MdRef {
    /// By the algorithm's [`Nid`].
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("MdRef").field(&self.type_()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::Md;
    use crate::nid::Nid;

    #[test]
    fn each_digest_is_its_algorithm_of_its_length() {
        assert_eq!(Md::sha256().size(), 32);
        assert_eq!(Md::sha384().size(), 48);
        assert_eq!(Md::sha512().size(), 64);
        // NID_sha256, NID_sha384 and NID_sha512 of obj_mac.h.
        assert_eq!(Md::sha256().type_(), Nid::from_raw(672));
        assert_eq!(Md::sha384().type_(), Nid::from_raw(673));
        assert_eq!(Md::sha512().type_(), Nid::from_raw(674));
    }

    #[test]
    fn a_digest_is_said_by_its_nid() {
        assert_eq!(
            format!("{:?}", Md::sha256()),
            format!("MdRef({:?})", Nid::from_raw(672))
        );
    }
}
