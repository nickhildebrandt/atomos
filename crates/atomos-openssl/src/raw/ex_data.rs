// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! The slots of an OpenSSL object's "extra data": a pointer OpenSSL keeps
//! for each object of a class (`CRYPTO_EX_DATA`), under an index the
//! program asked for once (`CRYPTO_get_ex_new_index`), through which a
//! callback reaches the Rust value it belongs to.

use core::ffi::c_int;
use std::fmt;
use std::marker::PhantomData;

/// The index of one slot of extra data: a `U` kept in each `T` that has
/// one, `T` the OpenSSL object (`Ssl`, `X509StoreContext`), `U` the Rust
/// type the slot holds.
///
/// The types are what make the slot's pointer readable as a `U`; the index
/// itself is OpenSSL's number for the slot.
pub struct Index<T, U>(c_int, PhantomData<(T, U)>);

impl<T, U> Copy for Index<T, U> {}

impl<T, U> Clone for Index<T, U> {
    fn clone(&self) -> Index<T, U> {
        *self
    }
}

impl<T, U> fmt::Debug for Index<T, U> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("Index").field(&self.0).finish()
    }
}

impl<T, U> Index<T, U> {
    /// The index OpenSSL numbered `index`, typed as a slot of `T` that holds
    /// a `U`.
    ///
    /// # Safety
    ///
    /// `index` is an index OpenSSL gave for `T`'s class, and every value put
    /// in that slot of a `T` is a `U` (a `Box<U>` made into a pointer):
    /// whoever reads the slot through the returned index reads it as one.
    #[must_use]
    // SAFETY: OS-1: the function only records the number with its types; the
    // caller's contract above is what a read through the index rests on.
    pub(crate) unsafe fn from_raw(index: c_int) -> Index<T, U> {
        Index(index, PhantomData)
    }

    /// OpenSSL's number for the slot, as `CRYPTO_get_ex_data` and
    /// `CRYPTO_set_ex_data` take it.
    #[must_use]
    pub(crate) fn as_raw(self) -> c_int {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::Index;

    /// Verifies: OS-8. Technique: partition. Oracle: relation.
    #[test]
    fn an_index_keeps_openssl_s_number_and_shows_it() {
        // SAFETY: OS-8: the index is only read back and printed, never used to
        // reach a slot.
        let index = unsafe { Index::<(), u8>::from_raw(7) };
        let copied = index;
        #[expect(
            clippy::clone_on_copy,
            reason = "the written `Clone` is what is under test, beside the copy"
        )]
        let cloned = index.clone();
        assert_eq!(copied.as_raw(), 7);
        assert_eq!(cloned.as_raw(), 7);
        assert_eq!(format!("{index:?}"), "Index(7)");
    }
}
