// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/macros.rs`; `foreign-types`: `src/lib.rs`;
//! `foreign-types-shared`: `src/lib.rs`; `foreign_type_ref_and_impl_send_sync!`
//! for a type only borrowed.
//!
//! An OpenSSL object as two Rust types: the owner, which frees it when it is
//! dropped, and the borrowed form, a reference to it that the owner
//! dereferences to.
//!
//! The owner (`X509`) holds the pointer OpenSSL returned and nothing else;
//! the borrowed form (`X509Ref`) is never made as a value, only as a
//! reference whose address *is* the object's: a `&X509Ref` is the pointer,
//! borrowed for the reference's lifetime. A method that only reads or
//! changes the object is the borrowed form's, so that it serves an object
//! OpenSSL owns (a certificate in a chain) as well as one of ours.
//!
//! The borrow checker holds OS-3 for both: a borrowed form taken from an
//! owner cannot outlive it, so no pointer to a freed object reaches
//! OpenSSL.
//!
//! ```compile_fail,E0597
//! use atomos_openssl::cipher::{Cipher, CipherRef};
//!
//! let borrowed: &CipherRef;
//! {
//!     let owner = Cipher::aes_256_gcm_siv().expect("AES-256-GCM-SIV");
//!     borrowed = &owner;
//! }
//! // The owner freed its object at the end of the block above.
//! assert_eq!(format!("{borrowed:?}"), "CipherRef { key_length: 32, iv_length: 12 }");
//! ```
//!
//! While the owner lives, its borrowed form is the object:
//!
//! ```
//! use atomos_openssl::cipher::{Cipher, CipherRef};
//!
//! let owner = Cipher::aes_256_gcm_siv().expect("AES-256-GCM-SIV");
//! let borrowed: &CipherRef = &owner;
//! assert_eq!(format!("{borrowed:?}"), "CipherRef { key_length: 32, iv_length: 12 }");
//! ```
//!
//! Nor is a borrowed form ever a value of its own, which could be kept
//! after the object went:
//!
//! ```compile_fail,E0507
//! use atomos_openssl::cipher::{Cipher, CipherRef};
//!
//! let owner = Cipher::aes_256_gcm_siv().expect("AES-256-GCM-SIV");
//! let taken: CipherRef = *owner;
//! ```

/// The content of a borrowed form: zero-sized and never built, and not
/// `Sync` of itself (an `UnsafeCell`), because a reference to it is a
/// pointer to memory OpenSSL owns and may change; a type says it is `Sync`
/// where OpenSSL makes it so.
#[derive(Debug)]
pub(crate) struct Opaque(UnsafeCell<()>);

/// An owner of an OpenSSL object: it holds the pointer and frees the object
/// when it is dropped.
pub trait ForeignType: Sized {
    /// OpenSSL's type of the object.
    type CType;

    /// The borrowed form the owner dereferences to.
    type Ref: ForeignTypeRef<CType = Self::CType>;

    /// Takes ownership of `ptr`.
    ///
    /// # Safety
    ///
    /// `ptr` is a valid object of `CType`, not null, whose one reference
    /// the caller hands over: the owner frees it.
    // SAFETY: OS-4, OS-5: the caller hands over a live object's one reference.
    unsafe fn from_ptr(ptr: *mut Self::CType) -> Self;

    /// The object's pointer, still owned by `self`.
    fn as_ptr(&self) -> *mut Self::CType;
}

/// The borrowed form of an OpenSSL object: a reference to it.
pub trait ForeignTypeRef: Sized {
    /// OpenSSL's type of the object.
    type CType;

    /// The object at `ptr`, borrowed for `'a`.
    ///
    /// # Safety
    ///
    /// `ptr` is a valid object of `CType`, not null, that stays alive and is
    /// not changed through another pointer for `'a`.
    #[inline]
    // SAFETY: OS-3: the caller's pointer is a live object for `'a`.
    unsafe fn from_ptr<'a>(ptr: *mut Self::CType) -> &'a Self {
        debug_assert!(!ptr.is_null(), "a borrowed form of a null pointer");
        // SAFETY: OS-3: the caller's contract: `ptr` is a live object, not
        // null, for `'a`; `Self` is a zero-sized stand-in for it, so the
        // reference reads none of the object's bytes.
        unsafe { &*ptr.cast::<Self>() }
    }

    /// The object at `ptr`, borrowed mutably for `'a`.
    ///
    /// # Safety
    ///
    /// As [`from_ptr`](Self::from_ptr), and no other reference to the object
    /// is used for `'a`.
    #[inline]
    // SAFETY: OS-3: the caller's pointer is a live object for `'a`.
    unsafe fn from_ptr_mut<'a>(ptr: *mut Self::CType) -> &'a mut Self {
        debug_assert!(!ptr.is_null(), "a borrowed form of a null pointer");
        // SAFETY: OS-3: the caller's contract, as `from_ptr`'s, and no other
        // reference to the object is used for `'a`.
        unsafe { &mut *ptr.cast::<Self>() }
    }

    /// The object's pointer.
    #[inline]
    fn as_ptr(&self) -> *mut Self::CType {
        std::ptr::from_ref(self).cast::<Self::CType>().cast_mut()
    }
}

/// Declares an owner and its borrowed form for an OpenSSL type: the owner
/// frees the object with `drop`, and, where `clone` is given, a clone takes
/// a further reference (OpenSSL's `up_ref`) or a copy (`dup`). Both are
/// `Send` and `Sync`: OpenSSL's objects are safe to use from any thread, and
/// to share where only read (its threading manual, openssl-threads(7)).
macro_rules! foreign_type_and_impl_send_sync {
    (
        $(#[$impl_attr:meta])*
        type CType = $ctype:ty;
        fn drop = $drop:expr;
        $(fn clone = $clone:expr;)*

        $(#[$owned_attr:meta])*
        pub $(($restricted_owned:ident))? struct $owned:ident;
        $(#[$borrowed_attr:meta])*
        pub $(($restricted_borrowed:ident))? struct $borrowed:ident;
    ) => {
        $(#[$owned_attr])*
        pub $(($restricted_owned))? struct $owned(*mut $ctype);

        $(#[$impl_attr])*
        impl crate::raw::foreign::ForeignType for $owned {
            type CType = $ctype;
            type Ref = $borrowed;

            #[inline]
            // SAFETY: OS-4, OS-5: the caller hands over a live object's one
            // reference (the trait's contract); holding the pointer keeps it.
            unsafe fn from_ptr(ptr: *mut $ctype) -> $owned {
                $owned(ptr)
            }

            #[inline]
            fn as_ptr(&self) -> *mut $ctype {
                self.0
            }
        }

        impl Drop for $owned {
            #[inline]
            fn drop(&mut self) {
                // SAFETY: OS-5: the owner holds the object's one reference of its
                // own (from `from_ptr`'s contract) and is dropped once, so the object
                // is freed once, by its type's free function, and never used after.
                unsafe { $drop(self.0) }
            }
        }

        $(
            impl Clone for $owned {
                /// # Panics
                ///
                /// Where OpenSSL has no memory for the copy: a `Clone` cannot answer
                /// an error, so it panics.
                #[inline]
                fn clone(&self) -> $owned {
                    // SAFETY: OS-3: `self` holds its object alive for the call. OS-4,
                    // OS-5: `$clone` answers a further reference or a copy, the new
                    // owner's own, and null where it could not (no memory), which the
                    // assertion refuses before an owner would wrap it.
                    unsafe {
                        let handle: *mut $ctype = $clone(self.0);
                        assert!(!handle.is_null(), "OpenSSL could not copy an object: no memory");
                        crate::raw::foreign::ForeignType::from_ptr(handle)
                    }
                }
            }

            impl ::std::borrow::ToOwned for $borrowed {
                type Owned = $owned;
                /// # Panics
                ///
                /// Where OpenSSL has no memory for the copy: a `Clone` cannot answer
                /// an error, so it panics.
                #[inline]
                fn to_owned(&self) -> $owned {
                    // SAFETY: OS-3: the borrowed form is the live object for the call.
                    // OS-4, OS-5: `$clone` answers a further reference or a copy, the
                    // new owner's own, and null where it could not (no memory), which
                    // the assertion refuses before an owner would wrap it.
                    unsafe {
                        let handle: *mut $ctype =
                            $clone(crate::raw::foreign::ForeignTypeRef::as_ptr(self));
                        assert!(!handle.is_null(), "OpenSSL could not copy an object: no memory");
                        crate::raw::foreign::ForeignType::from_ptr(handle)
                    }
                }
            }
        )*

        impl ::std::ops::Deref for $owned {
            type Target = $borrowed;

            #[inline]
            fn deref(&self) -> &$borrowed {
                // SAFETY: OS-3: the pointer is the owner's live object, not null
                // (OS-4); the reference borrows the owner, so it cannot outlive it.
                unsafe { crate::raw::foreign::ForeignTypeRef::from_ptr(self.0) }
            }
        }

        impl ::std::ops::DerefMut for $owned {
            #[inline]
            fn deref_mut(&mut self) -> &mut $borrowed {
                // SAFETY: OS-3: the pointer is the owner's live object, not null
                // (OS-4); the reference borrows the owner mutably, so it is the only
                // one for its lifetime.
                unsafe { crate::raw::foreign::ForeignTypeRef::from_ptr_mut(self.0) }
            }
        }

        impl ::std::borrow::Borrow<$borrowed> for $owned {
            #[inline]
            fn borrow(&self) -> &$borrowed {
                &**self
            }
        }

        impl ::std::convert::AsRef<$borrowed> for $owned {
            #[inline]
            fn as_ref(&self) -> &$borrowed {
                &**self
            }
        }

        $(#[$borrowed_attr])*
        pub $(($restricted_borrowed))? struct $borrowed(crate::raw::foreign::Opaque);

        $(#[$impl_attr])*
        impl crate::raw::foreign::ForeignTypeRef for $borrowed {
            type CType = $ctype;
        }

        // SAFETY: OS-9: OpenSSL's objects may be used from any thread, and read from
        // several at once (openssl-threads(7)); a change goes through `&mut`.
        unsafe impl Send for $owned {}
        // SAFETY: OS-9: OpenSSL's objects may be used from any thread, and read from
        // several at once (openssl-threads(7)); a change goes through `&mut`.
        unsafe impl Send for $borrowed {}
        // SAFETY: OS-9: OpenSSL's objects may be used from any thread, and read from
        // several at once (openssl-threads(7)); a change goes through `&mut`.
        unsafe impl Sync for $owned {}
        // SAFETY: OS-9: OpenSSL's objects may be used from any thread, and read from
        // several at once (openssl-threads(7)); a change goes through `&mut`.
        unsafe impl Sync for $borrowed {}
    };
}

/// The borrowed form alone, for an OpenSSL type this crate only ever reads
/// where OpenSSL owns the object (an entry of a certificate's name, the
/// library context a caller passes in): there is no owner to declare, and
/// no `drop`. `Send` and `Sync` as in [`foreign_type_and_impl_send_sync!`].
macro_rules! foreign_type_ref_and_impl_send_sync {
    (
        type CType = $ctype:ty;

        $(#[$borrowed_attr:meta])*
        pub $(($restricted_borrowed:ident))? struct $borrowed:ident;
    ) => {
        $(#[$borrowed_attr])*
        pub $(($restricted_borrowed))? struct $borrowed(crate::raw::foreign::Opaque);

        impl crate::raw::foreign::ForeignTypeRef for $borrowed {
            type CType = $ctype;
        }

        // SAFETY: OS-9: OpenSSL's objects may be used from any thread, and read from
        // several at once (openssl-threads(7)); a change goes through `&mut`.
        unsafe impl Send for $borrowed {}
        // SAFETY: OS-9: OpenSSL's objects may be used from any thread, and read from
        // several at once (openssl-threads(7)); a change goes through `&mut`.
        unsafe impl Sync for $borrowed {}
    };
}

/// [`foreign_type_and_impl_send_sync!`] for a type with a parameter `T`
/// that says what the object holds (a key's `Public` or `Private` part, a
/// stack's element type), which OpenSSL's type does not carry.
macro_rules! generic_foreign_type_and_impl_send_sync {
    (
        $(#[$impl_attr:meta])*
        type CType = $ctype:ty;
        fn drop = $drop:expr;
        $(fn clone = $clone:expr;)*

        $(#[$owned_attr:meta])*
        pub $(($restricted_owned:ident))? struct $owned:ident<T>;
        $(#[$borrowed_attr:meta])*
        pub $(($restricted_borrowed:ident))? struct $borrowed:ident<T>;
    ) => {
        $(#[$owned_attr])*
        pub $(($restricted_owned))? struct $owned<T>(*mut $ctype, ::std::marker::PhantomData<T>);

        $(#[$impl_attr])*
        impl<T> crate::raw::foreign::ForeignType for $owned<T> {
            type CType = $ctype;
            type Ref = $borrowed<T>;

            #[inline]
            // SAFETY: OS-4, OS-5: the caller hands over a live object's one
            // reference (the trait's contract); holding the pointer keeps it.
            unsafe fn from_ptr(ptr: *mut $ctype) -> $owned<T> {
                $owned(ptr, ::std::marker::PhantomData)
            }

            #[inline]
            fn as_ptr(&self) -> *mut $ctype {
                self.0
            }
        }

        impl<T> Drop for $owned<T> {
            #[inline]
            fn drop(&mut self) {
                // SAFETY: OS-5: the owner holds the object's one reference of its
                // own (from `from_ptr`'s contract) and is dropped once, so the object
                // is freed once, by its type's free function, and never used after.
                unsafe { $drop(self.0) }
            }
        }

        $(
            impl<T> Clone for $owned<T> {
                /// # Panics
                ///
                /// Where OpenSSL has no memory for the copy: a `Clone` cannot answer
                /// an error, so it panics.
                #[inline]
                fn clone(&self) -> $owned<T> {
                    // SAFETY: OS-3: `self` holds its object alive for the call. OS-4,
                    // OS-5: `$clone` answers a further reference or a copy, the new
                    // owner's own, and null where it could not (no memory), which the
                    // assertion refuses before an owner would wrap it.
                    unsafe {
                        let handle: *mut $ctype = $clone(self.0);
                        assert!(!handle.is_null(), "OpenSSL could not copy an object: no memory");
                        crate::raw::foreign::ForeignType::from_ptr(handle)
                    }
                }
            }

            impl<T> ::std::borrow::ToOwned for $borrowed<T> {
                type Owned = $owned<T>;
                /// # Panics
                ///
                /// Where OpenSSL has no memory for the copy: a `Clone` cannot answer
                /// an error, so it panics.
                #[inline]
                fn to_owned(&self) -> $owned<T> {
                    // SAFETY: OS-3: the borrowed form is the live object for the call.
                    // OS-4, OS-5: `$clone` answers a further reference or a copy, the
                    // new owner's own, and null where it could not (no memory), which
                    // the assertion refuses before an owner would wrap it.
                    unsafe {
                        let handle: *mut $ctype =
                            $clone(crate::raw::foreign::ForeignTypeRef::as_ptr(self));
                        assert!(!handle.is_null(), "OpenSSL could not copy an object: no memory");
                        crate::raw::foreign::ForeignType::from_ptr(handle)
                    }
                }
            }
        )*

        impl<T> ::std::ops::Deref for $owned<T> {
            type Target = $borrowed<T>;

            #[inline]
            fn deref(&self) -> &$borrowed<T> {
                // SAFETY: OS-3: the pointer is the owner's live object, not null
                // (OS-4); the reference borrows the owner, so it cannot outlive it.
                unsafe { crate::raw::foreign::ForeignTypeRef::from_ptr(self.0) }
            }
        }

        impl<T> ::std::ops::DerefMut for $owned<T> {
            #[inline]
            fn deref_mut(&mut self) -> &mut $borrowed<T> {
                // SAFETY: OS-3: the pointer is the owner's live object, not null
                // (OS-4); the reference borrows the owner mutably, so it is the only
                // one for its lifetime.
                unsafe { crate::raw::foreign::ForeignTypeRef::from_ptr_mut(self.0) }
            }
        }

        // `ToOwned` for the borrowed form, where a type has it, asks for it.
        impl<T> ::std::borrow::Borrow<$borrowed<T>> for $owned<T> {
            #[inline]
            fn borrow(&self) -> &$borrowed<T> {
                &**self
            }
        }

        $(#[$borrowed_attr])*
        pub $(($restricted_borrowed))? struct $borrowed<T>(crate::raw::foreign::Opaque, ::std::marker::PhantomData<T>);

        $(#[$impl_attr])*
        impl<T> crate::raw::foreign::ForeignTypeRef for $borrowed<T> {
            type CType = $ctype;
        }

        // SAFETY: OS-9: OpenSSL's objects may be used from any thread, and read from
        // several at once (openssl-threads(7)); a change goes through `&mut`.
        unsafe impl<T> Send for $owned<T> {}
        // SAFETY: OS-9: OpenSSL's objects may be used from any thread, and read from
        // several at once (openssl-threads(7)); a change goes through `&mut`.
        unsafe impl<T> Send for $borrowed<T> {}
        // SAFETY: OS-9: OpenSSL's objects may be used from any thread, and read from
        // several at once (openssl-threads(7)); a change goes through `&mut`.
        unsafe impl<T> Sync for $owned<T> {}
        // SAFETY: OS-9: OpenSSL's objects may be used from any thread, and read from
        // several at once (openssl-threads(7)); a change goes through `&mut`.
        unsafe impl<T> Sync for $borrowed<T> {}
    };
}

// The imports after the last macro: a `use` of a macro defined later in
// the file finds none.
use std::cell::UnsafeCell;

pub(crate) use foreign_type_and_impl_send_sync;
pub(crate) use foreign_type_ref_and_impl_send_sync;
pub(crate) use generic_foreign_type_and_impl_send_sync;

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::{ForeignType, ForeignTypeRef};

    /// The C object of the tests' own types: a number no other object of
    /// the tests carries, so that a test can count its own objects' frees
    /// while others run.
    pub(crate) struct Counted {
        /// The object's number.
        number: u32,
    }

    /// The numbers handed out so far.
    static NUMBERS: AtomicU32 = AtomicU32::new(0);

    /// The numbers of the objects freed, each once per free.
    static FREED: Mutex<Vec<u32>> = Mutex::new(Vec::new());

    /// A new object, as a C constructor answers it: on the heap, its one
    /// reference the caller's.
    fn made() -> *mut Counted {
        Box::into_raw(Box::new(Counted {
            // Ordering: Relaxed -- a count that only numbers the objects apart; the
            // read-modify-write alone yields distinct values, and nothing is published through it.
            number: NUMBERS.fetch_add(1, Ordering::Relaxed),
        }))
    }

    /// The free function of the tests' types: notes the number, then frees.
    ///
    /// # Safety
    ///
    /// `pointer` is an object [`made`] answered, not freed before.
    // SAFETY: OS-5: the tests' C object: the `# Safety` above is the caller's part.
    unsafe fn free(pointer: *mut Counted) {
        // SAFETY: OS-3: the function's contract: a live object of `made`'s.
        let object = unsafe { Box::from_raw(pointer) };
        FREED.lock().expect("the list of frees").push(object.number);
    }

    /// A copying `dup`: a new object of the same number.
    ///
    /// # Safety
    ///
    /// `pointer` is a live object of [`made`]'s.
    // SAFETY: OS-3: the tests' C object: the `# Safety` above is the caller's part.
    unsafe fn copy(pointer: *mut Counted) -> *mut Counted {
        // SAFETY: OS-3: the function's contract: a live object of `made`'s.
        let number = unsafe { (*pointer).number };
        Box::into_raw(Box::new(Counted { number }))
    }

    /// A `dup` that fails as OpenSSL's does without memory: null.
    fn refuse(_: *mut Counted) -> *mut Counted {
        std::ptr::null_mut()
    }

    foreign_type_and_impl_send_sync! {
        type CType = Counted;
        fn drop = free;
        fn clone = copy;

        /// An owner whose clone copies.
        pub(crate) struct Owner;
        /// Its borrowed form.
        pub(crate) struct OwnerRef;
    }

    foreign_type_and_impl_send_sync! {
        type CType = Counted;
        fn drop = free;
        fn clone = refuse;

        /// An owner whose clone fails.
        pub(crate) struct Unclonable;
        /// Its borrowed form.
        pub(crate) struct UnclonableRef;
    }

    generic_foreign_type_and_impl_send_sync! {
        type CType = Counted;
        fn drop = free;

        /// An owner with a parameter of what it holds.
        pub(crate) struct Holding<T>;
        /// Its borrowed form.
        pub(crate) struct HoldingRef<T>;
    }

    /// How many times the object numbered `number` was freed.
    fn frees(number: u32) -> usize {
        FREED
            .lock()
            .expect("the list of frees")
            .iter()
            .filter(|&&freed| freed == number)
            .count()
    }

    /// An owner of a new object, and the object's number.
    fn owner() -> (Owner, u32) {
        let pointer = made();
        // SAFETY: OS-3: the test reads the number of the live object it made.
        let number = unsafe { (*pointer).number };
        // SAFETY: OS-4, OS-5: a live object whose one reference is handed
        // over.
        (unsafe { Owner::from_ptr(pointer) }, number)
    }

    /// Verifies: OS-5. Technique: state-transition. Oracle: specification.
    ///
    /// An owner frees its object by its type's free function when it is
    /// dropped, once, and not before.
    #[test]
    fn an_owner_frees_its_object_once_when_it_is_dropped_and_not_before() {
        let (owner, number) = owner();
        assert_eq!(frees(number), 0);
        drop(owner);
        assert_eq!(frees(number), 1);
    }

    /// Verifies: OS-5. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_clone_owns_a_copy_and_each_owner_frees_its_own_object_once() {
        let (owner, number) = owner();
        let clone = owner.clone();
        assert_ne!(owner.as_ptr(), clone.as_ptr());
        let copied = (*clone).to_owned();
        assert_ne!(clone.as_ptr(), copied.as_ptr());
        drop(owner);
        assert_eq!(frees(number), 1);
        drop(clone);
        drop(copied);
        assert_eq!(
            frees(number),
            3,
            "three objects of the number, each freed once"
        );
    }

    /// Verifies: OS-4. Technique: fault-injection. Oracle: specification.
    #[test]
    #[should_panic(expected = "OpenSSL could not copy an object: no memory")]
    fn a_copy_answered_as_null_is_refused_and_never_owned() {
        let pointer = made();
        // SAFETY: OS-4, OS-5: a live object whose one reference is handed
        // over.
        let owner = unsafe { Unclonable::from_ptr(pointer) };
        drop(owner.clone());
    }

    /// Verifies: OS-4. Technique: fault-injection. Oracle: specification.
    #[test]
    #[should_panic(expected = "OpenSSL could not copy an object: no memory")]
    fn a_borrowed_form_s_copy_answered_as_null_is_refused_and_never_owned() {
        let pointer = made();
        // SAFETY: OS-4, OS-5: a live object whose one reference is handed
        // over.
        let owner = unsafe { Unclonable::from_ptr(pointer) };
        drop((*owner).to_owned());
    }

    /// Verifies: OS-3. Technique: partition. Oracle: specification.
    ///
    /// The borrowed form an owner dereferences to, shared or changing, is
    /// the owner's live object: its pointer is the owner's.
    #[test]
    fn the_borrowed_form_of_an_owner_is_its_object() {
        let (mut owner, number) = owner();
        let pointer = owner.as_ptr();
        let borrowed: &OwnerRef = &owner;
        assert_eq!(borrowed.as_ptr(), pointer);
        let changed: &mut OwnerRef = &mut owner;
        assert_eq!(changed.as_ptr(), pointer);
        // SAFETY: OS-3: the borrowed form's pointer is the owner's live object.
        assert_eq!(unsafe { (*pointer).number }, number);
        let borrowed: &OwnerRef = std::borrow::Borrow::borrow(&owner);
        assert_eq!(borrowed.as_ptr(), pointer);
        assert_eq!(AsRef::<OwnerRef>::as_ref(&owner).as_ptr(), pointer);
    }

    /// Verifies: OS-5, OS-3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_generic_owner_frees_its_object_once_and_borrows_as_its_object() {
        let pointer = made();
        // SAFETY: OS-3: the test reads the number of the live object it made.
        let number = unsafe { (*pointer).number };
        // SAFETY: OS-4, OS-5: a live object whose one reference is handed
        // over.
        let mut owner = unsafe { Holding::<u8>::from_ptr(pointer) };
        let borrowed: &HoldingRef<u8> = std::borrow::Borrow::borrow(&owner);
        assert_eq!(borrowed.as_ptr(), pointer);
        let changed: &mut HoldingRef<u8> = &mut owner;
        assert_eq!(changed.as_ptr(), pointer);
        drop(owner);
        assert_eq!(frees(number), 1);
    }

    /// Verifies: OS-9, OS-5. Technique: partition. Oracle: specification.
    #[test]
    fn an_owner_and_its_borrowed_form_go_to_and_are_shared_between_threads() {
        fn shared<T: Send + Sync>() {}
        shared::<Owner>();
        shared::<OwnerRef>();
        let (owner, number) = owner();
        let moved = std::thread::spawn(move || owner.as_ptr() as usize)
            .join()
            .expect("the thread ran");
        assert_ne!(moved, 0);
        assert_eq!(frees(number), 1, "freed once, in the thread it went to");
    }
}
