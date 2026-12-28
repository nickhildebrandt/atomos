// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! OpenSSL's stack, `STACK_OF(T)`: the list OpenSSL hands certificates,
//! names and objects over in, as an owner that frees its elements with
//! itself and a borrowed form for a stack OpenSSL keeps.
//!
//! A stack's typed functions (`sk_X509_num`) are `static inline` in the
//! headers; they call the untyped ones (`OPENSSL_sk_num`) with the stack
//! cast, as this module does.

use core::ffi::c_int;
use std::fmt;
use std::iter;
use std::marker::PhantomData;
use std::mem;
use std::ops::{Deref, DerefMut, Range};

use crate::error::ErrorStack;
use crate::raw::foreign::{ForeignType, ForeignTypeRef, Opaque};
use crate::raw::sys as ffi;
use crate::raw::sys::{
    OPENSSL_STACK, OPENSSL_sk_free, OPENSSL_sk_new_null, OPENSSL_sk_num, OPENSSL_sk_pop,
    OPENSSL_sk_push, OPENSSL_sk_value,
};
use crate::util::ForeignTypeExt;
use crate::{cvt, cvt_p};

/// A type whose objects a stack holds.
///
/// Implemented in this crate alone, for an owner whose drop frees what the
/// stack's free leaves: a stack frees its elements one by one, by `T`'s
/// drop, before the stack itself.
pub trait Stackable: ForeignType {
    /// OpenSSL's type of a stack of these, `stack_st_<TYPE>`, which the
    /// headers' `STACK_OF(TYPE)` names.
    type StackType;
}

/// An owned stack of `T`: dropped, it frees each element, then itself.
pub struct Stack<T: Stackable>(*mut T::StackType);

// SAFETY: OS-9: a stack is a list of pointers OpenSSL changes only through
// `&mut`; sent to another thread, it takes its elements along, which `T:
// Send` allows.
unsafe impl<T: Stackable + Send> Send for Stack<T> {}
// SAFETY: OS-9: shared, a stack is only read, as its elements are, which
// `T: Sync` allows.
unsafe impl<T: Stackable + Sync> Sync for Stack<T> {}

impl<T> fmt::Debug for Stack<T>
where
    T: Stackable,
    T::Ref: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<T: Stackable> Drop for Stack<T> {
    fn drop(&mut self) {
        while self.pop().is_some() {}
        // SAFETY: OS-5: the stack is ours, now empty, and freed once, here.
        unsafe { OPENSSL_sk_free(self.0.cast::<OPENSSL_STACK>()) }
    }
}

impl<T: Stackable> Stack<T> {
    /// `OPENSSL_sk_new_null()` (`openssl/stack.h`): an empty stack.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot allocate the stack.
    #[doc(alias = "OPENSSL_sk_new_null")]
    pub fn new() -> Result<Stack<T>, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2, OS-4: OpenSSL is initialised; the stack it answers
        // is checked for null before it is owned.
        let stack = cvt_p(unsafe { OPENSSL_sk_new_null() })?;
        Ok(Stack(stack.cast::<T::StackType>()))
    }
}

impl<T: Stackable> ForeignType for Stack<T> {
    type CType = T::StackType;
    type Ref = StackRef<T>;

    #[inline]
    // SAFETY: OS-4, OS-5: the trait's contract: `stack` is a live stack, not
    // null, whose one reference the caller hands over.
    unsafe fn from_ptr(stack: *mut T::StackType) -> Stack<T> {
        debug_assert!(!stack.is_null(), "a stack from a null pointer");
        Stack(stack)
    }

    #[inline]
    fn as_ptr(&self) -> *mut T::StackType {
        self.0
    }
}

impl<T: Stackable> Deref for Stack<T> {
    type Target = StackRef<T>;

    fn deref(&self) -> &StackRef<T> {
        // SAFETY: OS-3: the stack lives as long as its owner is borrowed.
        unsafe { StackRef::from_ptr(self.0) }
    }
}

impl<T: Stackable> DerefMut for Stack<T> {
    fn deref_mut(&mut self) -> &mut StackRef<T> {
        // SAFETY: OS-3: the stack lives as long as its owner is borrowed,
        // and the owner's `&mut` is the only reference to it.
        unsafe { StackRef::from_ptr_mut(self.0) }
    }
}

/// A borrowed stack of `T`: one of ours, or one OpenSSL keeps (a peer's
/// chain).
pub struct StackRef<T: Stackable>(Opaque, PhantomData<T>);

// SAFETY: OS-9: as for `Stack`: the stack is changed only through `&mut`,
// and its elements go with it as `T: Send` allows.
unsafe impl<T: Stackable + Send> Send for StackRef<T> {}
// SAFETY: OS-9: as for `Stack`: shared, the stack and its elements are only
// read, as `T: Sync` allows.
unsafe impl<T: Stackable + Sync> Sync for StackRef<T> {}

impl<T: Stackable> ForeignTypeRef for StackRef<T> {
    type CType = T::StackType;
}

impl<T> fmt::Debug for StackRef<T>
where
    T: Stackable,
    T::Ref: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self).finish()
    }
}

impl<T: Stackable> StackRef<T> {
    /// The stack as OpenSSL's untyped functions take it.
    fn as_stack(&self) -> *mut OPENSSL_STACK {
        self.as_ptr().cast::<OPENSSL_STACK>()
    }

    /// The number of elements, as OpenSSL counts them (`OPENSSL_sk_num`).
    fn count(&self) -> c_int {
        // SAFETY: OS-3: the stack is live for the borrow of `self`.
        unsafe { OPENSSL_sk_num(self.as_stack()) }
    }

    /// `OPENSSL_sk_num()` (`openssl/stack.h`): the number of elements in the
    /// stack.
    #[doc(alias = "OPENSSL_sk_num")]
    #[must_use]
    pub fn len(&self) -> usize {
        // `OPENSSL_sk_num` answers -1 only for a null stack, which a
        // borrowed stack never is.
        usize::try_from(self.count()).unwrap_or(0)
    }

    /// `OPENSSL_sk_num()` (`openssl/stack.h`): whether the stack holds no
    /// element.
    #[doc(alias = "OPENSSL_sk_num")]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `OPENSSL_sk_num()` and `OPENSSL_sk_value()` (`openssl/stack.h`): the
    /// elements, borrowed, from the first to the last.
    #[doc(alias = "OPENSSL_sk_num")]
    #[doc(alias = "OPENSSL_sk_value")]
    #[must_use]
    pub fn iter(&self) -> Iter<'_, T> {
        Iter {
            stack: self,
            indices: 0..self.count().max(0),
        }
    }

    /// `OPENSSL_sk_push()` (`openssl/stack.h`): pushes `data` onto the end of
    /// the stack, which takes it over.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot grow the stack; `data` is then freed.
    #[doc(alias = "OPENSSL_sk_push")]
    pub fn push(&mut self, data: T) -> Result<(), ErrorStack> {
        // SAFETY: OS-3, OS-5: the stack is ours through `&mut`; on success
        // it holds `data`'s reference, and the owner is forgotten below.
        cvt(unsafe { OPENSSL_sk_push(self.as_stack(), data.as_ptr().cast()) })?;
        mem::forget(data);
        Ok(())
    }

    /// Takes the last element off the stack, owned, or `None` where it is
    /// empty (`OPENSSL_sk_pop`).
    fn pop(&mut self) -> Option<T> {
        // SAFETY: OS-3: the stack is ours through `&mut`.
        let element = unsafe { OPENSSL_sk_pop(self.as_stack()) };
        // SAFETY: OS-4, OS-5: a popped element's reference is the stack's,
        // handed over; null, for an empty stack, is `None`.
        unsafe { T::from_ptr_opt(element.cast()) }
    }

    /// The element at `index`, which the caller holds below the count.
    fn value_at(&self, index: c_int) -> *mut T::CType {
        // SAFETY: OS-3: the stack is live for the borrow of `self`; an index
        // out of range answers null, which no caller wraps.
        unsafe { OPENSSL_sk_value(self.as_stack(), index) }.cast()
    }
}

impl<'a, T: Stackable> iter::IntoIterator for &'a StackRef<T> {
    type Item = &'a T::Ref;
    type IntoIter = Iter<'a, T>;

    fn into_iter(self) -> Iter<'a, T> {
        self.iter()
    }
}

impl<'a, T: Stackable> iter::IntoIterator for &'a Stack<T> {
    type Item = &'a T::Ref;
    type IntoIter = Iter<'a, T>;

    fn into_iter(self) -> Iter<'a, T> {
        self.iter()
    }
}

/// An iterator over a stack's elements, borrowed.
pub struct Iter<'a, T: Stackable> {
    stack: &'a StackRef<T>,
    indices: Range<c_int>,
}

impl<T: Stackable> fmt::Debug for Iter<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Iter")
            .field("indices", &self.indices)
            .finish_non_exhaustive()
    }
}

impl<'a, T: Stackable> Iterator for Iter<'a, T> {
    type Item = &'a T::Ref;

    fn next(&mut self) -> Option<&'a T::Ref> {
        let index = self.indices.next()?;
        // SAFETY: OS-3, OS-4: `index` is below the count the iterator was
        // made with, and the stack, borrowed for `'a`, cannot change under
        // it, so the element is a live object, not null.
        Some(unsafe { T::Ref::from_ptr(self.stack.value_at(index)) })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.indices.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::Stack;
    use crate::asn1::Asn1Object;

    fn objects(names: &[&str]) -> Stack<Asn1Object> {
        let mut stack = Stack::new().expect("a stack");
        for name in names {
            stack
                .push(Asn1Object::from_str(name).expect("an object"))
                .expect("pushed");
        }
        stack
    }

    /// Verifies: OS-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_new_stack_is_empty_and_iterates_over_nothing() {
        let stack: Stack<Asn1Object> = Stack::new().expect("a stack");
        assert!(stack.is_empty());
        assert_eq!(stack.len(), 0);
        assert_eq!(stack.iter().count(), 0);
        assert_eq!(format!("{stack:?}"), "[]");
    }

    /// Verifies: OS-5. Technique: state-transition. Oracle: relation.
    #[test]
    fn pushed_elements_are_read_in_order_and_popped_from_the_end() {
        let mut stack = objects(&["serverAuth", "clientAuth", "2.5.29.19"]);
        assert_eq!(stack.len(), 3);
        assert!(!stack.is_empty());
        let read: Vec<String> = stack.iter().map(ToString::to_string).collect();
        assert_eq!(
            read,
            [
                "TLS Web Server Authentication",
                "TLS Web Client Authentication",
                "X509v3 Basic Constraints"
            ]
        );
        assert_eq!(stack.iter().size_hint(), (3, Some(3)));
        let through_reference: Vec<String> =
            (&stack).into_iter().map(ToString::to_string).collect();
        let through_borrowed: Vec<String> =
            (&*stack).into_iter().map(ToString::to_string).collect();
        assert_eq!(through_reference, read);
        assert_eq!(through_borrowed, read);
        assert_eq!(
            format!("{stack:?}"),
            "[TLS Web Server Authentication, TLS Web Client Authentication, X509v3 Basic Constraints]"
        );
        assert!(format!("{:?}", stack.iter()).starts_with("Iter { indices: 0..3"));
        let last = stack.pop().expect("the last element");
        assert_eq!(last.to_string(), "X509v3 Basic Constraints");
        assert_eq!(stack.len(), 2);
    }

    /// Verifies: OS-4. Technique: boundary. Oracle: specification.
    #[test]
    fn an_empty_stack_pops_nothing() {
        let mut stack = objects(&[]);
        assert!(stack.pop().is_none());
    }
}
