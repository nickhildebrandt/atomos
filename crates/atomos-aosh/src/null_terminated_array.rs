// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/null_terminated_array.rs`; its crate paths by
//! atomos's names, an owning array's emptiness said beside its length, and its
//! documentation and tests by atomos's rules.
//!
//! The arrays `execve` and `posix_spawn` take: a pointer to each
//! NUL-terminated string, then a null pointer.

use std::ffi::{CStr, CString, c_char};
use std::marker::PhantomData;
use std::pin::Pin;
use std::ptr;

use atomos_aosh_common::{assert_send, assert_sync};

/// This supports the null-terminated array of NUL-terminated strings consumed by exec.
/// Given a list of strings, construct a vector of pointers to those strings contents.
/// This is used for building null-terminated arrays of null-terminated strings.
#[derive(Debug)]
struct NullTerminatedArray<'p> {
    pointers: Box<[*const c_char]>,
    _phantom: PhantomData<&'p CStr>,
}

impl<'p> NullTerminatedArray<'p> {
    /// Return the list of pointers, appropriate for envp or argv.
    /// Note this returns a mutable array of const strings. The caller may rearrange the strings but
    /// not modify their contents.
    /// We freely give out mutable pointers even though we are not mut; this is because most of the uses
    /// expect the array to be mutable even though fish does not mutate it, so it's either this or cast
    /// away the const at the call site.
    fn get(&self) -> *mut *const c_char {
        assert!(
            self.pointers.last().is_some_and(|last| last.is_null()),
            "Should have null terminator"
        );
        self.pointers.as_ptr().cast_mut()
    }
    /// Construct from a list of "strings".
    /// This holds pointers into the strings.
    fn new<S: AsRef<CStr>>(strs: &'p [S]) -> Self {
        let mut pointers = Vec::new();
        pointers.reserve_exact(1 + strs.len());
        for s in strs {
            pointers.push(s.as_ref().as_ptr());
        }
        pointers.push(ptr::null());
        NullTerminatedArray {
            pointers: pointers.into_boxed_slice(),
            _phantom: PhantomData,
        }
    }
}

/// Safety: `NullTerminatedArray` is Send and Sync because it's immutable.
unsafe impl Send for NullTerminatedArray<'_> {}
unsafe impl Sync for NullTerminatedArray<'_> {}

/// A container which exposes a null-terminated array of pointers to strings that it owns.
/// This is useful for persisted null-terminated arrays, e.g. the exported environment variable
/// list. This assumes u8, since we don't need this for wide chars.
#[derive(Debug)]
pub struct OwningNullTerminatedArray {
    // Note that null_terminated_array holds pointers into our boxed strings.
    // The 'static is a lie.
    strings: Pin<Box<[CString]>>,
    null_terminated_array: NullTerminatedArray<'static>,
}

const _: () = assert_send::<OwningNullTerminatedArray>();
const _: () = assert_sync::<OwningNullTerminatedArray>();

impl OwningNullTerminatedArray {
    /// The array of pointers, `argv` or `envp` as `execve` takes it: a pointer to each string,
    /// then a null pointer.
    #[must_use]
    pub fn get(&self) -> *mut *const c_char {
        self.null_terminated_array.get()
    }

    /// The array of pointers as `posix_spawn` takes it, which asks for mutable strings it never
    /// changes.
    #[must_use]
    pub fn get_mut(&self) -> *mut *mut c_char {
        self.get().cast()
    }

    /// Construct, taking ownership of a list of strings.
    #[must_use]
    pub fn new(strs: Vec<CString>) -> Self {
        let strings = strs.into_boxed_slice();
        // Safety: we're pinning the strings, so they won't move.
        let string_slice: &'static [CString] = unsafe { std::mem::transmute(&*strings) };
        OwningNullTerminatedArray {
            strings: Pin::from(strings),
            null_terminated_array: NullTerminatedArray::new(string_slice),
        }
    }

    /// How many strings the array holds, the null pointer that ends it not counted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.strings.len()
    }

    /// Whether the array holds no string, only the null pointer that ends it.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.strings.is_empty()
    }

    /// The strings, in their order.
    pub fn iter(&self) -> impl Iterator<Item = &CString> {
        self.strings.iter()
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, CString};
    use std::ptr;

    use super::{NullTerminatedArray, OwningNullTerminatedArray};

    /// Verifies: REQ-SHELL-317. Technique: partition. Oracle: POSIX `execve` (an argument
    /// vector's pointers end in a null pointer).
    ///
    /// The array points at each string in its order and ends in a null pointer.
    #[test]
    fn a_borrowing_array_points_at_each_string_in_order_and_ends_in_null() {
        let owned_strs = &[CString::new("foo").unwrap(), CString::new("bar").unwrap()];
        let strs = owned_strs.iter().map(CString::as_c_str).collect::<Vec<_>>();
        let arr = NullTerminatedArray::new(&strs);
        let ptr = arr.get();
        unsafe {
            assert_eq!(CStr::from_ptr(*ptr).to_str().unwrap(), "foo");
            assert_eq!(CStr::from_ptr(*ptr.add(1)).to_str().unwrap(), "bar");
            assert_eq!(*ptr.add(2), ptr::null());
        }
    }

    /// Verifies: REQ-SHELL-317. Technique: partition. Oracle: POSIX `execve` (an argument
    /// vector's pointers end in a null pointer).
    ///
    /// An owning array keeps its strings, points at each in its order, ends in a null pointer and
    /// counts them.
    #[test]
    fn an_owning_array_keeps_its_strings_in_order_and_ends_in_null() {
        let owned_strs = vec![CString::new("foo").unwrap(), CString::new("bar").unwrap()];
        let arr = OwningNullTerminatedArray::new(owned_strs);
        let ptr = arr.get();
        unsafe {
            assert_eq!(CStr::from_ptr(*ptr).to_str().unwrap(), "foo");
            assert_eq!(CStr::from_ptr(*ptr.add(1)).to_str().unwrap(), "bar");
            assert_eq!(*ptr.add(2), ptr::null());
        }
        assert_eq!(arr.len(), 2);
        assert!(!arr.is_empty());
        let mut iter = arr.iter();
        assert_eq!(iter.next().map(|s| s.to_str().unwrap()), Some("foo"));
        assert_eq!(iter.next().map(|s| s.to_str().unwrap()), Some("bar"));
        assert_eq!(iter.next(), None);
    }

    /// Verifies: REQ-SHELL-317. Technique: boundary. Oracle: POSIX `execve` (an empty
    /// environment is a vector of no string).
    ///
    /// An array of no string is empty and counts none.
    #[test]
    fn an_owning_array_of_no_string_is_empty_and_counts_none() {
        let arr = OwningNullTerminatedArray::new(Vec::new());
        assert!(arr.is_empty());
        assert_eq!(arr.len(), 0);
        assert_eq!(arr.iter().next(), None);
    }
}
