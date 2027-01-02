// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/path/arg.rs`; only the string and path types atomos
//! passes.
//!
//! A path, or another string the kernel reads, handed to a call as the C
//! string it reads.
//!
//! The kernel reads a string up to its first NUL byte. A Rust string may
//! hold a NUL anywhere, and one handed over as it is would be cut short
//! where its writer did not mean it to end -- a path that names another
//! file than the one asked for. So every string is checked for a NUL
//! before any call is made, and one that holds one is refused with
//! [`Errno::INVAL`], as the kernel refuses what it cannot read.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::Errno;

/// The longest string made a C string on the stack, its NUL included;
/// a longer one is allocated. As rustix measured it: most paths are
/// shorter, and the copy costs less than the allocation.
const ON_THE_STACK: usize = 256;

/// A value a call reads as a C string: a path, a name.
///
/// Implemented for the string types a caller holds; a [`CStr`] is handed
/// over as it is, any other is copied with its NUL appended.
pub trait Argument {
    /// Calls `call` with the value as a C string.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] if the value holds a NUL byte, or what `call`
    /// answers.
    fn with_c_str<T>(self, call: impl FnOnce(&CStr) -> Result<T, Errno>) -> Result<T, Errno>;
}

/// `bytes` as a C string: on the stack where it is short, allocated where
/// it is long, refused where it holds a NUL.
fn with_bytes<T>(bytes: &[u8], call: impl FnOnce(&CStr) -> Result<T, Errno>) -> Result<T, Errno> {
    if bytes.len() < ON_THE_STACK {
        let mut copy = [0_u8; ON_THE_STACK];
        for (place, &byte) in copy.iter_mut().zip(bytes) {
            *place = byte;
        }
        // The string up to the copy's first NUL: the one after the bytes,
        // unless they hold one of their own.
        let string = CStr::from_bytes_until_nul(&copy)
            .ok()
            .filter(|string| string.count_bytes() == bytes.len())
            .ok_or(Errno::INVAL)?;
        call(string)
    } else {
        let string = CString::new(bytes).map_err(|_| Errno::INVAL)?;
        call(&string)
    }
}

impl Argument for &CStr {
    fn with_c_str<T>(self, call: impl FnOnce(&CStr) -> Result<T, Errno>) -> Result<T, Errno> {
        call(self)
    }
}

impl Argument for &CString {
    fn with_c_str<T>(self, call: impl FnOnce(&CStr) -> Result<T, Errno>) -> Result<T, Errno> {
        call(self)
    }
}

impl Argument for &[u8] {
    fn with_c_str<T>(self, call: impl FnOnce(&CStr) -> Result<T, Errno>) -> Result<T, Errno> {
        with_bytes(self, call)
    }
}

impl Argument for &str {
    fn with_c_str<T>(self, call: impl FnOnce(&CStr) -> Result<T, Errno>) -> Result<T, Errno> {
        with_bytes(self.as_bytes(), call)
    }
}

impl Argument for &String {
    fn with_c_str<T>(self, call: impl FnOnce(&CStr) -> Result<T, Errno>) -> Result<T, Errno> {
        with_bytes(self.as_bytes(), call)
    }
}

impl Argument for String {
    fn with_c_str<T>(self, call: impl FnOnce(&CStr) -> Result<T, Errno>) -> Result<T, Errno> {
        with_bytes(self.as_bytes(), call)
    }
}

impl Argument for &OsStr {
    fn with_c_str<T>(self, call: impl FnOnce(&CStr) -> Result<T, Errno>) -> Result<T, Errno> {
        with_bytes(self.as_bytes(), call)
    }
}

impl Argument for &OsString {
    fn with_c_str<T>(self, call: impl FnOnce(&CStr) -> Result<T, Errno>) -> Result<T, Errno> {
        with_bytes(self.as_bytes(), call)
    }
}

impl Argument for &Path {
    fn with_c_str<T>(self, call: impl FnOnce(&CStr) -> Result<T, Errno>) -> Result<T, Errno> {
        with_bytes(self.as_os_str().as_bytes(), call)
    }
}

impl Argument for &PathBuf {
    fn with_c_str<T>(self, call: impl FnOnce(&CStr) -> Result<T, Errno>) -> Result<T, Errno> {
        with_bytes(self.as_os_str().as_bytes(), call)
    }
}

impl Argument for PathBuf {
    fn with_c_str<T>(self, call: impl FnOnce(&CStr) -> Result<T, Errno>) -> Result<T, Errno> {
        with_bytes(self.as_os_str().as_bytes(), call)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, CString, OsStr, OsString};
    use std::path::{Path, PathBuf};

    use atomos_syscall_process::Errno;
    use proptest::prelude::{any, prop, proptest};

    use super::{Argument, ON_THE_STACK};

    /// What the call is handed, copied out.
    fn handed(argument: impl Argument) -> Result<Vec<u8>, Errno> {
        argument.with_c_str(|string| Ok(string.to_bytes().to_vec()))
    }

    #[test]
    fn every_string_type_reaches_the_call_as_its_bytes_and_a_nul() {
        let expected = Ok(b"/run/atomos".to_vec());
        assert_eq!(handed(c"/run/atomos"), expected);
        assert_eq!(handed(&CString::from(c"/run/atomos")), expected);
        assert_eq!(handed(&b"/run/atomos"[..]), expected);
        assert_eq!(handed("/run/atomos"), expected);
        let owned = String::from("/run/atomos");
        assert_eq!(handed(&owned), expected);
        assert_eq!(handed(String::from("/run/atomos")), expected);
        assert_eq!(handed(OsStr::new("/run/atomos")), expected);
        assert_eq!(handed(&OsString::from("/run/atomos")), expected);
        assert_eq!(handed(Path::new("/run/atomos")), expected);
        let owned = PathBuf::from("/run/atomos");
        assert_eq!(handed(&owned), expected);
        assert_eq!(handed(PathBuf::from("/run/atomos")), expected);
    }

    /// A string with a NUL inside it, short or long, is refused before the call
    /// is made, so the kernel never reads a string cut short at it.
    ///
    /// Verifies: SC-1
    #[test]
    fn a_nul_inside_a_string_is_refused_before_any_call() {
        // Short and long alike: neither reaches the call, which would
        // read it cut short.
        let mut called = false;
        let short = "/run/\0atomos".with_c_str(|_| {
            called = true;
            Ok(())
        });
        assert_eq!(short, Err(Errno::INVAL));
        let long = format!("{}\0", "a".repeat(ON_THE_STACK * 2));
        let refused = long.as_str().with_c_str(|_| {
            called = true;
            Ok(())
        });
        assert_eq!(refused, Err(Errno::INVAL));
        assert!(!called);
    }

    #[test]
    fn a_string_at_and_past_the_stack_s_length_is_handed_whole() {
        for length in [0, ON_THE_STACK - 1, ON_THE_STACK, ON_THE_STACK + 1, 4096] {
            let string = "p".repeat(length);
            assert_eq!(
                handed(string.as_str()),
                Ok(string.clone().into_bytes()),
                "{length}"
            );
        }
    }

    #[test]
    fn what_the_call_answers_is_handed_back() {
        assert_eq!(
            "x".with_c_str(|_| Err::<(), _>(Errno::NOENT)),
            Err(Errno::NOENT)
        );
        assert_eq!(
            c"x".with_c_str(|string: &CStr| Ok(string.to_bytes().len())),
            Ok(1)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_are_handed_over_whole_or_refused_for_a_nul(
            bytes in prop::collection::vec(any::<u8>(), 0..ON_THE_STACK * 2)
        ) {
            let expected = if bytes.contains(&0) { Err(Errno::INVAL) } else { Ok(bytes.clone()) };
            assert_eq!(handed(bytes.as_slice()), expected);
        }
    }
}
