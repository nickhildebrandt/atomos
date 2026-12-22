// SPDX-License-Identifier: Apache-2.0

//! The foreign calls into the C library's gettext, and the only module of
//! this crate that may say `unsafe`: CONTRIBUTING §3's third granted
//! exception (decision 0120).
//!
//! Each function makes one call, `bindtextdomain(3)` or
//! `bind_textdomain_codeset(3)`, and says whether the C library took it;
//! what a refusal means is decided in the safe crate root, which tests it
//! without this module. No function here is `unsafe` to call: what each
//! call needs is held by the types it takes. The preconditions are named
//! once, here, so that each `SAFETY:` comment says only which it relies on,
//! and each has a test that names it.
//!
//! - **TD-1** Every string handed to the C library is a `CStr`: it ends at
//!   its one zero byte, which the C library reads it up to, and lives for
//!   the whole call.
//! - **TD-2** What the C library returns is a pointer into its own storage,
//!   valid until the next binding of the domain: it is compared with null
//!   and nothing else, but in this module's tests, which copy the string it
//!   points to at once, before any other call.
//! - **TD-3** The two functions are safe to call from several threads at
//!   once: glibc takes its own lock of the bindings for each (the GNU C
//!   Library's manual marks them `MT-Safe`). Nothing here reads or sets the
//!   locale, which is not.
//!
//! The two are glibc's own functions, declared as `<libintl.h>` declares
//! them; the C library every program links holds them, so nothing more is
//! linked.

// The one place this crate lifts the lint, and the reason §3 names this file.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3 in this crate, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §3, decision 0120: the calls into the C library's gettext, and nothing beyond them.

use std::ffi::{CStr, c_char};

// SAFETY: TD-1, TD-2, the declarations are `<libintl.h>`'s: each function
// takes two pointers to zero-ended strings and returns one into the C
// library's own storage, or null where it refuses.
unsafe extern "C" {
    fn bindtextdomain(domain: *const c_char, directory: *const c_char) -> *mut c_char;
    fn bind_textdomain_codeset(domain: *const c_char, codeset: *const c_char) -> *mut c_char;
}

/// `bindtextdomain(3)`: `domain`'s catalogues under `directory`; whether
/// the C library took it.
pub(crate) fn bind_directory(domain: &CStr, directory: &CStr) -> bool {
    // SAFETY: TD-1, both are `CStr`s borrowed for the call; TD-2, what is
    // returned is only compared with null; TD-3.
    let bound = unsafe { bindtextdomain(domain.as_ptr(), directory.as_ptr()) };
    !bound.is_null()
}

/// `bind_textdomain_codeset(3)`: `domain`'s messages handed over in
/// `codeset`; whether the C library took it.
pub(crate) fn bind_codeset(domain: &CStr, codeset: &CStr) -> bool {
    // SAFETY: TD-1, both are `CStr`s borrowed for the call; TD-2, what is
    // returned is only compared with null; TD-3.
    let bound = unsafe { bind_textdomain_codeset(domain.as_ptr(), codeset.as_ptr()) };
    !bound.is_null()
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, CString};
    use std::ptr;

    use super::{bind_codeset, bind_directory, bind_textdomain_codeset, bindtextdomain};

    /// What the C library holds for `domain`, asked with a null second
    /// argument, which asks without changing it: its directory and its
    /// character set, each copied at once (TD-2).
    fn held(domain: &CStr) -> (Option<CString>, Option<CString>) {
        // SAFETY: TD-1, the domain is a `CStr`, and a null second argument
        // asks for the binding without changing it (bindtextdomain(3)); TD-2,
        // the string returned is copied before the next call.
        let directory = unsafe { bindtextdomain(domain.as_ptr(), ptr::null()) };
        let directory = (!directory.is_null())
            // SAFETY: TD-2, a non-null answer is the C library's own
            // zero-ended string, valid until the domain is bound again.
            .then(|| unsafe { CStr::from_ptr(directory) }.to_owned());
        // SAFETY: TD-1, TD-2, as above.
        let codeset = unsafe { bind_textdomain_codeset(domain.as_ptr(), ptr::null()) };
        let codeset = (!codeset.is_null())
            // SAFETY: TD-2, as above.
            .then(|| unsafe { CStr::from_ptr(codeset) }.to_owned());
        (directory, codeset)
    }

    /// The C library reads each string it is told up to its zero byte, and
    /// what it hands back, copied at once, is what it was told.
    ///
    /// Verifies: TD-1, TD-2
    #[test]
    fn the_c_library_holds_the_directory_and_codeset_it_was_told() {
        let domain = c"atomos-textdomain-held";
        assert!(bind_directory(domain, c"/var/lib/atomos-test/locale"));
        assert!(bind_codeset(domain, c"UTF-8"));
        assert_eq!(
            held(domain),
            (
                Some(c"/var/lib/atomos-test/locale".to_owned()),
                Some(c"UTF-8".to_owned())
            )
        );
        assert!(bind_directory(domain, c"/usr/share/locale"));
        assert_eq!(held(domain).0, Some(c"/usr/share/locale".to_owned()));
    }

    #[test]
    fn an_empty_domain_is_refused_by_the_c_library_itself() {
        // TD-1 holds for an empty string too; the C library refuses it, which
        // is why the crate root refuses it before the call.
        assert!(!bind_directory(c"", c"/usr/share/locale"));
        assert!(!bind_codeset(c"", c"UTF-8"));
    }

    /// Eight threads bind domains of their own at once, and each binding is
    /// held afterwards as its thread made it.
    ///
    /// Verifies: TD-3
    #[test]
    fn bindings_made_from_several_threads_at_once_are_each_held() {
        // TD-3: each thread binds a domain of its own, many times over.
        let threads: Vec<_> = (0..8)
            .map(|thread| {
                std::thread::spawn(move || {
                    let domain = CString::new(format!("atomos-textdomain-thread-{thread}"))
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    let directory = CString::new(format!("/var/lib/atomos-test/{thread}"))
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    for _ in 0..1_000 {
                        assert!(bind_directory(&domain, &directory));
                    }
                    (domain, directory)
                })
            })
            .collect();
        for thread in threads {
            let (domain, directory) = thread
                .join()
                .unwrap_or_else(|_| panic!("a thread binding its domain panicked"));
            assert_eq!(held(&domain).0, Some(directory));
        }
    }
}
