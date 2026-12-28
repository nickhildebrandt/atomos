// SPDX-License-Identifier: Apache-2.0

//! The C library's message domains, bound: a domain to the directory its
//! catalogues are under, and its messages to UTF-8 ([decision
//! 0120](../../../docs/decisions/0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md));
//! and the locale's conventions for numbers and weeks, read from the C
//! library as GNOME reads them ([`conventions`], [decision
//! 0331](../../../docs/decisions/0331-the-desktop-s-one-system-clock-and-the-locale-s-conventions.md));
//! and which locale a category is in, as the environment names it
//! ([`locale`], the desktop's one resolver of a category).
//!
//! An app of the atomos Desktop looks its messages up through GLib, which
//! asks the C library in the app's own domain; GtkBuilder translates an
//! interface definition the same way. What the C library must be told
//! first is where that domain's MO files are -- `bindtextdomain(3)`, which
//! a test needs for the catalogues it compiled into a directory of its own
//! -- and that it hands the messages over in UTF-8 whatever the locale's
//! character set is -- `bind_textdomain_codeset(3)`, which GTK needs. These
//! two calls are one function of this crate, [`bind`]; the reading of the
//! locale's radix, digit group separator and first weekday by
//! `nl_langinfo_l(3)` is the other, [`conventions`]; both stand on the
//! module of foreign calls under them, the third of CONTRIBUTING §3's
//! granted exceptions.
//!
//! The strings the C library is handed end at their first zero byte, so a
//! domain or a directory that holds one is refused before the call, and so
//! is an empty domain, which the C library refuses without saying why.
//! Nothing here sets the locale: GTK does, from the environment, and
//! `setlocale(3)` while other threads run is undefined.
//!
//! What the binding does is shown at three levels: its refusals and the
//! C library's failure turned into an [`Error`] (this crate's tests), the
//! C library holding the directory and the character set it was told (the
//! foreign module's tests, which ask it back), and a translation read
//! through the binding (`atomos-desktop-kit`'s tests, under the desktop's
//! harness, in German).

#![deny(unsafe_code)]

mod category;
mod conventions;
mod raw;

use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

pub use category::{Category, locale, locale_of};
pub use conventions::{Conventions, Unread, conventions, conventions_of};
/// The day a locale's week starts on is jiff's weekday, which every
/// calendar of the desktop counts in.
pub use jiff::civil::Weekday;

/// The character set every domain's messages are handed over in.
const CODESET: &CStr = c"UTF-8";

/// Why a domain could not be bound.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The domain is empty or holds a zero byte.
    #[error(
        "{domain:?} names no message domain: a domain is a name of at least one byte with no zero byte in it"
    )]
    Domain {
        /// The domain.
        domain: String,
    },
    /// The directory's path holds a zero byte.
    #[error("the directory {directory:?} holds a zero byte, which the C library cannot be told")]
    Directory {
        /// The directory.
        directory: PathBuf,
    },
    /// The C library refused, for want of memory.
    #[error("the C library's {call} refused to bind {domain:?} to {directory:?}")]
    Refused {
        /// The function that refused.
        call: &'static str,
        /// The domain.
        domain: String,
        /// The directory.
        directory: PathBuf,
        /// What the C library said.
        #[source]
        source: std::io::Error,
    },
}

/// Binds `domain` to `directory` -- the directory the C library finds
/// `<language>/LC_MESSAGES/<domain>.mo` under -- and its messages to UTF-8.
/// An app calls it once, before its window is made; a test, with the
/// directory it compiled the app's catalogues into. A later call for the
/// same domain replaces the binding.
///
/// # Errors
///
/// [`Error::Domain`] and [`Error::Directory`] for a name the C library
/// cannot be told, and [`Error::Refused`] where it refuses for want of
/// memory.
pub fn bind(domain: &str, directory: &Path) -> Result<(), Error> {
    let named = CString::new(domain)
        .ok()
        .filter(|named| !named.is_empty())
        .ok_or_else(|| Error::Domain {
            domain: domain.to_owned(),
        })?;
    let place = CString::new(directory.as_os_str().as_bytes()).map_err(|_| Error::Directory {
        directory: directory.to_owned(),
    })?;
    let binding = (domain, directory);
    called(
        "bindtextdomain",
        raw::bind_directory(&named, &place),
        binding,
    )?;
    called(
        "bind_textdomain_codeset",
        raw::bind_codeset(&named, CODESET),
        binding,
    )
}

/// The C library's answer to `call` for the binding of a domain to a
/// directory as a result: its failure, with the error number it left,
/// read at once.
fn called(
    call: &'static str,
    accepted: bool,
    (domain, directory): (&str, &Path),
) -> Result<(), Error> {
    if accepted {
        Ok(())
    } else {
        Err(Error::Refused {
            call,
            source: std::io::Error::last_os_error(),
            domain: domain.to_owned(),
            directory: directory.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Error, bind, called};

    #[test]
    fn a_domain_the_c_library_cannot_be_told_is_refused_before_the_call() {
        for domain in ["", "atomos\0kit"] {
            let error = bind(domain, Path::new("/usr/share/locale"))
                .map(|()| "bound")
                .expect_err(domain);
            assert!(
                matches!(&error, Error::Domain { domain: named } if named == domain),
                "{}",
                atomos_error::said(&error)
            );
        }
        assert_eq!(
            bind("", Path::new("/usr/share/locale"))
                .map(|()| "bound")
                .expect_err("empty")
                .to_string(),
            "\"\" names no message domain: a domain is a name of at least one byte with no zero byte in it"
        );
        let error = bind("atomos-textdomain-test", Path::new("/usr/share/\0locale"))
            .map(|()| "bound")
            .expect_err("a zero byte");
        assert_eq!(
            error.to_string(),
            "the directory \"/usr/share/\\0locale\" holds a zero byte, which the C library cannot be told"
        );
    }

    #[test]
    fn a_domain_is_bound_and_bound_again() {
        for directory in ["/usr/share/locale", "/nonexistent/but/fine"] {
            bind("atomos-textdomain-rebound", Path::new(directory))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
    }

    #[test]
    fn a_refusal_of_the_c_library_says_which_call_and_why() {
        let binding = ("atomos-textdomain-refused", Path::new("/usr/share/locale"));
        assert!(called("bindtextdomain", true, binding).is_ok());
        let error = called("bind_textdomain_codeset", false, binding)
            .map(|()| "accepted")
            .expect_err("refused");
        assert!(matches!(
            &error,
            Error::Refused {
                call: "bind_textdomain_codeset",
                ..
            }
        ));
        assert_eq!(
            error.to_string(),
            "the C library's bind_textdomain_codeset refused to bind \"atomos-textdomain-refused\" \
             to \"/usr/share/locale\""
        );
    }
}
