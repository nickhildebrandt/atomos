// SPDX-License-Identifier: MIT OR Apache-2.0

//! A URI reference as a person wrote it -- a receiver's address, an update
//! URL, a page a test asks for -- read once by the one reader
//! ([`Reference::read`]) and shown without what may be a secret: its user
//! information, its query and its fragment, and any text of a part the
//! reader may have taken one of them for.
//!
//! A person pastes the address a service's documentation gives, an account
//! and a token in it as often as not. A refusal that quotes it puts the
//! password on the screen, in a CI log and in every transcript of the run
//! (CONTRIBUTING.md §6, "never a secret"). [`Written`] is the type such a
//! field holds: its [`fmt::Display`] and [`fmt::Debug`] are the form a
//! refusal shows, so that formatting the field cannot quote it, and its
//! text as written is handed only to what sends to it
//! ([`Written::as_written`]).
//!
//! What the form quotes, and why no more: the reader ends an authority at
//! the first `/`, `?` or `#` and looks for its `@` only before them (RFC
//! 3986 section 3.2), so in `https://ship:4711/x@example.com` the user
//! `ship` reads as the host and the first part of the password, `4711`, as
//! the port, without a fault. Where the text holds an `@` anywhere, no part
//! of it is quoted -- neither its scheme, which a relative reference's
//! `user:password@host` gives as `user`, nor its host, port or path; where
//! it holds none, there is no user information to cut off, and the
//! reference is named as [`Reference::said`] writes it.

use std::fmt;

use crate::error::{Component, Error, Unquoted};
use crate::reference::Reference;

/// A URI reference as written, read: shown without its user information,
/// query and fragment, nor any text where it holds an `@`.
///
/// ```
/// use atomos_uri::Written;
///
/// let shown = |text: &str| Written::read(text).to_string();
/// assert_eq!(
///     shown("https://ship:s3cret@example.com:4318"),
///     "an address with a user and a password before its host (not shown)",
/// );
/// assert_eq!(
///     shown("https://Example.com:4318/v1?token=s3cret#top"),
///     "https://example.com:4318/v1, with a query (not shown), with a fragment (not shown)",
/// );
/// assert_eq!(
///     shown("https://example.com/a b"),
///     "the path holds the byte 0x20, a byte it does not take, at byte 21",
/// );
/// let written = Written::read("https://ship:s3cret@example.com");
/// assert_eq!(format!("{written:?}"), format!("{written}"));
/// assert_eq!(written.as_written(), "https://ship:s3cret@example.com");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Written {
    /// The text as written.
    text: String,
    /// What the one reader read of it.
    read: Result<Reference, Error>,
}

impl Written {
    /// `text` read as a URI reference by the one reader, kept with it.
    #[must_use]
    pub fn read(text: impl Into<String>) -> Self {
        let text = text.into();
        let read = Reference::read(&text);
        Self { text, read }
    }

    /// The reference read, where the text is one.
    #[must_use]
    pub fn reference(&self) -> Option<&Reference> {
        self.read.as_ref().ok()
    }

    /// Why the text is no reference, said without its text, where it is
    /// none.
    #[must_use]
    pub fn refusal(&self) -> Option<Unquoted> {
        self.read.as_ref().err().map(Error::unquoted)
    }

    /// The text as written, user information, query and fragment
    /// included: for what sends to it, or writes it into the settings of a
    /// program that does, alone -- never for a line a person reads, which
    /// the reference's [`fmt::Display`] is.
    #[must_use]
    pub fn as_written(&self) -> &str {
        &self.text
    }

    /// Whether the text holds an `@`, where user information may stand
    /// whatever the reader took it for.
    fn holds_at(&self) -> bool {
        self.text.contains('@')
    }

    /// How to write the text instead, where it may be a password cut short:
    /// where it holds an `@` that the reader read no user information
    /// before -- after the fault that refused it, or anywhere in what it
    /// read. A remedy, for a refusal of the address alone: an `@` in a query
    /// or a path is a valid address, which a line that is no refusal names
    /// without it.
    #[must_use]
    pub fn mend(&self) -> Option<&'static str> {
        let cut = match &self.read {
            Err(error) => {
                error.component() != Component::Userinfo
                    && self.text.rfind('@').is_some_and(|at| error.offset < at)
            }
            Ok(reference) => {
                self.holds_at()
                    && reference
                        .authority()
                        .and_then(|authority| authority.userinfo())
                        .is_none()
            }
        };
        cut.then_some(MEND)
    }

    /// Its host as a line may name it: none where the text holds an `@`,
    /// before which the host the reader read may be a user, or where it
    /// is no reference with a host.
    #[must_use]
    pub fn shown_host(&self) -> Option<String> {
        if self.holds_at() {
            return None;
        }
        self.reference()?
            .authority()?
            .host()
            .map(ToString::to_string)
    }
}

/// How a password holding a character that ends the authority is written,
/// and why ([`Written::mend`]).
const MEND: &str = "where a password holds a `/`, `?` or `#`, write them %2F, %3F and %23: each \
                    ends the authority before its `@`";

impl fmt::Display for Written {
    /// The form a refusal shows: the fault without its text where it is
    /// no reference ([`Unquoted`]); else the reference as
    /// [`Reference::said`] writes it where the text holds no `@` -- "an
    /// empty address" where that is nothing -- and "an address" where it
    /// does; then each part not shown.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reference = match &self.read {
            Ok(reference) => reference,
            Err(error) => {
                write!(formatter, "{}", error.unquoted())?;
                if self.mend().is_some() {
                    formatter.write_str(" (the address holds an `@` after it)")?;
                }
                return Ok(());
            }
        };
        let userinfo = reference
            .authority()
            .and_then(|authority| authority.userinfo());
        match userinfo {
            _ if !self.holds_at() => match reference.said() {
                said if said.is_empty() => formatter.write_str("an empty address")?,
                said => formatter.write_str(&said)?,
            },
            Some(userinfo) if userinfo.contains(':') => formatter
                .write_str("an address with a user and a password before its host (not shown)")?,
            Some(_) => formatter.write_str("an address with a user before its host (not shown)")?,
            None => {
                formatter.write_str("an address holding `@` where no user stands (not shown)")?;
            }
        }
        if reference.query().is_some() {
            formatter.write_str(", with a query (not shown)")?;
        }
        if reference.fragment().is_some() {
            formatter.write_str(", with a fragment (not shown)")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Written {
    /// As [`fmt::Display`]: a failed assertion, a derived `Debug` of the
    /// type that holds it, prints no more than a refusal.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

#[cfg(test)]
mod tests {
    use super::Written;
    use crate::error::Component;

    /// Verifies: REQ-FORMAT-290. Technique: partition, a reference with
    /// each part that may be a secret and without, read and refused, an
    /// `@` where the reader reads a user and where it reads none. Oracle:
    /// the ruling of 2026-12-28 00:32 (a refused URL is shown without its
    /// query and its user information) and the brief foundaddress's forms.
    #[test]
    fn a_written_reference_is_shown_part_by_part_without_what_may_be_a_secret() {
        for (text, shown) in [
            (
                "https://telemetry.example.com:4318",
                "https://telemetry.example.com:4318",
            ),
            (
                "HTTPS://Telemetry.example.com/v1?token=s3cretTOKEN",
                "https://telemetry.example.com/v1, with a query (not shown)",
            ),
            (
                "https://h/a#s3cret",
                "https://h/a, with a fragment (not shown)",
            ),
            (
                "https://ship:s3cretPW@telemetry.example.com:4318",
                "an address with a user and a password before its host (not shown)",
            ),
            (
                "https://s3cretTOKEN@h/?q#f",
                "an address with a user before its host (not shown), with a query (not shown), \
                 with a fragment (not shown)",
            ),
            (
                "https://ship:4711/x@telemetry.example.com",
                "an address holding `@` where no user stands (not shown)",
            ),
            (
                "https://h/a b",
                "the path holds the byte 0x20, a byte it does not take, at byte 11",
            ),
            (
                "https://ship:s3cret#PW@h",
                "the port is no number from 0 to 65535, at byte 13 (the address holds an `@` \
                 after it)",
            ),
            (
                "https://sh ip:pw@h",
                "the user information holds a byte it does not take, at byte 10",
            ),
            ("telemetry.example.com", "telemetry.example.com"),
            ("", "an empty address"),
            ("?s3cret", "an empty address, with a query (not shown)"),
            (
                "https://checkip.example.net/?email=ops@example.org",
                "an address holding `@` where no user stands (not shown), with a query (not shown)",
            ),
        ] {
            let written = Written::read(text);
            assert_eq!(written.to_string(), shown, "{text:?}");
            assert_eq!(format!("{written:?}"), shown, "{text:?}");
            assert_eq!(written.as_written(), text);
        }
    }

    /// Verifies: REQ-FORMAT-290. Technique: partition, an `@` after a
    /// refusing fault and before it, one the reader read user information
    /// before and one it read none before, and none. Oracle: RFC 3986
    /// section 3.2 -- `/`, `?` and `#` end the authority, so the `@` after
    /// them stands where a password was cut.
    #[test]
    fn a_text_an_at_may_have_cut_is_mended_only_where_it_may() {
        for (text, mended) in [
            ("https://ship:s3cret#PW@h", true),
            ("https://ship:4711/x@h", true),
            ("https://checkip.example.net/?email=ops@example.org", true),
            ("https://ship:s3cret@h", false),
            ("https://u@h:port/", false),
            ("https://h:port/x@y", true),
            ("https://u@h:po rt/", false),
            ("https://h/a b", false),
            ("https://h/", false),
        ] {
            assert_eq!(Written::read(text).mend().is_some(), mended, "{text:?}");
        }
        assert_eq!(
            Written::read("https://ship:4711/x@h").mend(),
            Some(
                "where a password holds a `/`, `?` or `#`, write them %2F, %3F and %23: each ends \
                 the authority before its `@`"
            )
        );
    }

    /// Verifies: REQ-FORMAT-290. Technique: partition, read and refused.
    /// Oracle: the one reader's own answer.
    #[test]
    fn a_written_reference_hands_on_what_was_read() {
        let read = Written::read("https://Example.com:8443/a");
        assert_eq!(
            read.reference().map(ToString::to_string).as_deref(),
            Some("https://example.com:8443/a")
        );
        assert_eq!(read.refusal(), None);
        assert_eq!(read.shown_host().as_deref(), Some("example.com"));
        let refused = Written::read("https://h:port/");
        assert_eq!(refused.reference(), None);
        let refusal = refused.refusal().expect("a refusal");
        assert_eq!(
            (refusal.component(), refusal.offset()),
            (Component::Port, 10)
        );
        assert_eq!(refused.shown_host(), None);
        assert_eq!(Written::read("https://u@h/").shown_host(), None);
        assert_eq!(Written::read("s:a").shown_host(), None);
    }
}
