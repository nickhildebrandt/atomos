// SPDX-License-Identifier: Apache-2.0

//! The source package a binary package was built from, as its `Source`
//! field names it (Debian Policy 5.6.1): a source package's name, and
//! after it, in parentheses, its version where that is not the binary
//! package's own -- `openssl`, or `busybox (1:1.37.0-6)` for a binary-only
//! upload of version `1:1.37.0-6+b9`. A binary package with no such field
//! is its own source, at its own version: [`Source::or_own`].
//!
//! The name is held to the rule every reader here holds a package's name
//! to ([`name::readable`]), the version to Policy's syntax
//! ([`version::read`]); nothing may follow the closing parenthesis.

use crate::{name, version};

atomos_error::error! {
    /// Why a `Source` field is not a source package's name and version.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A name that is not a package's.
        #[error("{written:?}: not a source package's name as Debian Policy 5.6.1 allows one")]
        Name {
            /// The field, as written.
            written: String,
        },
        /// A version that is not one in parentheses, or something after it.
        #[error("{written:?}: not a version in parentheses after the name")]
        Parentheses {
            /// The field, as written.
            written: String,
        },
        /// A version in parentheses that does not read.
        #[error("{written:?}: its version does not read")]
        Version {
            /// The field, as written.
            written: String,
            /// Why it does not, boxed so that the error stays a few words wide
            /// wherever it is carried.
            #[source]
            why: Box<version::Error>,
        },
    }
}

/// The source package a `Source` field names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source<'a> {
    /// Its name.
    pub name: &'a str,
    /// Its version, where the field names one: where it does not, it is
    /// the binary package's own.
    pub version: Option<&'a str>,
}

impl<'a> Source<'a> {
    /// The name and version of the source package a binary package `name`
    /// at `version` was built from, as `source` -- its `Source` field, read
    /// -- names them, or the package itself where it has none.
    #[must_use]
    pub fn or_own(source: Option<Self>, name: &'a str, version: &'a str) -> (&'a str, &'a str) {
        source.map_or((name, version), |source| {
            (source.name, source.version.unwrap_or(version))
        })
    }
}

/// The source package `field` names.
///
/// # Errors
///
/// [`Error`], for a name Policy does not allow, a version that does not
/// read, or anything else after the name than a version in parentheses.
pub fn read(field: &str) -> Result<Source<'_>, Error> {
    let written = field.trim_matches(BLANK);
    let owned = || written.to_owned();
    let (named, version) = match written.split_once('(') {
        None => (written, None),
        Some((named, rest)) => {
            let Some(version) = rest
                .strip_suffix(')')
                .filter(|inside| !inside.contains(['(', ')']))
            else {
                return Err(Error::Parentheses { written: owned() });
            };
            let version = version.trim_matches(BLANK);
            version::read(version).map_err(|why| Error::Version {
                written: owned(),
                why: Box::new(why),
            })?;
            (named.trim_end_matches(BLANK), Some(version))
        }
    };
    if !name::readable(named) {
        return Err(Error::Name { written: owned() });
    }
    Ok(Source {
        name: named,
        version,
    })
}

/// The white space of a control file's line: a space and a tab.
const BLANK: [char; 2] = [' ', '\t'];

#[cfg(test)]
mod tests {
    use super::{Error, Source, read};
    use crate::version;

    // Technique: each form Policy 5.6.1 writes, and each way out of it at
    // its boundary; oracle: the policy's text.

    #[test]
    fn a_source_field_reads_as_its_name_and_version() {
        assert_eq!(
            read("openssl"),
            Ok(Source {
                name: "openssl",
                version: None
            })
        );
        assert_eq!(
            read(" busybox  (1:1.37.0-6) "),
            Ok(Source {
                name: "busybox",
                version: Some("1:1.37.0-6")
            })
        );
        assert_eq!(
            read("gcc-14(\t14.2.0-19 )"),
            Ok(Source {
                name: "gcc-14",
                version: Some("14.2.0-19")
            })
        );
    }

    #[test]
    fn a_package_with_no_source_field_is_its_own_source() {
        let named = read("busybox (1:1.37.0-6)").ok();
        assert_eq!(
            Source::or_own(named, "busybox-static", "1:1.37.0-6+b9"),
            ("busybox", "1:1.37.0-6")
        );
        let unversioned = read("openssl").ok();
        assert_eq!(
            Source::or_own(unversioned, "libssl3t64", "3.5.1-1"),
            ("openssl", "3.5.1-1")
        );
        assert_eq!(Source::or_own(None, "vim", "2:9.1"), ("vim", "2:9.1"));
    }

    #[test]
    fn what_policy_does_not_allow_in_a_source_field_is_refused() {
        let owned = |text: &str| text.to_owned();
        for (field, refused) in [
            ("", Error::Name { written: owned("") }),
            (
                "Busybox",
                Error::Name {
                    written: owned("Busybox"),
                },
            ),
            (
                "two words",
                Error::Name {
                    written: owned("two words"),
                },
            ),
            (
                "busybox (1:1.37.0-6",
                Error::Parentheses {
                    written: owned("busybox (1:1.37.0-6"),
                },
            ),
            (
                "busybox (1) x",
                Error::Parentheses {
                    written: owned("busybox (1) x"),
                },
            ),
            (
                "busybox ((1))",
                Error::Parentheses {
                    written: owned("busybox ((1))"),
                },
            ),
            (
                "busybox ()",
                Error::Version {
                    written: owned("busybox ()"),
                    why: Box::new(version::Error::Empty),
                },
            ),
            (
                "(1)",
                Error::Name {
                    written: owned("(1)"),
                },
            ),
        ] {
            assert_eq!(read(field), Err(refused), "{field:?}");
        }
    }
}
