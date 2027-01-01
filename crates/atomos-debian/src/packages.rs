// SPDX-License-Identifier: Apache-2.0

//! A package as the archive's `Packages` index names it: a paragraph a
//! package, with the facts the archive keeps of its file (Debian's
//! repository format) and the fields of its control file (Debian Policy
//! 5.3).
//!
//! What a package must have to be fetched and held to its index -- its
//! name, version and architecture, the file's place and its SHA-256 -- is
//! read and checked here; a size is a number where the index gives one,
//! `Essential` is `yes` or `no`. Every other field stays in the paragraph,
//! read by whoever needs it: its relationships by [`crate::relation`].

use crate::paragraph::{self, Paragraph};
use crate::source::{self, Source};
use crate::{name, version};

atomos_error::error! {
    /// Why a paragraph is not a package of an index.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The text is not a control file's paragraphs.
        #[error("not a control file's paragraphs")]
        Paragraph(#[source] paragraph::Error),
        /// A field every package of an index has, missing or not one line.
        #[error("the package at line {line} has no {field} of one line")]
        Missing {
            /// The line its paragraph starts on.
            line: usize,
            /// The field.
            field: &'static str,
        },
        /// A name that is not a package's.
        #[error("the package at line {line}: {name:?} is not a package's name")]
        Name {
            /// The line its paragraph starts on.
            line: usize,
            /// The name.
            name: String,
        },
        /// A version that does not read.
        #[error("{name}: its version does not read")]
        Version {
            /// The package.
            name: String,
            /// Why it does not, boxed so that the error stays a few words wide
            /// wherever it is carried.
            #[source]
            why: Box<version::Error>,
        },
        /// A SHA-256 that is not 64 hexadecimal digits.
        #[error("{name}: its SHA256 is not 64 hexadecimal digits")]
        Checksum {
            /// The package.
            name: String,
        },
        /// A size that is not a number.
        #[error("{name}: its {field} is not a number")]
        Number {
            /// The package.
            name: String,
            /// The field.
            field: &'static str,
        },
        /// A `Source` that is not a source package's name and version, or not
        /// one line.
        #[error("{name}: its Source does not read")]
        Source {
            /// The package.
            name: String,
            /// Why it does not, boxed so that the error stays a few words wide
            /// wherever it is carried.
            #[source]
            why: Box<source::Error>,
        },
        /// An `Essential` that is neither `yes` nor `no`.
        #[error("{name}: its Essential is neither yes nor no")]
        Essential {
            /// The package.
            name: String,
        },
    }
}

/// A package an index names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package<'a> {
    /// Its name.
    pub name: &'a str,
    /// Its version.
    pub version: &'a str,
    /// Its architecture: one the archive builds for, or `all`.
    pub architecture: &'a str,
    /// Where its file is, under the archive's root.
    pub filename: &'a str,
    /// The SHA-256 of its file, in hexadecimal as the index writes it.
    pub sha256: &'a str,
    /// The size of its file in bytes, where the index gives it.
    pub size: Option<u64>,
    /// What it takes unpacked, in kibibytes, where the index gives it.
    pub installed_size: Option<u64>,
    /// Whether it is `Essential: yes`: part of every Debian system.
    pub essential: bool,
    /// The source package it was built from, where its `Source` field
    /// names one; where it names none, it is its own source
    /// ([`Source::or_own`]).
    pub source: Option<Source<'a>>,
    /// Its paragraph, every field of it.
    pub paragraph: Paragraph<'a>,
}

impl<'a> Package<'a> {
    /// The package `paragraph` describes.
    ///
    /// # Errors
    ///
    /// [`Error`], for a fact it lacks or one that does not read.
    pub fn of(paragraph: Paragraph<'a>) -> Result<Self, Error> {
        let line = paragraph.line();
        let simple = |field: &'static str| {
            paragraph
                .get(field)
                .and_then(|value| value.simple())
                .filter(|value| !value.is_empty())
                .ok_or(Error::Missing { line, field })
        };
        let name = simple("Package")?;
        if !name::readable(name) {
            return Err(Error::Name {
                line,
                name: name.to_owned(),
            });
        }
        let version = simple("Version")?;
        version::read(version).map_err(|why| Error::Version {
            name: name.to_owned(),
            why: Box::new(why),
        })?;
        let (architecture, filename, sha256) = (
            simple("Architecture")?,
            simple("Filename")?,
            simple("SHA256")?,
        );
        if !crate::digest::is_sha256(sha256) {
            return Err(Error::Checksum {
                name: name.to_owned(),
            });
        }
        let number = |field: &'static str| {
            paragraph.get(field).map_or(Ok(None), |value| {
                value
                    .simple()
                    .and_then(|value| value.parse().ok())
                    .map(Some)
                    .ok_or(Error::Number {
                        name: name.to_owned(),
                        field,
                    })
            })
        };
        let (size, installed_size) = (number("Size")?, number("Installed-Size")?);
        let essential = match paragraph.get("Essential").map(|value| value.simple()) {
            None | Some(Some("no")) => false,
            Some(Some("yes")) => true,
            Some(_) => {
                return Err(Error::Essential {
                    name: name.to_owned(),
                });
            }
        };
        // Where it names its source, one line of it (Policy 5.6.1).
        let source = match paragraph.get("Source") {
            None => None,
            Some(value) => {
                let written = value.simple().ok_or(Error::Missing {
                    line,
                    field: "Source",
                })?;
                Some(source::read(written).map_err(|why| Error::Source {
                    name: name.to_owned(),
                    why: Box::new(why),
                })?)
            }
        };
        Ok(Self {
            name,
            version,
            architecture,
            filename,
            sha256,
            size,
            installed_size,
            essential,
            source,
            paragraph,
        })
    }
}

/// Every package `index` names, in its order. An index of a suite is tens
/// of megabytes: [`paragraph::paragraphs`] and [`Package::of`] read one a
/// package at a time.
///
/// # Errors
///
/// [`Error`], for the first package that does not read.
pub fn read(index: &str) -> Result<Vec<Package<'_>>, Error> {
    paragraph::paragraphs(index)
        .map(|paragraph| Package::of(paragraph.map_err(Error::Paragraph)?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Error, read};
    use crate::source::{self, Source};
    use crate::{paragraph, version};

    // Technique: one equivalence class per fact an index gives, each
    // missing and each malformed; oracle: the repository format.

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789ABCDEF0123456789abcdef";

    fn package(extra: &str) -> String {
        format!(
            "Package: busybox-static\nVersion: 1:1.37.0-6+b9\nArchitecture: amd64\n\
             Filename: pool/main/b/busybox/busybox-static_1.37.0-6+b9_amd64.deb\n\
             SHA256: {SHA}\n{extra}"
        )
    }

    #[test]
    fn a_package_reads_as_the_facts_its_index_gives() {
        let text = package(
            "Size: 1024\nInstalled-Size: 2048\nEssential: yes\nDepends: libc6\n\
             Source: busybox (1:1.37.0-6)\n",
        );
        let all = read(&text).expect("it reads");
        let one = &all[0];
        assert_eq!(
            (one.name, one.version, one.architecture, one.sha256),
            ("busybox-static", "1:1.37.0-6+b9", "amd64", SHA)
        );
        assert_eq!(
            one.filename,
            "pool/main/b/busybox/busybox-static_1.37.0-6+b9_amd64.deb"
        );
        assert_eq!(
            (one.size, one.installed_size, one.essential),
            (Some(1024), Some(2048), true)
        );
        assert_eq!(
            one.paragraph.get("Depends").map(|value| value.first()),
            Some("libc6")
        );
        assert_eq!(
            one.source,
            Some(Source {
                name: "busybox",
                version: Some("1:1.37.0-6")
            })
        );
    }

    #[test]
    fn what_an_index_leaves_out_is_none_or_not_essential() {
        let (said_no, said_nothing) = (package("Essential: no\n"), package(""));
        let all = read(&said_no).expect("it reads");
        assert_eq!(
            (all[0].size, all[0].installed_size, all[0].essential),
            (None, None, false)
        );
        let all = read(&said_nothing).expect("it reads");
        assert!(!all[0].essential);
        assert_eq!(all[0].source, None, "its own source");
    }

    #[test]
    fn a_package_without_a_fact_it_needs_is_refused() {
        for field in ["Package", "Version", "Architecture", "Filename", "SHA256"] {
            let text: String = package("")
                .lines()
                .filter(|line| !line.starts_with(&format!("{field}:")))
                .flat_map(|line| [line, "\n"])
                .collect();
            assert_eq!(
                read(&text),
                Err(Error::Missing { line: 1, field }),
                "{field}"
            );
        }
    }

    #[test]
    fn a_fact_that_does_not_read_is_refused() {
        let named = || "busybox-static".to_owned();
        for (text, refused) in [
            (
                package("Size: big\n"),
                Error::Number {
                    name: named(),
                    field: "Size",
                },
            ),
            (
                package("Installed-Size: 1\n 2\n"),
                Error::Number {
                    name: named(),
                    field: "Installed-Size",
                },
            ),
            (
                package("Essential: maybe\n"),
                Error::Essential { name: named() },
            ),
            // The index review of 2026-12-22: a source of a name Policy
            // forbids, its version left open, once read as `Busybox`.
            (
                package("Source: Busybox (1:1.37.0-6\n"),
                Error::Source {
                    name: named(),
                    why: Box::new(source::Error::Parentheses {
                        written: "Busybox (1:1.37.0-6".to_owned(),
                    }),
                },
            ),
            (
                package("Source: Busybox\n"),
                Error::Source {
                    name: named(),
                    why: Box::new(source::Error::Name {
                        written: "Busybox".to_owned(),
                    }),
                },
            ),
            (
                package("Source: busybox\n (1)\n"),
                Error::Missing {
                    line: 1,
                    field: "Source",
                },
            ),
            (
                package("").replace(SHA, "12"),
                Error::Checksum { name: named() },
            ),
            (
                package("").replace(SHA, &"g".repeat(64)),
                Error::Checksum { name: named() },
            ),
            (
                package("").replace("1:1.37.0-6+b9", "1:"),
                Error::Version {
                    name: named(),
                    why: Box::new(version::Error::Upstream("1:".to_owned())),
                },
            ),
            (
                package("").replace("Package: busybox-static", "Package: Busybox"),
                Error::Name {
                    line: 1,
                    name: "Busybox".to_owned(),
                },
            ),
        ] {
            assert_eq!(read(&text), Err(refused), "{text:?}");
        }
        assert_eq!(
            read("nothing"),
            Err(Error::Paragraph(paragraph::Error::NoColon { line: 1 }))
        );
    }
}
