// SPDX-License-Identifier: Apache-2.0

//! dpkg's database of what is installed, `/var/lib/dpkg/status`: a
//! paragraph a package, each with its `Package` and its `Status`.
//!
//! **A status** is three words (dpkg(1), "Package states" and "Package
//! selection states"): what is wanted of the package, whether it is in
//! error, and the state it is in. Each is read into its own type here, and
//! every question asked of a state is answered by one function: whether
//! the package's files are on the disk ([`State::files_on_disk`]), and
//! whether it is installed and configured ([`State::Installed`]). A word
//! dpkg does not write is refused, as is a paragraph without a package's
//! name or a status: dpkg writes both into every paragraph.

use std::str::FromStr;

use crate::paragraph::{self, Paragraph, Value};
use crate::provides::{self, Provided};
use crate::relation::{self, Relation};
use crate::source::{self, Source};

atomos_error::error! {
    /// Why a text is not dpkg's database.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is not a control file's paragraphs.
        #[error("not a control file's paragraphs")]
        Paragraph(#[source] paragraph::Error),
        /// A paragraph without a field dpkg writes into every one, or one that
        /// is not one line.
        #[error("the paragraph at line {line} has no {field} of one line")]
        Missing {
            /// The line the paragraph starts on.
            line: usize,
            /// The field.
            field: &'static str,
        },
        /// A status that is not three words dpkg writes.
        #[error("{package}: {written:?} is not a status dpkg writes")]
        Status {
            /// The package.
            package: String,
            /// The status, as written.
            written: String,
        },
        /// A field of relationships that does not read.
        #[error("{package}: its {field} does not read")]
        Relations {
            /// The package.
            package: String,
            /// The field.
            field: String,
            /// Why it does not, boxed so that the error stays a few words wide
            /// wherever it is carried.
            #[source]
            why: Box<relation::Error>,
        },
        /// A `Source` that does not read, or is not one line.
        #[error("{package}: its Source does not read")]
        Source {
            /// The package.
            package: String,
            /// Why it does not, boxed so that the error stays a few words wide
            /// wherever it is carried; none where it is not one line.
            #[source]
            why: Option<Box<source::Error>>,
        },
        /// A `Provides` that does not read.
        #[error("{package}: its Provides does not read")]
        Provides {
            /// The package.
            package: String,
            /// Why it does not, boxed so that the error stays a few words wide
            /// wherever it is carried.
            #[source]
            why: Box<provides::Error>,
        },
    }
}

/// Where dpkg keeps its database.
pub const PATH: &str = "/var/lib/dpkg/status";

/// [`PATH`] from the root of a tree, as a tree a build makes names its
/// entries.
pub const RELATIVE: &str = "var/lib/dpkg/status";

/// What is wanted of a package: its selection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    /// Nothing was ever asked of it.
    Unknown,
    /// To be installed.
    Install,
    /// To be left as it is.
    Hold,
    /// To be removed, its configuration kept.
    Deinstall,
    /// To be removed with its configuration.
    Purge,
}

/// Whether dpkg left a package in error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    /// It did not.
    Ok,
    /// It did: the package is broken and has to be installed again.
    Reinstreq,
}

/// The state dpkg keeps a package in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Not installed, nothing of it on the system.
    NotInstalled,
    /// Removed, its configuration files kept.
    ConfigFiles,
    /// Its installation was begun and not finished.
    HalfInstalled,
    /// Unpacked, not configured.
    Unpacked,
    /// Unpacked, its configuration begun and not finished.
    HalfConfigured,
    /// Waiting for another package to process its triggers.
    TriggersAwaited,
    /// Triggered, the triggers not yet processed.
    TriggersPending,
    /// Unpacked and configured.
    Installed,
}

impl State {
    /// Whether the package's files are on the disk: every state but
    /// `not-installed` and `config-files`, which leave at most the
    /// configuration behind. What a tree holds is what this says.
    #[must_use]
    pub fn files_on_disk(self) -> bool {
        !matches!(self, Self::NotInstalled | Self::ConfigFiles)
    }
}

/// A package's status: what is wanted of it, whether it is in error, and
/// its state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// What is wanted of it.
    pub want: Want,
    /// Whether it is in error.
    pub flag: Flag,
    /// Its state.
    pub state: State,
}

impl Status {
    /// Whether the package is installed and settled: unpacked and
    /// configured, in no error, and wanted where it is -- to be installed,
    /// or held -- so that nothing dpkg does next changes it. One on hold is
    /// as installed as any other; one about to be removed is not.
    #[must_use]
    pub fn settled(self) -> bool {
        matches!(
            self,
            Self {
                want: Want::Install | Want::Hold,
                flag: Flag::Ok,
                state: State::Installed,
            }
        )
    }
}

atomos_error::error! {
    /// A text that is not a status dpkg writes.
    #[error("not three words of a status dpkg writes")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unread;
}

impl FromStr for Status {
    type Err = Unread;

    fn from_str(text: &str) -> Result<Self, Unread> {
        let words: Vec<&str> = text
            .split([' ', '\t'])
            .filter(|word| !word.is_empty())
            .collect();
        let [want, flag, state] = words.as_slice() else {
            return Err(Unread);
        };
        let want = match *want {
            "unknown" => Want::Unknown,
            "install" => Want::Install,
            "hold" => Want::Hold,
            "deinstall" => Want::Deinstall,
            "purge" => Want::Purge,
            _ => return Err(Unread),
        };
        let flag = match *flag {
            "ok" => Flag::Ok,
            "reinstreq" => Flag::Reinstreq,
            _ => return Err(Unread),
        };
        let state = match *state {
            "not-installed" => State::NotInstalled,
            "config-files" => State::ConfigFiles,
            "half-installed" => State::HalfInstalled,
            "unpacked" => State::Unpacked,
            "half-configured" => State::HalfConfigured,
            "triggers-awaited" => State::TriggersAwaited,
            "triggers-pending" => State::TriggersPending,
            "installed" => State::Installed,
            _ => return Err(Unread),
        };
        Ok(Self { want, flag, state })
    }
}

/// A package as dpkg's database has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package<'a> {
    /// Its name.
    pub name: &'a str,
    /// Its status.
    pub status: Status,
    /// Its paragraph, every field of it.
    pub paragraph: Paragraph<'a>,
}

impl<'a> Package<'a> {
    /// A simple field's value; none where it has no such field or the
    /// field is more than one line.
    #[must_use]
    pub fn simple(&self, name: &str) -> Option<&'a str> {
        self.paragraph.get(name).and_then(|value| value.simple())
    }

    /// Its architecture; none for a package dpkg keeps no files of.
    #[must_use]
    pub fn architecture(&self) -> Option<&'a str> {
        self.simple("Architecture")
    }

    /// Its version; none for a package dpkg keeps no files of.
    #[must_use]
    pub fn version(&self) -> Option<&'a str> {
        self.simple("Version")
    }

    /// The relationships a field of it lists -- `Depends`, `Pre-Depends`
    /// -- none where it has no such field.
    ///
    /// # Errors
    ///
    /// [`Error::Relations`], for a field that is no list of relationships.
    pub fn relations(&self, field: &str) -> Result<Vec<Relation>, Error> {
        relation::read(
            &self
                .paragraph
                .get(field)
                .as_ref()
                .map_or_default(Value::folded),
        )
        .map_err(|why| Error::Relations {
            package: self.name.to_owned(),
            field: field.to_owned(),
            why: Box::new(why),
        })
    }

    /// What it provides.
    ///
    /// # Errors
    ///
    /// [`Error::Provides`], for a `Provides` that does not read.
    pub fn provides(&self) -> Result<Vec<Provided>, Error> {
        provides::read(
            &self
                .paragraph
                .get("Provides")
                .as_ref()
                .map_or_default(Value::folded),
        )
        .map_err(|why| Error::Provides {
            package: self.name.to_owned(),
            why: Box::new(why),
        })
    }

    /// The source package it was built from, where its `Source` field names
    /// one (Policy 5.6.1); where it names none, it is its own source
    /// ([`Source::or_own`]).
    ///
    /// # Errors
    ///
    /// [`Error::Source`], for a `Source` that does not read or is not one
    /// line.
    pub fn source(&self) -> Result<Option<Source<'a>>, Error> {
        let refused = |why| Error::Source {
            package: self.name.to_owned(),
            why,
        };
        let Some(value) = self.paragraph.get("Source") else {
            return Ok(None);
        };
        let written = value.simple().ok_or_else(|| refused(None))?;
        source::read(written)
            .map(Some)
            .map_err(|why| refused(Some(Box::new(why))))
    }

    /// The names it is known by: its own, and every virtual package it
    /// provides (Policy 7.5).
    ///
    /// # Errors
    ///
    /// [`Error::Provides`], for a `Provides` that does not read.
    pub fn names(&self) -> Result<Vec<String>, Error> {
        let mut names = vec![self.name.to_owned()];
        names.extend(self.provides()?.into_iter().map(|provided| provided.name));
        Ok(names)
    }

    /// What it needs installed: its `Pre-Depends`, then its `Depends`.
    ///
    /// # Errors
    ///
    /// [`Error::Relations`], for either that does not read.
    pub fn needs(&self) -> Result<Vec<Relation>, Error> {
        let mut needs = self.relations("Pre-Depends")?;
        needs.extend(self.relations("Depends")?);
        Ok(needs)
    }
}

/// Every package of `text`, dpkg's database, in its order.
///
/// # Errors
///
/// [`Error`], at the first paragraph that is not one dpkg writes.
pub fn read(text: &str) -> Result<Vec<Package<'_>>, Error> {
    paragraph::paragraphs(text)
        .map(|paragraph| {
            let paragraph = paragraph.map_err(Error::Paragraph)?;
            let line = paragraph.line();
            let simple = |field: &'static str| {
                paragraph
                    .get(field)
                    .and_then(|value| value.simple())
                    .filter(|value| !value.is_empty())
                    .ok_or(Error::Missing { line, field })
            };
            let name = simple("Package")?;
            let written = simple("Status")?;
            let status = written.parse().map_err(|Unread| Error::Status {
                package: name.to_owned(),
                written: written.to_owned(),
            })?;
            Ok(Package {
                name,
                status,
                paragraph,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Error, Flag, Source, State, Status, Unread, Want, read};

    // Technique: each state, want and flag dpkg(1) lists as its own
    // equivalence class; oracle: dpkg(1)'s definitions.

    #[test]
    fn the_database_is_one_place_from_the_root_and_from_a_tree() {
        assert_eq!(format!("/{}", super::RELATIVE), super::PATH);
    }

    #[test]
    fn every_status_dpkg_writes_reads_as_its_three_words() {
        let states = [
            ("not-installed", State::NotInstalled, false),
            ("config-files", State::ConfigFiles, false),
            ("half-installed", State::HalfInstalled, true),
            ("unpacked", State::Unpacked, true),
            ("half-configured", State::HalfConfigured, true),
            ("triggers-awaited", State::TriggersAwaited, true),
            ("triggers-pending", State::TriggersPending, true),
            ("installed", State::Installed, true),
        ];
        let wants = [
            ("unknown", Want::Unknown),
            ("install", Want::Install),
            ("hold", Want::Hold),
            ("deinstall", Want::Deinstall),
            ("purge", Want::Purge),
        ];
        for (state_word, state, on_disk) in states {
            assert_eq!(state.files_on_disk(), on_disk, "{state_word}");
            for (want_word, want) in wants {
                for (flag_word, flag) in [("ok", Flag::Ok), ("reinstreq", Flag::Reinstreq)] {
                    let written = format!("{want_word} {flag_word} {state_word}");
                    let expected = Status { want, flag, state };
                    assert_eq!(written.parse(), Ok(expected), "{written}");
                    let settled = matches!(want, Want::Install | Want::Hold)
                        && flag == Flag::Ok
                        && state == State::Installed;
                    assert_eq!(expected.settled(), settled, "{written}");
                }
            }
        }
    }

    #[test]
    fn what_dpkg_does_not_write_as_a_status_is_refused() {
        for written in [
            "",
            "install ok",
            "install ok installed now",
            "installed ok install",
            "install fine installed",
            "install ok done",
            "Install ok installed",
        ] {
            assert_eq!(written.parse::<Status>(), Err(Unread), "{written:?}");
        }
    }

    #[test]
    fn a_database_reads_as_its_packages() {
        let text = "Package: curl\nStatus: install ok installed\nArchitecture: amd64\n\
                    Version: 8.14.1-2\nDepends: libc6 (>= 2.38),\n libcurl4t64 (= 8.14.1-2)\n\
                    Provides: http-client\n\n\
                    Package: gone\nStatus: purge ok not-installed\n";
        let packages = read(text).expect("it reads");
        assert_eq!(packages.len(), 2);
        let curl = &packages[0];
        assert_eq!(curl.name, "curl");
        assert_eq!(curl.status.state, State::Installed);
        assert_eq!(curl.architecture(), Some("amd64"));
        assert_eq!(curl.version(), Some("8.14.1-2"));
        let depends: Vec<String> = curl
            .relations("Depends")
            .expect("they read")
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(depends, ["libc6 (>= 2.38)", "libcurl4t64 (= 8.14.1-2)"]);
        assert_eq!(curl.provides().expect("it reads")[0].name, "http-client");
        let gone = &packages[1];
        assert!(!gone.status.state.files_on_disk());
        assert_eq!((gone.architecture(), gone.version()), (None, None));
        assert_eq!(gone.relations("Pre-Depends"), Ok(Vec::new()));
        assert_eq!(gone.provides(), Ok(Vec::new()));
        assert_eq!(
            curl.names(),
            Ok(vec!["curl".to_owned(), "http-client".to_owned()])
        );
        let needs: Vec<String> = curl
            .needs()
            .expect("they read")
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(needs, depends);
    }

    #[test]
    fn a_package_s_relationships_that_do_not_read_name_it() {
        let packages =
            read("Package: curl\nStatus: install ok installed\nDepends: A\nProvides: b | c\n")
                .expect("it reads");
        assert!(matches!(
            packages[0].relations("Depends"),
            Err(Error::Relations { package, field, .. }) if package == "curl" && field == "Depends"
        ));
        assert!(matches!(
            packages[0].provides(),
            Err(Error::Provides { package, .. }) if package == "curl"
        ));
    }

    /// Technique: each form of `Source` Policy 5.6.1 writes, and two it
    /// does not; oracle: the policy's text.
    #[test]
    fn a_package_s_source_is_read_where_it_names_one() {
        let text = "Package: busybox-static\nStatus: install ok installed\n\
                    Source: busybox (1:1.37.0-6)\n\n\
                    Package: vim\nStatus: install ok installed\n\n\
                    Package: curl\nStatus: install ok installed\nSource: Curl\n\n\
                    Package: zlib\nStatus: install ok installed\nSource: zlib\n (1)\n";
        let packages = read(text).expect("it reads");
        assert_eq!(
            packages[0].source(),
            Ok(Some(Source {
                name: "busybox",
                version: Some("1:1.37.0-6")
            }))
        );
        assert_eq!(packages[1].source(), Ok(None));
        assert!(matches!(
            packages[2].source(),
            Err(Error::Source { package, why: Some(_) }) if package == "curl"
        ));
        assert!(matches!(
            packages[3].source(),
            Err(Error::Source { package, why: None }) if package == "zlib"
        ));
    }

    #[test]
    fn a_paragraph_dpkg_would_not_write_is_refused() {
        for (text, refused) in [
            (
                "Status: install ok installed\n",
                Error::Missing {
                    line: 1,
                    field: "Package",
                },
            ),
            (
                "\nPackage: a\n",
                Error::Missing {
                    line: 2,
                    field: "Status",
                },
            ),
            (
                "Package:\nStatus: install ok installed\n",
                Error::Missing {
                    line: 1,
                    field: "Package",
                },
            ),
            (
                "Package: a\n b\nStatus: install ok installed\n",
                Error::Missing {
                    line: 1,
                    field: "Package",
                },
            ),
            (
                "Package: a\nStatus: install ok done\n",
                Error::Status {
                    package: "a".to_owned(),
                    written: "install ok done".to_owned(),
                },
            ),
        ] {
            assert_eq!(read(text), Err(refused), "{text:?}");
        }
        assert!(matches!(read("nothing\n"), Err(Error::Paragraph(_))));
    }
}
