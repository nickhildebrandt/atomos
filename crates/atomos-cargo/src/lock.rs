// SPDX-License-Identifier: Apache-2.0

//! What `Cargo.lock` pins: every package of a build, its version, where it
//! comes from and what it depends on -- so that an epoch takes in the
//! versions of exactly the crates a build links, rather than of every crate
//! the workspace locks (decision 0159).
//!
//! It reads the shape Cargo writes, versions 3 and 4 -- `[[package]]`
//! tables of strings and an array of dependencies -- by the one reading of
//! TOML ([`crate::document`]). A table of any other kind, a package without
//! its name or version, and a name or a version that names no folder and no
//! address are refused, with the line where there is one: every name and
//! version a reader gets makes one folder and one address -- no `/`, no
//! `..` -- which the image programs' build lays and fetches the crates by.

use toml::de::DeValue;

use crate::Error;
use crate::document::{Read, has_header, header_tables, strings};

/// A package the lock pins.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Package {
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// Where it comes from: a registry or a repository. None for a crate
    /// built from a path, the workspace's own (decision 0149).
    pub source: Option<String>,
    /// The digest of its archive, where it comes from a registry.
    pub checksum: Option<String>,
    /// What it depends on, as the lock names them: `name`, `name version`
    /// where two versions are locked, or `name version (source)`.
    pub dependencies: Vec<String>,
}

impl Package {
    /// The package as an epoch takes it in: name, version, source and
    /// checksum, one line.
    #[must_use]
    pub fn pinned(&self) -> String {
        format!(
            "{} {} {} {}",
            self.name,
            self.version,
            self.source.as_deref().unwrap_or("-"),
            self.checksum.as_deref().unwrap_or("-")
        )
    }
}

/// The packages a lock pins, in its order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lock {
    /// The packages.
    pub packages: Vec<Package>,
}

impl Lock {
    /// Which package a dependency as the lock names it is, by its place
    /// among [`Lock::packages`]: none where no package or more than one
    /// fits.
    #[must_use]
    pub fn resolve(&self, dependency: &str) -> Option<usize> {
        let mut parts = dependency.splitn(3, ' ');
        let name = parts.next()?;
        let version = parts.next();
        let source = parts
            .next()
            .map(|source| source.trim_start_matches('(').trim_end_matches(')'));
        let mut fitting = self.packages.iter().enumerate().filter(|(_, package)| {
            package.name == name
                && version.is_none_or(|version| package.version == version)
                && source.is_none_or(|source| package.source.as_deref() == Some(source))
        });
        let (at, _) = fitting.next()?;
        fitting.next().is_none().then_some(at)
    }
}

/// The packages `text`, a `Cargo.lock`, pins.
///
/// # Errors
///
/// [`Error::Unparsed`] for a text TOML does not read; [`Error::Line`] for
/// a table other than `[[package]]`, a key of a package whose value is not
/// the string or the array of strings it must be, and a package without its
/// name or version;
/// [`Error::Unversioned`] and [`Error::Version`] for a lock that says no
/// version of its form or one other than 3 and 4; [`Error::Unnamed`] for a
/// package whose name or version holds what no crate's does.
pub fn read(text: &str) -> Result<Lock, Error> {
    let read = Read::of(text);
    if let Some(error) = read.error(text) {
        return Err(error);
    }
    let mut version = None;
    let mut packages = None;
    for (key, value) in &read.root {
        if key.get_ref() == "package"
            && let Some(tables) = header_tables(text, value)
        {
            packages = Some(tables);
            continue;
        }
        let is_table = has_header(text, value) || matches!(value.get_ref(), DeValue::Table(_));
        match (key.get_ref().as_ref(), value.get_ref()) {
            ("version", _) => version = Some(value),
            // The packages in any other form than Cargo writes, and a table
            // of any other name: none read past.
            (name, _) if is_table || name == "package" => {
                return Err(Error::at(
                    text,
                    key.span().start,
                    "a table the lock has no use for",
                ));
            }
            _ => {}
        }
    }
    let Some(version) = version else {
        return Err(Error::Unversioned);
    };
    let number = version
        .get_ref()
        .as_integer()
        .and_then(|number| u64::from_str_radix(number.as_str(), number.radix()).ok());
    if !matches!(number, Some(3 | 4)) {
        return Err(Error::Version(
            text.get(version.span()).unwrap_or_default().to_owned(),
        ));
    }
    let mut lock = Lock::default();
    for (table, fields) in packages.into_iter().flatten() {
        let mut package = Package::default();
        for (key, value) in fields {
            let wrong = || {
                Error::at(
                    text,
                    key.span().start,
                    "a package's key whose value is of another kind",
                )
            };
            let value = value.get_ref();
            match key.get_ref().as_ref() {
                "name" => value
                    .as_str()
                    .ok_or_else(wrong)?
                    .clone_into(&mut package.name),
                "version" => value
                    .as_str()
                    .ok_or_else(wrong)?
                    .clone_into(&mut package.version),
                "source" => package.source = Some(value.as_str().ok_or_else(wrong)?.to_owned()),
                "checksum" => {
                    package.checksum = Some(value.as_str().ok_or_else(wrong)?.to_owned());
                }
                "dependencies" => {
                    package.dependencies = strings(value)
                        .ok_or_else(wrong)?
                        .into_iter()
                        .map(str::to_owned)
                        .collect();
                }
                _ => {}
            }
        }
        if package.name.is_empty() || package.version.is_empty() {
            return Err(Error::at(
                text,
                table.span().start,
                "a package without its name or version",
            ));
        }
        if !is_named(&package.name, &package.version) {
            return Err(Error::Unnamed {
                name: package.name,
                version: package.version,
            });
        }
        lock.packages.push(package);
    }
    Ok(lock)
}

/// Whether `name` and `version` are a crate's name and version, as a folder
/// and an address are made of them: nothing empty, no part of a path.
fn is_named(name: &str, version: &str) -> bool {
    name.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        && version.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-' || byte == b'+'
        })
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::{Error, Lock, Package, read};

    const LOCK: &str = "# This file is automatically @generated by Cargo.\n\
        # It is not intended for manual editing.\n\
        version = 4\n\n\
        [[package]]\n\
        name = \"atomos-a\"\n\
        version = \"0.1.0\"\n\
        dependencies = [\n \"hex\",\n \"syn 2.0.1\",\n]\n\n\
        [[package]]\n\
        name = \"hex\"\n\
        version = \"0.4.3\"\n\
        source = \"registry+crates-io\"\n\
        checksum = \"7f24\"\n\n\
        [[package]]\n\
        name = \"syn\"\n\
        version = \"1.0.9\"\n\
        source = \"registry+crates-io\"\n\n\
        [[package]]\n\
        name = \"syn\"\n\
        version = \"2.0.1\"\n\
        source = \"registry+crates-io\"\n\
        dependencies = []\n";

    fn lock() -> Lock {
        read(LOCK).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn every_package_is_read_with_what_pins_it_and_what_it_depends_on() {
        let lock = lock();
        let registry = Some("registry+crates-io".to_owned());
        assert_eq!(
            lock.packages,
            [
                Package {
                    name: "atomos-a".to_owned(),
                    version: "0.1.0".to_owned(),
                    source: None,
                    checksum: None,
                    dependencies: vec!["hex".to_owned(), "syn 2.0.1".to_owned()],
                },
                Package {
                    name: "hex".to_owned(),
                    version: "0.4.3".to_owned(),
                    source: registry.clone(),
                    checksum: Some("7f24".to_owned()),
                    dependencies: Vec::new(),
                },
                Package {
                    name: "syn".to_owned(),
                    version: "1.0.9".to_owned(),
                    source: registry.clone(),
                    checksum: None,
                    dependencies: Vec::new(),
                },
                Package {
                    name: "syn".to_owned(),
                    version: "2.0.1".to_owned(),
                    source: registry,
                    checksum: None,
                    dependencies: Vec::new(),
                },
            ]
        );
        assert_eq!(lock.packages[0].pinned(), "atomos-a 0.1.0 - -");
        assert_eq!(
            lock.packages[1].pinned(),
            "hex 0.4.3 registry+crates-io 7f24"
        );
    }

    #[test]
    fn a_dependency_is_the_one_package_that_fits_its_name_version_and_source() {
        let lock = lock();
        assert_eq!(lock.resolve("hex"), Some(1));
        assert_eq!(lock.resolve("syn"), None, "two versions locked");
        assert_eq!(lock.resolve("syn 2.0.1"), Some(3));
        assert_eq!(lock.resolve("syn 1.0.9 (registry+crates-io)"), Some(2));
        assert_eq!(lock.resolve("syn 1.0.9 (git+elsewhere)"), None);
        assert_eq!(lock.resolve("syn 3.0.0"), None);
        assert_eq!(lock.resolve("absent"), None);
        assert_eq!(lock.resolve(""), None);
    }

    /// Requirement: a lock is read in the shape Cargo writes it, and what
    /// departs from it is refused, never read past (decision 0159).
    /// Technique: equivalence partitioning, one breaker per refusal of a
    /// line. Oracle: specification -- the lock as Cargo writes it, version
    /// 4: refused by the line that departs.
    #[test]
    fn a_lock_of_another_shape_is_refused_with_its_line() {
        for (text, line, form) in [
            (
                "[metadata]\nversion = 4\n",
                1,
                "a table the lock has no use for",
            ),
            (
                "version = 4\n[[patch.unused]]\n",
                2,
                "a table the lock has no use for",
            ),
            (
                "version = 4\nmetadata = { a = \"b\" }\n",
                2,
                "a table the lock has no use for",
            ),
            (
                "version = 4\npackage = [{ name = \"a\", version = \"1\" }]\n",
                2,
                "a table the lock has no use for",
            ),
            (
                "version = 4\npackage = [[\"a\"]]\n",
                2,
                "a table the lock has no use for",
            ),
            (
                "version = 4\npackage = \"a\"\n",
                2,
                "a table the lock has no use for",
            ),
            (
                "version = 4\n[[package]]\nname = \"a\"\n\n[[package]]\nname = \"b\"\nversion = \"1\"\n",
                2,
                "a package without its name or version",
            ),
            (
                "version = 4\n[[package]]\nversion = \"1\"\n",
                2,
                "a package without its name or version",
            ),
            (
                "version = 4\n[[package]]\nname = 1\n",
                3,
                "a package's key whose value is of another kind",
            ),
            (
                "version = 4\n[[package]]\nname = \"a\"\nversion = \"1\"\ndependencies = [1]\n",
                5,
                "a package's key whose value is of another kind",
            ),
            (
                "version = 4\n[[package]]\nsource = [\"a\"]\n",
                3,
                "a package's key whose value is of another kind",
            ),
            (
                "version = 4\n[[package]]\nchecksum = true\n",
                3,
                "a package's key whose value is of another kind",
            ),
            (
                "version = 4\n[[package]]\nversion = 1\n",
                3,
                "a package's key whose value is of another kind",
            ),
        ] {
            assert_eq!(
                read(text),
                Err(Error::Line {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
                    form,
                }),
                "{text:?}"
            );
        }
        assert_eq!(
            read("version = 4\n"),
            Ok(Lock::default()),
            "a lock of no packages"
        );
        // A key the lock reading has no use for, and a dotted one, are read
        // past; so is a key beside the version at the top.
        let lock = read(
            "version = 4\nother = 1\n[[package]]\nname = \"a\"\nversion = \"1\"\n\
             replace = \"b\"\nx.y = 1\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(lock.packages.len(), 1);
    }

    /// Requirement: a lock is read only in a form this reads (decisions
    /// 0045 and 0159). Technique: equivalence partitioning over the
    /// form's version -- none, each Cargo writes that this reads, one it
    /// does not, one of another kind -- and a text TOML does not read.
    /// Oracle: specification -- versions 3 and 4 read, the others refused
    /// naming what the lock says; TOML's refusal by its line.
    #[test]
    fn a_lock_says_the_version_of_its_form_and_reads_as_toml() {
        let package = "[[package]]\nname = \"a\"\nversion = \"1\"\n";
        assert_eq!(read(package), Err(Error::Unversioned));
        assert_eq!(read(""), Err(Error::Unversioned));
        for version in ["3", "4"] {
            assert_eq!(
                read(&format!("version = {version}\n{package}")).map(|lock| lock.packages.len()),
                Ok(1),
                "{version}"
            );
        }
        for (version, said) in [("2", "2"), ("5", "5"), ("\"4\"", "\"4\""), ("4.0", "4.0")] {
            let refused = read(&format!("version = {version}\n{package}"));
            assert_eq!(refused, Err(Error::Version(said.to_owned())), "{version}");
        }
        assert_eq!(
            Error::Version("2".to_owned()).to_string(),
            "it is a lock of version 2, and this reads versions 3 and 4, as Cargo writes them"
        );
        assert_eq!(
            Error::Unversioned.to_string(),
            "it says no version of its form, as Cargo writes it at its top"
        );
        // A refusal of the whole lock stands on none of its lines.
        for whole in [Error::Unversioned, Error::Version("2".to_owned())] {
            assert_eq!(whole.line(), 0, "{whole}");
        }
        for (text, line) in [
            ("version = 4\n[[package]]\nname = \"open\n", 3),
            ("version = 4\n[[package]]\nname = \"a\"\nname = \"b\"\n", 4),
        ] {
            assert!(
                matches!(read(text), Err(Error::Unparsed { line: at, .. }) if at == line),
                "{text:?}: {:?}",
                read(text)
            );
        }
    }

    /// Requirement: every name and version a reader of the lock gets makes
    /// one folder and one address (decision 0045). Technique: equivalence
    /// partitioning over a package's name and version -- a part of a path,
    /// a separator, a space, a quote, a version's own characters. Oracle:
    /// specification -- a crate's name is ASCII letters, digits, `-` and
    /// `_`, its version ASCII letters, digits, `.`, `-` and `+`: anything
    /// else refused, naming both.
    #[test]
    fn a_package_s_name_and_version_make_one_folder_and_one_address() {
        let lock = |name: &str, version: &str| {
            read(&format!(
                "version = 4\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n"
            ))
        };
        for (name, version) in [("a_b-C9", "0.25.22+spec-1.1.0"), ("a", "1.0.0-alpha.1")] {
            assert!(lock(name, version).is_ok(), "{name} {version}");
        }
        for (name, version) in [
            ("..", "1"),
            ("a/b", "1"),
            ("a b", "1"),
            ("a.b", "1"),
            ("a", "1/2"),
            ("a", "1 (x)"),
            ("a", "../1"),
            ("a\\\"b", "1"),
        ] {
            assert_eq!(
                lock(name, version),
                Err(Error::Unnamed {
                    name: name.replace("\\\"", "\""),
                    version: version.to_owned()
                }),
                "{name} {version}"
            );
        }
        assert_eq!(
            Error::Unnamed {
                name: "a/b".to_owned(),
                version: "1".to_owned()
            }
            .to_string(),
            "\"a/b\" \"1\" is no crate's name and version: a name is ASCII letters, digits, '-' \
             and '_', a version ASCII letters, digits, '.', '-' and '+', so that each names one \
             folder and one address"
        );
        let unnamed = Error::Unnamed {
            name: "a/b".to_owned(),
            version: "1".to_owned(),
        };
        assert_eq!(unnamed.line(), 0);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: a lock is read whole (decision 0159). Technique:
        /// property, over any text and over
        /// locks of packages drawn by name and version. Oracle: the reader
        /// never panics, and a lock Cargo's shape writes is read back
        /// package by package.
        #[test]
        fn a_lock_is_read_back_package_by_package(
            packages in proptest::collection::btree_set(("[a-z][a-z0-9_-]{0,8}", "[0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2}"), 0..8),
            noise in "(?s).{0,200}",
        ) {
            let mut text = String::from("version = 4\n");
            for (name, version) in &packages {
                // Writing into a String cannot fail.
                let _ = write!(text, "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n");
            }
            let read_back: Vec<(String, String)> = read(&text)
                .map_err(|error| atomos_error::said(&error))
                .map_or_else(
                    |_| Vec::new(),
                    |lock| {
                        lock.packages
                            .into_iter()
                            .map(|package| (package.name, package.version))
                            .collect()
                    },
                );
            proptest::prop_assert_eq!(read_back, packages.into_iter().collect::<Vec<_>>());
            let _ = read(&noise);
        }
    }
}
