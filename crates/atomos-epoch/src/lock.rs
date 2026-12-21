// SPDX-License-Identifier: Apache-2.0

//! What `Cargo.lock` pins: every package of a build, its version, where it
//! comes from and what it depends on -- so that an epoch takes in the
//! versions of exactly the crates a build links, rather than of every crate
//! the workspace locks (decision 0159).
//!
//! It reads the shape Cargo writes, version 4: `[[package]]` tables of
//! strings and an array of dependencies. A table of any other kind, or a
//! package without its name or version, is refused with its line.

use crate::toml::{Statement, statements, string, strings};

pub use crate::toml::Error;

/// A package the lock pins.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Package {
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// Where it comes from: a registry or a repository. None for a crate
    /// built from a path -- the workspace's own, or one patched in.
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
/// [`Error`] for a line the reading of TOML cannot place, a table other
/// than `[[package]]`, a key of a package whose value is not the string or
/// the array of strings it must be, and a package without its name or
/// version.
pub fn read(text: &str) -> Result<Lock, Error> {
    let refused = |line: usize, form| Error {
        line,
        text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
        form,
    };
    let mut lock = Lock::default();
    // The package being read, and the line of its header.
    let mut open: Option<(Package, usize)> = None;
    for statement in statements(text)? {
        match statement {
            Statement::Header { names, array, line } => {
                if !array || names != ["package"] {
                    return Err(refused(line, "a table the lock has no use for"));
                }
                if let Some((package, header)) = open.replace((Package::default(), line)) {
                    lock.packages
                        .push(whole(package).ok_or_else(|| refused(header, INCOMPLETE))?);
                }
            }
            Statement::Pair { key, value, line } => {
                let Some((package, _)) = open.as_mut() else {
                    // Before the first package: the lock's own `version`.
                    continue;
                };
                let field = match key.as_slice() {
                    [field] => field.as_str(),
                    _ => continue,
                };
                let wrong = || refused(line, "a package's key whose value is of another kind");
                match field {
                    "name" => string(&value)
                        .ok_or_else(wrong)?
                        .clone_into(&mut package.name),
                    "version" => string(&value)
                        .ok_or_else(wrong)?
                        .clone_into(&mut package.version),
                    "source" => {
                        package.source = Some(string(&value).ok_or_else(wrong)?.to_owned());
                    }
                    "checksum" => {
                        package.checksum = Some(string(&value).ok_or_else(wrong)?.to_owned());
                    }
                    "dependencies" => {
                        package.dependencies = strings(&value)
                            .ok_or_else(wrong)?
                            .into_iter()
                            .map(str::to_owned)
                            .collect();
                    }
                    _ => {}
                }
            }
        }
    }
    if let Some((package, header)) = open {
        lock.packages
            .push(whole(package).ok_or_else(|| refused(header, INCOMPLETE))?);
    }
    Ok(lock)
}

/// What a package without its name or its version is.
const INCOMPLETE: &str = "a package without its name or version";

/// A package read to its end, if it has its name and version.
fn whole(package: Package) -> Option<Package> {
    (!package.name.is_empty() && !package.version.is_empty()).then_some(package)
}

#[cfg(test)]
mod tests {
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
        read(LOCK).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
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

    #[test]
    fn a_lock_of_another_shape_is_refused_with_its_line() {
        for (text, line, form) in [
            ("[metadata]\n", 1, "a table the lock has no use for"),
            ("[[patch.unused]]\n", 1, "a table the lock has no use for"),
            (
                "[[package]]\nname = \"a\"\n\n[[package]]\nname = \"b\"\nversion = \"1\"\n",
                1,
                "a package without its name or version",
            ),
            (
                "[[package]]\nversion = \"1\"\n",
                1,
                "a package without its name or version",
            ),
            (
                "[[package]]\nname = 1\n",
                2,
                "a package's key whose value is of another kind",
            ),
            (
                "[[package]]\nname = \"a\"\nversion = \"1\"\ndependencies = [1]\n",
                4,
                "a package's key whose value is of another kind",
            ),
            (
                "[[package]]\nsource = [\"a\"]\n",
                2,
                "a package's key whose value is of another kind",
            ),
            (
                "[[package]]\nchecksum = true\n",
                2,
                "a package's key whose value is of another kind",
            ),
            (
                "[[package]]\nversion = 1\n",
                2,
                "a package's key whose value is of another kind",
            ),
        ] {
            assert_eq!(
                read(text),
                Err(Error {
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
        // past.
        let lock = read("[[package]]\nname = \"a\"\nversion = \"1\"\nreplace = \"b\"\nx.y = 1\n")
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        assert_eq!(lock.packages.len(), 1);
    }
}
