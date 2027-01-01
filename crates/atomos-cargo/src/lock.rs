// SPDX-License-Identifier: Apache-2.0

//! What `Cargo.lock` pins: every package of a build, its version, where it
//! comes from, the checksum of its archive and what it depends on. The
//! workspace's one reader of a lock (the coordinator's ruling of
//! 2026-12-27): the cache epochs take in the versions of exactly the crates
//! a build links from it (decision 0159), the CI's driver folds, compares
//! and watches locks with it, conformance judges a lock's graph by it, and
//! `atomos-ecosystem` pins the crates a build fetches from it.
//!
//! **Strict.** Every line is one cargo writes into a lock of form 3 or 4 --
//! a comment, the form's version, a package's header, its `name`,
//! `version`, `source` and `checksum`, its `dependencies` one a line,
//! each as cargo names it, and the `[[patch.unused]]` cargo keeps of a
//! patch nothing uses -- word for word as cargo writes it, and anything
//! else is refused with its line ([`Malformed`]). A lock that read one way
//! here and another way to cargo could hide a package from the crates a
//! build fetches, or from the graph an epoch is made of. A caller that
//! needs less takes less from the same [`Lock`]: one reading, never a
//! lenient second one beside it.

/// This reader's own source, as a program was built from it: the
/// advisories' snapshot reads an adopted crate's lock with it, so a program
/// that acts by the snapshot holds it too, to say whether a checkout's
/// reader is the one it was built from (`atomos_ci::schedule::CODE`).
pub const SOURCE: &[u8] = include_bytes!("lock.rs");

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
    /// What stands before its first package, as cargo wrote it: its
    /// comment, its form's version and the empty lines after them -- the
    /// whole text where it pins no package -- so that a merge writes it
    /// back as it was and no reader looks at the file a second time.
    pub head: String,
    /// The packages a build resolves.
    pub packages: Vec<Package>,
    /// The patches nothing uses (`[[patch.unused]]`): cargo keeps them so
    /// that its next resolution remembers them, and no build fetches or
    /// compiles one.
    pub unused: Vec<Package>,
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

atomos_error::error! {
    /// Why a lock does not read: each says its line, counting from one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// A lock of a form this does not read.
        #[error("line {line} names a lock of version {found}, and this reads 3 and 4")]
        Version {
            /// The line.
            line: usize,
            /// The version it names.
            found: String,
        },
        /// A lock that does not say its form before its first package.
        #[error("it says no version of its form before its first package, as cargo writes it")]
        Unversioned,
        /// A line that is not one cargo writes into a lock of these forms.
        #[error("line {0} is not one cargo writes into a lock")]
        Line(usize),
        /// A list of dependencies the file does not close.
        #[error("the list of dependencies at line {0} is not closed")]
        Unclosed(usize),
        /// A package without its name or version, or with one that is no name.
        #[error("the package ending at line {0} has no name and version that read as such")]
        Unnamed(usize),
    }
}

impl Malformed {
    /// The line it is of, counting from one: the first for a lock that
    /// names no form.
    #[must_use]
    pub fn line(&self) -> usize {
        match self {
            Self::Version { line, .. }
            | Self::Line(line)
            | Self::Unclosed(line)
            | Self::Unnamed(line) => *line,
            Self::Unversioned => 1,
        }
    }
}

/// Which list a package's header opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum List {
    /// `[[package]]`.
    Packages,
    /// `[[patch.unused]]`.
    Unused,
}

/// A package being read: its list, the line of its header, and its fields.
struct Open {
    list: List,
    package: Package,
    /// Which of `name`, `version`, `source`, `checksum` and `dependencies`
    /// it has said, so that none is said twice.
    said: Vec<&'static str>,
}

/// The packages `text`, a `Cargo.lock`, pins.
///
/// # Errors
///
/// [`Malformed`]: a form this does not read or none, a line cargo would not
/// write, a list left open, a package without a name or version that reads
/// as one.
pub fn read(text: &str) -> Result<Lock, Malformed> {
    let mut lock = Lock::default();
    let mut open: Option<Open> = None;
    let mut versioned = false;
    // Where the list of dependencies being read began.
    let mut begun = None;
    // The last line that said something: where a package ends.
    let mut last = 0;
    // Whether the head is taken.
    let mut headed = false;
    for (number, starts, line) in numbered(text) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let ended = std::mem::replace(&mut last, number);
        if begun.is_some() {
            // `dependencies = [`, a dependency a line, then `]`.
            if line == "]" {
                begun = None;
            } else if let (Some(named), Some(open)) = (dependency(line), open.as_mut()) {
                // A list is only ever begun inside a package.
                open.package.dependencies.push(named.to_owned());
            } else {
                return Err(Malformed::Line(number));
            }
            continue;
        }
        let opened = match line {
            "[[package]]" => Some(List::Packages),
            "[[patch.unused]]" => Some(List::Unused),
            _ => None,
        };
        if let Some(list) = opened {
            if !versioned {
                return Err(Malformed::Unversioned);
            }
            if !headed {
                text.get(..starts)
                    .unwrap_or_default()
                    .clone_into(&mut lock.head);
                headed = true;
            }
            if let Some(done) = open.take() {
                closed(&mut lock, done, ended)?;
            }
            open = Some(Open {
                list,
                package: Package::default(),
                said: Vec::new(),
            });
            continue;
        }
        let Some((key, value)) = line.split_once(" = ") else {
            return Err(Malformed::Line(number));
        };
        let Some(open) = open.as_mut() else {
            match key {
                "version" if !versioned && ["3", "4"].contains(&value) => versioned = true,
                "version" if !versioned => {
                    return Err(Malformed::Version {
                        line: number,
                        found: value.to_owned(),
                    });
                }
                _ => return Err(Malformed::Line(number)),
            }
            continue;
        };
        let field = FIELDS
            .into_iter()
            .find(|field| *field == key)
            .filter(|field| !open.said.contains(field))
            .ok_or(Malformed::Line(number))?;
        open.said.push(field);
        if field == "dependencies" {
            if value != "[" {
                return Err(Malformed::Line(number));
            }
            begun = Some(number);
            continue;
        }
        let quoted = basic_string(value).ok_or(Malformed::Line(number))?;
        let package = &mut open.package;
        match field {
            "name" => quoted.clone_into(&mut package.name),
            "version" => quoted.clone_into(&mut package.version),
            "source" => package.source = Some(quoted.to_owned()),
            _ => package.checksum = Some(quoted.to_owned()),
        }
    }
    if let Some(line) = begun {
        return Err(Malformed::Unclosed(line));
    }
    if !versioned {
        return Err(Malformed::Unversioned);
    }
    if !headed {
        text.clone_into(&mut lock.head);
    }
    if let Some(done) = open {
        closed(&mut lock, done, last)?;
    }
    Ok(lock)
}

/// Each line of `text` as `str::lines` has it -- without its `\n` or
/// `\r\n` -- with its number, counting from one, and where it starts.
fn numbered(text: &str) -> impl Iterator<Item = (usize, usize, &str)> {
    text.split_inclusive('\n')
        .enumerate()
        .scan(0, |offset, (at, piece)| {
            let starts = *offset;
            *offset += piece.len();
            let line = piece
                .strip_suffix('\n')
                .map_or(piece, |line| line.strip_suffix('\r').unwrap_or(line));
            Some((at + 1, starts, line))
        })
}

/// The keys of a package, as cargo writes them.
const FIELDS: [&str; 5] = ["name", "version", "source", "checksum", "dependencies"];

/// The package `open`, read to `ending`, put into its list of `lock`.
fn closed(lock: &mut Lock, open: Open, ending: usize) -> Result<(), Malformed> {
    let Open { list, package, .. } = open;
    if !is_named(&package.name, &package.version) {
        return Err(Malformed::Unnamed(ending));
    }
    match list {
        List::Packages => lock.packages.push(package),
        List::Unused => lock.unused.push(package),
    }
    Ok(())
}

/// The text of `value`, a TOML basic string as cargo writes one into a
/// lock: the one reading of a basic string ([`crate::configuration`]'s),
/// and no control character either, which cargo would have escaped.
fn basic_string(value: &str) -> Option<&str> {
    crate::configuration::basic_string(value).filter(|inner| !inner.contains(char::is_control))
}

/// The dependency `line` names, if it is one of a list as cargo writes it:
/// ` "name",`, ` "name version",` or ` "name version (source)",`.
fn dependency(line: &str) -> Option<&str> {
    let named = line
        .strip_prefix(' ')
        .and_then(|line| line.strip_suffix(','))
        .and_then(basic_string)?;
    let mut words = named.splitn(3, ' ');
    let name = words.next().unwrap_or_default();
    let version = words.next();
    let source = words.next();
    let sourced = source.is_none_or(|source| {
        source
            .strip_prefix('(')
            .and_then(|source| source.strip_suffix(')'))
            .is_some_and(|source| !source.is_empty() && !source.contains([' ', '(', ')']))
    });
    (is_named(name, version.unwrap_or("0")) && sourced).then_some(named)
}

/// Whether `name` and `version` are a crate's name and version, as a folder
/// can be named after them: no part of a path, nothing empty.
fn is_named(name: &str, version: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        && !version.is_empty()
        && version.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-' || byte == b'+'
        })
}

#[cfg(test)]
mod tests {
    use super::{Lock, Malformed, Package, read};

    /// crates.io, as a lock names it.
    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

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
        source = \"registry+crates-io\"\n";

    fn lock() -> Lock {
        read(LOCK).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// A package of a lock, as cargo writes one.
    fn package(name: &str, version: &str, more: &str) -> String {
        format!("[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n{more}\n")
    }

    /// A lock of form 4 holding `packages`: its first package's header at
    /// line 3.
    fn locked(packages: &str) -> String {
        format!("version = 4\n\n{packages}")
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
        assert_eq!(lock.unused, Vec::<Package>::new());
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
    fn the_workspace_s_locks_read_whole() {
        for (path, text) in [
            ("Cargo.lock", include_str!("../../../Cargo.lock")),
            ("fuzz/Cargo.lock", include_str!("../../../fuzz/Cargo.lock")),
        ] {
            let lock =
                read(text).unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
            assert!(lock.packages.len() > 100, "{path}: {}", lock.packages.len());
            assert!(
                lock.packages
                    .iter()
                    .any(|package| package.source.as_deref() == Some(CRATES_IO)
                        && package.checksum.as_ref().is_some_and(|sum| sum.len() == 64)),
                "{path}"
            );
            assert!(
                lock.packages.iter().any(|package| package.source.is_none()),
                "{path}: the workspace's own"
            );
        }
    }

    #[test]
    fn what_cargo_writes_besides_packages_reads_as_cargo_wrote_it() {
        let git = "git+https://example.org/a?branch=main#0123abcd";
        let text = locked(&format!(
            "{}{}[[patch.unused]]\nname = \"b\"\nversion = \"2.0.0\"\nsource = \"{git}\"\n",
            package("a", "1.0.0", &format!("source = \"{CRATES_IO}\"")),
            package(
                "c",
                "0.1.0",
                &format!("dependencies = [\n \"a 1.0.0 ({CRATES_IO})\",\n]")
            ),
        ));
        let lock = read(&text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(lock.packages.len(), 2);
        assert_eq!(lock.packages[0].source.as_deref(), Some(CRATES_IO));
        assert_eq!(lock.resolve(&lock.packages[1].dependencies[0]), Some(0));
        assert_eq!(
            lock.unused,
            [Package {
                name: "b".to_owned(),
                version: "2.0.0".to_owned(),
                source: Some(git.to_owned()),
                checksum: None,
                dependencies: Vec::new(),
            }]
        );
        assert_eq!(lock.head, "version = 4\n\n", "the head as cargo wrote it");
        let headed = format!("# Cargo's comment.\r\n{text}");
        assert_eq!(
            read(&headed).map(|lock| lock.head),
            Ok("# Cargo's comment.\r\nversion = 4\n\n".to_owned())
        );
        assert_eq!(
            read("version = 3\n"),
            Ok(Lock {
                head: "version = 3\n".to_owned(),
                ..Lock::default()
            }),
            "form 3, whose head is the whole text"
        );
    }

    #[test]
    fn a_lock_of_another_form_or_with_a_stray_line_is_refused() {
        let refused = read("version = 1\n").expect_err("form 1");
        assert_eq!(
            refused,
            Malformed::Version {
                line: 1,
                found: "1".to_owned()
            }
        );
        assert_eq!(refused.line(), 1);
        assert_eq!(
            refused.to_string(),
            "line 1 names a lock of version 1, and this reads 3 and 4"
        );
        for unversioned in ["", "# a comment\n", "[[package]]\nname = \"a\"\n"] {
            let refused = read(unversioned).expect_err(unversioned);
            assert_eq!(refused, Malformed::Unversioned, "{unversioned:?}");
            assert_eq!(refused.line(), 1);
            assert!(
                refused.to_string().contains("no version"),
                "{}",
                atomos_error::said(&refused)
            );
        }
        for (text, line) in [
            (locked("what\n"), 3),
            (locked("[metadata]\n"), 3),
            (locked("version = 4\n"), 3),
            (locked("[[patch]]\n"), 3),
            ("  version = 4\n".to_owned(), 1),
            (locked(&package("a", "1", "unknown = \"x\"")), 6),
            (locked(&package("a", "1", "replace = \"b 1\"")), 6),
            (locked(&package("a", "1", "name = \"b\"")), 6),
            (
                locked(&package("a", "1", "dependencies = [\n]\ndependencies = [")),
                8,
            ),
            (locked("[[package]]\nname = a\n"), 4),
            (locked("[[package]]\nname = \"a\" # note\n"), 4),
            (locked("[[package]]\nname = \"a\\\"\"\n"), 4),
            (locked("[[package]]\nname = \"a\u{1b}\"\n"), 4),
            (locked(&package("a", "1", "dependencies = [\"b\"]")), 6),
            ("name = \"a\"\n".to_owned(), 1),
        ] {
            let refused = read(&text).expect_err(&text);
            assert_eq!(refused, Malformed::Line(line), "{text:?}");
            assert_eq!(refused.line(), line);
            assert_eq!(
                refused.to_string(),
                format!("line {line} is not one cargo writes into a lock")
            );
        }
    }

    #[test]
    fn a_list_of_dependencies_reads_as_cargo_writes_it_or_is_refused() {
        let list = |entries: &str| {
            locked(&package(
                "a",
                "1",
                &format!("dependencies = [\n{entries}]\n[[package]]\nname = \"hidden\""),
            ))
        };
        for written in [
            " \"b\",\n",
            " \"b 1.0.0\",\n",
            " \"b 1.0.0 (git+https://example.org/b#0123)\",\n",
        ] {
            assert_eq!(
                read(&list(written)),
                Err(Malformed::Unnamed(10)),
                "{written:?}: read on, to the package that hides nothing"
            );
        }
        for stray in [
            " \"b\"]\n",
            "] # note\n ",
            "\"b\",\n",
            " \"b\"\n",
            " \"b \",\n",
            " \"b 1 x\",\n",
            " \"b 1 ()\",\n",
            " \"b 1 (a b)\",\n",
            " \"../b\",\n",
            " \"b\", \"c\",\n",
        ] {
            assert_eq!(
                read(&list(stray)),
                Err(Malformed::Line(7)),
                "{stray:?}: nothing after it is hidden from atomos"
            );
        }
        let open = locked(&package("a", "1", "dependencies = [\n \"b\","));
        let refused = read(&open).expect_err("open");
        assert_eq!(refused, Malformed::Unclosed(6));
        assert_eq!(refused.line(), 6);
        assert_eq!(
            refused.to_string(),
            "the list of dependencies at line 6 is not closed"
        );
    }

    #[test]
    fn a_package_without_a_name_and_version_that_read_as_such_is_refused() {
        assert_eq!(
            read(&locked("[[package]]\nname = \"a\"\n[[package]]\n")),
            Err(Malformed::Unnamed(4))
        );
        let refused = read(&locked("[[package]]\nversion = \"1\"\n")).expect_err("unnamed");
        assert_eq!(refused, Malformed::Unnamed(4));
        assert_eq!(refused.line(), 4);
        assert_eq!(
            refused.to_string(),
            "the package ending at line 4 has no name and version that read as such"
        );
        for (name, version) in [("../a", "1"), ("a", "1/2"), ("", "1"), ("a", "")] {
            assert_eq!(
                read(&locked(&package(name, version, ""))),
                Err(Malformed::Unnamed(5)),
                "{name} {version}"
            );
        }
        assert_eq!(
            read(&locked("[[patch.unused]]\nname = \"a\"\n")),
            Err(Malformed::Unnamed(4)),
            "an unused patch is held to its name too"
        );
    }
}
