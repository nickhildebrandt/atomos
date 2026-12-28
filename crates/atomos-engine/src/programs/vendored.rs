// SPDX-License-Identifier: Apache-2.0

//! The crates the workspace's `Cargo.lock` pins, as cargo reads them where it
//! reaches no network: a directory of their sources, each beside the
//! checksum the lock file names for it (cargo's "directory source").
//!
//! - **Which crates**: every package `Cargo.lock` takes from crates.io,
//!   by name, version and SHA-256 -- every one, whatever platform it is for,
//!   since cargo resolves the whole graph before it builds a part of it. A
//!   package of the workspace has no source and is no crate fetched. A
//!   package from anywhere else -- a git repository, another registry -- is
//!   refused: nothing pins its bytes.
//! - **Each crate** is fetched from where crates.io serves its `.crate`,
//!   held to the SHA-256 the lock file names, and kept in the blob store by
//!   it -- the downloads every build shares. Nothing signs crates.io's
//!   files; the lock file is the pin, committed with the source and
//!   reviewed with it, as an index's hash is for a Debian package.
//! - **Laid** as `cargo vendor` lays them: the `.crate` unpacked under a
//!   folder of its own, `<name>-<version>`, with a `.cargo-checksum.json`
//!   that names the checksum, which cargo holds to the lock file's. The
//!   files' own checksums are left out: the whole `.crate` was held to its
//!   hash before a byte of it was unpacked.

use std::collections::BTreeMap;

use atomos_archive_decoder::{Bounds, Decoder, Gzip, PRESET_MEMORY};
use atomos_modulekit::rootfs::Entry;

use super::Error;
use crate::run::Download;
use crate::store::Cache;

/// crates.io, as a lock file names it as the source of a package.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// Where crates.io serves every crate's `.crate`, by name and version.
pub const CRATES: &str = atomos_oci::bases::CRATES;

/// The largest `.crate` fetched: the largest the workspace pins is three
/// mebibytes.
const LARGEST_CRATE: u64 = 64 << 20;

/// The most one crate may hold unpacked.
const LARGEST_UNPACKED: u64 = 512 << 20;

/// One crate a lock file pins.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Locked {
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// The SHA-256 of its `.crate`, in lower-case hexadecimal.
    pub checksum: String,
}

impl Locked {
    /// Its folder among the crates, as `cargo vendor` names it.
    #[must_use]
    pub fn folder(&self) -> String {
        format!("{}-{}", self.name, self.version)
    }
}

/// Why a lock file does not read: each says the line, counting from one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A lock file of a form this does not read.
    #[error("it is a lock file of version {0}, and this reads 3 and 4")]
    Version(String),
    /// A lock file that does not say its form before its first package.
    #[error("it says no version of its form before its first package, as cargo writes it")]
    Unversioned,
    /// A line that is not one cargo writes into a lock file of these forms.
    #[error("line {0} is not one cargo writes into a lock file")]
    Line(usize),
    /// A list of dependencies the file does not close.
    #[error("the list of dependencies at line {0} is not closed")]
    Unclosed(usize),
    /// A package without its name or version, or with one that is no name.
    #[error("the package ending at line {0} has no name and version that read as such")]
    Unnamed(usize),
    /// A package from a source nothing pins.
    #[error(
        "{name} {version} comes from {origin}: atomos builds only from crates.io, whose files the \
         lock file pins by checksum"
    )]
    Unpinned {
        /// Its name.
        name: String,
        /// Its version.
        version: String,
        /// Where the lock file says it comes from.
        origin: String,
    },
    /// A crate from crates.io without a checksum that reads.
    #[error("{name} {version} has no SHA-256 that reads as one")]
    Unsummed {
        /// Its name.
        name: String,
        /// Its version.
        version: String,
    },
}

/// The crates `text`, a `Cargo.lock`, takes from crates.io: each once, in the
/// lock file's order.
///
/// Strict: every line is one cargo writes -- a comment, the form's version,
/// a package's header, its `name`, `version`, `source` and `checksum`, its
/// `dependencies` one a line, each as cargo names it -- word for word as
/// cargo writes it, and anything else is refused. A lock file that read
/// one way here and another way to cargo could hide a package from the
/// crates fetched.
///
/// # Errors
///
/// [`Malformed`]: a version this does not read or none, a line cargo would
/// not write, a list left open, a package without a name, one from another
/// source, or one without a checksum.
pub fn read(text: &str) -> Result<Vec<Locked>, Malformed> {
    let mut crates = Vec::new();
    let mut package: Option<BTreeMap<&str, &str>> = None;
    let mut versioned = false;
    // Where the list of dependencies being read began.
    let mut begun = None;
    // The last line that said something: where a package ends.
    let mut last = 0;
    for (at, line) in text.lines().enumerate() {
        let number = at + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let ended = std::mem::replace(&mut last, number);
        if begun.is_some() {
            // `dependencies = [`, a dependency a line, then `]`.
            if line == "]" {
                begun = None;
            } else if !dependency(line) {
                return Err(Malformed::Line(number));
            }
            continue;
        }
        if line == "[[package]]" {
            if !versioned {
                return Err(Malformed::Unversioned);
            }
            if let Some(done) = package.take() {
                crates.extend(crate_of(&done, ended)?);
            }
            package = Some(BTreeMap::new());
            continue;
        }
        let Some((key, value)) = line.split_once(" = ") else {
            return Err(Malformed::Line(number));
        };
        match (&mut package, key) {
            (None, "version") if !versioned && ["3", "4"].contains(&value) => versioned = true,
            (None, "version") if !versioned => return Err(Malformed::Version(value.to_owned())),
            (Some(_), "dependencies") if value == "[" => begun = Some(number),
            (Some(fields), "name" | "version" | "source" | "checksum") => {
                let quoted = super::basic_string(value).ok_or(Malformed::Line(number))?;
                if fields.insert(key, quoted).is_some() {
                    return Err(Malformed::Line(number));
                }
            }
            _ => return Err(Malformed::Line(number)),
        }
    }
    if let Some(line) = begun {
        return Err(Malformed::Unclosed(line));
    }
    if !versioned {
        return Err(Malformed::Unversioned);
    }
    if let Some(done) = package {
        crates.extend(crate_of(&done, last)?);
    }
    Ok(crates)
}

/// Whether `line` is one dependency of a list as cargo writes it: ` "name",`,
/// ` "name version",` or ` "name version (source)",`.
fn dependency(line: &str) -> bool {
    let Some(named) = line
        .strip_prefix(' ')
        .and_then(|line| line.strip_suffix(','))
        .and_then(super::basic_string)
    else {
        return false;
    };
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
    is_named(name, version.unwrap_or("0")) && sourced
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

/// The crate one package of a lock file is -- none for one of the workspace,
/// which has no source -- the package ending at line `ending`.
fn crate_of(fields: &BTreeMap<&str, &str>, ending: usize) -> Result<Option<Locked>, Malformed> {
    let (Some(name), Some(version)) = (fields.get("name"), fields.get("version")) else {
        return Err(Malformed::Unnamed(ending));
    };
    if !is_named(name, version) {
        return Err(Malformed::Unnamed(ending));
    }
    let Some(source) = fields.get("source") else {
        return Ok(None);
    };
    if *source != CRATES_IO {
        return Err(Malformed::Unpinned {
            name: (*name).to_owned(),
            version: (*version).to_owned(),
            origin: (*source).to_owned(),
        });
    }
    match fields.get("checksum") {
        Some(checksum) if super::sha256_like(checksum) => Ok(Some(Locked {
            name: (*name).to_owned(),
            version: (*version).to_owned(),
            checksum: (*checksum).to_owned(),
        })),
        _ => Err(Malformed::Unsummed {
            name: (*name).to_owned(),
            version: (*version).to_owned(),
        }),
    }
}

/// Why a crate could not be laid.
#[derive(Debug, thiserror::Error)]
pub enum Unlaid {
    /// It could not be had as the lock file names it.
    #[error(transparent)]
    Unheld(super::Unheld),
    /// It did not unpack.
    #[error(transparent)]
    Unpacked(super::Unpacked),
}

/// Every crate of `crates`, its files by path below the directory of them:
/// each from the blob store where an earlier build kept it, else fetched
/// with `download` from `from`, held to its checksum, and unpacked under its
/// folder with the file that names the checksum to cargo.
///
/// # Errors
///
/// [`Error::Crate`], naming the crate that could not be had, did not hold
/// or did not unpack.
pub fn laid(
    crates: &[Locked],
    from: &str,
    (cache, download): (&Cache, &Download<'_>),
) -> Result<BTreeMap<String, Entry>, Error> {
    let mut files = BTreeMap::new();
    for locked in crates {
        let refused = |why: Unlaid| Error::Crate {
            name: locked.name.clone(),
            version: locked.version.clone(),
            why,
        };
        let url = format!(
            "{from}/{}/{}-{}.crate",
            locked.name, locked.name, locked.version
        );
        let bytes = super::held(cache, download, &url, &locked.checksum, LARGEST_CRATE)
            .map_err(|why| refused(Unlaid::Unheld(why)))?;
        let folder = locked.folder();
        let mut left = LARGEST_UNPACKED;
        // Its members to their bound, and a mebibyte for the tar's own
        // records; a crate that decodes past them is refused, never cut.
        let bounds = Bounds {
            expanded_bytes: LARGEST_UNPACKED + (1 << 20),
            memory_bytes: PRESET_MEMORY,
        };
        let gzip = Decoder::new(Gzip, bytes.as_slice(), bounds);
        let members = super::tarball(gzip, &folder, &mut left)
            .map_err(|why| refused(Unlaid::Unpacked(why)))?;
        files.insert(folder.clone(), Entry::directory(0o755));
        for (path, entry) in members {
            files.insert(format!("{folder}/{path}"), entry);
        }
        files.insert(
            format!("{folder}/.cargo-checksum.json"),
            Entry::file(
                format!("{{\"files\":{{}},\"package\":\"{}\"}}", locked.checksum),
                0o644,
            ),
        );
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_modulekit::rootfs::Content;

    use super::{CRATES_IO, Locked, Malformed, laid, read};
    use crate::programs::Error;
    use crate::programs::tests::{fixture, serving};
    use crate::store::Cache;

    #[test]
    fn every_crate_is_laid_below_its_folder_beside_its_checksum() {
        let locked = [Locked {
            name: "tiny".to_owned(),
            version: "1.0.0".to_owned(),
            checksum: atomos_hexadecimal::encode(atomos_cryptography::digest::sha256(&fixture(
                "crates/tiny/tiny-1.0.0.crate",
            ))),
        }];
        let download = serving(BTreeMap::from([(
            "https://crates.test/crates/tiny/tiny-1.0.0.crate".to_owned(),
            fixture("crates/tiny/tiny-1.0.0.crate"),
        )]));
        let files = laid(
            &locked,
            "https://crates.test/crates",
            (&Cache::none(), &download),
        )
        .expect("laid");
        assert_eq!(
            files.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "tiny-1.0.0",
                "tiny-1.0.0/.cargo-checksum.json",
                "tiny-1.0.0/Cargo.toml",
                "tiny-1.0.0/src",
                "tiny-1.0.0/src/lib.rs",
            ]
        );
        assert_eq!(
            files["tiny-1.0.0/.cargo-checksum.json"].content,
            Content::File(
                format!("{{\"files\":{{}},\"package\":\"{}\"}}", locked[0].checksum).into_bytes()
            )
        );
    }

    #[test]
    fn a_crate_that_is_not_the_one_pinned_or_does_not_unpack_is_refused_by_name() {
        let other = Locked {
            name: "tiny".to_owned(),
            version: "1.0.0".to_owned(),
            checksum: "0".repeat(64),
        };
        let download = serving(BTreeMap::from([(
            "https://crates.test/crates/tiny/tiny-1.0.0.crate".to_owned(),
            fixture("crates/tiny/tiny-1.0.0.crate"),
        )]));
        let Err(Error::Crate { name, version, why }) = laid(
            std::slice::from_ref(&other),
            "https://crates.test/crates",
            (&Cache::none(), &download),
        ) else {
            panic!("refused");
        };
        assert_eq!((name.as_str(), version.as_str()), ("tiny", "1.0.0"));
        assert!(
            why.to_string().contains("has the SHA-256"),
            "{}",
            atomos_error::said(&why)
        );
        assert!(
            matches!(
                why,
                super::Unlaid::Unheld(crate::programs::Unheld::Mismatched { .. })
            ),
            "{}",
            atomos_error::said(&why)
        );
        let broken = Locked {
            checksum: atomos_hexadecimal::encode(atomos_cryptography::digest::sha256(b"not gzip")),
            ..other
        };
        let download = serving(BTreeMap::from([(
            "https://crates.test/crates/tiny/tiny-1.0.0.crate".to_owned(),
            b"not gzip".to_vec(),
        )]));
        let Err(Error::Crate { why, .. }) = laid(
            &[broken],
            "https://crates.test/crates",
            (&Cache::none(), &download),
        ) else {
            panic!("refused");
        };
        assert!(
            why.to_string().starts_with("it does not read"),
            "{}",
            atomos_error::said(&why)
        );
        assert!(
            matches!(
                why,
                super::Unlaid::Unpacked(crate::programs::Unpacked::Unreadable(_))
            ),
            "{}",
            atomos_error::said(&why)
        );
    }

    /// A package of a lock file, as cargo writes one.
    fn package(name: &str, version: &str, more: &str) -> String {
        format!("[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n{more}\n")
    }

    /// A lock file of form 4 holding `packages`: its first package's header
    /// at line 3.
    fn locked(packages: &str) -> String {
        format!("version = 4\n\n{packages}")
    }

    #[test]
    fn a_lock_file_names_every_crate_from_crates_io_and_none_of_the_workspace() {
        let checksum = "0".repeat(64);
        let text = format!(
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual \
             editing.\nversion = 4\n\n{}{}{}",
            package(
                "aead",
                "0.6.0",
                &format!(
                    "source = \"{CRATES_IO}\"\nchecksum = \"{checksum}\"\ndependencies = [\n \
                     \"crypto-common\",\n \"libc 0.2.180\",\n \"getrandom 0.3.4 \
                     ({CRATES_IO})\",\n]"
                )
            ),
            package("atomos-init", "0.1.0", "dependencies = [\n \"libc\",\n]"),
            package(
                "libc",
                "0.2.180",
                &format!("source = \"{CRATES_IO}\"\nchecksum = \"{checksum}\"")
            ),
        );
        let read = read(&text).expect("it reads");
        assert_eq!(
            read,
            [
                Locked {
                    name: "aead".to_owned(),
                    version: "0.6.0".to_owned(),
                    checksum: checksum.clone(),
                },
                Locked {
                    name: "libc".to_owned(),
                    version: "0.2.180".to_owned(),
                    checksum,
                },
            ]
        );
        assert_eq!(read[1].folder(), "libc-0.2.180");
        let workspace = super::read(include_str!("../../../../Cargo.lock")).expect("ours reads");
        assert!(workspace.len() > 100, "{}", workspace.len());
        assert_eq!(super::read("version = 3\n"), Ok(Vec::new()), "form 3");
    }

    #[test]
    fn a_lock_file_of_another_form_or_with_a_stray_line_is_refused() {
        assert_eq!(
            read("version = 1\n"),
            Err(Malformed::Version("1".to_owned()))
        );
        for unversioned in ["", "# a comment\n", "[[package]]\nname = \"a\"\n"] {
            let refused = read(unversioned).expect_err(unversioned);
            assert_eq!(refused, Malformed::Unversioned, "{unversioned:?}");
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
            (locked("[[patch.unused]]\n"), 3),
            ("  version = 4\n".to_owned(), 1),
            (locked(&package("a", "1", "unknown = \"x\"")), 6),
            (locked(&package("a", "1", "name = \"b\"")), 6),
            (locked("[[package]]\nname = a\n"), 4),
            (locked("[[package]]\nname = \"a\" # note\n"), 4),
            (locked("[[package]]\nname = \"a\\\"\"\n"), 4),
            (locked(&package("a", "1", "dependencies = [\"b\"]")), 6),
            ("name = \"a\"\n".to_owned(), 1),
        ] {
            let refused = read(&text).expect_err(&text);
            assert_eq!(refused, Malformed::Line(line), "{text:?}");
            assert_eq!(
                refused.to_string(),
                format!("line {line} is not one cargo writes into a lock file")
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
        for (stray, line) in [
            (" \"b\"]\n", 7),
            ("] # note\n ", 7),
            ("\"b\",\n", 7),
            (" \"b\"\n", 7),
            (" \"b \",\n", 7),
            (" \"b 1 x\",\n", 7),
            (" \"b 1 ()\",\n", 7),
            (" \"b 1 (a b)\",\n", 7),
            (" \"../b\",\n", 7),
            (" \"b\", \"c\",\n", 7),
        ] {
            assert_eq!(
                read(&list(stray)),
                Err(Malformed::Line(line)),
                "{stray:?}: nothing after it is hidden from atomos"
            );
        }
        let open = locked(&package("a", "1", "dependencies = [\n \"b\","));
        let refused = read(&open).expect_err("open");
        assert_eq!(refused, Malformed::Unclosed(6));
        assert_eq!(
            refused.to_string(),
            "the list of dependencies at line 6 is not closed"
        );
    }

    #[test]
    fn a_package_without_a_name_or_from_elsewhere_or_unsummed_is_refused() {
        assert_eq!(
            read(&locked("[[package]]\nname = \"a\"\n[[package]]\n")),
            Err(Malformed::Unnamed(4))
        );
        assert_eq!(
            read(&locked("[[package]]\nversion = \"1\"\n")),
            Err(Malformed::Unnamed(4))
        );
        for (name, version) in [("../a", "1"), ("a", "1/2"), ("", "1"), ("a", "")] {
            assert_eq!(
                read(&locked(&package(name, version, ""))),
                Err(Malformed::Unnamed(5)),
                "{name} {version}"
            );
        }
        let git = "git+https://example.org/a#0123";
        assert_eq!(
            read(&locked(&package("a", "1", &format!("source = \"{git}\"")))),
            Err(Malformed::Unpinned {
                name: "a".to_owned(),
                version: "1".to_owned(),
                origin: git.to_owned(),
            })
        );
        for checksum in ["", "checksum = \"abc\""] {
            assert_eq!(
                read(&locked(&package(
                    "a",
                    "1",
                    &format!("source = \"{CRATES_IO}\"\n{checksum}")
                ))),
                Err(Malformed::Unsummed {
                    name: "a".to_owned(),
                    version: "1".to_owned(),
                }),
                "{checksum}"
            );
        }
    }
}
