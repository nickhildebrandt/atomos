// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask compilers <reference> <tree>...`: whether compilers made the
//! same files of the same sources -- the check of the build environment's
//! GCC at every update of its pin (D-20261227-1347-2, as the coordinator
//! ruled it on 2026-12-29 23:12; docs/build/toolchain.md, "The update of the
//! pin").
//!
//! A profile-built compiler is never the same twice, so its own bytes prove
//! nothing; what it makes can be held. Each tree is what one compiler made
//! of the libraries the line builds by it -- glibc with the kernel's
//! headers, GMP, MPFR and libxcrypt, each by its plan -- and the first,
//! `<reference>`, what a compiler of known origin made: a gcc-14 of the same
//! source bootstrapped from the official Clang, without profile and without
//! LTO, which breaks the chain by which a compiler could hand a fault on to
//! its rebuilds (diverse double-compiling, Wheeler). Every entry of every
//! other tree is held to the reference's byte for byte -- a file's bytes, a
//! link's target, a directory -- and none may be added or left out. Where
//! an ELF file differs, each section whose bytes differ is named, read by
//! the one ELF reader ([`atomos_elf::sections`]), so that the function is
//! found from there.
//!
//! One difference fails the check: a compiler that makes other code than
//! the clean one is not taken, whatever the reason, until the difference is
//! explained by its file, its symbol and the smallest source that shows it
//! (measurement 0508).

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_output::Output;

/// The task's name, as `cargo xtask` is asked for it.
pub const TASK: &str = "compilers";

/// The exit code where a tree could not be read: no verdict.
pub const UNREADABLE: u8 = 2;

/// Why a tree could not be compared.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An entry of a tree could not be read.
    #[error("{} could not be read", path.display())]
    Read {
        /// The entry.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// What one entry of a tree is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    /// A directory.
    Directory,
    /// A symbolic link, to its target as written.
    Link(PathBuf),
    /// A file, whose bytes are read when it is compared.
    File,
}

/// Where a tree is not the reference's, by the entry's path below the
/// tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Difference {
    /// An entry the reference's compiler made and this one did not.
    Absent(String),
    /// An entry this compiler made and the reference's did not.
    Added(String),
    /// A file in one tree, a link or a directory in the other.
    Kind(String),
    /// A link to another target.
    Link {
        /// The link.
        path: String,
        /// Its target in the reference.
        reference: PathBuf,
        /// Its target here.
        other: PathBuf,
    },
    /// A file of other bytes, and the sections whose bytes differ where
    /// both are ELF files: none named where it is no ELF file, or where
    /// only its headers differ.
    Bytes {
        /// The file.
        path: String,
        /// The sections that differ, by name, in the reference's order and
        /// then this one's.
        sections: Vec<String>,
    },
}

impl fmt::Display for Difference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent(path) => write!(
                formatter,
                "{path}: made by the reference's compiler and not by this one"
            ),
            Self::Added(path) => write!(formatter, "{path}: made by this compiler alone"),
            Self::Kind(path) => write!(
                formatter,
                "{path}: a file in one tree, a link or a directory in the other"
            ),
            Self::Link {
                path,
                reference,
                other,
            } => write!(
                formatter,
                "{path}: links to {}, where the reference's links to {}",
                other.display(),
                reference.display()
            ),
            Self::Bytes { path, sections } if sections.is_empty() => {
                write!(formatter, "{path}: other bytes")
            }
            Self::Bytes { path, sections } => {
                write!(formatter, "{path}: other bytes in {}", sections.join(", "))
            }
        }
    }
}

/// Every entry below `root`, by its path below it with `/` between its
/// parts, in their order.
fn entries(root: &Path) -> Result<BTreeMap<String, Entry>, Error> {
    let unread = |path: &Path| {
        let path = path.to_path_buf();
        move |source| Error::Read { path, source }
    };
    let mut found = BTreeMap::new();
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((directory, below)) = pending.pop() {
        for each in std::fs::read_dir(&directory).map_err(unread(&directory))? {
            let each = each.map_err(unread(&directory))?;
            let path = each.path();
            let name = format!("{below}{}", each.file_name().to_string_lossy());
            let kind = std::fs::symlink_metadata(&path).map_err(unread(&path))?;
            let entry = if kind.file_type().is_symlink() {
                Entry::Link(std::fs::read_link(&path).map_err(unread(&path))?)
            } else if kind.is_dir() {
                pending.push((path, format!("{name}/")));
                Entry::Directory
            } else {
                Entry::File
            };
            found.insert(name, entry);
        }
    }
    Ok(found)
}

/// The sections of two ELF files whose bytes differ, by name: each section
/// paired with the one of the same name and the same place among those of
/// that name in the other, one without its pair named too. None where
/// either is no ELF file the reader reads.
fn sections_apart(reference: &[u8], other: &[u8]) -> Vec<String> {
    let (Ok(theirs), Ok(ours)) = (atomos_elf::sections(reference), atomos_elf::sections(other))
    else {
        return Vec::new();
    };
    let keyed = |sections: Vec<atomos_elf::Named<'_>>| {
        let mut seen: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        let mut keyed = Vec::new();
        for (name, bytes) in sections {
            let count = seen.entry(name.to_vec()).or_default();
            keyed.push(((name.to_vec(), *count), bytes.to_vec()));
            *count += 1;
        }
        keyed
    };
    let theirs = keyed(theirs);
    let ours = keyed(ours);
    let mut apart: Vec<String> = Vec::new();
    let mut name = |key: &(Vec<u8>, usize)| {
        let text = String::from_utf8_lossy(&key.0).into_owned();
        if !apart.contains(&text) {
            apart.push(text);
        }
    };
    for (key, bytes) in &theirs {
        if ours
            .iter()
            .all(|(other, same)| other != key || same != bytes)
        {
            name(key);
        }
    }
    for (key, _) in &ours {
        if theirs.iter().all(|(other, _)| other != key) {
            name(key);
        }
    }
    apart
}

/// Where the tree at `other` is not the one at `reference`, entry by entry
/// in the order of their paths: the reference's entries first, then those
/// only `other` holds.
///
/// # Errors
///
/// [`Error::Read`] for an entry of either tree that could not be read.
pub fn differences(reference: &Path, other: &Path) -> Result<Vec<Difference>, Error> {
    let theirs = entries(reference)?;
    let ours = entries(other)?;
    let mut found = Vec::new();
    for (path, entry) in &theirs {
        let Some(own) = ours.get(path) else {
            found.push(Difference::Absent(path.clone()));
            continue;
        };
        match (entry, own) {
            (Entry::Directory, Entry::Directory) => {}
            (Entry::Link(reference), Entry::Link(other)) => {
                if reference != other {
                    found.push(Difference::Link {
                        path: path.clone(),
                        reference: reference.clone(),
                        other: other.clone(),
                    });
                }
            }
            (Entry::File, Entry::File) => {
                let read = |root: &Path| {
                    let file = root.join(path);
                    std::fs::read(&file).map_err(|source| Error::Read { path: file, source })
                };
                let (reference, other) = (read(reference)?, read(other)?);
                if reference != other {
                    found.push(Difference::Bytes {
                        path: path.clone(),
                        sections: sections_apart(&reference, &other),
                    });
                }
            }
            _ => found.push(Difference::Kind(path.clone())),
        }
    }
    found.extend(
        ours.keys()
            .filter(|path| !theirs.contains_key(*path))
            .map(|path| Difference::Added(path.clone())),
    );
    Ok(found)
}

/// `cargo xtask compilers <reference> <tree>...`: each tree held to the
/// reference's, each difference a line under the tree's name. Exits 0
/// where every tree is the reference's, 1 where one differs, [`UNREADABLE`]
/// where a tree could not be read, and the usage code without two trees.
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
    let [reference, first, rest @ ..] = arguments else {
        output.error("compilers takes <reference> <tree>...: the trees two compilers or more made");
        return ExitCode::from(crate::task::USAGE);
    };
    let mut text = String::new();
    let mut apart = false;
    for tree in std::iter::once(first).chain(rest) {
        match differences(Path::new(reference), Path::new(tree)) {
            Ok(found) if found.is_empty() => {
                let _ = writeln!(text, "{tree}: the same as {reference}, byte for byte");
            }
            Ok(found) => {
                apart = true;
                let _ = writeln!(text, "{tree}: {} entries not as {reference}'s", found.len());
                for difference in &found {
                    let _ = writeln!(text, "{tree}: {difference}");
                }
            }
            Err(error) => {
                output.error(&atomos_error::said(&error));
                return ExitCode::from(UNREADABLE);
            }
        }
    }
    output.answer(&text);
    if apart {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::process::ExitCode;

    use atomos_output::Output;
    use atomos_testkit::elf::{Builder, SHT_PROGBITS};

    use super::{Difference, Error, UNREADABLE, differences, main};

    /// A library as a compiler leaves it, its code `text`.
    fn library(text: &[u8]) -> Vec<u8> {
        let mut library = Builder::new();
        library
            .section(".text", SHT_PROGBITS, text)
            .section(".rodata", SHT_PROGBITS, b"%s\0")
            .comment("GCC: (Debian 14.2.0-19) 14.2.0");
        library.bytes()
    }

    /// A tree as one build lays it: `usr/lib/libcrypt.so.2.0.0` of the
    /// code `text`, its link, and a header.
    fn laid(root: &Path, text: &[u8]) {
        std::fs::create_dir_all(root.join("usr/lib")).expect("a directory");
        std::fs::create_dir_all(root.join("usr/include")).expect("a directory");
        std::fs::write(root.join("usr/lib/libcrypt.so.2.0.0"), library(text)).expect("a library");
        std::os::unix::fs::symlink("libcrypt.so.2.0.0", root.join("usr/lib/libcrypt.so.2"))
            .expect("a link");
        std::fs::write(
            root.join("usr/include/crypt.h"),
            "char *crypt(const char *, const char *);\n",
        )
        .expect("a header");
    }

    /// The code of `crypt` as the clean compiler made it, and as an altered
    /// one makes it: the same length, one instruction other.
    const CLEAN: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    const ALTERED: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0xb0, 0x01, 0x5d, 0xc3];

    /// Requirement: trees two compilers made of the same sources agree only
    /// byte for byte -- a library whose code an altered compiler changed is
    /// caught and named with its section, every other entry passes (the
    /// coordinator's ruling of 2026-12-29 23:12 on toolchaindebian, item
    /// 3). Technique: breaker. Oracle: the code written into each tree.
    #[test]
    fn an_altered_compiler_is_caught_by_what_it_made() {
        let clean = tempfile::tempdir().expect("a directory of the test's own");
        let again = tempfile::tempdir().expect("a directory of the test's own");
        let altered = tempfile::tempdir().expect("a directory of the test's own");
        laid(clean.path(), CLEAN);
        laid(again.path(), CLEAN);
        laid(altered.path(), ALTERED);
        assert_eq!(
            differences(clean.path(), again.path()).expect("both read"),
            []
        );
        let found = differences(clean.path(), altered.path()).expect("both read");
        assert_eq!(
            found,
            [Difference::Bytes {
                path: "usr/lib/libcrypt.so.2.0.0".to_owned(),
                sections: vec![".text".to_owned()],
            }]
        );
        assert_eq!(
            found[0].to_string(),
            "usr/lib/libcrypt.so.2.0.0: other bytes in .text"
        );
    }

    /// Requirement: a tree is held to the reference's in every entry -- one
    /// left out or added, a link to another target, a file where the
    /// reference has a link, a file that is no ELF file -- each named by
    /// its path; a tree that cannot be read is no verdict. Technique:
    /// decision table, one breaker per kind. Oracle: the entries written.
    #[test]
    fn every_entry_is_held_to_the_reference() {
        let clean = tempfile::tempdir().expect("a directory of the test's own");
        let other = tempfile::tempdir().expect("a directory of the test's own");
        laid(clean.path(), CLEAN);
        laid(other.path(), CLEAN);
        let lib = other.path().join("usr/lib");
        std::fs::remove_file(lib.join("libcrypt.so.2")).expect("the link");
        std::fs::write(lib.join("libcrypt.so.2"), "a copy").expect("a file");
        std::fs::remove_file(other.path().join("usr/include/crypt.h")).expect("the header");
        std::os::unix::fs::symlink("libcrypt.so.2.0.1", lib.join("libcrypt.so")).expect("a link");
        std::os::unix::fs::symlink("crypt", clean.path().join("usr/lib/libcrypt.so"))
            .expect("a link");
        std::fs::write(lib.join("libcrypt.la"), "dlname='libcrypt.so.2'\n").expect("a file");
        std::fs::create_dir_all(clean.path().join("usr/share")).expect("a directory");
        std::fs::write(clean.path().join("usr/share/notes"), "one").expect("a file");
        std::fs::create_dir_all(other.path().join("usr/share")).expect("a directory");
        std::fs::write(other.path().join("usr/share/notes"), "two").expect("a file");
        let found = differences(clean.path(), other.path()).expect("both read");
        assert_eq!(
            found,
            [
                Difference::Absent("usr/include/crypt.h".to_owned()),
                Difference::Link {
                    path: "usr/lib/libcrypt.so".to_owned(),
                    reference: "crypt".into(),
                    other: "libcrypt.so.2.0.1".into(),
                },
                Difference::Kind("usr/lib/libcrypt.so.2".to_owned()),
                Difference::Bytes {
                    path: "usr/share/notes".to_owned(),
                    sections: Vec::new(),
                },
                Difference::Added("usr/lib/libcrypt.la".to_owned()),
            ]
        );
        let said: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "usr/include/crypt.h: made by the reference's compiler and not by this one",
                "usr/lib/libcrypt.so: links to libcrypt.so.2.0.1, where the reference's links to \
                 crypt",
                "usr/lib/libcrypt.so.2: a file in one tree, a link or a directory in the other",
                "usr/share/notes: other bytes",
                "usr/lib/libcrypt.la: made by this compiler alone",
            ]
        );
        let missing = clean.path().join("absent");
        assert!(matches!(
            differences(&missing, other.path()),
            Err(Error::Read { path, .. }) if path == missing
        ));
    }

    /// Requirement: of two ELF files, each section that differs or that
    /// one alone holds is named once, and a file the reader does not read
    /// names none. Technique: example. Oracle: the sections written.
    #[test]
    fn the_sections_apart_are_named_once_each() {
        let mut one = Builder::new();
        one.section(".text", SHT_PROGBITS, CLEAN)
            .section(".text", SHT_PROGBITS, CLEAN);
        let mut two = Builder::new();
        two.section(".text", SHT_PROGBITS, CLEAN)
            .section(".text", SHT_PROGBITS, ALTERED)
            .section(".data", SHT_PROGBITS, b"x");
        assert_eq!(
            super::sections_apart(&one.bytes(), &two.bytes()),
            [".text", ".shstrtab", ".data"]
        );
        assert_eq!(
            super::sections_apart(b"no ELF file", &two.bytes()),
            Vec::<String>::new()
        );
    }

    /// Requirement: the task names each tree the same as the reference's or
    /// each of its differences under its name, and exits by the verdict --
    /// 0 for the same trees, 1 for one that differs, 2 for a tree or a file
    /// that cannot be read, the usage code without two trees -- as
    /// `cargo xtask compilers` is asked through the task table. Technique:
    /// decision table. Oracle: the trees written and the exit codes named.
    #[test]
    fn the_task_names_each_tree_and_exits_by_the_verdict() {
        let clean = tempfile::tempdir().expect("a directory of the test's own");
        let again = tempfile::tempdir().expect("a directory of the test's own");
        let altered = tempfile::tempdir().expect("a directory of the test's own");
        laid(clean.path(), CLEAN);
        laid(again.path(), CLEAN);
        laid(altered.path(), ALTERED);
        let at = |path: &Path| path.to_string_lossy().into_owned();
        let (clean_at, again_at, altered_at) =
            (at(clean.path()), at(again.path()), at(altered.path()));
        let (output, kept) = Output::kept(false);
        assert_eq!(main(&[], &output), ExitCode::from(crate::task::USAGE));
        assert_eq!(
            main(std::slice::from_ref(&clean_at), &output),
            ExitCode::from(crate::task::USAGE)
        );
        assert!(
            kept.status()
                .starts_with("error: compilers takes <reference> <tree>..."),
            "{}",
            kept.status()
        );
        let (output, kept) = Output::kept(false);
        assert_eq!(
            main(&[clean_at.clone(), again_at.clone()], &output),
            ExitCode::SUCCESS
        );
        assert_eq!(
            kept.answered(),
            format!("{again_at}: the same as {clean_at}, byte for byte\n")
        );
        let (output, kept) = Output::kept(false);
        let task = [
            "xtask",
            "compilers",
            clean_at.as_str(),
            again_at.as_str(),
            altered_at.as_str(),
        ];
        assert_eq!(
            crate::task::dispatch(task.map(Into::into).to_vec(), &output),
            ExitCode::FAILURE
        );
        assert_eq!(
            kept.answered(),
            format!(
                "{again_at}: the same as {clean_at}, byte for byte\n\
                 {altered_at}: 1 entries not as {clean_at}'s\n\
                 {altered_at}: usr/lib/libcrypt.so.2.0.0: other bytes in .text\n"
            )
        );
        let (output, kept) = Output::kept(false);
        let gone = at(&clean.path().join("gone"));
        assert_eq!(
            main(&[clean_at.clone(), gone], &output),
            ExitCode::from(UNREADABLE)
        );
        assert!(
            kept.status().contains("could not be read"),
            "{}",
            kept.status()
        );
        // A file both trees hold that cannot be read is no verdict either
        // (the test runs as no root, whom a file without permissions keeps
        // out).
        let header = altered.path().join("usr/include/crypt.h");
        std::fs::set_permissions(&header, std::fs::Permissions::from_mode(0o000))
            .expect("the mode");
        assert!(matches!(
            differences(clean.path(), altered.path()),
            Err(Error::Read { path, .. }) if path == header
        ));
        let (output, kept) = Output::kept(false);
        assert_eq!(
            main(&[clean_at, altered_at], &output),
            ExitCode::from(UNREADABLE)
        );
        assert_eq!(kept.answered(), "");
    }
}
