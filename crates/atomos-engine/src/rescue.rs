// SPDX-License-Identifier: Apache-2.0

//! The rescue shell every initramfs carries (Q-094).
//!
//! `atomos.rescue` on the kernel command line opens a shell when a boot fails
//! before the root is up -- a driver that did not load, a root filesystem that
//! would not mount -- which is when the image's own shell is out of reach. So
//! the initramfs carries one: Debian's `busybox-static`, a single program with
//! nothing to load. Fetched at build time like any package, by the checksum
//! the archive's signed index names, so that a security update reaches it --
//! never checked into the repository, where it would age. Into the initramfs
//! only: the root filesystem stays what its configuration says.
//!
//! Reachable only by the command line, which Secure Boot makes part of what is
//! signed: whoever can add `atomos.rescue` could already replace the image.

use atomos_archive::tar;

use crate::index::Catalogue;
use crate::manifest::{Package, built_using, source};
use crate::store::{Cache, Unstored};
use crate::upstream::{Files, Unfetched};

/// Why the initramfs carries no rescue shell.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The indexes name no such package.
    #[error("the archive's indexes name no {} for {}", PACKAGE, ARCHITECTURE)]
    Unindexed,
    /// The package could not be fetched.
    #[error(transparent)]
    Unfetched(#[from] Unfetched),
    /// What was fetched is not the package the index names.
    #[error("{path} is not the package the archive's index names")]
    NotNamed {
        /// Its path below the root of Debian's archives.
        path: String,
    },
    /// The package holds no program that can be used.
    #[error("{path}")]
    Unusable {
        /// Its path below the root of Debian's archives.
        path: String,
        /// Why not.
        #[source]
        why: Unusable,
    },
}

/// Why a package holds no program an initramfs can start.
#[derive(Debug, thiserror::Error)]
pub enum Unusable {
    /// It is no package that reads.
    #[error(transparent)]
    Package(#[from] crate::deb::Error),
    /// Its `data.tar` does not read.
    #[error("its contents do not read")]
    Contents {
        /// What reading it said.
        #[source]
        why: tar::Error,
    },
    /// The program does not read.
    #[error("{} does not read", PROGRAM)]
    Unreadable {
        /// What reading it said.
        #[source]
        why: tar::Error,
    },
    /// The program is larger than a busybox is.
    #[error("{} is larger than a busybox is", PROGRAM)]
    TooLarge,
    /// The program asks for a loader, or is not for x86-64.
    #[error(
        "{} is not a static x86-64 program, and nothing in an initramfs could load anything \
         else",
        PROGRAM
    )]
    NotStatic,
    /// There is no program in it.
    #[error("there is no {} in it", PROGRAM)]
    Absent,
}

/// The package it comes from.
pub const PACKAGE: &str = "busybox-static";

/// The machines it is for.
pub(crate) const ARCHITECTURE: &str = "amd64";

/// Where the program is in the package.
const PROGRAM: &str = "usr/bin/busybox";

/// The largest the program may be: two megabytes today.
const LARGEST: u64 = 64 << 20;

/// The shell, and the package it came out of, which the record names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shell {
    /// The program.
    pub program: Vec<u8>,
    /// Which package, which version, and its checksum.
    pub package: Package,
}

/// The newest `busybox-static` the indexes name: from the store, or fetched,
/// held to its checksum, taken out of its package and kept -- and, where the
/// store could not keep it, why.
///
/// # Errors
///
/// Why there is none: the indexes name no such package, it could not be
/// fetched, it is not what its checksum says, or there is no static program in
/// it.
pub fn shell(
    catalogue: &Catalogue,
    cache: &Cache,
    files: Files<'_>,
) -> Result<(Shell, Option<Unstored>), Error> {
    let (version, entry) = catalogue
        .newest(PACKAGE, ARCHITECTURE)
        .ok_or(Error::Unindexed)?;
    let package = Package {
        name: PACKAGE.to_owned(),
        version: version.to_owned(),
        architecture: ARCHITECTURE.to_owned(),
        sha256: Some(entry.sha256.clone()),
        path: Some(entry.path.clone()),
        built_from: None,
        // As the index names them: what a vulnerability of the rescue shell
        // is filed against -- `busybox` at its own version, which a
        // binary-only upload's `+b9` is not, and the C library it links
        // statically.
        source: Some(source(
            Some(entry.source.as_str()).filter(|named| !named.is_empty()),
            PACKAGE,
            version,
        )),
        built_using: built_using(&entry.built_using),
        static_built_using: built_using(&entry.static_built_using),
    };
    if let Some(program) = cache.rescue_shell(&entry.sha256) {
        return Ok((Shell { program, package }, None));
    }
    let deb = files(&entry.path)?;
    if hex::encode(atomos_cryptography::digest::sha256(&deb)) != entry.sha256 {
        return Err(Error::NotNamed {
            path: entry.path.clone(),
        });
    }
    let program = program(&deb).map_err(|why| Error::Unusable {
        path: entry.path.clone(),
        why,
    })?;
    // A store that cannot keep it costs the next build a download; the build
    // says why.
    let unkept = cache
        .keep_rescue_shell(&entry.sha256, &program)
        .err()
        .map(|error| Unstored {
            summary: "the rescue shell".to_owned(),
            why: error.to_string(),
        });
    Ok((Shell { program, package }, unkept))
}

/// The program, out of a Debian package (`crate::deb`).
fn program(deb: &[u8]) -> Result<Vec<u8>, Unusable> {
    let mut archive = crate::deb::contents(deb)?;
    while let Some(member) = archive
        .next_member()
        .map_err(|why| Unusable::Contents { why })?
    {
        // `dpkg-deb` writes every name under `./`.
        let name = member.name.strip_prefix(b"./").unwrap_or(&member.name);
        if name != PROGRAM.as_bytes() || member.kind != tar::Kind::Regular {
            continue;
        }
        let program = archive
            .contents(LARGEST + 1)
            .map_err(|why| Unusable::Unreadable { why })?;
        if program.len() as u64 > LARGEST {
            return Err(Unusable::TooLarge);
        }
        if !is_static(&program) {
            return Err(Unusable::NotStatic);
        }
        return Ok(program);
    }
    Err(Unusable::Absent)
}

/// Whether a program is a 64-bit x86 ELF that asks for no loader.
fn is_static(program: &[u8]) -> bool {
    let number = |at: usize, width: usize| -> Option<u64> {
        let bytes = program.get(at..at + width)?;
        Some(
            bytes
                .iter()
                .rev()
                .fold(0, |value, byte| (value << 8) | u64::from(*byte)),
        )
    };
    // ELF, 64-bit, little-endian, x86-64.
    if program.get(..6) != Some(b"\x7fELF\x02\x01") || number(18, 2) != Some(62) {
        return false;
    }
    let (Some(table), Some(size), Some(count)) = (number(32, 8), number(54, 2), number(56, 2))
    else {
        return false;
    };
    // The whole table inside the file, each entry large enough to be one.
    if size < 56
        || table
            .checked_add(count * size)
            .is_none_or(|end| end > program.len() as u64)
    {
        return false;
    }
    // No program header asks for an interpreter (PT_INTERP, 3).
    (0..count).all(|header| {
        usize::try_from(table + header * size)
            .ok()
            .and_then(|at| number(at, 4))
            .is_some_and(|kind| kind != 3)
    })
}

#[cfg(test)]
mod tests {
    use super::{PROGRAM, is_static, program, shell};
    use crate::index::Catalogue;
    use crate::store::Cache;

    /// The smallest ELF header with program headers in it: one, of this kind.
    fn elf(kind: u32, machine: u16) -> Vec<u8> {
        let mut program = vec![0u8; 64 + 56];
        program[..6].copy_from_slice(b"\x7fELF\x02\x01");
        program[18..20].copy_from_slice(&machine.to_le_bytes());
        program[32..40].copy_from_slice(&64u64.to_le_bytes());
        program[54..56].copy_from_slice(&56u16.to_le_bytes());
        program[56..58].copy_from_slice(&1u16.to_le_bytes());
        program[64..68].copy_from_slice(&kind.to_le_bytes());
        program
    }

    #[test]
    fn only_a_static_x86_64_program_is_one() {
        assert!(
            is_static(&elf(1, 62)),
            "a loadable segment and nothing else"
        );
        assert!(!is_static(&elf(3, 62)), "a program that asks for a loader");
        assert!(!is_static(&elf(1, 183)), "another machine's");
        assert!(!is_static(b"#!/bin/sh\n"), "a script");
        let mut cut = elf(1, 62);
        cut.truncate(70);
        assert!(!is_static(&cut), "a table past the end");
        let mut header = elf(1, 62);
        header.truncate(40);
        assert!(!is_static(&header), "a header cut before its table's size");
    }

    /// A package whose `data.tar.xz` holds these members, executable and
    /// root's, as `dpkg-deb` writes them.
    fn package(members: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let written: Vec<crate::deb::tests::Written<'_>> = members
            .iter()
            .map(|(name, flag, contents)| (*name, *flag, 0o755, ("root", "root"), *contents))
            .collect();
        crate::deb::tests::package(&written)
    }

    #[test]
    fn the_program_is_the_static_busybox_the_package_holds() {
        let shell = elf(1, 62);
        let link = format!("./{PROGRAM}");
        // A link of that name is not it, and the program after it is.
        let deb = package(&[
            ("./usr/share/doc/busybox-static/copyright", b'0', b"text"),
            (&link, b'2', b""),
            (&link, b'0', &shell),
        ]);
        assert_eq!(program(&deb).ok(), Some(shell));
        let none = package(&[("./usr/bin/other", b'0', &elf(1, 62))]);
        assert!(program(&none).is_err_and(|error| error.to_string().contains("there is no")));
        let dynamic = package(&[(&link, b'0', &elf(3, 62))]);
        assert!(program(&dynamic).is_err_and(|error| error.to_string().contains("not a static")));
    }

    const ARCHIVE: &str = "debian";
    const FILE: &str = "pool/main/b/busybox/busybox-static_1.37.0-6_amd64.deb";

    /// What a verified index says of `busybox-static`: its `.deb` is `deb`.
    fn catalogue(deb: &[u8]) -> Catalogue {
        Catalogue::of(
            &format!(
                "busybox-static\t1:1.37.0-6+b9\tamd64\t{}\t{FILE}\t{}\t0\t\t\t\tno\t\t\
                 busybox (1:1.37.0-6)\tglibc (= 2.41-12)\t\n",
                hex::encode(atomos_cryptography::digest::sha256(deb)),
                deb.len()
            ),
            ARCHIVE,
            Some(crate::index::Component::Main),
        )
        .expect("a kept table")
    }

    fn cache(name: &str) -> (tempfile::TempDir, Cache) {
        let temporary = tempfile::Builder::new()
            .prefix(&format!("atomos-rescue-{name}-"))
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let cache = Cache::at(root).expect("a cache");
        (temporary, cache)
    }

    #[test]
    fn the_shell_is_fetched_once_held_to_its_checksum_and_then_taken_from_the_store() {
        let busybox = elf(1, 62);
        let deb = package(&[(&format!("./{PROGRAM}"), b'0', &busybox)]);
        let (_root, cache) = cache("kept");
        let url = format!("{ARCHIVE}/{FILE}");
        let fetched = std::sync::Mutex::new(Vec::new());
        let fetch = |asked: &str| {
            fetched
                .lock()
                .expect("held by nobody")
                .push(asked.to_owned());
            Ok(deb.clone())
        };
        let (first, unkept) = shell(&catalogue(&deb), &cache, &fetch).expect("a shell");
        assert_eq!(first.program, busybox);
        assert_eq!(first.package.version, "1:1.37.0-6+b9");
        assert_eq!(first.package.path.as_deref(), Some(url.as_str()));
        // Its source as the index names it, not the binary-only upload's
        // version, and the C library linked into it.
        let named =
            |source: &crate::manifest::Source| (source.name.clone(), source.version.clone());
        assert_eq!(
            first.package.source.as_ref().map(named),
            Some(("busybox".to_owned(), "1:1.37.0-6".to_owned()))
        );
        assert_eq!(
            first
                .package
                .built_using
                .iter()
                .map(named)
                .collect::<Vec<_>>(),
            [("glibc".to_owned(), "2.41-12".to_owned())]
        );
        assert_eq!(
            first
                .package
                .static_built_using
                .iter()
                .map(named)
                .collect::<Vec<_>>(),
            []
        );
        assert_eq!(unkept, None);
        assert_eq!(
            *fetched.lock().expect("held by nobody"),
            std::slice::from_ref(&url)
        );
        // The next build: from the store, nothing fetched.
        let nothing = |url: &str| Err(unfetched(url, "nothing is fetched"));
        let (again, _) = shell(&catalogue(&deb), &cache, &nothing).expect("kept");
        assert_eq!(again, first);
    }

    #[test]
    fn no_shell_is_taken_that_the_index_does_not_name_as_it_is() {
        let deb = package(&[(&format!("./{PROGRAM}"), b'0', &elf(1, 62))]);
        let url = format!("{ARCHIVE}/{FILE}");
        let refused = |catalogue: &Catalogue, served: &[u8]| {
            let refused = shell(catalogue, &Cache::none(), &|_: &str| Ok(served.to_vec()))
                .map(|_| ())
                .unwrap_err();
            atomos_journal::said(&refused)
        };
        assert_eq!(
            refused(&Catalogue::default(), &deb),
            "the archive's indexes name no busybox-static for amd64"
        );
        // Another file at its address than the one the index names.
        let mut changed = deb.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(
            refused(&catalogue(&deb), &changed),
            format!("{url} is not the package the archive's index names")
        );
        let empty = package(&[("./usr/share/doc/busybox-static/copyright", b'0', b"text")]);
        assert_eq!(
            refused(&catalogue(&empty), &empty),
            format!("{url}: there is no {PROGRAM} in it")
        );
        // What fetching said, said as it was.
        assert_eq!(
            shell(&catalogue(&deb), &Cache::none(), &|url: &str| Err(
                unfetched(url, "the archive did not answer")
            ))
            .map(|_| ())
            .map_err(|error| error.to_string()),
            Err(format!("{url}: the archive did not answer"))
        );
    }

    /// What fetching `url` says when it gets nothing, in `words`.
    fn unfetched(url: &str, words: &str) -> crate::upstream::Unfetched {
        atomos_oci::fetch::Error::Unfetched {
            url: url.to_owned(),
            why: words.to_owned(),
        }
        .into()
    }

    #[test]
    fn a_store_that_cannot_keep_the_shell_costs_a_download_and_says_why() {
        use std::os::unix::fs::PermissionsExt as _;
        let busybox = elf(1, 62);
        let deb = package(&[(&format!("./{PROGRAM}"), b'0', &busybox)]);
        let (temporary, cache) = cache("unkept");
        let root = temporary.path();
        let writable = |mode| {
            for entry in walk(root) {
                std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(mode))
                    .expect("a mode");
            }
        };
        writable(0o555);
        let shelled = shell(&catalogue(&deb), &cache, &|_: &str| Ok(deb.clone()));
        writable(0o755);
        let (taken, unkept) = shelled.expect("a shell all the same");
        assert_eq!(taken.program, busybox);
        let unkept = unkept.expect("why it was not kept");
        assert_eq!(unkept.summary, "the rescue shell");
        // The store's own words: it may not write there.
        assert!(unkept.why.contains("os error 13"), "{}", unkept.why);
    }

    /// Every directory under `root`, and it.
    fn walk(root: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = vec![root.to_path_buf()];
        let mut at = 0;
        while let Some(directory) = out.get(at).cloned() {
            at += 1;
            for entry in std::fs::read_dir(&directory).expect("readable").flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    out.push(entry.path());
                }
            }
        }
        out
    }
}
