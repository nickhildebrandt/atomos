// SPDX-License-Identifier: Apache-2.0

//! A Debian package atomos builds itself ([decision 0056]): what a recipe
//! built, put into the image the one way §12a lets a unit or a rule into
//! `/usr/lib` -- installed by dpkg, which then knows every file of it, as
//! it knows every file of Debian's.
//!
//! The format is dpkg's (`deb(5)`): an `ar` archive of `debian-binary`, a
//! `control.tar` and a `data.tar`. Both tars are written uncompressed, which
//! dpkg has read since 1.17.6: the file exists for the moment dpkg reads it
//! in the build sandbox and is taken away again, so compressing it would be
//! work nobody gains from. Each tar is POSIX ustar, every entry owned by
//! root, dated by the caller, in the order of its path -- the same tree is
//! the same bytes (§13).
//!
//! What dpkg reads is held by its own tools in the tests: `dpkg-deb --info`
//! and `--contents` read every package this writes, and the engine's reader
//! of Debian's packages reads it back.
//!
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

use std::fmt::Write as _;

use atomos_journal::said;
use atomos_modulekit::rootfs::{Content, Rootfs};

/// Why a package could not be written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A path a tar header cannot hold.
    #[error(
        "{path}: a path ustar cannot hold, longer than 255 bytes or with no place to divide it"
    )]
    LongPath {
        /// The path.
        path: String,
    },
    /// A link whose target a tar header cannot hold.
    #[error("{path}: a link to {target}, longer than the 100 bytes ustar holds")]
    LongTarget {
        /// The link.
        path: String,
        /// What it names.
        target: String,
    },
    /// A hard link, which a package of atomos's carries as the file it names.
    #[error("{path}: a hard link, which a package atomos builds does not carry")]
    HardLink {
        /// The link.
        path: String,
    },
    /// OpenSSL could not make the MD5 `md5sums` lists.
    #[error("the MD5 of a file, for md5sums: {0}")]
    Digest(String),
    /// A field of the control file that would break the file.
    #[error("{field}: {value:?} holds a line break or nothing, which a control field cannot")]
    Field {
        /// The field.
        field: &'static str,
        /// What it was given.
        value: String,
    },
}

/// What a package says of itself: its control file's fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Control {
    /// `Package`.
    pub package: String,
    /// `Version`.
    pub version: String,
    /// `Architecture`.
    pub architecture: String,
    /// `Maintainer`.
    pub maintainer: String,
    /// `Section`.
    pub section: String,
    /// `Depends`: each a package, in this order.
    pub depends: Vec<String>,
    /// `Conflicts`: each a package, in this order.
    pub conflicts: Vec<String>,
    /// The first line of `Description`.
    pub summary: String,
    /// The rest of `Description`, a paragraph.
    pub description: String,
}

/// A package's maintainer scripts and the files dpkg treats as
/// configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scripts {
    /// `postinst`, whole, or none.
    pub postinst: Option<String>,
    /// `triggers`, whole, or none: `activate-noawait ldconfig` for a
    /// package that ships a shared library.
    pub triggers: Option<String>,
    /// The files under `/etc` dpkg keeps an operator's change of, by their
    /// absolute paths.
    pub conffiles: Vec<String>,
}

/// The package that installs `tree` -- every path in it, the image's way
/// of writing one -- with `control` and `scripts`, every entry dated
/// `mtime`.
///
/// # Errors
///
/// [`Error`], naming the path or the field that cannot be written.
pub fn written(
    control: &Control,
    scripts: &Scripts,
    tree: &Rootfs,
    mtime: u64,
) -> Result<Vec<u8>, Error> {
    let mut data = Tar::new(mtime);
    data.directory("./", 0o755)?;
    let mut installed = 0u64;
    let mut sums = String::new();
    for (path, entry) in tree.entries() {
        let named = format!("./{path}");
        match &entry.content {
            Content::Directory => data.directory(&format!("{named}/"), entry.mode)?,
            Content::File(contents) => {
                installed += (contents.len() as u64).div_ceil(1024);
                let _ = writeln!(sums, "{}  {path}", md5(contents)?);
                data.file(&named, entry.mode, contents)?;
            }
            Content::Symlink(target) => data.symlink(&named, target)?,
            Content::HardLink(_) => return Err(Error::HardLink { path: path.clone() }),
        }
    }

    let mut members = Tar::new(mtime);
    members.directory("./", 0o755)?;
    let said = paragraph(control, installed)?;
    members.file("./control", 0o644, said.as_bytes())?;
    if !scripts.conffiles.is_empty() {
        let listed = scripts
            .conffiles
            .iter()
            .fold(String::new(), |mut listed, path| {
                let _ = writeln!(listed, "{path}");
                listed
            });
        members.file("./conffiles", 0o644, listed.as_bytes())?;
    }
    members.file("./md5sums", 0o644, sums.as_bytes())?;
    if let Some(postinst) = &scripts.postinst {
        members.file("./postinst", 0o755, postinst.as_bytes())?;
    }
    if let Some(triggers) = &scripts.triggers {
        members.file("./triggers", 0o644, triggers.as_bytes())?;
    }

    let mut deb = b"!<arch>\n".to_vec();
    for (name, contents) in [
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar", members.finished()),
        ("data.tar", data.finished()),
    ] {
        member(&mut deb, name, &contents, mtime);
    }
    Ok(deb)
}

/// The control file: its fields, one each, `Description` last as
/// `deb-control(5)` writes a long one.
fn paragraph(control: &Control, installed: u64) -> Result<String, Error> {
    let one = |field: &'static str, value: &str| {
        if value.is_empty() || value.contains('\n') {
            Err(Error::Field {
                field,
                value: value.to_owned(),
            })
        } else {
            Ok(format!("{field}: {value}\n"))
        }
    };
    let mut paragraph = [
        one("Package", &control.package)?,
        one("Version", &control.version)?,
        one("Architecture", &control.architecture)?,
        one("Maintainer", &control.maintainer)?,
        format!("Installed-Size: {installed}\n"),
        one("Section", &control.section)?,
        "Priority: optional\n".to_owned(),
    ]
    .concat();
    for (field, list) in [
        ("Depends", &control.depends),
        ("Conflicts", &control.conflicts),
    ] {
        if !list.is_empty() {
            paragraph.push_str(&one(field, &list.join(", "))?);
        }
    }
    paragraph.push_str(&one("Description", &control.summary)?);
    for line in control.description.lines() {
        // A blank line of a description is a full stop alone.
        let line = if line.trim().is_empty() { "." } else { line };
        let _ = writeln!(paragraph, " {line}");
    }
    Ok(paragraph)
}

/// The MD5 of `contents`, in hex, as `md5sums` lists every file: what
/// `dpkg --verify` compares, and nothing else -- no protection rests on it.
fn md5(contents: &[u8]) -> Result<String, Error> {
    let digest = openssl::hash::hash(openssl::hash::MessageDigest::md5(), contents);
    Ok(hex::encode(
        digest.map_err(|error| Error::Digest(said(&error)))?,
    ))
}

/// One member of an `ar` archive, as GNU `ar` and dpkg-deb write one: its
/// name ended by a slash, owned by root, mode 0644, of an even length.
fn member(archive: &mut Vec<u8>, name: &str, contents: &[u8], mtime: u64) {
    let header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        format!("{name}/"),
        mtime,
        0,
        0,
        "100644",
        contents.len()
    );
    archive.extend_from_slice(header.as_bytes());
    // No padding: every member is of an even length already -- a tar in
    // records of 512 bytes, `debian-binary` four.
    archive.extend_from_slice(contents);
}

/// A POSIX ustar archive, written entry by entry.
struct Tar {
    bytes: Vec<u8>,
    mtime: u64,
}

/// The kinds of entry a package's tar holds.
#[derive(Debug, Clone, Copy)]
enum Kind {
    File,
    Symlink,
    Directory,
}

impl Kind {
    /// The type flag ustar writes it with.
    fn flag(self) -> u8 {
        match self {
            Self::File => b'0',
            Self::Symlink => b'2',
            Self::Directory => b'5',
        }
    }
}

impl Tar {
    fn new(mtime: u64) -> Self {
        Self {
            bytes: Vec::new(),
            mtime,
        }
    }

    fn file(&mut self, path: &str, mode: u32, contents: &[u8]) -> Result<(), Error> {
        self.header(path, mode, (Kind::File, ""), contents.len() as u64)?;
        self.bytes.extend_from_slice(contents);
        self.bytes
            .resize(self.bytes.len().next_multiple_of(BLOCK), 0);
        Ok(())
    }

    fn directory(&mut self, path: &str, mode: u32) -> Result<(), Error> {
        self.header(path, mode, (Kind::Directory, ""), 0)
    }

    fn symlink(&mut self, path: &str, target: &str) -> Result<(), Error> {
        if target.len() > 100 {
            return Err(Error::LongTarget {
                path: path.to_owned(),
                target: target.to_owned(),
            });
        }
        self.header(path, 0o777, (Kind::Symlink, target), 0)
    }

    /// One header block.
    fn header(
        &mut self,
        path: &str,
        mode: u32,
        (kind, target): (Kind, &str),
        size: u64,
    ) -> Result<(), Error> {
        let (prefix, name) = divided(path).ok_or_else(|| Error::LongPath {
            path: path.to_owned(),
        })?;
        let mut block = [0u8; BLOCK];
        put(&mut block[0..100], name.as_bytes());
        put(
            &mut block[100..108],
            octal(u64::from(mode & 0o7777), 7).as_bytes(),
        );
        put(&mut block[108..116], octal(0, 7).as_bytes());
        put(&mut block[116..124], octal(0, 7).as_bytes());
        put(&mut block[124..136], octal(size, 11).as_bytes());
        put(&mut block[136..148], octal(self.mtime, 11).as_bytes());
        block[148..156].fill(b' ');
        block[156] = kind.flag();
        put(&mut block[157..257], target.as_bytes());
        put(&mut block[257..265], b"ustar\x0000");
        put(&mut block[265..297], b"root");
        put(&mut block[297..329], b"root");
        put(&mut block[329..337], octal(0, 7).as_bytes());
        put(&mut block[337..345], octal(0, 7).as_bytes());
        put(&mut block[345..500], prefix.as_bytes());
        let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
        put(&mut block[148..156], format!("{sum:06o}\0 ").as_bytes());
        self.bytes.extend_from_slice(&block);
        Ok(())
    }

    /// The archive, ended by its two blocks of zeros.
    fn finished(mut self) -> Vec<u8> {
        self.bytes.resize(self.bytes.len() + 2 * BLOCK, 0);
        self.bytes
    }
}

/// A tar block.
const BLOCK: usize = 512;

/// `path` divided into ustar's prefix and name: the name the last hundred
/// bytes at most, the prefix what is before the slash before it, at most a
/// hundred and fifty-five. None for a path that cannot be.
fn divided(path: &str) -> Option<(&str, &str)> {
    if path.len() <= 100 {
        return Some(("", path));
    }
    // A directory's own slash belongs to its name, not to the division.
    let body = path.strip_suffix('/').unwrap_or(path);
    body.match_indices('/')
        .map(|(at, _)| at)
        .find(|at| path.len() - at - 1 <= 100 && *at <= 155)
        .map(|at| (&path[..at], &path[at + 1..]))
}

/// `value` in octal, `digits` long, zero-padded, ended by a NUL.
fn octal(value: u64, digits: usize) -> String {
    format!("{value:0digits$o}\0")
}

/// Copy `value` to the front of `field`, which is long enough by
/// construction: every caller's field is wider than what it puts there.
fn put(field: &mut [u8], value: &[u8]) {
    let length = value.len().min(field.len());
    field[..length].copy_from_slice(&value[..length]);
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{Entry, Rootfs};

    use super::{Control, Error, Scripts, divided, md5, octal, paragraph, written};

    fn control() -> Control {
        Control {
            package: "atomos-example".to_owned(),
            version: "1.0".to_owned(),
            architecture: "amd64".to_owned(),
            maintainer: "atomos".to_owned(),
            section: "kernel".to_owned(),
            depends: vec!["libc6".to_owned(), "zlib1g".to_owned()],
            conflicts: vec!["zfsutils-linux".to_owned()],
            summary: "An example".to_owned(),
            description: "One line.\n\nAnother, after a blank one.".to_owned(),
        }
    }

    #[test]
    fn a_control_file_has_every_field_and_a_blank_line_of_a_description_is_a_dot() {
        let said = paragraph(&control(), 7).expect("written");
        assert_eq!(
            said,
            "Package: atomos-example\nVersion: 1.0\nArchitecture: amd64\nMaintainer: atomos\n\
             Installed-Size: 7\nSection: kernel\nPriority: optional\nDepends: libc6, zlib1g\n\
             Conflicts: zfsutils-linux\nDescription: An example\n One line.\n .\n Another, \
             after a blank one.\n"
        );
        let mut bare = control();
        bare.depends.clear();
        bare.conflicts.clear();
        let said = paragraph(&bare, 0).expect("written");
        assert!(
            !said.contains("Depends") && !said.contains("Conflicts"),
            "{said}"
        );
        for broken in ["", "two\nlines"] {
            let mut control = control();
            control.version = broken.to_owned();
            assert_eq!(
                paragraph(&control, 0),
                Err(Error::Field {
                    field: "Version",
                    value: broken.to_owned()
                })
            );
        }
    }

    #[test]
    fn a_long_path_is_divided_at_a_slash_and_one_that_cannot_be_is_refused() {
        assert_eq!(divided("./usr/bin/zpool"), Some(("", "./usr/bin/zpool")));
        let long = format!("./usr/{}/{}", "a".repeat(120), "b".repeat(90));
        let (prefix, name) = divided(&long).expect("divided");
        assert_eq!(format!("{prefix}/{name}"), long);
        assert!(name.len() <= 100 && prefix.len() <= 155);
        let directory = format!("./{}/{}/", "a".repeat(60), "b".repeat(99));
        let (prefix, name) = divided(&directory).expect("a directory's slash stays with it");
        assert_eq!(
            (prefix.len(), name),
            (62, format!("{}/", "b".repeat(99)).as_str())
        );
        assert_eq!(divided(&format!("./{}", "c".repeat(120))), None);
        assert_eq!(divided(&format!("./{}/d", "c".repeat(200))), None);
    }

    #[test]
    fn numbers_are_octal_and_a_digest_hexadecimal() {
        assert_eq!(octal(0o755, 7), "0000755\0");
        assert_eq!(
            md5(b"").expect("a digest"),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
    }

    #[test]
    fn a_package_without_scripts_has_its_control_and_md5sums_alone_each_member_even() {
        let mut tree = Rootfs::new();
        tree.write("/usr/sbin/zed", b"odd", 0o755).expect("a file");
        let deb = written(&control(), &Scripts::default(), &tree, 0).expect("written");
        let members = atomos_engine::deb::read(&deb).expect("a package dpkg reads");
        assert_eq!(
            members
                .iter()
                .map(|member| member.path.as_str())
                .collect::<Vec<_>>(),
            ["usr", "usr/sbin", "usr/sbin/zed"]
        );
        // Each member of the archive starts at an even offset, as `ar` has
        // it, with nothing between them.
        let mut at = 8;
        while at < deb.len() {
            let size: usize = std::str::from_utf8(&deb[at + 48..at + 58])
                .expect("text")
                .trim()
                .parse()
                .expect("a size");
            at += 60 + size + size % 2;
            assert_eq!(at % 2, 0);
        }
        assert_eq!(at, deb.len(), "the last member ends the archive");
        for absent in ["./postinst", "./triggers", "./conffiles"] {
            assert!(
                !deb.windows(absent.len())
                    .any(|window| window == absent.as_bytes()),
                "{absent}"
            );
        }
    }

    #[test]
    fn a_package_is_an_ar_archive_of_three_members_the_same_bytes_each_time() {
        let mut tree = Rootfs::new();
        tree.put("/usr", Entry::directory(0o755))
            .expect("a directory");
        tree.write("/usr/sbin/zpool", b"#!", 0o755).expect("a file");
        tree.link("/usr/sbin/zfs", "zpool").expect("a link");
        let scripts = Scripts {
            postinst: Some("#!/bin/sh\n".to_owned()),
            triggers: Some("activate-noawait ldconfig\n".to_owned()),
            conffiles: vec!["/etc/zfs/zed.d/zed.rc".to_owned()],
        };
        let deb = written(&control(), &scripts, &tree, 1_764_720_000).expect("written");
        assert!(deb.starts_with(
            b"!<arch>\ndebian-binary/  1764720000  0     0     100644  4         `\n2.0\n"
        ));
        for name in ["control.tar/", "data.tar/"] {
            assert!(
                deb.windows(name.len())
                    .any(|window| window == name.as_bytes()),
                "{name}"
            );
        }
        assert_eq!(
            written(&control(), &scripts, &tree, 1_764_720_000).expect("again"),
            deb
        );
        assert_eq!(deb.len() % 2, 0, "every member padded to an even length");

        let mut linked = Rootfs::new();
        linked.write("/a", b"x", 0o644).expect("a file");
        linked
            .put(
                "/b",
                Entry {
                    content: atomos_modulekit::rootfs::Content::HardLink("a".to_owned()),
                    ..Entry::file(Vec::new(), 0o644)
                },
            )
            .expect("a hard link");
        assert_eq!(
            written(&control(), &Scripts::default(), &linked, 0),
            Err(Error::HardLink {
                path: "b".to_owned()
            })
        );
        let mut far = Rootfs::new();
        far.link("/l", &"t".repeat(101)).expect("a link");
        assert!(matches!(
            written(&control(), &Scripts::default(), &far, 0),
            Err(Error::LongTarget { .. })
        ));
        let mut deep = Rootfs::new();
        deep.write(&format!("/{}", "c".repeat(150)), b"", 0o644)
            .expect("a long name");
        assert!(matches!(
            written(&control(), &Scripts::default(), &deep, 0),
            Err(Error::LongPath { .. })
        ));
    }
}
