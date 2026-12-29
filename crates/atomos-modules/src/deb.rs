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

use atomos_archive::tar;
use atomos_debian::deb as layout;
use atomos_debian::paragraph::Writer;
use atomos_error::said;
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
    /// The tar writer refused an entry for another reason than its path's
    /// or its link's length: a date past what ustar holds.
    #[error("a tar of the package: {0}")]
    Archive(String),
    /// OpenSSL could not make the MD5 `md5sums` lists.
    #[error("the MD5 of a file, for md5sums: {0}")]
    Digest(String),
    /// A field of the control file that would break the file.
    #[error(
        "{field}: {value:?} is nothing, or does not read back as itself: a line break in it, or \
         white space at either end"
    )]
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

    let (control, data) = (members.finished()?, data.finished()?);
    let package = layout::Package {
        control: layout::Member {
            compression: layout::Compression::None,
            contents: &control,
        },
        data: layout::Member {
            compression: layout::Compression::None,
            contents: &data,
        },
    };
    let mut deb = b"!<arch>\n".to_vec();
    for (name, contents) in layout::members(&package) {
        member(&mut deb, &name, contents, mtime);
    }
    Ok(deb)
}

/// The control file: its fields, one each, `Description` last as
/// `deb-control(5)` writes a long one -- written by atomos-debian's writer
/// of a paragraph (decision 0273), which holds each to read back as itself.
fn paragraph(control: &Control, installed: u64) -> Result<String, Error> {
    let mut fields = Writer::new();
    let refused = |field: &'static str, value: &str| Error::Field {
        field,
        value: value.to_owned(),
    };
    let mut one = |field: &'static str, value: &str| {
        if value.is_empty() {
            return Err(refused(field, value));
        }
        fields
            .simple(field, value)
            .map(|_| ())
            .map_err(|_| refused(field, value))
    };
    one("Package", &control.package)?;
    one("Version", &control.version)?;
    one("Architecture", &control.architecture)?;
    one("Maintainer", &control.maintainer)?;
    one("Installed-Size", &installed.to_string())?;
    one("Section", &control.section)?;
    one("Priority", "optional")?;
    for (field, list) in [
        ("Depends", &control.depends),
        ("Conflicts", &control.conflicts),
    ] {
        if !list.is_empty() {
            one(field, &list.join(", "))?;
        }
    }
    // A blank line of a description is a full stop alone (Debian Policy
    // 5.6.13).
    let lines: Vec<&str> = control
        .description
        .lines()
        .map(|line| if line.trim().is_empty() { "." } else { line })
        .collect();
    if control.summary.is_empty() {
        return Err(refused("Description", &control.summary));
    }
    fields
        .multiline("Description", &control.summary, &lines)
        .map_err(|_| refused("Description", &control.summary))?;
    Ok(fields.finished())
}

/// The MD5 of `contents`, in hex, as `md5sums` lists every file: what
/// `dpkg --verify` compares, and nothing else -- no protection rests on it.
fn md5(contents: &[u8]) -> Result<String, Error> {
    let digest = atomos_cryptography::digest::md5_listed(contents);
    Ok(atomos_hexadecimal::encode(
        digest.map_err(|error| Error::Digest(said(&error)))?,
    ))
}

/// One member of an `ar` archive, as GNU `ar` and dpkg-deb write one: its
/// name ended by a slash, owned by root, mode 0644, of an even length --
/// the members `deb(5)` lays out, as atomos-debian names them.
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

/// A package's tar, written by atomos-archive's writer (decision 0135):
/// ustar alone, as decision 0056 has it -- what ustar cannot hold is
/// refused, never put in a pax header -- every entry owned by root and dated
/// as the package is.
struct Tar {
    archive: tar::Writer<Vec<u8>>,
    mtime: i64,
}

impl Tar {
    fn new(mtime: u64) -> Self {
        Self {
            archive: tar::Writer::new(Vec::new(), tar::Format::Ustar),
            // A date past what an i64 counts is past what ustar holds, and
            // the writer refuses it as one.
            mtime: i64::try_from(mtime).unwrap_or(i64::MAX),
        }
    }

    fn file(&mut self, path: &str, mode: u32, contents: &[u8]) -> Result<(), Error> {
        let header = tar::Header {
            mode,
            ..tar::Header::file(path.as_bytes(), contents.len() as u64)
        };
        self.put(&header, contents)
    }

    fn directory(&mut self, path: &str, mode: u32) -> Result<(), Error> {
        let header = tar::Header {
            mode,
            ..tar::Header::directory(path.as_bytes())
        };
        self.put(&header, b"")
    }

    fn symlink(&mut self, path: &str, target: &str) -> Result<(), Error> {
        self.put(
            &tar::Header::symlink(path.as_bytes(), target.as_bytes()),
            b"",
        )
    }

    /// One entry: `header`, owned by root and dated, and `contents`.
    fn put(&mut self, header: &tar::Header<'_>, mut contents: &[u8]) -> Result<(), Error> {
        let header = tar::Header {
            user: b"root",
            group: b"root",
            mtime: self.mtime,
            ..*header
        };
        self.archive
            .put(&header, &mut contents)
            .map_err(|error| match error {
                // Past ustar's fields, or past the bound of every reader
                // (`atomos_archive::name::NAME_BYTES`): a path or a link too long.
                tar::Error::Unholdable { name, what: "name" }
                | tar::Error::Long {
                    name, what: "name", ..
                } => Error::LongPath { path: name },
                tar::Error::Unholdable {
                    name,
                    what: "link's target",
                }
                | tar::Error::Long {
                    name,
                    what: "link's target",
                    ..
                } => Error::LongTarget {
                    path: name,
                    target: String::from_utf8_lossy(header.link).into_owned(),
                },
                other => other.into(),
            })
    }

    /// The archive, ended by its two blocks of zeros.
    fn finished(self) -> Result<Vec<u8>, Error> {
        Ok(self.archive.finish()?)
    }
}

/// What the tar writer refused, other than a name or a link's target ustar
/// cannot hold, said with its causes.
impl From<tar::Error> for Error {
    fn from(error: tar::Error) -> Self {
        Self::Archive(said(&error))
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{Entry, Rootfs};

    use super::{Control, Error, Scripts, md5, paragraph, written};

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
        // A summary of nothing, and one a reader would not read back as
        // itself: white space before it is taken away.
        for broken in ["", " lead"] {
            let mut control = control();
            control.summary = broken.to_owned();
            assert_eq!(
                paragraph(&control, 0),
                Err(Error::Field {
                    field: "Description",
                    value: broken.to_owned()
                })
            );
        }
    }

    #[test]
    fn a_long_path_is_divided_at_a_slash_and_one_that_cannot_be_is_refused() {
        let long = format!(
            "usr/{}/{}/{}",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(90)
        );
        let directory = format!("{}/{}", "a".repeat(60), "b".repeat(99));
        let mut tree = Rootfs::new();
        tree.write(&format!("/{long}"), b"", 0o644).expect("a file");
        tree.put(&format!("/{directory}"), Entry::directory(0o755))
            .expect("a directory whose slash stays with its name");
        let deb = written(&control(), &Scripts::default(), &tree, 0).expect("written");
        let paths: Vec<String> = atomos_engine::deb::read(&deb)
            .expect("a package dpkg reads")
            .into_iter()
            .map(|member| member.path)
            .collect();
        assert!(paths.contains(&long), "{paths:?}");
        assert!(paths.contains(&directory), "{paths:?}");
        for undividable in [
            format!("/{}", "c".repeat(120)),
            // Its directories divide; its own prefix would be longer than
            // ustar's, its name with any less of it than ustar's.
            format!("/{}/{}/{}", "c".repeat(99), "d".repeat(99), "e".repeat(60)),
        ] {
            let mut tree = Rootfs::new();
            tree.write(&undividable, b"", 0o644).expect("a long name");
            assert_eq!(
                written(&control(), &Scripts::default(), &tree, 0),
                Err(Error::LongPath {
                    path: format!(".{undividable}")
                })
            );
        }
    }

    #[test]
    fn a_digest_is_hexadecimal() {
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
        // it, with nothing between them and nothing after the last: the one
        // reader of the common format refuses any other.
        let read = atomos_archive_read::ar::read(&deb, atomos_archive_read::ar::Dialect::Debian)
            .expect("an ar archive");
        assert_eq!(read.len(), 3);
        for absent in ["./postinst", "./triggers", "./conffiles"] {
            assert!(
                !deb.windows(absent.len())
                    .any(|window| window == absent.as_bytes()),
                "{absent}"
            );
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property. Oracle: reference -- atomos-archive's reader
        /// of the common `ar` format, which refuses a member out of its even
        /// place, a header that does not end as one does and contents past
        /// the end: every package this writes, of files of any length, reads
        /// as `deb(5)`'s three members in their order, the last ending it.
        #[test]
        fn every_package_written_reads_as_an_ar_archive_of_deb5_s_three_members(
            files in proptest::collection::btree_map(
                "[a-z]{1,12}",
                proptest::collection::vec(proptest::prelude::any::<u8>(), 0..40),
                0..5,
            ),
        ) {
            let mut tree = Rootfs::new();
            for (name, contents) in &files {
                tree.write(&format!("/usr/share/example/{name}"), contents, 0o644)
                    .expect("a file");
            }
            let deb = written(&control(), &Scripts::default(), &tree, 0).expect("written");
            let read = atomos_archive_read::ar::read(&deb, atomos_archive_read::ar::Dialect::Debian)
                .expect("an ar archive");
            let names: Vec<&[u8]> = read.iter().map(|member| member.name).collect();
            proptest::prop_assert_eq!(names, [&b"debian-binary"[..], b"control.tar", b"data.tar"]);
        }
    }

    #[test]
    fn a_package_keeps_the_bytes_the_writer_of_decision_0056_wrote() {
        // Every kind of entry, a path ustar divides at a slash, and every
        // script: its SHA-256 taken of the package the writer wrote before
        // the tar writer became atomos-archive's (decision 0135), so that
        // a change of writer changes no image's bytes.
        let mut tree = Rootfs::new();
        tree.put("/usr", Entry::directory(0o755))
            .expect("a directory");
        tree.write("/usr/sbin/zpool", b"#!/bin/sh\nexit 0\n", 0o755)
            .expect("a file");
        tree.write("/etc/zfs/zed.d/zed.rc", &[7u8; 1300], 0o640)
            .expect("a file of three blocks");
        tree.link("/usr/sbin/zfs", "zpool").expect("a link");
        tree.write(
            &format!("/usr/share/{}/{}", "a".repeat(90), "b".repeat(90)),
            b"",
            0o644,
        )
        .expect("a path divided");
        let scripts = Scripts {
            postinst: Some("#!/bin/sh\n".to_owned()),
            triggers: Some("activate-noawait ldconfig\n".to_owned()),
            conffiles: vec!["/etc/zfs/zed.d/zed.rc".to_owned()],
        };
        let deb = written(&control(), &scripts, &tree, 1_764_720_000).expect("written");
        let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&deb));
        assert_eq!(
            (deb.len(), digest.as_str()),
            (
                16_064,
                "b6b64976a73299fded33c8cef7fd13fb021a36f653e91a94bcac38e1b45b50d6"
            )
        );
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
        // Past the bound of every reader, a link's target is too long all
        // the same. (A path that long never reaches the writer: a directory
        // above it is past ustar's fields first.)
        let mut beyond_link = Rootfs::new();
        beyond_link
            .link("/l", &"t".repeat(atomos_archive::name::NAME_BYTES + 1))
            .expect("a link");
        assert!(matches!(
            written(&control(), &Scripts::default(), &beyond_link, 0),
            Err(Error::LongTarget { .. })
        ));
        // A date past ustar's twelve octal digits (the year 2242) is refused.
        let mut one = Rootfs::new();
        one.write("/a", b"x", 0o644).expect("a file");
        let late = written(&control(), &Scripts::default(), &one, 1 << 33);
        assert!(
            matches!(&late, Err(Error::Archive(said)) if said.contains("modification time")),
            "{late:?}"
        );
    }
}
