// SPDX-License-Identifier: Apache-2.0

//! A Debian package, as the archive serves it: an `ar` archive -- read by
//! atomos-archive's one reader of it (decision 0135) -- whose members
//! `deb(5)` lays out -- read by atomos-debian (decision 0273) -- and whose
//! `data.tar` holds what it installs. Of the compressions atomos-debian's
//! one list allows a `data.tar` ([`layout::DATA`]), xz, as Debian's archive
//! builds every package, gzip and none are unpacked here; the others are
//! refused by their entry of that list ([`Error::Compression`]).
//!
//! Read for what it says of each file -- its kind, its mode, its owner and
//! group by name and by id -- which is what dpkg gives the file when it
//! unpacks it. An environment's layer zero is laid from what [`contents`]
//! reads ([`crate::bootstrap`]), with each member's kind, mode and owner
//! ids; [`read`] lists every file whole, which the tests of atomos's own
//! `.deb` writer hold its packages to. The bytes are the
//! archive's, held to the size and the sha256 a signed index names before
//! they are read here; still read as somebody else's, with every length
//! checked. A member's name is read by the one checked name of an
//! archive's member ([`atomos_archive::name`]), normalised as tar extracts
//! it ([`path_of`]): a name that climbs out of the package's root, holds a
//! zero byte or is no UTF-8 is refused at its name.

use std::io::Read;

use atomos_archive::name::{Form, Name, Refusal};
use atomos_archive::tar::Kind;
use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY};
use atomos_archive_methods::{Gzip, Plain, Xz};
use atomos_archive_read::ar;
use atomos_archive_read::tar::{self, Reader};
use atomos_debian::deb::{self as layout, Compression};

atomos_error::error! {
    /// Why a package does not read.
    #[derive(Debug)]
    pub enum Error {
        /// It is not an `ar` archive that reads.
        #[error("not a Debian package: its ar archive does not read")]
        Archive {
            /// How it does not.
            #[source]
            why: ar::Error,
        },
        /// Its members are not those `deb(5)` lays out, in their order.
        #[error("its members are not a Debian package's")]
        Layout {
            /// How they are not.
            #[source]
            why: layout::Error,
        },
        /// Its `data.tar` is compressed in a form `deb(5)` allows that is not
        /// unpacked here.
        #[error(
            "its data.tar{} is compressed in a form dpkg reads and atomos does not unpack: Debian's \
             archive builds data.tar.xz",
            compression.word()
        )]
        Compression {
            /// The form, atomos-debian's entry of it.
            compression: Compression,
        },
        /// Its `data.tar` is not a tar that reads.
        #[error("its contents do not read")]
        Contents {
            /// What reading it said.
            #[source]
            why: tar::Error,
        },
        /// A member of its `data.tar` is named by no path of an image.
        #[error("its contents name a member by no path of an image")]
        Named {
            /// Why.
            #[source]
            why: Unnamed,
        },
    }
}

atomos_error::error! {
    /// Why a member's name in a package's data is no path of an image.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unnamed {
        /// The one checked name of an archive's member refuses it.
        #[error("the member {name}")]
        Refused {
            /// The name as the package wrote it, its bytes past printable
            /// ASCII escaped.
            name: String,
            /// Why.
            #[source]
            refusal: Refusal,
        },
        /// It is no UTF-8: an image's tree keys its paths as text, and two such
        /// names would be one path in it.
        #[error("the member {name} is named by bytes that are no UTF-8")]
        NotText {
            /// The name as the package wrote it, its bytes past printable
            /// ASCII escaped.
            name: String,
        },
    }
}

/// The path the member named `raw` in a package's data has in an image's
/// tree: read by the one checked name of an archive's member, normalised as
/// tar extracts it -- dpkg-deb's leading `./`, a leading `/` and `.` parts
/// dropped -- and as text; empty for the package's own root.
///
/// # Errors
///
/// [`Unnamed`]: a name that climbs out (`..`), holds a zero byte, passes a
/// name's bounds or is no UTF-8.
pub fn path_of(raw: &[u8]) -> Result<String, Unnamed> {
    let shown = || raw.escape_ascii().to_string();
    match Name::read(
        raw,
        Form::Normalised,
        atomos_archive::name::Bounds::default(),
    ) {
        Ok(name) => name
            .text()
            .map(str::to_owned)
            .ok_or_else(|| Unnamed::NotText { name: shown() }),
        // Nothing left of it: the package's own root, `./`.
        Err(Refusal::Empty) => Ok(String::new()),
        Err(refusal) => Err(Unnamed::Refused {
            name: shown(),
            refusal,
        }),
    }
}

/// The tar of what `deb` installs, uncompressed as it is read.
///
/// # Errors
///
/// Why there is none to read: not an `ar` archive that reads, members not
/// laid out as a package's, or a `data.tar` compressed in a form that is
/// not unpacked here.
pub fn contents(deb: &[u8]) -> Result<Reader<Box<dyn Read + '_>>, Error> {
    let members: Vec<(&[u8], &[u8])> = ar::read(deb, ar::Dialect::Debian)
        .map_err(|why| Error::Archive { why })?
        .iter()
        .map(|member| (member.name, member.contents))
        .collect();
    let data = layout::read(&members)
        .map_err(|why| Error::Layout { why })?
        .data;
    let bounds = Bounds {
        expanded_bytes: LARGEST_DATA,
        memory_bytes: PRESET_MEMORY,
    };
    let contents = match data.compression {
        Compression::Xz => Decoder::new(Xz::default(), data.contents, bounds),
        Compression::Gzip => Decoder::new(Gzip::default(), data.contents, bounds),
        Compression::None => Decoder::new(Plain, data.contents, bounds),
        compression @ (Compression::Zstd | Compression::Bzip2 | Compression::Lzma) => {
            return Err(Error::Compression { compression });
        }
    };
    let contents: Box<dyn Read + '_> = Box::new(contents);
    Ok(Reader::new(contents))
}

/// The most a package's `data.tar` may be once decompressed: four times
/// the largest package Debian 13 installs, `astrometry-data-2mass-00` of
/// contrib, whose `Installed-Size` is 13,882,041 KiB, rounded up to a
/// power of two (trixie's indexes of every component, read 2026-12-24).
/// A larger one is refused at the byte past it, by the one bounded
/// decoder, whatever the tar it feeds would count.
const LARGEST_DATA: u64 = 64 << 30;

/// What a package says of one file it installs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shipped {
    /// Where it goes, as an image keys it ([`path_of`]): no leading `./`
    /// or `/`, no `.` part, and no trailing slash on a directory.
    pub path: String,
    /// What kind of file it is.
    pub kind: Kind,
    /// Its permission bits, and the set-id and sticky bits.
    pub mode: u32,
    /// Its owner's name, empty where the archive gives none.
    pub user: String,
    /// Its group's name, the same way.
    pub group: String,
    /// Its owner's id, which dpkg goes by where no account has the name.
    pub uid: u64,
    /// Its group's id, the same way.
    pub gid: u64,
}

/// Every file `deb` installs, in the order its `data.tar` holds them.
///
/// # Errors
///
/// As [`contents`], or contents that are not a tar.
pub fn read(deb: &[u8]) -> Result<Vec<Shipped>, Error> {
    let mut archive = contents(deb)?;
    let mut out = Vec::new();
    while let Some(member) = archive
        .next_member()
        .map_err(|why| Error::Contents { why })?
    {
        let path = path_of(&member.name).map_err(|why| Error::Named { why })?;
        // The package's own root, `./`, is the image's: nothing of it.
        if path.is_empty() {
            continue;
        }
        out.push(Shipped {
            path,
            kind: member.kind,
            mode: member.mode,
            user: String::from_utf8_lossy(&member.user).into_owned(),
            group: String::from_utf8_lossy(&member.group).into_owned(),
            uid: member.uid,
            gid: member.gid,
        });
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_archive::name::Refusal;
    use atomos_archive::tar::Kind;
    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::{Gzip, Xz};
    use atomos_archive_read::ar;
    use atomos_debian::deb::{self as layout, Compression, Error as Layout};

    use super::{Error, Shipped, Unnamed, path_of, read};

    /// An `ar` member's header, as `dpkg-deb` writes one.
    pub(crate) fn ar_header(name: &str, size: usize) -> String {
        format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
            0, 0, 0, "100644"
        )
    }

    /// One member of a package's data: its name, its flag, its mode, its
    /// owner and group by name, and its contents.
    pub(crate) type Written<'a> = (&'a [u8], u8, u32, (&'a str, &'a str), &'a [u8]);

    /// These members in a POSIX tar, under `./`, as `dpkg-deb` writes them:
    /// a link's contents are where it points.
    pub(crate) fn tar(members: &[Written<'_>]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, flag, mode, (user, group), written) in members {
            let mut block = [0u8; 512];
            let contents: &[u8] = if matches!(flag, b'1' | b'2') {
                block[157..157 + written.len()].copy_from_slice(written);
                b""
            } else {
                written
            };
            block[..name.len()].copy_from_slice(name);
            block[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
            block[108..116].copy_from_slice(b"0000000\0");
            block[116..124].copy_from_slice(b"0000000\0");
            block[124..136].copy_from_slice(format!("{:011o}\0", contents.len()).as_bytes());
            block[156] = *flag;
            block[257..265].copy_from_slice(b"ustar\x0000");
            block[265..265 + user.len()].copy_from_slice(user.as_bytes());
            block[297..297 + group.len()].copy_from_slice(group.as_bytes());
            block[148..156].copy_from_slice(b"        ");
            let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
            block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            tar.extend_from_slice(&block);
            tar.extend_from_slice(contents);
            tar.resize(tar.len().div_ceil(512) * 512, 0);
        }
        tar.extend_from_slice(&[0u8; 1024]);
        tar
    }

    /// A package of one data member, `name`, holding `data`.
    pub(crate) fn deb(name: &str, data: &[u8]) -> Vec<u8> {
        let mut deb = b"!<arch>\n".to_vec();
        deb.extend_from_slice(ar_header("debian-binary", 4).as_bytes());
        deb.extend_from_slice(b"2.0\n");
        // An empty control.tar: nothing here reads the control file.
        deb.extend_from_slice(ar_header("control.tar", 1024).as_bytes());
        deb.extend_from_slice(&[0u8; 1024]);
        deb.extend_from_slice(ar_header(name, data.len()).as_bytes());
        deb.extend_from_slice(data);
        if data.len() % 2 == 1 {
            deb.push(b'\n');
        }
        deb
    }

    /// A package whose `data.tar.xz` holds these members, as Debian's
    /// archive builds one.
    pub(crate) fn package(members: &[Written<'_>]) -> Vec<u8> {
        use std::io::Write as _;
        let mut xz = Encoder::new(Encoding::Xz(Xz::preset(6)), Vec::new()).expect("an encoder");
        xz.write_all(&tar(members)).expect("compressed");
        deb("data.tar.xz", &xz.finish().expect("compressed"))
    }

    /// What every form of the tests' package says it installs.
    const INSTALLED: &[Written<'_>] = &[
        (b"./", b'5', 0o755, ("root", "root"), b""),
        (b"./usr/", b'5', 0o755, ("root", "root"), b""),
        (
            b"./usr/lib/dbus-1.0/dbus-daemon-launch-helper",
            b'0',
            0o4754,
            ("root", "messagebus"),
            b"x",
        ),
        (b"./usr/bin/dbus", b'2', 0o777, ("root", "root"), b""),
    ];

    fn installed() -> Vec<Shipped> {
        let one = |path: &str, kind, mode, group: &str| Shipped {
            path: path.to_owned(),
            kind,
            mode,
            user: "root".to_owned(),
            group: group.to_owned(),
            uid: 0,
            gid: 0,
        };
        vec![
            one("usr", Kind::Directory, 0o755, "root"),
            one(
                "usr/lib/dbus-1.0/dbus-daemon-launch-helper",
                Kind::Regular,
                0o4754,
                "messagebus",
            ),
            one("usr/bin/dbus", Kind::Symlink, 0o777, "root"),
        ]
    }

    /// Technique: partition, an archive that does not read. Oracle:
    /// specification -- the `ar` container is atomos-archive's to read,
    /// its refusal handed on as the package's cause.
    #[test]
    fn a_package_whose_ar_archive_does_not_read_is_refused_with_its_cause() {
        assert!(read(b"not an archive").is_err_and(|error| matches!(
            error,
            Error::Archive {
                why: ar::Error::Magic
            }
        )));
        let mut cut = deb("data.tar", b"abc");
        cut.pop();
        let Err(error) = read(&cut) else {
            panic!("a package cut inside its padding read");
        };
        assert!(error.to_string().contains("not a Debian package"));
        assert!(matches!(
            error,
            Error::Archive {
                why: ar::Error::Padding { .. }
            }
        ));
    }

    #[test]
    fn what_a_package_installs_is_each_file_with_its_mode_and_owners() {
        assert_eq!(read(&package(INSTALLED)).ok(), Some(installed()));
        assert!(read(b"!<arch>\n").is_err_and(|error| matches!(
            error,
            Error::Layout {
                why: Layout::Missing("debian-binary")
            }
        )));
        assert!(
            read(&deb("data.tar.xz", b"xxxx"))
                .is_err_and(|error| error.to_string().contains("do not read"))
        );
    }

    /// One pax record, as POSIX's `pax` writes it: its length -- counting
    /// its own digits -- a space, the keyword, `=`, the value and a newline.
    fn pax_record(keyword: &str, value: &[u8]) -> Vec<u8> {
        let rest = keyword.len() + value.len() + 3;
        let mut length = rest + 1;
        while length != rest + length.to_string().len() {
            length = rest + length.to_string().len();
        }
        let mut out = format!("{length} {keyword}=").into_bytes();
        out.extend_from_slice(value);
        out.push(b'\n');
        out
    }

    /// Verifies: M12.117. Technique: partition. Oracle: specification.
    ///
    /// A member's name is read by the one checked name of an archive's
    /// member, normalised as tar extracts it: dpkg-deb's `./`, a leading
    /// `/` and a `.` part dropped, the package's root nothing; a name that
    /// climbs out, holds a zero byte -- said by a pax record, as a ustar
    /// field cannot hold one -- or is no UTF-8 is refused at its name, said
    /// escaped, so that two names apart only in bytes that are no UTF-8
    /// are said apart and neither folds onto the other's path.
    #[test]
    fn a_member_named_out_of_the_package_or_by_no_text_is_refused_at_its_name() {
        for (raw, path) in [
            (&b"./usr/bin/x"[..], "usr/bin/x"),
            (b"/usr/./bin/x/", "usr/bin/x"),
            (b"./", ""),
            (b".", ""),
        ] {
            assert_eq!(path_of(raw).as_deref(), Ok(path), "{}", raw.escape_ascii());
        }
        let refused = |members: &[Written<'_>]| match read(&package(members)) {
            Err(Error::Named { why }) => why,
            other => panic!("{other:?}"),
        };
        let root = (&b"./"[..], b'5', 0o755, ("root", "root"), &b""[..]);
        assert_eq!(
            refused(&[root, (b"./../etc/x", b'0', 0o644, ("root", "root"), b"x")]),
            Unnamed::Refused {
                name: "./../etc/x".to_owned(),
                refusal: Refusal::Parent
            }
        );
        let zero = pax_record("path", b"./etc/a\0b");
        assert_eq!(
            refused(&[
                root,
                (b"././@PaxHeader", b'x', 0o644, ("root", "root"), &zero),
                (b"./etc/a", b'0', 0o644, ("root", "root"), b"x"),
            ]),
            Unnamed::Refused {
                name: "./etc/a\\x00b".to_owned(),
                refusal: Refusal::Nul
            }
        );
        for (raw, said) in [
            (&b"./etc/caf\xe9"[..], "./etc/caf\\xe9"),
            (b"./etc/caf\xe8", "./etc/caf\\xe8"),
        ] {
            assert_eq!(
                refused(&[root, (raw, b'0', 0o644, ("root", "root"), b"x")]),
                Unnamed::NotText {
                    name: said.to_owned()
                }
            );
        }
        let said = atomos_error::said(&Error::Named {
            why: Unnamed::Refused {
                name: "./../etc/x".to_owned(),
                refusal: Refusal::Parent,
            },
        });
        assert!(
            said.contains("the member ./../etc/x: a component is `..`"),
            "{said}"
        );
    }

    #[test]
    fn a_package_compressed_by_gzip_or_not_at_all_says_the_same() {
        use std::io::Write as _;
        let mut gz = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
        gz.write_all(&tar(INSTALLED)).expect("compressed");
        let gz = gz.finish().expect("compressed");
        assert_eq!(read(&deb("data.tar.gz", &gz)).ok(), Some(installed()));
        assert_eq!(
            read(&deb("data.tar", &tar(INSTALLED))).ok(),
            Some(installed())
        );
    }

    #[test]
    fn what_dpkg_deb_builds_reads_alike_in_every_form_it_is_read_in() {
        // The fuzz target's seeds: one package, built by `dpkg-deb
        // --root-owner-group` with -Zxz, -Zgzip, -Znone and -Zzstd.
        let seed = |form: &str| {
            let path = format!(
                "{}/../../fuzz/corpus/read_deb/seed-{form}.deb",
                env!("CARGO_MANIFEST_DIR")
            );
            read(&std::fs::read(&path).expect("the seed"))
        };
        let xz = seed("xz").expect("read");
        let helper = xz
            .iter()
            .find(|file| file.path == "usr/lib/demo/helper")
            .expect("the helper");
        assert_eq!(
            (
                helper.kind,
                helper.mode,
                helper.user.as_str(),
                helper.group.as_str()
            ),
            (Kind::Regular, 0o4754, "root", "root")
        );
        assert!(
            xz.iter()
                .any(|file| file.path == "usr/bin/demo" && file.kind == Kind::Symlink)
        );
        assert_eq!(seed("gzip").ok(), Some(xz.clone()));
        assert_eq!(seed("none").ok(), Some(xz));
        assert!(seed("zstd").is_err_and(|error| error.to_string().contains("data.tar.zst")));
    }

    /// Technique: one case per rule of `deb(5)` the reader before decision
    /// 0273 passed over -- it took the first member named `data.tar` of
    /// any archive; oracle: `deb(5)`, which dpkg-deb follows.
    #[test]
    fn a_data_member_out_of_the_layout_deb5_says_is_refused() {
        // What the members hold is never reached: the layout is refused
        // before a byte of data.tar is read.
        let xz = b"data";
        let alone = |name: &str, contents: &[u8]| {
            let mut archive = b"!<arch>\n".to_vec();
            archive.extend_from_slice(ar_header(name, contents.len()).as_bytes());
            archive.extend_from_slice(contents);
            archive
        };
        assert!(read(&alone("data.tar.xz", xz)).is_err_and(|error| matches!(
            error,
            Error::Layout {
                why: Layout::NoFormat
            }
        )));
        let mut no_control = alone("debian-binary", b"2.0\n");
        no_control.extend_from_slice(ar_header("data.tar.xz", xz.len()).as_bytes());
        no_control.extend_from_slice(xz);
        assert!(read(&no_control).is_err_and(|error| matches!(
            error,
            Error::Layout {
                why: Layout::Member {
                    expected: "control.tar",
                    ..
                }
            }
        )));
    }

    /// Technique: partition, every entry of atomos-debian's one list of a
    /// `data.tar`'s compressions. Oracle: specification -- `deb(5)`'s
    /// forms, each unpacked here or refused by its entry and its name
    /// (archreview-r64 (a)).
    #[test]
    fn every_form_deb5_allows_is_unpacked_or_refused_by_its_entry() {
        for compression in layout::DATA {
            let name = format!("data.tar{}", compression.word());
            let read = read(&deb(&name, b"anything"));
            match compression {
                // Unpacked: what is no stream of its form, or no tar, does
                // not read as one.
                Compression::Xz | Compression::Gzip | Compression::None => {
                    assert!(matches!(read, Err(Error::Contents { .. })), "{name}");
                }
                Compression::Zstd | Compression::Bzip2 | Compression::Lzma => {
                    let Err(error) = read else {
                        panic!("{name} read");
                    };
                    assert!(
                        matches!(error, Error::Compression { compression: refused } if refused == compression)
                    );
                    let why = error.to_string();
                    assert!(
                        why.contains(&name) && why.contains("does not unpack"),
                        "{name}: {why}"
                    );
                }
            }
        }
    }
}
