// SPDX-License-Identifier: Apache-2.0

//! Cargo's crates, as atomos builds with them where nothing reaches a
//! network: `Cargo.lock` read by the workspace's one reader of a lock
//! ([`atomos_cargo::lock`]) within its bounds and pinned ([`Lock::pins`]),
//! and each pinned crate unpacked as cargo's directory source reads it
//! ([`unpacked`]) -- one reading and one unpacking for every place that
//! lays crates: the image programs' build and a program's command
//! (`atomos-engine`), and a recipe's cargo build in the build sandbox
//! (`atomos-recipe-runner`).
//!
//! - **An entry pinned** is a crate from crates.io, held to the SHA-256 the
//!   lock names as its `checksum`, fetched from where crates.io serves its
//!   `.crate`.
//! - **Nothing to fetch**: a package without a source -- a member of the
//!   workspace, or a crate taken by its path -- is the program's own.
//! - **Refused**, by [`crate::Refusal`]: a git dependency, whose entry
//!   names a commit and no checksum; a crate of another registry, whose
//!   files only that registry's own answer could place; a crate from
//!   crates.io without its checksum, or with one that is not a SHA-256 as
//!   Cargo writes it; and a name or a version crates.io does not publish.
//!
//! **The directory source.** Cargo's offline form for crates is a directory
//! of them (the Cargo Book, "Source Replacement"), each unpacked under a
//! folder of its own, `<name>-<version>`, beside the checksum file cargo
//! holds it to ([`atomos_cargo::vendored::checksum_file`]): the lock's
//! SHA-256 of the whole `.crate`, which held before a byte of it was
//! unpacked, and no file's own. Cargo holds no unpacked file to anything:
//! a directory source builds from a changed file without a word
//! (measurement 0399). So no build can change one -- every place that lays
//! the crates lays them read-only for the build, and a build script that
//! writes into a crate is refused by the kernel.

use std::collections::BTreeMap;

use atomos_archive::name::{Bounds as NameBounds, Form, Name, Refusal as NameRefusal};
use atomos_archive::tar::Kind;
use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY};
use atomos_archive_methods::Gzip;

use crate::{Integrity, Pinned, Pins, Refusal, Refusals, Refused};

/// The source the lock names crates.io by, whatever protocol Cargo asks
/// its index over.
pub const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// The largest lock read: a workspace of a thousand crates locks less than
/// a mebibyte.
pub const LARGEST: usize = 16 << 20;

/// What a `.crate` may unpack to: crates.io's own bound on what it accepts.
pub const LARGEST_UNPACKED: u64 = 512 << 20;

/// The longest name crates.io publishes.
const LONGEST_NAME: usize = 64;

atomos_error::error! {
    /// Why a lock could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// Larger than [`LARGEST`].
        #[error("Cargo.lock is {length} bytes, more than the {LARGEST} atomos reads")]
        TooLarge {
            /// Its length, in bytes.
            length: usize,
        },
        /// Not UTF-8, as TOML always is.
        #[error("Cargo.lock is not text in UTF-8, as Cargo writes it")]
        NotText(#[source] std::str::Utf8Error),
        /// Not a lock as cargo writes one: a line of another form, a list left
        /// open, a package without its name or version.
        #[error("Cargo.lock is no lock as cargo writes one")]
        Unreadable(#[source] atomos_cargo::lock::Malformed),
    }
}

/// A lock, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    packages: Vec<atomos_cargo::lock::Package>,
}

impl Lock {
    /// `bytes`, a `Cargo.lock`, read.
    ///
    /// # Errors
    ///
    /// [`Error`]: a file larger than [`LARGEST`], not UTF-8, or not of the
    /// shape Cargo writes.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > LARGEST {
            return Err(Error::TooLarge {
                length: bytes.len(),
            });
        }
        let text = std::str::from_utf8(bytes).map_err(Error::NotText)?;
        let lock = atomos_cargo::lock::read(text).map_err(Error::Unreadable)?;
        Ok(Self {
            packages: lock.packages,
        })
    }

    /// What the lock pins, each crate from crates.io fetched below
    /// `crates`, where crates.io serves every `.crate` by its name and
    /// version (`atomos_oci::bases::CRATES`).
    ///
    /// # Errors
    ///
    /// [`Refusals`]: every entry refused, each with its reason.
    pub fn pins(&self, crates: &str) -> Result<Pins, Refusals> {
        let mut pins = Pins::default();
        let mut refused = Vec::new();
        for package in &self.packages {
            let entry = format!("{} {}", package.name, package.version);
            match judged(package, crates) {
                Ok(Some(pinned)) => pins.downloads.push(pinned),
                Ok(None) => pins.own.push(entry),
                Err(refusal) => refused.push(Refused { entry, refusal }),
            }
        }
        Refusals::of(refused).map_or(Ok(pins), Err)
    }
}

/// The package `package`, judged: a crate fetched below `crates`, or none
/// for one of the program's own.
fn judged(package: &atomos_cargo::lock::Package, crates: &str) -> Result<Option<Pinned>, Refusal> {
    let Some(source) = &package.source else {
        return Ok(None);
    };
    if source != CRATES_IO {
        return Err(if source.starts_with("git+") {
            Refusal::VersionControl(source.clone())
        } else if source.starts_with("registry+") || source.starts_with("sparse+") {
            Refusal::OtherRegistry(source.clone())
        } else {
            Refusal::Unaddressable(source.clone())
        });
    }
    let (name, version) = (&package.name, &package.version);
    if !published(name, version) {
        return Err(Refusal::Misnamed(format!("{name} {version}")));
    }
    let checksum = package.checksum.as_deref().ok_or(Refusal::NoHash)?;
    Ok(Some(Pinned {
        entry: format!("{name} {version}"),
        name: name.clone(),
        version: version.clone(),
        url: format!("{crates}/{name}/{}", file_name(name, version)),
        integrity: Integrity::Sha256(sha256(checksum)?),
        install_script: false,
    }))
}

/// Whether `name` and `version` are a crate's as crates.io publishes one:
/// a name of ASCII letters, digits, `-` and `_`, beginning with a letter,
/// at most 64 long; a version as Semantic Versioning writes one, beginning
/// with a digit -- neither of which can name a path.
fn published(name: &str, version: &str) -> bool {
    name.len() <= LONGEST_NAME
        && name.starts_with(|first: char| first.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        && version.starts_with(|first: char| first.is_ascii_digit())
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-+".contains(&byte))
}

/// The SHA-256 `checksum` writes as Cargo writes one: sixty-four
/// lower-case hexadecimal digits, which Cargo compares as text.
fn sha256(checksum: &str) -> Result<[u8; 32], Refusal> {
    let malformed = || Refusal::MalformedHash(checksum.to_owned());
    if !checksum
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(malformed());
    }
    atomos_hexadecimal::decode(checksum).map_err(|_| malformed())
}

/// The name of a crate's file, as crates.io serves it: `<name>-<version>.crate`.
#[must_use]
pub fn file_name(name: &str, version: &str) -> String {
    format!("{}.crate", folder(name, version))
}

/// A crate's folder in a directory source, as `cargo vendor` names it:
/// `<name>-<version>`.
#[must_use]
pub fn folder(name: &str, version: &str) -> String {
    format!("{name}-{version}")
}

/// What a member of an unpacked crate is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// A folder.
    Directory,
    /// A file, its bytes.
    File(Vec<u8>),
    /// A symbolic link, its target as the crate writes it.
    Symlink(String),
}

/// A member of a crate laid as a directory source, by its path below the
/// directory of crates: `<name>-<version>` itself, and everything beneath.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its path, below the directory of crates.
    pub path: String,
    /// Its permission bits: no set-ID or sticky bit.
    pub mode: u32,
    /// What it is.
    pub content: Content,
}

atomos_error::error! {
    /// Why a crate did not unpack.
    #[derive(Debug)]
    pub enum Unpacked {
        /// Its name and version are none crates.io publishes: no folder.
        #[error("{0:?} is no crate's name and version crates.io publishes")]
        Misnamed(String),
        /// The `.crate`'s bytes are not the ones the lock pins: nothing of them
        /// is read.
        #[error("the crate has the SHA-256 {found}, and its lock pins {pinned}")]
        Mismatched {
            /// The SHA-256 of the bytes handed, in hexadecimal.
            found: String,
            /// The checksum the lock names.
            pinned: String,
        },
        /// The `.crate` is not a tar inside gzip within its bounds.
        #[error("it does not read as a tar inside gzip within atomos's bounds")]
        Unreadable(#[source] Box<atomos_archive_read::tar::Error>),
        /// A member's name is not UTF-8.
        #[error("a name in it is not UTF-8")]
        NameNotText,
        /// A member is not below the crate's folder, or would leave it, by the
        /// one checked name of an archive's member
        /// ([`atomos_archive::name::Name::read_below_top`]).
        #[error("{name:?} is no path below {outer}")]
        Outside {
            /// The member.
            name: String,
            /// The crate's folder.
            outer: String,
            /// Why its name is none below the folder.
            #[source]
            refusal: NameRefusal,
        },
        /// A member below a symbolic link the crate itself laid: written, it
        /// would land wherever the link points.
        #[error("{name:?} is below {link}, a link the crate laid")]
        BelowLink {
            /// The member.
            name: String,
            /// The link.
            link: String,
        },
        /// A symbolic link whose target leaves the crate's folder: absolute,
        /// climbing above the folder by `..`, or with a `..` after a named
        /// part, which a link the crate laid could carry out of it.
        #[error("the link {name:?} points at {target:?}, out of the crate")]
        Leaving {
            /// The link.
            name: String,
            /// Where it points.
            target: String,
        },
        /// A member named twice, or a folder where a file or a link of its
        /// name is, or the other way round.
        #[error("{0:?} is in it twice")]
        Twice(String),
        /// A member whose name the checksum file has: cargo's directory source
        /// reads the one written beside the crate, never one the crate brings.
        #[error("it holds {0:?} itself, the checksum file cargo holds it to")]
        Checksum(String),
        /// A member's bytes do not read.
        #[error("{name:?} does not read")]
        Member {
            /// The member.
            name: String,
            /// What reading it said.
            #[source]
            why: Box<atomos_archive_read::tar::Error>,
        },
        /// The crate is past what it may hold unpacked, [`LARGEST_UNPACKED`].
        #[error("{name:?} is past what a crate may hold unpacked")]
        Oversized {
            /// The member that passes the bound.
            name: String,
        },
        /// A link points at a name that is not UTF-8.
        #[error("the link {name:?} points at no UTF-8 name")]
        LinkNotText {
            /// The link.
            name: String,
        },
        /// A member is no file, folder or link.
        #[error("{name:?} is no file, folder or link")]
        Kind {
            /// The member.
            name: String,
        },
    }
}

/// The crate `name` `version`, whose `.crate` is `bytes`, held to the
/// SHA-256 `checksum` its lock names before a byte of it is read -- the
/// very bytes unpacked, never a file read again -- and unpacked as cargo's
/// directory source reads it: its folder, `<name>-<version>`, every member
/// of the `.crate` below it -- each folder above a member too, where the
/// `.crate` names none -- and the checksum file beside them, in the order
/// of their paths, so that a folder comes before what it holds. Each keeps
/// the permission bits the crate gives it, the owner's to read and write
/// (and to enter a folder) besides, and no set-ID or sticky bit.
///
/// # Errors
///
/// [`Unpacked`]: a name and version crates.io does not publish; bytes that
/// are not the ones pinned; a `.crate` that does not read within
/// [`LARGEST_UNPACKED`]; a member outside the folder -- an absolute name,
/// one climbing by `..` --, below a link the crate laid, named twice, of the
/// checksum file's name, a link out of the folder, or no file, folder or
/// link -- a device, a pipe, a hard link.
pub fn unpacked(
    name: &str,
    version: &str,
    checksum: &str,
    bytes: &[u8],
) -> Result<Vec<Member>, Unpacked> {
    unpacked_within((name, version, checksum), bytes, LARGEST_UNPACKED)
}

/// [`unpacked`], its members together within `most` bytes.
fn unpacked_within(
    (name, version, checksum): (&str, &str, &str),
    bytes: &[u8],
    most: u64,
) -> Result<Vec<Member>, Unpacked> {
    if !published(name, version) {
        return Err(Unpacked::Misnamed(format!("{name} {version}")));
    }
    let found = atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes));
    if found != checksum {
        return Err(Unpacked::Mismatched {
            found,
            pinned: checksum.to_owned(),
        });
    }
    let outer = folder(name, version);
    let outside = |name: &str, refusal| Unpacked::Outside {
        name: name.to_owned(),
        outer: outer.clone(),
        refusal,
    };
    // The folder every member lies in, named before any member is read, as
    // a release's one top directory is by the one checked name.
    let mut top = Some(
        Name::read(outer.as_bytes(), Form::Canonical, NameBounds::default())
            .map_err(|refusal| outside(&outer, refusal))?,
    );
    // Its members to their bound, and a mebibyte for the tar's own records;
    // a crate that decodes past them is refused, never cut short.
    let bounds = Bounds {
        expanded_bytes: most + (1 << 20),
        memory_bytes: PRESET_MEMORY,
    };
    let mut tar =
        atomos_archive_read::tar::Reader::new(Decoder::new(Gzip::default(), bytes, bounds));
    let mut laid = Laid::new(&outer);
    let mut left = most;
    while let Some(member) = tar
        .next_member()
        .map_err(|why| Unpacked::Unreadable(Box::new(why)))?
    {
        let name = String::from_utf8(member.name.clone()).map_err(|_| Unpacked::NameNotText)?;
        let below = below_folder(&member.name, member.kind, &mut top)
            .map_err(|refusal| outside(&name, refusal))?;
        let Some(below) = below else {
            continue;
        };
        // Text, as the whole name is.
        let path = below.to_string();
        if path == atomos_cargo::vendored::CHECKSUM_FILE {
            return Err(Unpacked::Checksum(name));
        }
        // The permission bits the crate gives, and the owner's own always:
        // whoever lays the crate reads it, and takes it away again.
        let mode = member.mode & 0o777;
        let (mode, content) = match member.kind {
            Kind::Directory => (mode | 0o700, Content::Directory),
            Kind::Regular => {
                let contents = tar.contents(left).map_err(|why| Unpacked::Member {
                    name: name.clone(),
                    why: Box::new(why),
                })?;
                left = left
                    .checked_sub(member.size)
                    .filter(|_| contents.len() as u64 == member.size)
                    .ok_or_else(|| Unpacked::Oversized { name: name.clone() })?;
                (mode | 0o600, Content::File(contents))
            }
            Kind::Symlink => {
                let target = String::from_utf8(member.link.clone())
                    .map_err(|_| Unpacked::LinkNotText { name: name.clone() })?;
                if !within(&path, &target) {
                    return Err(Unpacked::Leaving { name, target });
                }
                (0o777, Content::Symlink(target))
            }
            _ => return Err(Unpacked::Kind { name }),
        };
        laid.put(&format!("{outer}/{path}"), mode, content)?;
    }
    laid.put(
        &format!("{outer}/{}", atomos_cargo::vendored::CHECKSUM_FILE),
        0o644,
        Content::File(atomos_cargo::vendored::checksum_file(checksum)),
    )?;
    Ok(laid.members.into_values().collect())
}

/// The name of a crate's member, `raw`, of kind `kind`, below the crate's
/// folder `top`, by the one checked name of an archive's member
/// ([`Name::read_below_top`]): none for the folder itself.
///
/// # Errors
///
/// The [`NameRefusal`] of a name outside the folder or that climbs out of
/// it, absolute, holding a zero byte, an empty or `.` component, or past
/// Linux's bounds; and [`NameRefusal::Empty`] for the folder's own name on
/// a member that is no folder, which names nothing below it.
fn below_folder(
    raw: &[u8],
    kind: Kind,
    top: &mut Option<Name>,
) -> Result<Option<Name>, NameRefusal> {
    let below = Name::read_below_top(raw, top)?;
    match (below.is_root(), kind) {
        (false, _) => Ok(Some(below)),
        (true, Kind::Directory) => Ok(None),
        (true, _) => Err(NameRefusal::Empty),
    }
}

/// Whether a link at `path`, below a crate's folder, pointing at `target`
/// stays in the folder: a relative target whose `..` parts all come before
/// its first named part, and which never climbs above the folder.
///
/// The rule, no `..` after a named part: a target's depth read from its
/// text alone is sound only where no part it walks down through can climb
/// back up, and a named part may be a link the crate laid. With `x/l -> ..`
/// laid, `m -> x/l/..` reads as the crate's own folder and is its parent.
/// With every `..` first, a target climbs from the link's own folder -- a
/// folder of the crate, as nothing is laid below a link -- and then only
/// walks down: each link it walks through is held to the same rule and
/// stays in the folder, and so, by induction, does the target.
fn within(path: &str, target: &str) -> bool {
    // How deep the link's own folder is below the crate's.
    let mut depth = path.split('/').count() - 1;
    let mut named = false;
    !target.is_empty()
        && !target.starts_with('/')
        && target.split('/').all(|part| match part {
            "" | "." => true,
            ".." => !named && depth.checked_sub(1).map(|up| depth = up).is_some(),
            _ => {
                named = true;
                true
            }
        })
}

/// The members of a crate laid so far, by their paths.
struct Laid {
    members: BTreeMap<String, Member>,
    /// The folders laid because a member is below them, not by a member of
    /// their own: a member of their name, a folder, takes their place once.
    implied: std::collections::BTreeSet<String>,
}

impl Laid {
    /// A crate's members, its folder `outer` laid.
    fn new(outer: &str) -> Self {
        let mut members = BTreeMap::new();
        members.insert(
            outer.to_owned(),
            Member {
                path: outer.to_owned(),
                mode: 0o755,
                content: Content::Directory,
            },
        );
        Self {
            members,
            implied: std::collections::BTreeSet::new(),
        }
    }

    /// `content` at `path`, with `mode`: each folder above it laid first,
    /// where none is yet.
    fn put(&mut self, path: &str, mode: u32, content: Content) -> Result<(), Unpacked> {
        let mut above = String::new();
        for part in path.split('/').take(path.split('/').count() - 1) {
            if !above.is_empty() {
                above.push('/');
            }
            above.push_str(part);
            match self.members.get(&above).map(|member| &member.content) {
                Some(Content::Directory) => {}
                Some(Content::Symlink(_)) => {
                    return Err(Unpacked::BelowLink {
                        name: path.to_owned(),
                        link: above,
                    });
                }
                Some(Content::File(_)) => return Err(Unpacked::Twice(above)),
                None => {
                    self.implied.insert(above.clone());
                    self.members.insert(
                        above.clone(),
                        Member {
                            path: above.clone(),
                            mode: 0o755,
                            content: Content::Directory,
                        },
                    );
                }
            }
        }
        let folder = content == Content::Directory;
        let taken = folder && self.implied.remove(path);
        if self.members.contains_key(path) && !taken {
            return Err(Unpacked::Twice(path.to_owned()));
        }
        self.members.insert(
            path.to_owned(),
            Member {
                path: path.to_owned(),
                mode,
                content,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use atomos_archive::name::{Bounds, Form, Name, Refusal as NameRefusal};
    use atomos_archive::tar::{Format, Header, Kind, Writer};
    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;

    use super::{Unpacked, below_folder, published, sha256, unpacked_within, within};
    use crate::Refusal;

    /// Verifies: REQ-ECOSYSTEM-11. Technique: partition -- a member's name
    /// below the crate's folder, the folder's own as a folder and as a file,
    /// and each way a name is none below it: a zero byte in it, another
    /// folder, a climb, an empty or `.` component, an absolute name, and one
    /// past Linux's bounds. Oracle: specification -- decision 0135 §7: a
    /// member's name is read by the one checked name of an archive's
    /// member, which refuses a zero byte, a `..` and an absolute name.
    #[test]
    fn a_member_s_name_is_read_below_the_crate_s_folder_by_the_one_checked_name() {
        let folder =
            || Some(Name::read(b"a-1.0.0", Form::Canonical, Bounds::default()).expect("a folder"));
        let below = below_folder(b"a-1.0.0/src/lib.rs", Kind::Regular, &mut folder())
            .expect("below")
            .expect("a member");
        assert_eq!(below.to_string(), "src/lib.rs");
        assert_eq!(
            below_folder(b"a-1.0.0/", Kind::Directory, &mut folder()),
            Ok(None)
        );
        let long = format!("a-1.0.0/{}", "x".repeat(4096));
        for (raw, why) in [
            (&b"a-1.0.0/src/lib.rs\0../../x"[..], NameRefusal::Nul),
            (b"a-1.0.0/x\0", NameRefusal::Nul),
            (b"a-1.0.0", NameRefusal::Empty),
            (b"b-1.0.0/x", NameRefusal::Outside),
            (b"a-1.0.0/../x", NameRefusal::Parent),
            (b"a-1.0.0/src/../../x", NameRefusal::Parent),
            (b"a-1.0.0//x", NameRefusal::NonCanonical),
            (b"a-1.0.0/./x", NameRefusal::NonCanonical),
            (b"/a-1.0.0/x", NameRefusal::Absolute),
            (long.as_bytes(), NameRefusal::TooLong),
        ] {
            assert_eq!(
                below_folder(raw, Kind::Regular, &mut folder()),
                Err(why),
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    /// Verifies: REQ-ECOSYSTEM-11. Technique: boundary -- a crate of two
    /// files of three bytes, unpacked within six bytes and within five.
    /// Oracle: specification -- CONTRIBUTING §7: every parser boundary
    /// bounded; a crate past its bound is refused by the member that
    /// passes it, never cut short.
    #[test]
    fn a_crate_past_its_bound_is_refused_by_the_member_that_passes_it() {
        let mut tar = Writer::new(Vec::new(), Format::Ustar);
        for name in ["a-1.0.0/x", "a-1.0.0/y"] {
            tar.put(&Header::file(name.as_bytes(), 3), &mut &b"abc"[..])
                .expect("written");
        }
        let mut gzip = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
        gzip.write_all(&tar.finish().expect("finished"))
            .expect("compressed");
        let bytes = gzip.finish().expect("compressed");
        let checksum = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes));
        let crated = ("a", "1.0.0", checksum.as_str());
        assert_eq!(
            unpacked_within(crated, &bytes, 6).expect("within").len(),
            4,
            "the folder, the checksum file and both files"
        );
        let error = unpacked_within(crated, &bytes, 5).expect_err("past");
        assert!(matches!(&error, Unpacked::Oversized { name } if name == "a-1.0.0/y"));
        assert_eq!(
            error.to_string(),
            "\"a-1.0.0/y\" is past what a crate may hold unpacked"
        );
    }

    /// Verifies: REQ-ECOSYSTEM-11. Technique: boundary, partition -- links
    /// at each depth of a crate, pointing level, down, up to the folder and
    /// one step past it, absolute and at nothing; and a `..` after a named
    /// part each way it may come: right after it, after `.` or an empty
    /// part, after a climb, and down a link of the crate's that climbs.
    /// Oracle: specification -- a link of a crate stays in the crate's
    /// folder, whatever the links it walks through point at.
    #[test]
    fn a_link_stays_in_its_crate_or_is_out_of_it() {
        for (path, target) in [
            ("l", "lib.rs"),
            ("l", "./src/lib.rs"),
            ("src/l", "../README.md"),
            ("src/deep/l", "../../Cargo.toml"),
            ("src/deep/l", ".././../src//lib.rs"),
            ("x/l", ".."),
        ] {
            assert!(within(path, target), "{path} -> {target}");
        }
        for (path, target) in [
            ("l", "../x"),
            ("src/l", "../../x"),
            ("src/l", "a/../../../x"),
            ("l", "/etc/passwd"),
            ("l", ""),
            // A `..` after a named part, though its text stays inside: `x/l`
            // may be a link (`x/l -> ..`), and `m` its parent's.
            ("m", "x/l/.."),
            ("src/l", "a//b/../c"),
            ("src/l", "a/./.."),
            ("src/deep/l", "../b/../c"),
        ] {
            assert!(!within(path, target), "{path} -> {target}");
        }
    }

    /// Verifies: REQ-ECOSYSTEM-9. Technique: boundary, partition -- each
    /// rule of a name and a version crates.io publishes, at its edge.
    /// Oracle: specification -- crates.io's rules of a name, and Semantic
    /// Versioning 2.0.0.
    #[test]
    fn a_name_and_version_crates_io_publishes_name_no_path() {
        for (name, version) in [
            ("a", "0.1.0"),
            ("serde_json", "1.0.0-rc.1+build.5"),
            ("Inflector", "0.11.4"),
            (&*"a".repeat(64), "1.0.0"),
        ] {
            assert!(published(name, version), "{name} {version}");
        }
        for (name, version) in [
            ("", "1.0.0"),
            ("1a", "1.0.0"),
            ("_a", "1.0.0"),
            (&*"a".repeat(65), "1.0.0"),
            ("a/b", "1.0.0"),
            ("..", "1.0.0"),
            ("a", ""),
            ("a", "v1.0.0"),
            ("a", "1.0.0/../../x"),
            ("a", "1.0 .0"),
        ] {
            assert!(!published(name, version), "{name} {version}");
        }
    }

    /// Verifies: REQ-ECOSYSTEM-10. Technique: partition, boundary -- a
    /// checksum as Cargo writes it, and each way of writing one otherwise.
    /// Oracle: specification -- Cargo writes a SHA-256 as sixty-four
    /// lower-case hexadecimal digits and compares it as text.
    #[test]
    fn a_checksum_pins_only_as_sixty_four_lower_case_hexadecimal_digits() {
        assert_eq!(sha256(&"0f".repeat(32)), Ok([0x0f; 32]));
        for written in [
            "0F".repeat(32),
            "0f".repeat(31),
            "0f".repeat(33),
            format!("{}g", "0".repeat(63)),
            String::new(),
        ] {
            assert_eq!(
                sha256(&written),
                Err(Refusal::MalformedHash(written.clone())),
                "{written}"
            );
        }
    }
}
