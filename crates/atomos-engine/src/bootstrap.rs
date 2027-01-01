// SPDX-License-Identifier: Apache-2.0

//! Layer zero: the files of the essential packages, laid as data, and the
//! finished tree as the packer writes it.
//!
//! A build starts from nothing ([decision 0055]). dpkg installs every
//! package of the root -- Debian's essential and required packages -- but
//! dpkg needs a shell, a C library and itself to run at all, and a tree with
//! nothing in it has none. So the extractor lays the files of the essential
//! packages first, as their `data.tar` has them and nothing more: no script
//! runs, no database is written. dpkg then installs those same packages for
//! real over them, and the rest after them -- debootstrap's and mmdebstrap's
//! way into a root of their own ([`extract`]).
//!
//! Everything dpkg did not install of what was laid here goes once it has
//! run: the root is what dpkg made of it, and nothing of this module's
//! (`atomos_modules::apt`).
//!
//! The paths go through the links the packages ship -- trixie's
//! `base-files` makes `/bin` a link to `usr/bin` -- as dpkg's do: a link
//! another package's path goes through is laid before any path, and a
//! directory a package names where such a link is stays the link.
//!
//! [decision 0055]: ../../../docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md

use std::collections::BTreeSet;

use atomos_archive::tar::Kind;
use atomos_archive_read::tar;
use atomos_config::warnings::{self, Warning};
use atomos_image::squashfs::{self, Attribute, Node};
use atomos_modulekit::packages::Implied;
use atomos_modulekit::rootfs::{
    Content, Entry, IMPLIED_DIRECTORY_MODE, LastComponent, Owner, Reserved, Rootfs, Unresolvable,
    key_of,
};

atomos_error::error! {
    /// What can go wrong laying the essential packages, or packing the tree.
    #[derive(Debug)]
    pub enum Error {
        /// A package does not read as one.
        #[error("{name}")]
        Package {
            /// Its file's name.
            name: String,
            /// Why.
            #[source]
            why: crate::deb::Error,
        },
        /// A member of a package, or the member a hard link of it names, is
        /// named by no path of an image (`crate::deb::path_of`).
        #[error("{name}")]
        Named {
            /// Its file's name.
            name: String,
            /// Why.
            #[source]
            why: crate::deb::Unnamed,
        },
        /// A package's contents stop being a tar part of the way.
        #[error("{name}: its contents do not read")]
        Contents {
            /// Its file's name.
            name: String,
            /// What reading them said.
            #[source]
            why: tar::Error,
        },
        /// A package holds what a package may not: a device, a pipe, a sparse
        /// file.
        #[error("{name} holds /{path}, which is no file, directory or link: dpkg installs none")]
        Unshippable {
            /// Its file's name.
            name: String,
            /// The path.
            path: String,
        },
        /// What a package holds could not be laid into the tree.
        #[error("{name}: /{path}")]
        Unlaid {
            /// Its file's name.
            name: String,
            /// The path.
            path: String,
            /// Why.
            #[source]
            why: atomos_modulekit::rootfs::Error,
        },
        /// A path a package holds does not resolve through the links laid
        /// before it: a loop among them, or a directory on the way that is not
        /// there or is no directory.
        #[error("{name}")]
        Unresolved {
            /// Its file's name.
            name: String,
            /// Why, naming the path.
            #[source]
            why: Unresolvable,
        },
        /// The tree holds something a packed filesystem cannot.
        #[error("the root filesystem: {0}")]
        Unpackable(String),
    }
}

/// The largest file of a package laid here: a firmware blob is tens of
/// megabytes, and no essential package holds one past a gibibyte.
const LARGEST_FILE: u64 = 1 << 30;

/// One member of a package's data, as it is laid.
#[derive(Debug)]
struct Laid {
    path: String,
    kind: Kind,
    mode: u32,
    owner: Owner,
    contents: Vec<u8>,
    link: String,
}

/// Every member of one package's data, read.
fn members(name: &str, deb: &[u8]) -> Result<Vec<Laid>, Error> {
    let mut archive = crate::deb::contents(deb).map_err(|why| Error::Package {
        name: name.to_owned(),
        why,
    })?;
    let unread = |why| Error::Contents {
        name: name.to_owned(),
        why,
    };
    let named = |why| Error::Named {
        name: name.to_owned(),
        why,
    };
    let mut out = Vec::new();
    while let Some(member) = archive.next_member().map_err(unread)? {
        let path = crate::deb::path_of(&member.name).map_err(named)?;
        if path.is_empty() {
            continue;
        }
        let contents = match member.kind {
            // A sparse file is refused with the kinds below, as dpkg refuses
            // it: its holes would be laid as zeros no package ships.
            Kind::Regular if !member.sparse => archive.contents(LARGEST_FILE).map_err(unread)?,
            Kind::Directory | Kind::Symlink | Kind::HardLink => Vec::new(),
            _ => {
                return Err(Error::Unshippable {
                    name: name.to_owned(),
                    path,
                });
            }
        };
        out.push(Laid {
            path,
            kind: member.kind,
            // Without what raises a privilege, as every component's file
            // is laid (decision 0325).
            mode: crate::unprivileged::laid(member.mode & 0o7777, member.kind == Kind::Directory),
            owner: Owner::user(
                u32::try_from(member.uid).unwrap_or(u32::MAX),
                u32::try_from(member.gid).unwrap_or(u32::MAX),
            ),
            contents,
            // A hard link names a member, read as every member's name; a
            // symbolic link's target is the image's to resolve.
            link: if member.kind == Kind::HardLink {
                crate::deb::path_of(&member.link).map_err(named)?
            } else {
                String::from_utf8_lossy(&member.link).into_owned()
            },
        });
    }
    Ok(out)
}

/// Lay the files of `packages` -- each its name and its `.deb` -- into
/// `image`, in their order, and answer every path laid, as the tree keys
/// it.
///
/// The packages are read at once, on as many threads as the machine has,
/// and laid in their order: a file two of them hold is the later one's, as
/// dpkg would have it before it is asked. Owners and modes are the tar's,
/// less a file's set-user-ID and set-group-ID bits, which no image carries
/// (decision 0325); dpkg gives each file the owner its package names once it
/// installs it.
///
/// # Errors
///
/// [`Error`], naming the package and the path.
pub fn extract(image: &mut Rootfs, packages: &[(String, Vec<u8>)]) -> Result<Vec<String>, Error> {
    let read = crate::sandbox::tree::on_every_core(packages, |(name, deb)| members(name, deb));
    let read: Vec<(&str, Vec<Laid>)> = packages
        .iter()
        .map(|(name, _)| name.as_str())
        .zip(read)
        .map(|(name, members)| members.map(|members| (name, members)))
        .collect::<Result<_, _>>()?;
    // A link another package's path goes through, first.
    let gone_through: BTreeSet<&str> = read
        .iter()
        .flat_map(|(_, members)| members)
        .flat_map(|member| {
            member
                .path
                .match_indices('/')
                .map(|(at, _)| &member.path[..at])
        })
        .collect();
    let mut laid = Vec::new();
    for (name, members) in &read {
        for member in members.iter().filter(|member| {
            member.kind == Kind::Symlink && gone_through.contains(member.path.as_str())
        }) {
            lay(image, name, member, &mut laid)?;
        }
    }
    for (name, members) in &read {
        for member in members {
            lay(image, name, member, &mut laid)?;
        }
    }
    Ok(laid)
}

/// The key a member's path -- as a package's archive names it, without
/// its leading `./` -- is laid at: held to how the image names a path, never
/// walked by its own `.` or `..` ([`key_of`]), then resolved through the
/// links laid before it ([`Rootfs::resolve`], its last component kept), and
/// every directory on the way that is not there yet made, with the mode of a
/// directory nobody described ([`IMPLIED_DIRECTORY_MODE`]) -- for dash names
/// `/bin/sh` before base-files names `/usr/bin`, which its `/bin` links to.
/// A loop, or a file on the way, is refused.
///
/// A directory made below a link that names nothing yet is not made in
/// silence: it is noted beside the tree ([`Implied`]), naming the package,
/// its member, the link and the directory, for the build to say
/// (`directory-made-for-a-link`).
pub(crate) fn placed(image: &mut Rootfs, name: &str, path: &str) -> Result<String, Error> {
    key_of(&format!("/{path}")).map_err(unlaid(name, path))?;
    loop {
        match image.resolve(path, LastComponent::Keep) {
            Ok(resolved) => return Ok(resolved.key),
            // What is missing is below a directory the walk reached, so the
            // tree takes it: the refusal is the tree's to say, never one met.
            Err(Unresolvable::Missing {
                component, links, ..
            }) => {
                // The link the directory is made for: the last one followed
                // whose own target is not there -- asked before the directory
                // is, which makes it be there.
                let unnamed = links
                    .iter()
                    .rev()
                    .find(|(link, _)| names_nothing(image, link));
                let implied = unnamed.map(|(link, target)| Implied {
                    package: name.to_owned(),
                    member: path.to_owned(),
                    link: link.clone(),
                    target: target.clone(),
                    directory: component.clone(),
                });
                image
                    .put(
                        &format!("/{component}"),
                        Entry::directory(IMPLIED_DIRECTORY_MODE),
                    )
                    .map_err(unlaid(name, &component))?;
                if let Some(implied) = implied {
                    image.note_implied(implied);
                }
            }
            Err(why) => return Err(unresolved(name)(why)),
        }
    }
}

/// Whether the link at `link` names nothing: its target is not there -- a
/// component on the way missing, or the last one, which a walk that follows
/// it keys where a write would make it. The tree's root is always there.
fn names_nothing(image: &Rootfs, link: &str) -> bool {
    match image.resolve(link, LastComponent::Follow) {
        Ok(resolved) => {
            !resolved.key.is_empty() && image.entry(&format!("/{}", resolved.key)).is_none()
        }
        Err(error) => matches!(error, Unresolvable::Missing { .. }),
    }
}

/// What the build says of each directory laying the packages made below a
/// link that names nothing ([`placed`]), in the order they were made.
pub(crate) fn implied(made: &[Implied]) -> impl Iterator<Item = Warning> + '_ {
    made.iter().map(|implied| {
        Warning::new(
            &warnings::DIRECTORY_MADE_FOR_A_LINK,
            format!(
                "/{} made for {}'s /{}: the link /{} names {}, which was not there",
                implied.directory, implied.package, implied.member, implied.link, implied.target
            ),
        )
    })
}

/// The refusal of a member of the package `name` that could not be laid at
/// the key `path`.
fn unlaid(name: &str, path: &str) -> impl Fn(atomos_modulekit::rootfs::Error) -> Error + Copy {
    move |why| Error::Unlaid {
        name: name.to_owned(),
        path: path.to_owned(),
        why,
    }
}

/// The refusal of a path of the package `name` that does not resolve.
fn unresolved(name: &str) -> impl Fn(Unresolvable) -> Error + Copy {
    move |why| Error::Unresolved {
        name: name.to_owned(),
        why,
    }
}

/// Lay one member, noting its path in `laid` where something was put.
fn lay(image: &mut Rootfs, name: &str, member: &Laid, laid: &mut Vec<String>) -> Result<(), Error> {
    let key = placed(image, name, &member.path)?;
    let refused = unlaid(name, &key);
    let path = format!("/{key}");
    let there = image.entries().get(&key).map(|entry| entry.content.clone());
    if member.kind != Kind::Directory && Reserved::of(&key).is_some() {
        if packaged_reserved(image, name, member, (&key, there))? {
            laid.push(key);
        }
        return Ok(());
    }
    match (member.kind, there) {
        // A link a directory is named at stays the link, as `tar
        // --keep-directory-symlink` keeps it; a directory that is there takes
        // the owner and mode the later package gives it, as tar does.
        (Kind::Directory, Some(Content::Symlink(_)))
        | (Kind::Symlink, Some(Content::Directory)) => return Ok(()),
        (Kind::Directory, _) => image
            .put(&path, Entry::directory(member.mode).owned_by(member.owner))
            .map_err(refused)?,
        (Kind::Symlink, Some(Content::Symlink(target))) if target == member.link => return Ok(()),
        (Kind::Symlink, _) => {
            image.remove(&path).map_err(refused)?;
            image.link(&path, &member.link).map_err(refused)?;
        }
        (Kind::HardLink, _) => {
            let named = member.link.as_str();
            key_of(&format!("/{named}")).map_err(unlaid(name, named))?;
            let target = image
                .resolve(named, LastComponent::Keep)
                .map_err(unresolved(name))?
                .key;
            image.remove(&path).map_err(refused)?;
            image
                .put(
                    &path,
                    Entry {
                        content: Content::HardLink(target),
                        ..Entry::file(Vec::new(), member.mode).owned_by(member.owner)
                    },
                )
                .map_err(refused)?;
        }
        _ => {
            if let Some(Content::Symlink(_)) = image.entries().get(&key).map(|entry| &entry.content)
            {
                image.remove(&path).map_err(refused)?;
            }
            image
                .put(
                    &path,
                    Entry::file(member.contents.clone(), member.mode).owned_by(member.owner),
                )
                .map_err(refused)?;
        }
    }
    laid.push(key);
    Ok(())
}

/// Lay `member`, a package's file or link at `key` in or above a class of
/// directories one writer alone writes ([`Reserved::of`], the tree's own
/// answer) -- a unit, a drop-in or a link in or above systemd's
/// directories, `/lib` a link to `usr/lib`; a file of `sysctl.d`,
/// `modules-load.d` or `modprobe.d` -- where `there` is, as the package
/// manager lays what a package brings ([`Rootfs::undergo`]), with any
/// directory above it the package does not name: those directories are
/// closed to every write a module decides, and what a package ships there
/// is the package's. Answers whether it laid
/// anything: a link where a directory is, or the same link again, is left
/// as it is, as everywhere else.
///
/// # Errors
///
/// [`Error::Unlaid`]: [`atomos_modulekit::rootfs::Error::Occupied`] for a
/// file or a hard link where a directory is, as [`Rootfs::put`] refuses one,
/// and what [`Rootfs::undergo`] refuses; [`Error::Unresolved`] for a hard
/// link whose name does not resolve in the image.
#[expect(
    clippy::disallowed_methods,
    reason = "the root's unpacking lays a package's units, links and kernel settings as dpkg lays them, systemd's directories and the kernel's open to it as to the package manager (ci/owners.tsv)"
)]
fn packaged_reserved(
    image: &mut Rootfs,
    name: &str,
    member: &Laid,
    (key, there): (&str, Option<Content>),
) -> Result<bool, Error> {
    let refused = unlaid(name, key);
    let entry = match (member.kind, there) {
        (Kind::Symlink, Some(Content::Directory)) => return Ok(false),
        (Kind::Symlink, Some(Content::Symlink(target))) if target == member.link => {
            return Ok(false);
        }
        (Kind::Symlink, _) => Entry::symlink(member.link.clone()),
        (_, Some(Content::Directory)) => {
            return Err(refused(atomos_modulekit::rootfs::Error::Occupied {
                path: format!("/{key}"),
                what: "a directory",
            }));
        }
        (Kind::HardLink, _) => {
            let named = member.link.as_str();
            key_of(&format!("/{named}")).map_err(unlaid(name, named))?;
            let target = image
                .resolve(named, LastComponent::Keep)
                .map_err(unresolved(name))?
                .key;
            Entry {
                content: Content::HardLink(target),
                ..Entry::file(Vec::new(), member.mode).owned_by(member.owner)
            }
        }
        _ => Entry::file(member.contents.clone(), member.mode).owned_by(member.owner),
    };
    image
        .undergo(&[], vec![(key.to_owned(), entry)])
        .map(|()| true)
        .map_err(refused)
}

/// The image as a tree the packer can write, dated `dated`, the image's date
/// in seconds since 1970 ([`atomos_config::debian::image_date`]).
///
/// No time anything recorded is in it: an image that carried the times of
/// whatever built it would differ from itself on every build (§13). One
/// file is dated, by its meaning: `/usr/lib/clock-epoch`, whose modification
/// time PID 1 starts the clock no earlier than (Q-244) -- the image's date,
/// which the build stamps, the same for the same archive's state.
///
/// Borrows the contents rather than copying them: a root filesystem is
/// several hundred megabytes.
///
/// # Errors
///
/// [`Error::Unpackable`] for something the tree cannot hold, naming the path.
pub fn tree(rootfs: &Rootfs, dated: i64) -> Result<squashfs::Tree<'_>, Error> {
    let epoch = atomos_config::schema::time::CLOCK_EPOCH.trim_start_matches('/');
    // Within what the filesystem records, to 2106.
    let date = u32::try_from(dated.max(0)).unwrap_or(u32::MAX);
    let mut tree = squashfs::Tree::new();
    for (path, entry) in rootfs.entries() {
        // The twelve permission bits and nothing past them, which every way a
        // mode enters a tree already holds it to: one past them is a damaged
        // layer, not a mode to guess at.
        let mode = u16::try_from(entry.mode)
            .ok()
            .filter(|mode| mode & !0o7777 == 0)
            .ok_or_else(|| {
                Error::Unpackable(format!(
                    "/{path} has mode {:o}, which is more than the permission bits a filesystem \
                     records",
                    entry.mode
                ))
            })?;
        let node = Node {
            mode,
            uid: entry.owner.uid,
            gid: entry.owner.gid,
            mtime: if path == epoch { date } else { 0 },
            xattrs: entry
                .xattrs
                .iter()
                .map(|(name, value)| Attribute {
                    name: name.as_bytes().to_vec(),
                    value: value.clone(),
                })
                .collect(),
            content: match &entry.content {
                Content::Directory => squashfs::Content::Directory,
                Content::File(bytes) => squashfs::Content::File(bytes),
                Content::Symlink(target) => squashfs::Content::Symlink(target.as_bytes().to_vec()),
                Content::HardLink(target) => squashfs::Content::HardLink(target.clone()),
            },
        };
        tree.add(path, node)
            .map_err(|error| Error::Unpackable(atomos_error::said(&error)))?;
    }
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use atomos_archive::name::Refusal;
    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Xz;
    use atomos_image::squashfs::{self, Attribute, Node};
    use atomos_modulekit::packages::Implied;
    use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs, Unresolvable};

    use super::{Error, extract, implied, tree};
    use crate::deb::Unnamed;
    use crate::deb::tests::{deb, package};

    /// Requirement: archreview-r16 R16-5 -- what a package ships in
    /// systemd's directories is the package's, laid as the package manager
    /// lays it: a unit and a link the tree refuses to every module are laid
    /// whole, through the links the packages ship, and none of them is the
    /// unit builder's. Technique: equivalence partitioning over the kinds of
    /// member there -- a file, a link, a hard link, the same link a second
    /// time, a link where a directory is -- under `/lib`, a link to
    /// `usr/lib`, and in a directory no member names. Oracle: dpkg's
    /// unpacking (deb(5)) and the tree's record of units, which nothing but
    /// the unit builder adds to.
    #[test]
    fn a_package_s_units_and_links_are_laid_as_it_ships_them_and_none_is_the_builder_s() {
        let base_files = package(&[
            (b"./", b'5', 0o755, ("root", "root"), b""),
            (b"./lib", b'2', 0o777, ("root", "root"), b"usr/lib"),
            (b"./usr/", b'5', 0o755, ("root", "root"), b""),
            (b"./usr/lib/", b'5', 0o755, ("root", "root"), b""),
        ]);
        let mut image = Rootfs::new();
        let laid = extract(
            &mut image,
            &[
                ("base-files.deb".to_owned(), base_files),
                ("systemd.deb".to_owned(), systemd_s_units()),
            ],
        )
        .expect("laid");
        // What was put somewhere, once each: not the same link twice, nor a
        // link where a directory stays.
        let count = |key: &str| laid.iter().filter(|path| *path == key).count();
        assert_eq!(count("lib"), 1);
        assert_eq!(
            count("etc/systemd/system/getty.target.wants/getty@tty1.service"),
            1
        );
        assert_eq!(count("etc/systemd/system/held"), 1, "the directory alone");
        let entries = image.entries();
        assert_eq!(
            entries["lib"].content,
            Content::Symlink("usr/lib".to_owned())
        );
        assert_eq!(
            entries["usr/lib/systemd/system/getty@.service"].content,
            Content::File(b"[Service]\n".to_vec())
        );
        assert_eq!(
            entries["usr/lib/systemd/system/autovt@.service"].content,
            Content::Symlink("getty@.service".to_owned())
        );
        assert_eq!(
            entries["usr/lib/systemd/system/same@.service"].content,
            Content::HardLink("usr/lib/systemd/system/getty@.service".to_owned())
        );
        assert_eq!(
            entries["etc/systemd/system/getty.target.wants/getty@tty1.service"].content,
            Content::Symlink("/usr/lib/systemd/system/getty@.service".to_owned())
        );
        // No member names the directories above the link: made as any
        // directory a write needs.
        assert_eq!(entries["etc/systemd"].content, Content::Directory);
        assert_eq!(entries["etc/systemd"].mode, 0o755);
        // A link where a directory is leaves the directory.
        assert_eq!(
            entries["etc/systemd/system/held"].content,
            Content::Directory
        );
        assert!(!entries.contains_key("lib/systemd"), "through the link");
        assert!(image.placed_units().is_empty());
    }

    /// Verifies: REQ-RESOURCE-52. Technique: equivalence partitioning over
    /// the kinds of member a package ships where the kernel is set by at
    /// boot -- a file of `sysctl.d` under `/lib`, a link to `usr/lib`, as
    /// bubblewrap's and systemd's are; a file of `modules-load.d`; a link
    /// into `modprobe.d`; `/etc/sysctl.conf`, linked into one -- each laid by
    /// the route a package's units take. Oracle: dpkg's unpacking (deb(5)),
    /// and the tree's answer (`Reserved::of`), which holds the kernel's
    /// directories as it holds systemd's: what a package ships there is the
    /// package manager's to lay, as a unit is, and refused to every module.
    #[test]
    fn a_package_s_kernel_settings_are_laid_by_the_route_its_units_take() {
        let base_files = package(&[
            (b"./", b'5', 0o755, ("root", "root"), b""),
            (b"./lib", b'2', 0o777, ("root", "root"), b"usr/lib"),
            (b"./usr/", b'5', 0o755, ("root", "root"), b""),
            (b"./usr/lib/", b'5', 0o755, ("root", "root"), b""),
        ]);
        let settings = package(&[
            (b"./", b'5', 0o755, ("root", "root"), b""),
            (b"./lib/sysctl.d/", b'5', 0o755, ("root", "root"), b""),
            (
                b"./lib/sysctl.d/50-bubblewrap.conf",
                b'0',
                0o644,
                ("root", "root"),
                b"user.max_user_namespaces = 10000\n",
            ),
            (
                b"./usr/lib/modules-load.d/zfs.conf",
                b'0',
                0o644,
                ("root", "root"),
                b"zfs\n",
            ),
            (
                b"./etc/modprobe.d/held.conf",
                b'2',
                0o777,
                ("root", "root"),
                b"/dev/null",
            ),
            (
                b"./etc/sysctl.conf",
                b'0',
                0o644,
                ("root", "root"),
                b"# nothing\n",
            ),
        ]);
        let mut image = Rootfs::new();
        let laid = extract(
            &mut image,
            &[
                ("base-files.deb".to_owned(), base_files),
                ("settings.deb".to_owned(), settings),
            ],
        )
        .expect("laid");
        let entries = image.entries();
        for (key, content) in [
            (
                "usr/lib/sysctl.d/50-bubblewrap.conf",
                Content::File(b"user.max_user_namespaces = 10000\n".to_vec()),
            ),
            (
                "usr/lib/modules-load.d/zfs.conf",
                Content::File(b"zfs\n".to_vec()),
            ),
            (
                "etc/modprobe.d/held.conf",
                Content::Symlink("/dev/null".to_owned()),
            ),
            ("etc/sysctl.conf", Content::File(b"# nothing\n".to_vec())),
        ] {
            assert_eq!(entries[key].content, content, "{key}");
            assert!(laid.iter().any(|path| path == key), "{key}");
        }
        assert!(!entries.contains_key("lib/sysctl.d"), "through the link");
        // A module's write there is the tree's to refuse, as ever.
        let refused = image.write("/usr/lib/sysctl.d/99-mine.conf", b"x = 1\n", 0o644);
        assert!(
            matches!(
                refused,
                Err(atomos_modulekit::rootfs::Error::Reserved {
                    class: atomos_modulekit::rootfs::Reserved::Kernel,
                    ..
                })
            ),
            "{refused:?}"
        );
    }

    /// systemd's package as the test above needs it: a unit, a link to it, a
    /// hard link to it, the same link twice, and a link where the package
    /// laid a directory.
    fn systemd_s_units() -> Vec<u8> {
        package(&[
            (b"./", b'5', 0o755, ("root", "root"), b""),
            (b"./lib/", b'5', 0o755, ("root", "root"), b""),
            (b"./lib/systemd/", b'5', 0o755, ("root", "root"), b""),
            (b"./lib/systemd/system/", b'5', 0o755, ("root", "root"), b""),
            (
                b"./lib/systemd/system/getty@.service",
                b'0',
                0o644,
                ("root", "root"),
                b"[Service]\n",
            ),
            (
                b"./lib/systemd/system/autovt@.service",
                b'2',
                0o777,
                ("root", "root"),
                b"getty@.service",
            ),
            (
                b"./lib/systemd/system/same@.service",
                b'1',
                0o644,
                ("root", "root"),
                b"./lib/systemd/system/getty@.service",
            ),
            (
                b"./etc/systemd/system/getty.target.wants/getty@tty1.service",
                b'2',
                0o777,
                ("root", "root"),
                b"/usr/lib/systemd/system/getty@.service",
            ),
            (
                b"./etc/systemd/system/getty.target.wants/getty@tty1.service",
                b'2',
                0o777,
                ("root", "root"),
                b"/usr/lib/systemd/system/getty@.service",
            ),
            (
                b"./etc/systemd/system/held/",
                b'5',
                0o755,
                ("root", "root"),
                b"",
            ),
            (
                b"./etc/systemd/system/held",
                b'2',
                0o777,
                ("root", "root"),
                b"/dev/null",
            ),
        ])
    }

    /// Requirement: archreview-r16 R16-5 -- in systemd's directories as
    /// anywhere, a file where a package laid a directory is refused, not laid
    /// over it. Technique: error guessing. Oracle: dpkg's unpacking (deb(5)),
    /// which replaces no directory by a file.
    #[test]
    fn a_package_s_file_where_its_directory_is_in_systemd_s_directories_is_refused() {
        let over = package(&[
            (
                b"./etc/systemd/system/x.service/",
                b'5',
                0o755,
                ("root", "root"),
                b"",
            ),
            (
                b"./etc/systemd/system/x.service",
                b'0',
                0o644,
                ("root", "root"),
                b"x",
            ),
        ]);
        let refused = extract(&mut Rootfs::new(), &[("over.deb".to_owned(), over)])
            .expect_err("a file over a directory");
        assert!(
            matches!(&refused, Error::Unlaid { path, .. } if path == "etc/systemd/system/x.service"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn the_essential_files_are_laid_through_the_links_the_packages_ship() {
        // As trixie's base-files: `/bin` a link to `usr/bin`. dash names
        // its shell under `/bin`, before base-files, and still lands in
        // `/usr/bin`; a directory named where the link is stays the link.
        let dash = package(&[
            (b"./", b'5', 0o755, ("root", "root"), b""),
            (b"./bin/", b'5', 0o755, ("root", "root"), b""),
            (b"./bin/dash", b'0', 0o755, ("root", "root"), b"\x7fELF"),
            (b"./bin/sh", b'2', 0o777, ("root", "root"), b"dash"),
        ]);
        let base_files = package(&[
            (b"./", b'5', 0o755, ("root", "root"), b""),
            (b"./bin", b'2', 0o777, ("root", "root"), b"usr/bin"),
            (b"./usr/", b'5', 0o755, ("root", "root"), b""),
            (b"./usr/bin/", b'5', 0o755, ("root", "root"), b""),
            (b"./etc/", b'5', 0o755, ("root", "root"), b""),
            (b"./etc/issue", b'0', 0o644, ("root", "root"), b"Debian\n"),
        ]);
        let mut image = Rootfs::new();
        let laid = extract(
            &mut image,
            &[
                ("dash.deb".to_owned(), dash),
                ("base-files.deb".to_owned(), base_files),
            ],
        )
        .expect("laid");
        let entries = image.entries();
        assert_eq!(
            entries["bin"].content,
            Content::Symlink("usr/bin".to_owned())
        );
        assert_eq!(
            entries["usr/bin/dash"].content,
            Content::File(b"\x7fELF".to_vec())
        );
        assert_eq!(
            entries["usr/bin/sh"].content,
            Content::Symlink("dash".to_owned())
        );
        assert!(!entries.contains_key("bin/dash"), "never past the link");
        assert_eq!(
            laid,
            [
                "bin",
                "usr/bin/dash",
                "usr/bin/sh",
                "usr",
                "usr/bin",
                "etc",
                "etc/issue"
            ]
        );
        // `usr/bin` was made for dash's files before base-files named it:
        // it is base-files's now.
        assert_eq!(entries["usr/bin"].mode, 0o755);
        // Made below base-files's link before base-files named them: noted,
        // for the build to say (M3.253 waits for the directories laid first).
        assert_eq!(
            image
                .implied()
                .iter()
                .map(|made| (
                    made.member.as_str(),
                    made.link.as_str(),
                    made.directory.as_str()
                ))
                .collect::<Vec<_>>(),
            [("bin/dash", "bin", "usr"), ("bin/dash", "bin", "usr/bin")]
        );
    }

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_set_id_file_of_layer_zero_is_laid_without_its_bits_and_a_directory_keeps_its_group_s() {
        // As util-linux ships `su` and Debian's base-files `/var/mail`.
        let shipped = package(&[
            (b"./usr/", b'5', 0o755, ("root", "root"), b""),
            (b"./usr/bin/", b'5', 0o755, ("root", "root"), b""),
            (
                b"./usr/bin/mount",
                b'0',
                0o4755,
                ("root", "root"),
                b"\x7fELF",
            ),
            (
                b"./usr/bin/chage",
                b'0',
                0o2755,
                ("root", "root"),
                b"\x7fELF",
            ),
            (
                b"./usr/bin/again",
                b'1',
                0o4755,
                ("root", "root"),
                b"usr/bin/mount",
            ),
            (b"./var/", b'5', 0o755, ("root", "root"), b""),
            (b"./var/mail/", b'5', 0o2775, ("root", "root"), b""),
        ]);
        let mut image = Rootfs::new();
        extract(&mut image, &[("mount.deb".to_owned(), shipped)]).expect("laid");
        let mode = |path: &str| image.entries()[path].mode;
        assert_eq!(mode("usr/bin/mount"), 0o755, "set-user-ID is not laid");
        assert_eq!(mode("usr/bin/chage"), 0o755, "nor set-group-ID");
        assert_eq!(mode("usr/bin/again"), 0o755, "nor through a second name");
        assert_eq!(mode("var/mail"), 0o2775, "a directory hands down its group");
    }

    proptest::proptest! {
        // Fewer than the tier's count: each case packs a package with xz and
        // lays it, where the rule itself is asked of every mode in memory
        // (`unprivileged`).
        #![proptest_config(atomos_testkit::properties::with_cases(64))]

        /// Verifies: REQ-SEC-3. Technique: property-based, over any mode of
        /// a package's directory, file and second name of the file. Oracle:
        /// specification -- the file and its second name keep no bit of
        /// 6000 and every other bit, the directory its mode whole.
        #[test]
        fn any_mode_a_layer_zero_package_gives_is_laid_by_the_one_rule(
            directory in 0u32..=0o7777,
            file in 0u32..=0o7777,
            again in 0u32..=0o7777,
        ) {
            let shipped = package(&[
                (b"./opt/", b'5', directory, ("root", "root"), b""),
                (b"./opt/program", b'0', file, ("root", "root"), b"\x7fELF"),
                (b"./opt/again", b'1', again, ("root", "root"), b"opt/program"),
            ]);
            let mut image = Rootfs::new();
            extract(&mut image, &[("any.deb".to_owned(), shipped)]).expect("laid");
            let mode = |path: &str| image.entries()[path].mode;
            proptest::prop_assert_eq!(mode("opt"), directory);
            proptest::prop_assert_eq!(mode("opt/program"), file & 0o1777);
            proptest::prop_assert_eq!(mode("opt/again"), again & 0o1777);
        }
    }

    #[test]
    fn a_file_two_packages_hold_is_the_later_one_s_and_a_device_is_refused() {
        let one = |contents: &'static [u8]| {
            package(&[
                (b"./etc/", b'5', 0o755, ("root", "root"), b""),
                (b"./etc/motd", b'0', 0o644, ("root", "root"), contents),
            ])
        };
        let mut image = Rootfs::new();
        extract(
            &mut image,
            &[
                ("a.deb".to_owned(), one(b"first")),
                ("b.deb".to_owned(), one(b"second")),
            ],
        )
        .expect("laid");
        assert_eq!(image.read("/etc/motd"), Some(&b"second"[..]));
        let device = package(&[(b"./dev/null", b'3', 0o666, ("root", "root"), b"")]);
        assert!(matches!(
            extract(&mut Rootfs::new(), &[("c.deb".to_owned(), device)]),
            Err(Error::Unshippable { name, path }) if name == "c.deb" && path == "dev/null"
        ));
        assert!(matches!(
            extract(&mut Rootfs::new(), &[("d.deb".to_owned(), b"no".to_vec())]),
            Err(Error::Package { name, .. }) if name == "d.deb"
        ));
    }

    #[test]
    fn a_sparse_file_is_refused_in_gnu_s_form_and_in_pax_s() {
        // GNU's: the flag `S`, its map in the header -- here, no segments.
        let gnu = package(&[(b"./var/hole", b'S', 0o644, ("root", "root"), b"")]);
        // pax's 1.0: its records, and its map at the start of the data.
        let records: Vec<u8> = [
            "GNU.sparse.major=1",
            "GNU.sparse.minor=0",
            "GNU.sparse.realsize=0",
        ]
        .iter()
        .flat_map(|record| {
            let length = record.len() + 4;
            format!("{length} {record}\n").into_bytes()
        })
        .collect();
        let mut map = b"0\n".to_vec();
        map.resize(512, 0);
        let pax = package(&[
            (
                b"./PaxHeaders/hole",
                b'x',
                0o644,
                ("root", "root"),
                &records,
            ),
            (b"./var/hole", b'0', 0o644, ("root", "root"), &map),
        ]);
        for (name, deb) in [("gnu.deb", gnu), ("pax.deb", pax)] {
            let refused = extract(&mut Rootfs::new(), &[(name.to_owned(), deb)]);
            assert!(
                matches!(
                    &refused,
                    Err(Error::Unshippable { name: said, path }) if said == name && path == "var/hole"
                ),
                "{name}: {refused:?}"
            );
        }
    }

    #[test]
    fn a_hard_link_names_its_file_a_file_replaces_a_link_and_the_package_s_own_root_is_passed() {
        let one = package(&[
            (b".", b'5', 0o755, ("root", "root"), b""),
            (b"./usr/bin/", b'5', 0o755, ("root", "root"), b""),
            (b"./usr/bin/perl", b'0', 0o755, ("root", "root"), b"\x7fELF"),
            (
                b"./usr/bin/perl5.40",
                b'1',
                0o755,
                ("root", "root"),
                b"./usr/bin/perl",
            ),
            (b"./etc/", b'5', 0o755, ("root", "root"), b""),
            (b"./etc/motd", b'2', 0o777, ("root", "root"), b"issue"),
        ]);
        let two = package(&[(b"./etc/motd", b'0', 0o644, ("root", "root"), b"welcome")]);
        let mut image = Rootfs::new();
        let laid = extract(
            &mut image,
            &[("one.deb".to_owned(), one), ("two.deb".to_owned(), two)],
        )
        .expect("laid");
        assert!(!laid.iter().any(String::is_empty), "{laid:?}");
        let entries = image.entries();
        assert_eq!(
            entries["usr/bin/perl5.40"].content,
            Content::HardLink("usr/bin/perl".to_owned())
        );
        assert_eq!(
            entries["etc/motd"].content,
            Content::File(b"welcome".to_vec())
        );
    }

    #[test]
    fn what_cannot_be_laid_or_read_is_refused_naming_the_package() {
        // A file where a directory is: no package replaces one with the other.
        let directory = package(&[(b"./etc/x/", b'5', 0o755, ("root", "root"), b"")]);
        let file = package(&[(b"./etc/x", b'0', 0o644, ("root", "root"), b"x")]);
        assert!(matches!(
            extract(
                &mut Rootfs::new(),
                &[("a.deb".to_owned(), directory), ("b.deb".to_owned(), file)]
            ),
            Err(Error::Unlaid { name, path, .. }) if name == "b.deb" && path == "etc/x"
        ));
        // Contents that stop being a tar: a header whose checksum is wrong.
        let mut block = [0u8; 512];
        block[..4].copy_from_slice(b"etc/");
        block[148..156].copy_from_slice(b"0000000\0");
        let mut xz = Encoder::new(Encoding::Xz(Xz::preset(6)), Vec::new()).expect("an encoder");
        std::io::Write::write_all(&mut xz, &block).expect("compressed");
        let broken = deb("data.tar.xz", &xz.finish().expect("compressed"));
        assert!(matches!(
            extract(&mut Rootfs::new(), &[("c.deb".to_owned(), broken)]),
            Err(Error::Contents { name, .. }) if name == "c.deb"
        ));
    }

    /// Verifies: REQ-ENGINE-7. Technique: partition -- a link that names
    /// nothing, alone and in a chain; a link whose target is there; no link.
    /// Oracle: specification.
    #[test]
    fn a_directory_made_below_a_link_that_names_nothing_is_noted_naming_the_package_and_the_link() {
        let laid = |members: &[(&[u8], u8, &[u8])]| {
            let members: Vec<_> = members
                .iter()
                .map(|(path, kind, link)| (*path, *kind, 0o755, ("root", "root"), *link))
                .collect();
            let mut image = Rootfs::new();
            extract(&mut image, &[("a.deb".to_owned(), package(&members))]).expect("laid");
            image
        };
        let made = |member: &str, link: &str, target: &str, directory: &str| Implied {
            package: "a.deb".to_owned(),
            member: member.to_owned(),
            link: link.to_owned(),
            target: target.to_owned(),
            directory: directory.to_owned(),
        };
        // A link to nothing: each directory on the way made, each noted.
        let image = laid(&[(b"./opt", b'2', b"/srv/none"), (b"./opt/x", b'0', b"")]);
        assert_eq!(
            image.implied(),
            [
                made("opt/x", "opt", "/srv/none", "srv"),
                made("opt/x", "opt", "/srv/none", "srv/none"),
            ]
        );
        assert_eq!(image.entries()["srv/none"].content, Content::Directory);
        assert_eq!(
            implied(image.implied())
                .map(|warning| warning.text)
                .collect::<Vec<_>>(),
            [
                "/srv made for a.deb's /opt/x: the link /opt names /srv/none, which was not there",
                "/srv/none made for a.deb's /opt/x: the link /opt names /srv/none, which was not \
                 there",
            ]
        );
        // In a chain, the link whose own target is not there: `b` for
        // `/none`, then `a` for what it names below `b`.
        let image = laid(&[
            (b"./a", b'2', b"b/c"),
            (b"./b", b'2', b"/none"),
            (b"./a/x", b'0', b""),
        ]);
        assert_eq!(
            image.implied(),
            [
                made("a/x", "b", "/none", "none"),
                made("a/x", "a", "b/c", "none/c"),
            ]
        );
        // Below a link whose target is there, and on a way through no link:
        // made as a write makes them, and nothing to say.
        let image = laid(&[
            (b"./usr/", b'5', b""),
            (b"./lib", b'2', b"usr"),
            (b"./lib/deep/x", b'0', b""),
            (b"./root", b'2', b"/"),
            (b"./root/srv/x", b'0', b""),
            (b"./etc/deep/x", b'0', b""),
        ]);
        for made in ["usr/deep", "srv", "etc/deep"] {
            assert_eq!(image.entries()[made].content, Content::Directory, "{made}");
        }
        assert_eq!(image.implied(), []);
    }

    /// Verifies: REQ-ENGINE-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_member_laid_through_a_loop_of_links_or_past_a_file_is_refused_naming_it() {
        let looped = package(&[
            (b"./loop", b'2', 0o777, ("root", "root"), b"loop"),
            (b"./loop/x", b'0', 0o644, ("root", "root"), b"x"),
        ]);
        let refused =
            extract(&mut Rootfs::new(), &[("l.deb".to_owned(), looped)]).expect_err("refused");
        let Error::Unresolved {
            name,
            why: Unresolvable::Loop { path, links },
        } = &refused
        else {
            panic!("{refused:?}");
        };
        assert_eq!((name.as_str(), path.as_str()), ("l.deb", "loop/x"));
        assert_eq!(links.len(), 41, "forty followed, the forty-first refused");
        assert!(
            links
                .iter()
                .all(|(key, target)| key == "loop" && target == "loop")
        );
        assert!(
            atomos_error::said(&refused).contains("/loop -> loop"),
            "{}",
            atomos_error::said(&refused)
        );
        // A hard link through a file is refused alike, by what is in the way.
        let past = package(&[
            (b"./etc", b'0', 0o644, ("root", "root"), b"a file"),
            (b"./usr/", b'5', 0o755, ("root", "root"), b""),
            (b"./usr/x", b'1', 0o644, ("root", "root"), b"./etc/x"),
        ]);
        assert!(matches!(
            extract(&mut Rootfs::new(), &[("p.deb".to_owned(), past)]),
            Err(Error::Unresolved {
                name,
                why: Unresolvable::NotDirectory { component, what: "a file", .. },
            }) if name == "p.deb" && component == "etc"
        ));
    }

    /// Verifies: M12.117, REQ-ENGINE-5. Technique: partition. Oracle: specification.
    ///
    /// A member, or the member a hard link names, that climbs out of the
    /// package's root, holds a zero byte or is no UTF-8 is refused at its
    /// name by the one checked name of an archive's member
    /// (`crate::deb::path_of`), naming the package -- never laid, nor walked
    /// to somewhere else; two names apart only in bytes that are no UTF-8
    /// are each refused, never laid at one path. A `.` part is dropped, as
    /// tar drops it.
    #[test]
    fn a_member_named_out_of_the_package_or_by_no_text_is_refused_at_its_name() {
        let refused = |member: &[u8], link: &[u8]| {
            let package = package(&[
                (b"./usr/", b'5', 0o755, ("root", "root"), b""),
                (b"./usr/motd", b'0', 0o644, ("root", "root"), b"hello"),
                (
                    member,
                    if link.is_empty() { b'0' } else { b'1' },
                    0o644,
                    ("root", "root"),
                    link,
                ),
            ]);
            let mut image = Rootfs::new();
            match extract(&mut image, &[("n.deb".to_owned(), package)]) {
                Err(Error::Named { name, why }) if name == "n.deb" => why,
                other => panic!("{other:?}"),
            }
        };
        let climbing = |name: &str| Unnamed::Refused {
            name: name.to_owned(),
            refusal: Refusal::Parent,
        };
        assert_eq!(refused(b"./../etc/x", b""), climbing("./../etc/x"));
        assert_eq!(
            refused(b"./usr/../../etc/x", b""),
            climbing("./usr/../../etc/x")
        );
        assert_eq!(
            refused(b"./usr/x", b"./usr/../etc/motd"),
            climbing("./usr/../etc/motd")
        );
        assert_eq!(
            refused(b"./usr/x", b"./usr/caf\xe9"),
            Unnamed::NotText {
                name: "./usr/caf\\xe9".to_owned()
            }
        );
        for (raw, said) in [
            (&b"./usr/caf\xe9"[..], "./usr/caf\\xe9"),
            (b"./usr/caf\xe8", "./usr/caf\\xe8"),
        ] {
            assert_eq!(
                refused(raw, b""),
                Unnamed::NotText {
                    name: said.to_owned()
                }
            );
        }
        let dotted = package(&[
            (b"./usr/", b'5', 0o755, ("root", "root"), b""),
            (b"./usr/./x", b'0', 0o644, ("root", "root"), b"x"),
            (b"./usr/y", b'1', 0o644, ("root", "root"), b"./usr/./x"),
        ]);
        let mut image = Rootfs::new();
        extract(&mut image, &[("d.deb".to_owned(), dotted)]).expect("laid");
        assert!(
            image.entries().contains_key("usr/x"),
            "{:?}",
            image.entries().keys()
        );
        assert!(matches!(
            image.entries().get("usr/y").map(|entry| &entry.content),
            Some(Content::HardLink(target)) if target == "usr/x"
        ));
    }

    #[test]
    fn the_packer_s_tree_is_the_image_s_with_no_time_in_it_but_its_date() {
        let mut rootfs = Rootfs::new();
        let mut carried = Entry::file(b"#!/bin/sh\n".to_vec(), 0o4755).owned_by(Owner::user(0, 50));
        carried
            .xattrs
            .insert("security.capability".to_owned(), vec![1, 2]);
        rootfs.put("/usr", Entry::directory(0o755)).expect("put");
        rootfs
            .put("/usr/bin", Entry::directory(0o755))
            .expect("put");
        rootfs.put("/usr/bin/ping", carried).expect("put");
        rootfs.link("/usr/bin/sh", "dash").expect("linked");
        rootfs
            .put("/usr/lib", Entry::directory(0o755))
            .expect("put");
        rootfs
            .put("/usr/lib/clock-epoch", Entry::file(Vec::new(), 0o644))
            .expect("put");
        rootfs
            .put(
                "/usr/bin/ping6",
                Entry {
                    content: Content::HardLink("usr/bin/ping".to_owned()),
                    ..Entry::file(Vec::new(), 0o4755)
                },
            )
            .expect("put");
        let node = |mode: u16, (uid, gid): (u32, u32), content| Node {
            mode,
            uid,
            gid,
            mtime: 0,
            xattrs: Vec::new(),
            content,
        };
        let mut wanted = squashfs::Tree::new();
        for (path, made) in [
            ("usr", node(0o755, (0, 0), squashfs::Content::Directory)),
            ("usr/bin", node(0o755, (0, 0), squashfs::Content::Directory)),
            (
                "usr/bin/ping",
                Node {
                    xattrs: vec![Attribute {
                        name: b"security.capability".to_vec(),
                        value: vec![1, 2],
                    }],
                    ..node(0o4755, (0, 50), squashfs::Content::File(b"#!/bin/sh\n"))
                },
            ),
            (
                "usr/bin/ping6",
                node(
                    0o4755,
                    (0, 0),
                    squashfs::Content::HardLink("usr/bin/ping".to_owned()),
                ),
            ),
            (
                "usr/bin/sh",
                node(0o777, (0, 0), squashfs::Content::Symlink(b"dash".to_vec())),
            ),
            ("usr/lib", node(0o755, (0, 0), squashfs::Content::Directory)),
            (
                "usr/lib/clock-epoch",
                Node {
                    mtime: 1_796_774_400,
                    ..node(0o644, (0, 0), squashfs::Content::File(b""))
                },
            ),
        ] {
            wanted.add(path, made).expect("added");
        }
        assert_eq!(
            format!("{:?}", tree(&rootfs, 1_796_774_400).expect("a tree")),
            format!("{wanted:?}")
        );
        // A date before 1970 is 1970's, and one past what the filesystem
        // records is its last.
        for (dated, recorded) in [(-1, 0), (i64::MAX, u32::MAX)] {
            let packed = format!("{:?}", tree(&rootfs, dated).expect("a tree"));
            assert!(
                packed.contains(&format!("mtime: {recorded},")),
                "{dated}: {packed}"
            );
        }
    }

    #[test]
    fn what_a_filesystem_cannot_record_is_refused_naming_its_path() {
        let refused = |rootfs: &Rootfs| match tree(rootfs, 0) {
            Err(Error::Unpackable(why)) => why,
            other => panic!("{other:?}"),
        };
        let mut moded = Rootfs::new();
        moded.put("/etc", Entry::directory(0o40755)).expect("put");
        assert_eq!(
            refused(&moded),
            "/etc has mode 40755, which is more than the permission bits a filesystem records"
        );
        let mut long = Rootfs::new();
        long.link("/far", &"x".repeat(4096)).expect("linked");
        assert!(refused(&long).contains("Linux holds one to 4095"));
    }
}
