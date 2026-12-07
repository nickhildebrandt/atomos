// SPDX-License-Identifier: Apache-2.0

//! What the packages installed, held to what they say they install (M15.6).
//!
//! The build sandbox keeps owners as data (decision 0050): a package's
//! `chown` is answered and written down, not done. Whatever the answers got
//! wrong -- a race a program won against its own memory, a call answered
//! the way no kernel would -- shows as a file that is not what its package
//! says. So each file a package installed is held to its `.deb`'s tar
//! header: its owner and group, by name as dpkg resolves them, and its mode.
//! `dpkg-statoverride` says otherwise for a path, and is believed; a path
//! `dpkg-divert` moved is looked for where it was moved to.
//!
//! Directories are not asked: dpkg leaves one that is there as it is, and
//! several packages ship the same one. A path that is not in the image is
//! not asked either: a `path-exclude` kept it out, or a later step took it
//! away, and either is somebody else's to answer for.

use std::collections::BTreeMap;

use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::{Content, Entry};
use atomos_oci::tar::Kind;

use crate::deb::Shipped;

/// A file that is not what its package says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlike {
    /// The package.
    pub package: String,
    /// The path, as the image keys it.
    pub path: String,
    /// What the package says, and what the image has.
    pub what: String,
}

/// Owner, group and mode a path is given in the place of its package's.
struct Override {
    uid: u32,
    gid: u32,
    mode: u32,
}

/// Every file in `installed` -- each package with what its `.deb` ships --
/// that the image does not hold as the package says.
#[must_use]
pub fn unlike_their_packages(image: &Rootfs, installed: &[(String, Vec<Shipped>)]) -> Vec<Unlike> {
    let users = names(image, "etc/passwd");
    let groups = names(image, "etc/group");
    let overrides = overrides(image, &users, &groups);
    let diverted = diversions(image);
    let mut out = Vec::new();
    for (package, files) in installed {
        for file in files {
            if file.kind == Kind::Directory {
                continue;
            }
            // Moved aside by another package's diversion: the package's own
            // file is where the diversion put it.
            let path = match diverted.get(&file.path) {
                Some((to, by)) if by != package => to.clone(),
                _ => file.path.clone(),
            };
            let Some(entry) = image.entries().get(&path) else {
                continue;
            };
            let said = match overrides.get(&path) {
                Some(given) => (given.uid, given.gid, Some(given.mode)),
                None => (
                    resolved(&file.user, file.uid, &users),
                    resolved(&file.group, file.gid, &groups),
                    (file.kind != Kind::Symlink).then_some(file.mode),
                ),
            };
            if let Some(what) = differs(entry, said) {
                out.push(Unlike {
                    package: package.clone(),
                    path: format!("/{path}"),
                    what,
                });
            }
        }
    }
    out
}

/// What is not as `said` -- owner, group, and the mode where there is one
/// to ask -- or nothing.
fn differs(entry: &Entry, (uid, gid, mode): (u32, u32, Option<u32>)) -> Option<String> {
    let mut wrong = Vec::new();
    if (entry.owner.uid, entry.owner.gid) != (uid, gid) {
        wrong.push(format!(
            "owned by {uid}:{gid}, the image has {}:{}",
            entry.owner.uid, entry.owner.gid
        ));
    }
    let has_a_mode = matches!(entry.content, Content::File(_) | Content::HardLink(_));
    if let Some(mode) = mode.filter(|_| has_a_mode)
        && entry.mode & 0o7777 != mode
    {
        wrong.push(format!(
            "mode {mode:04o}, the image has {:04o}",
            entry.mode & 0o7777
        ));
    }
    (!wrong.is_empty()).then(|| wrong.join("; "))
}

/// An owner as dpkg resolves it: the account of that name where the image
/// has one, the id the archive gives where it has none.
fn resolved(name: &str, id: u64, table: &BTreeMap<String, u32>) -> u32 {
    table
        .get(name)
        .copied()
        .unwrap_or_else(|| u32::try_from(id).unwrap_or(u32::MAX))
}

/// A file of the image's, as text, read from its entries: not as a step
/// reads, since this is no step's input.
fn text<'a>(image: &'a Rootfs, path: &str) -> Option<std::borrow::Cow<'a, str>> {
    match image.entries().get(path).map(|entry| &entry.content) {
        Some(Content::File(contents)) => Some(String::from_utf8_lossy(contents)),
        _ => None,
    }
}

/// Each name a table -- `etc/passwd`, `etc/group` -- defines, and its id.
fn names(image: &Rootfs, table: &str) -> BTreeMap<String, u32> {
    text(image, table).map_or_default(|text| {
        text.lines()
            .filter_map(|line| {
                let mut fields = line.split(':');
                let name = fields.next()?;
                let id = fields.nth(1)?.parse().ok()?;
                Some((name.to_owned(), id))
            })
            .collect()
    })
}

/// What `dpkg-statoverride` records: `owner group mode path` a line, a
/// space between each and the path the rest of the line, spaces and all;
/// each owner by name or as `#id`. A name the image does not define is a line
/// dpkg itself would refuse, and is passed over.
fn overrides(
    image: &Rootfs,
    users: &BTreeMap<String, u32>,
    groups: &BTreeMap<String, u32>,
) -> BTreeMap<String, Override> {
    let id = |field: &str, table: &BTreeMap<String, u32>| match field.strip_prefix('#') {
        Some(number) => number.parse().ok(),
        None => table.get(field).copied(),
    };
    text(image, "var/lib/dpkg/statoverride").map_or_default(|text| {
        text.lines()
            .filter_map(|line| {
                let mut fields = line.splitn(4, ' ');
                let (user, group, mode, path) = (
                    fields.next()?,
                    fields.next()?,
                    fields.next()?,
                    fields.next()?,
                );
                Some((
                    path.trim_start_matches('/').to_owned(),
                    Override {
                        uid: id(user, users)?,
                        gid: id(group, groups)?,
                        mode: u32::from_str_radix(mode, 8).ok()?,
                    },
                ))
            })
            .collect()
    })
}

/// What `dpkg-divert` records: three lines a diversion -- the path, where
/// it was moved, and the package that moved it (`:` for the administrator).
fn diversions(image: &Rootfs) -> BTreeMap<String, (String, String)> {
    let Some(text) = text(image, "var/lib/dpkg/diversions") else {
        return BTreeMap::new();
    };
    let lines: Vec<&str> = text.lines().collect();
    lines
        .as_chunks::<3>()
        .0
        .iter()
        .map(|three| {
            (
                three[0].trim_start_matches('/').to_owned(),
                (
                    three[1].trim_start_matches('/').to_owned(),
                    three[2].to_owned(),
                ),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::Rootfs;
    use atomos_modulekit::rootfs::{Content, Entry, Owner};
    use atomos_oci::tar::Kind;

    use super::unlike_their_packages;
    use crate::deb::Shipped;

    /// A symbolic link to `target`, root's.
    fn link(target: &str) -> Entry {
        Entry {
            content: Content::Symlink(target.to_owned()),
            mode: 0o777,
            owner: Owner::ROOT,
            xattrs: std::collections::BTreeMap::new(),
        }
    }

    fn shipped(path: &str, kind: Kind, mode: u32, (user, group): (&str, &str)) -> Shipped {
        Shipped {
            path: path.to_owned(),
            kind,
            mode,
            user: user.to_owned(),
            group: group.to_owned(),
            uid: 0,
            gid: 0,
        }
    }

    /// An image whose accounts are root and messagebus (100, 101), with
    /// `more` in it.
    fn image(more: &[(&str, Entry)]) -> Rootfs {
        let mut entries = std::collections::BTreeMap::new();
        for directory in [
            "etc",
            "usr",
            "usr/bin",
            "usr/lib",
            "var",
            "var/lib",
            "var/lib/dpkg",
        ] {
            entries.insert(directory.to_owned(), Entry::directory(0o755));
        }
        entries.insert(
            "etc/passwd".to_owned(),
            Entry::file(
                "root:x:0:0::/root:/bin/sh\nmessagebus:x:100:101::/:/bin/false\n",
                0o644,
            ),
        );
        entries.insert(
            "etc/group".to_owned(),
            Entry::file("root:x:0:\nmessagebus:x:101:\n", 0o644),
        );
        for (path, entry) in more {
            entries.insert((*path).to_owned(), entry.clone());
        }
        Rootfs::seeded(entries).expect("a tree")
    }

    #[test]
    fn a_file_as_its_package_says_is_not_named_and_one_otherwise_is() {
        let helper = "usr/lib/helper";
        let installed = vec![(
            "dbus".to_owned(),
            vec![
                shipped("usr", Kind::Directory, 0o700, ("root", "root")),
                shipped(helper, Kind::Regular, 0o4754, ("root", "messagebus")),
                shipped("usr/bin/link", Kind::Symlink, 0o777, ("root", "root")),
                shipped("usr/bin/excluded", Kind::Regular, 0o755, ("root", "root")),
            ],
        )];
        let right = image(&[
            (
                helper,
                Entry::file("x", 0o4754).owned_by(Owner::user(0, 101)),
            ),
            ("usr/bin/link", link("helper")),
        ]);
        assert_eq!(unlike_their_packages(&right, &installed), Vec::new());

        let wrong = image(&[
            (helper, Entry::file("x", 0o755).owned_by(Owner::user(0, 0))),
            (
                "usr/bin/link",
                link("helper").owned_by(Owner::user(100, 101)),
            ),
        ]);
        let unlike = unlike_their_packages(&wrong, &installed);
        let said: Vec<(&str, &str)> = unlike
            .iter()
            .map(|unlike| (unlike.path.as_str(), unlike.what.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                (
                    "/usr/lib/helper",
                    "owned by 0:101, the image has 0:0; mode 4754, the image has 0755"
                ),
                ("/usr/bin/link", "owned by 0:0, the image has 100:101"),
            ]
        );
        assert!(unlike.iter().all(|unlike| unlike.package == "dbus"));
    }

    #[test]
    fn statoverride_is_believed_a_diversion_followed_and_an_unknown_name_is_its_id() {
        let installed = vec![
            (
                "dbus".to_owned(),
                vec![
                    shipped("usr/lib/helper", Kind::Regular, 0o755, ("root", "root")),
                    shipped("usr/bin/tool", Kind::Regular, 0o755, ("root", "root")),
                    shipped("usr/share/a b", Kind::Regular, 0o755, ("root", "root")),
                ],
            ),
            (
                "orphan".to_owned(),
                vec![Shipped {
                    uid: 4242,
                    gid: 4242,
                    ..shipped("usr/bin/orphan", Kind::Regular, 0o755, ("nobody-here", ""))
                }],
            ),
        ];
        let image = image(&[
            (
                "var/lib/dpkg/statoverride",
                Entry::file(
                    "root messagebus 4754 /usr/lib/helper\n#7 #7 0700 /usr/bin/gone\n\
                     root root 0700 /usr/share/a b\n",
                    0o644,
                ),
            ),
            (
                "var/lib/dpkg/diversions",
                Entry::file("/usr/bin/tool\n/usr/bin/tool.real\nlocal-tools\n", 0o644),
            ),
            (
                "usr/lib/helper",
                Entry::file("x", 0o4754).owned_by(Owner::user(0, 101)),
            ),
            ("usr/bin/tool", Entry::file("other", 0o700)),
            ("usr/bin/tool.real", Entry::file("x", 0o755)),
            ("usr/share/a b", Entry::file("x", 0o700)),
            (
                "usr/bin/orphan",
                Entry::file("x", 0o755).owned_by(Owner::user(4242, 4242)),
            ),
        ]);
        assert_eq!(unlike_their_packages(&image, &installed), Vec::new());
    }
}
