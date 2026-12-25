// SPDX-License-Identifier: Apache-2.0

//! What the packages installed, held to what they say they install (M15.6).
//!
//! The build sandbox runs dpkg under real ids, the kernel keeping every
//! owner (decision 0055). Whatever went wrong on the way -- an owner the tree
//! did not carry across, a maintainer script that changed a file it should
//! not have -- shows as a file that is not what its package says. So each
//! file a package installed is held to its `.deb`'s tar header: its owner
//! and group, by name as dpkg resolves them, and its mode, less the
//! set-user-ID and set-group-ID bits, which the build lays no file with
//! (decision 0325): one rule for every package, so a file that kept a bit
//! is as unlike its package as one that lost its owner.
//! `dpkg-statoverride` says otherwise for a path, and is believed, under the
//! same rule; a path `dpkg-divert` moved is looked for where it was moved to.
//!
//! Directories are not asked: dpkg leaves one that is there as it is, and
//! several packages ship the same one. A path that is not in the image is
//! not asked either: a `path-exclude` kept it out, or a later step took it
//! away, and either is somebody else's to answer for.
//!
//! After a step that ran a program, what it changed is asked
//! ([`held_to_their_packages`]): the packages behind those paths, by dpkg's
//! own lists, each read from the package cache at the version dpkg says is
//! installed. A package whose `.deb` is not there an earlier step installed
//! -- one this build took from the cache, and fetched nothing for -- and its
//! files were held to it where that step ran.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_accounts::Database;
use atomos_archive::tar::Kind;
use atomos_debian::status;
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

use crate::deb::Shipped;

/// Why the packages a step installed could not be held to.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The `.deb` in the cache is another file than the verified index names.
    #[error("{file} in the package cache is not the file the index this build verified names")]
    NotVerified {
        /// Its name in the cache.
        file: String,
    },
    /// The `.deb` is in the cache and could not be read.
    #[error("{}: {why}", path.display())]
    Unreadable {
        /// Where it is.
        path: std::path::PathBuf,
        /// What reading it said.
        why: std::io::Error,
    },
    /// The step installed a package no index this build verified names.
    #[error(
        "{name} {version} was installed by this step from {file}, which no index this build \
         verified names"
    )]
    Unindexed {
        /// The package.
        name: String,
        /// Its version.
        version: String,
        /// Its name in the cache.
        file: String,
    },
    /// The step installed a package whose `.deb` is not in the cache.
    #[error(
        "{name} {version} was installed by this step, and {file} is not in the package cache to \
         hold its files to"
    )]
    Missing {
        /// The package.
        name: String,
        /// Its version.
        version: String,
        /// Its name in the cache.
        file: String,
    },
    /// dpkg's database in the image does not read.
    #[error("the image's dpkg database does not read")]
    Database {
        /// Why it does not.
        #[source]
        why: status::Error,
    },
    /// The `.deb` is the one the index names, and does not read.
    #[error("{file}")]
    Package {
        /// Its name in the cache.
        file: String,
        /// Why it does not read.
        #[source]
        why: crate::deb::Error,
    },
}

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

/// Each of `unlike` as a person reads it: the package, the path, and what
/// is not as the package says, one after the other.
#[must_use]
pub fn said(unlike: &[Unlike]) -> String {
    unlike
        .iter()
        .map(|unlike| format!("{} {}: {}", unlike.package, unlike.path, unlike.what))
        .collect::<Vec<_>>()
        .join("; ")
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
    let users = names(image, Database::Passwd);
    let groups = names(image, Database::Group);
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
                Some(given) => (given.uid, given.gid, Some(laid(given.mode))),
                None => (
                    resolved(&file.user, file.uid, &users),
                    resolved(&file.group, file.gid, &groups),
                    (file.kind != Kind::Symlink).then_some(laid(file.mode)),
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

/// Every package dpkg's status says has its files on disk, by its name and
/// architecture: its version. Read before a step, it is what the step was
/// given; after it, what the step left.
///
/// # Errors
///
/// [`status::Error`], for a database that does not read.
pub fn installed(image: &Rootfs) -> Result<Installed, status::Error> {
    let text = text(image, status::RELATIVE).unwrap_or_default();
    Ok(status::read(&text)?
        .into_iter()
        // What is wanted, whether it is in error, and its state: the state
        // alone says whether its files are there.
        .filter(|package| package.status.state.files_on_disk())
        .filter_map(|package| {
            Some((
                (package.name.to_owned(), package.architecture()?.to_owned()),
                package.version()?.to_owned(),
            ))
        })
        .collect())
}

/// Installed packages, by name and architecture: each one's version.
pub type Installed = BTreeMap<(String, String), String>;

/// Every path in `changed` that a package installed and the image does not
/// hold as the package says. The packages are those dpkg's lists in the
/// image name for the paths, each read from `archives` -- the packages
/// handed over, by their files' names in the archive -- and held first to the SHA-256
/// the indexes this build verified give it (`catalogue`): the
/// cache is open to the programs while they run, and a script that put
/// another `.deb` there would otherwise be held to its own record.
///
/// A package whose `.deb` is not there, or that no verified index names,
/// is passed over only if `before` -- what the step was given -- has it at
/// that version already: an earlier step's, held to its package where that
/// step ran. One the step installed or changed has its `.deb` in the cache,
/// put there by the build.
///
/// # Errors
///
/// A package the step installed or changed whose `.deb` is not in the
/// cache, or is not the one a verified index names; one that could not be
/// read, or does not read.
pub fn held_to_their_packages(
    image: &Rootfs,
    archives: &Path,
    changed: &BTreeSet<String>,
    before: &Installed,
    catalogue: Option<&crate::index::Catalogue>,
) -> Result<Vec<Unlike>, Error> {
    let mut installed = Vec::new();
    for behind in packages_behind(image, changed)? {
        let Behind {
            name,
            architecture,
            version,
            file,
        } = behind;
        let given = before.get(&(name.clone(), architecture.clone())) == Some(&version);
        let named = catalogue.and_then(|catalogue| catalogue.entry(&name, &version, &architecture));
        let path = archives.join(&file);
        let deb = match (std::fs::read(&path), named) {
            (Ok(deb), Some(named)) if crate::manifest::digest(&deb) == named.sha256 => deb,
            (Ok(_), Some(_)) => return Err(Error::NotVerified { file }),
            (Err(error), _) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(Error::Unreadable { path, why: error });
            }
            // Not there, or no verified index to hold it to: an earlier
            // step's, or not to be trusted.
            _ if given => continue,
            (Ok(_), None) => {
                return Err(Error::Unindexed {
                    name,
                    version,
                    file,
                });
            }
            (Err(_), _) => {
                return Err(Error::Missing {
                    name,
                    version,
                    file,
                });
            }
        };
        let shipped = crate::deb::read(&deb).map_err(|why| Error::Package { file, why })?;
        installed.push((name, shipped));
    }
    Ok(unlike_their_packages(image, &installed)
        .into_iter()
        .filter(|unlike| changed.contains(unlike.path.trim_start_matches('/')))
        .collect())
}

/// A package one of a step's paths is in.
#[derive(Debug, PartialEq, Eq)]
struct Behind {
    name: String,
    architecture: String,
    version: String,
    /// The name apt gives its file in the cache: `name_version_arch.deb`,
    /// an epoch's colon written `%3a`.
    file: String,
}

/// Each package one of `paths` is in, by the lists dpkg keeps in the image.
/// Only a package dpkg's status says has its files on disk, whatever is
/// wanted of it: one on hold is as installed as any other.
fn packages_behind(image: &Rootfs, paths: &BTreeSet<String>) -> Result<Vec<Behind>, Error> {
    let installed = installed(image).map_err(|why| Error::Database { why })?;
    let mut behind = BTreeSet::new();
    for (key, entry) in image.entries().range::<str, _>((
        std::ops::Bound::Included("var/lib/dpkg/info/"),
        std::ops::Bound::Unbounded,
    )) {
        let Some(list) = key.strip_prefix("var/lib/dpkg/info/") else {
            break;
        };
        let (Some(stem), Content::File(contents)) = (list.strip_suffix(".list"), &entry.content)
        else {
            continue;
        };
        let lists_one = String::from_utf8_lossy(contents)
            .lines()
            .any(|line| paths.contains(line.trim_start_matches('/')));
        if lists_one {
            behind.insert(stem.to_owned());
        }
    }
    Ok(behind
        .into_iter()
        .filter_map(|stem| {
            // A package of several architectures at once keeps its list
            // under its name and architecture.
            let (name, wanted) = match stem.split_once(':') {
                Some((name, architecture)) => (name.to_owned(), Some(architecture.to_owned())),
                None => (stem, None),
            };
            let ((_, architecture), version) = installed.iter().find(|((package, arch), _)| {
                *package == name && wanted.as_deref().is_none_or(|wanted| wanted == arch)
            })?;
            let file = format!("{name}_{}_{architecture}.deb", version.replace(':', "%3a"));
            Some(Behind {
                name,
                architecture: architecture.clone(),
                version: version.clone(),
                file,
            })
        })
        .collect())
}

/// The mode a package's file is laid with, directories passed over above:
/// its package's, less what raises a privilege (decision 0325).
const fn laid(mode: u32) -> u32 {
    crate::unprivileged::laid(mode, false)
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

/// Each name the image's file of `database` -- `etc/passwd`, `etc/group`,
/// its path without the leading slash, as the tree names its entries --
/// defines, and its id, each line read as an entry of it.
fn names(image: &Rootfs, database: Database) -> BTreeMap<String, u32> {
    text(image, database.path().trim_start_matches('/')).map_or_default(|text| {
        database
            .identities(&text)
            .map(|identity| (identity.name.to_owned(), identity.id))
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
    use atomos_archive::tar::Kind;
    use atomos_debian::status;
    use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};

    use super::{
        Behind, Error, Installed, Unlike, held_to_their_packages, installed, packages_behind, said,
        unlike_their_packages,
    };
    use crate::deb::Shipped;
    use crate::index::Catalogue;
    use crate::manifest::digest;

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

    /// Verifies: REQ-PERM-43, REQ-SEC-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_as_its_package_says_is_not_named_and_one_otherwise_is() {
        // A package's set-user-ID file is as its package says without the
        // bit, which the build lays no file with (decision 0325); one that
        // kept it is not.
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
                Entry::file("x", 0o754).owned_by(Owner::user(0, 101)),
            ),
            ("usr/bin/link", link("helper")),
        ]);
        assert_eq!(unlike_their_packages(&right, &installed), Vec::new());

        let wrong = image(&[
            (helper, Entry::file("x", 0o4755).owned_by(Owner::user(0, 0))),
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
                    "owned by 0:101, the image has 0:0; mode 0754, the image has 4755"
                ),
                ("/usr/bin/link", "owned by 0:0, the image has 100:101"),
            ]
        );
        assert!(unlike.iter().all(|unlike| unlike.package == "dbus"));
    }

    /// Verifies: REQ-PERM-43, REQ-SEC-3. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn statoverride_is_believed_a_diversion_followed_and_an_unknown_name_is_its_id() {
        // dbus's script makes its helper 4754 by `dpkg-statoverride`: its
        // owner and group are believed, its bit is not laid (decision 0325).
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
                Entry::file("x", 0o754).owned_by(Owner::user(0, 101)),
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

    /// dpkg's status and lists for: `tool`, of two architectures at once,
    /// one on hold; `old`, with an epoch, unpacked and its triggers pending;
    /// `gone`, removed but its configuration kept. `old`'s program is
    /// 0700.
    fn listed() -> Rootfs {
        let paragraph = |package: &str, status: &str, architecture: &str, version: &str| {
            format!(
                "Package: {package}\nStatus: {status}\nArchitecture: {architecture}\n\
                 Version: {version}\n\n"
            )
        };
        let status = [
            paragraph("tool", "install ok installed", "amd64", "1.0"),
            paragraph("tool", "hold ok installed", "i386", "1.0"),
            paragraph("old", "install ok triggers-pending", "all", "2:3.1-1"),
            paragraph("gone", "deinstall ok config-files", "amd64", "1.0"),
        ]
        .concat();
        let list = |paths: &str| Entry::file(paths.replace(' ', "\n"), 0o644);
        image(&[
            (status::RELATIVE, Entry::file(status, 0o644)),
            ("var/lib/dpkg/info", Entry::directory(0o755)),
            (
                "var/lib/dpkg/info/tool:i386.list",
                list("/. /usr/lib/i386/tool"),
            ),
            (
                "var/lib/dpkg/info/tool:i386.md5sums",
                list("/usr/lib/i386/tool"),
            ),
            ("var/lib/dpkg/info/old.list", list("/. /usr/bin/old")),
            ("var/lib/dpkg/info/gone.list", list("/. /usr/bin/gone")),
            ("var/lib/dpkg/infox", Entry::file("/usr/bin/old", 0o644)),
            ("usr/bin/old", Entry::file("x", 0o700)),
        ])
    }

    /// Verifies: REQ-PERM-43. Technique: partition. Oracle: specification.
    #[test]
    fn the_packages_behind_the_paths_are_named_as_apt_names_their_files() {
        let paths = |paths: &[&str]| paths.iter().map(|path| (*path).to_owned()).collect();
        let behind = |name: &str, architecture: &str, version: &str, file: &str| Behind {
            name: name.to_owned(),
            architecture: architecture.to_owned(),
            version: version.to_owned(),
            file: file.to_owned(),
        };
        // Of two architectures, by the list's, and on hold; an epoch's colon
        // as apt writes it, its triggers pending; a package whose files are
        // gone, and a path no list names, behind nothing; and nothing that
        // is not a list, or not dpkg's.
        assert_eq!(
            packages_behind(
                &listed(),
                &paths(&["usr/lib/i386/tool", "usr/bin/old", "usr/bin/gone", "etc/x"])
            )
            .expect("a database that reads"),
            [
                behind("old", "all", "2:3.1-1", "old_2%3a3.1-1_all.deb"),
                behind("tool", "i386", "1.0", "tool_1.0_i386.deb"),
            ]
        );
    }

    /// Verifies: REQ-PERM-43. Technique: syntax, fault-injection. Oracle: specification
    /// (Debian Policy 5.1, which a line of no field and no continuation breaks).
    #[test]
    fn a_database_that_does_not_read_is_refused_rather_than_read_as_empty() {
        let image = image(&[(
            status::RELATIVE,
            Entry::file("Package: old\nnothing\n", 0o644),
        )]);
        assert!(installed(&image).is_err());
        let changed = ["usr/bin/old".to_owned()].into_iter().collect();
        let temporary = cache("unread");
        assert!(matches!(
            held_to_their_packages(&image, temporary.path(), &changed, &Installed::new(), None),
            Err(Error::Database { .. })
        ));
    }

    /// A package cache of its own, gone when the test is.
    fn cache(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-integrity-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// What a verified index says of `old` 2:3.1-1: its `.deb` is `deb`.
    fn catalogue(deb: &[u8]) -> Catalogue {
        Catalogue::of(
            &format!(
                "old\t2:3.1-1\tall\t{}\tpool/main/o/old/old_3.1-1_all.deb\t{}\t0\t\t\t\tno\t\t\t\t\n",
                digest(deb),
                deb.len()
            ),
            "http://archive/debian",
            Some(crate::index::Component::Main),
        )
        .expect("a kept table")
    }

    /// Verifies: REQ-PERM-43. Technique: decision-table, fault-injection. Oracle: specification.
    #[test]
    fn a_package_the_step_did_not_install_and_whose_deb_is_not_there_is_an_earlier_step_s() {
        let temporary = cache("base");
        let archives = temporary.path();
        let changed = ["usr/bin/old".to_owned()].into_iter().collect();
        let given = installed(&listed()).expect("a database that reads");
        // Given to the step at this version: nothing to hold it to.
        assert_eq!(
            held_to_their_packages(&listed(), archives, &changed, &given, None).ok(),
            Some(Vec::new())
        );
        // In the cache, and not a file that can be read.
        std::fs::create_dir(archives.join("old_2%3a3.1-1_all.deb")).expect("a directory");
        let refused = held_to_their_packages(&listed(), archives, &changed, &given, None);
        assert!(
            refused
                .as_ref()
                .is_err_and(|error| error.to_string().contains("old_2%3a3.1-1_all.deb")),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-PERM-43. Technique: decision-table, fault-injection. Oracle: specification.
    #[test]
    fn a_package_the_step_installed_is_held_to_a_deb_a_verified_index_names() {
        let temporary = cache("verified");
        let archives = temporary.path();
        let changed = ["usr/bin/old".to_owned()].into_iter().collect();
        let nothing = Installed::new();
        let genuine =
            crate::deb::tests::package(&[("./usr/bin/old", b'0', 0o755, ("root", "root"), b"x")]);
        let held = |catalogue: Option<&Catalogue>| {
            held_to_their_packages(&listed(), archives, &changed, &nothing, catalogue)
        };
        let refused = |catalogue: Option<&Catalogue>, why: &str| {
            let said = held(catalogue);
            assert!(
                said.as_ref()
                    .is_err_and(|said| atomos_error::said(said).contains(why)),
                "{said:?}"
            );
        };
        // Taken away by the step's programs.
        refused(Some(&catalogue(&genuine)), "is not in the package cache");
        // Put back as another file than the index names.
        std::fs::write(archives.join("old_2%3a3.1-1_all.deb"), b"another").expect("written");
        refused(
            Some(&catalogue(&genuine)),
            "not the file the index this build verified names",
        );
        // Named by no index this build verified.
        refused(None, "which no index this build verified names");
        // The file the index names, and no package.
        std::fs::write(archives.join("old_2%3a3.1-1_all.deb"), b"garbage").expect("written");
        refused(
            Some(&catalogue(b"garbage")),
            "old_2%3a3.1-1_all.deb: not a Debian package",
        );
        // The file the index names: read, and the image held to it.
        std::fs::write(archives.join("old_2%3a3.1-1_all.deb"), &genuine).expect("written");
        let unlike = held(Some(&catalogue(&genuine)));
        assert_eq!(
            unlike
                .map(|unlike| unlike
                    .iter()
                    .map(|one| one.path.clone())
                    .collect::<Vec<_>>())
                .ok(),
            Some(vec!["/usr/bin/old".to_owned()]),
            "its program is 0700, and the package's 0755"
        );
    }

    /// Verifies: REQ-PERM-44. Technique: partition. Oracle: specification.
    #[test]
    fn what_is_unlike_its_package_is_said_one_after_the_other() {
        let unlike = |package: &str, path: &str, what: &str| Unlike {
            package: package.to_owned(),
            path: path.to_owned(),
            what: what.to_owned(),
        };
        assert_eq!(
            said(&[
                unlike(
                    "openssh-server",
                    "usr/sbin/sshd",
                    "mode 0755, and 0777 here"
                ),
                unlike("bash", "usr/bin/bash", "a file, and a link here"),
            ]),
            "openssh-server usr/sbin/sshd: mode 0755, and 0777 here; bash usr/bin/bash: a \
             file, and a link here"
        );
        assert_eq!(said(&[]), "");
    }
}
