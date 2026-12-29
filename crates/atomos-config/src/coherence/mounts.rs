// SPDX-License-Identifier: Apache-2.0

//! Filesystems mounted by their UUID or label (Q-114), against the rest of the
//! file: what they would cover, what else is mounted where they are, and
//! whose home they would hold. A copy one covers is the judgement's
//! ([`super::claims`]), whatever mounts over it.

use std::collections::BTreeMap;

use super::{Anchor, mounted};
use crate::error::{Contradiction, Error, Location};
use crate::schema::mounts::{Found, Mount};
use crate::schema::storage::hides_the_system;
use crate::schema::{Config, Meeting, User, at as location, meets};

/// Every check about a mount by identity.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    a_mount_hides_no_system_path(path, config)?;
    one_path_is_one_mount(path, config)?;
    a_mount_holds_no_home(path, config)?;
    Ok(())
}

/// What a mount is, as a person reads it in an error.
pub(super) fn what(mount: &Mount) -> String {
    let filesystem = match mount.found() {
        Some(Found::Uuid(uuid)) => format!("the filesystem {uuid}"),
        Some(Found::Label(label)) => format!("the filesystem labelled {label}"),
        None => "a filesystem".to_owned(),
    };
    match &mount.subvolume {
        Some(subvolume) => format!("the subvolume {} of {filesystem}", subvolume.value),
        None => filesystem,
    }
}

/// Over a path the image owns: the root filesystem is the system's read-only
/// image on its slot, read through dm-verity (decision 0061), and a
/// filesystem mounted at /usr hides the system that is running.
fn a_mount_hides_no_system_path(path: &str, config: &Config) -> Result<(), Error> {
    for mount in &config.mounts {
        let at = mount.path.value.as_str();
        let Some((system, itself)) = hides_the_system(at) else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!("{} is mounted over {at}", what(mount)),
            primary: Anchor {
                file: None,
                location: location(&mount.path),
                field: "mounts.path".to_owned(),
                note: if itself {
                    format!("{at} belongs to the image")
                } else {
                    format!("{at} is inside {system}, which belongs to the image")
                },
            },
            related: Vec::new(),
            remedy: "the image owns these paths, and mounting over one hides the running \
                     system. Data belongs in a directory of its own under /srv, /var/lib or \
                     /mnt"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Two filesystems at one path -- two mounts, or a mount and a pool's
/// dataset: whichever mounts second hides the first.
fn one_path_is_one_mount(path: &str, config: &Config) -> Result<(), Error> {
    let pools = mounted(config);
    let mut seen: BTreeMap<&str, (Location, &'static str, String)> = pools
        .iter()
        .map(|one| {
            (
                one.path.as_str(),
                (
                    one.said,
                    crate::schema::storage::DATASET_PATH,
                    format!(
                        "the dataset {} of the pool {}",
                        one.dataset.name.value, one.pool.name.value
                    ),
                ),
            )
        })
        .collect();
    for mount in &config.mounts {
        let at = mount.path.value.as_str();
        if let Some((said, field, other)) = seen.get(at) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("two filesystems are mounted at {at}"),
                primary: Anchor {
                    file: None,
                    location: location(&mount.path),
                    field: "mounts.path".to_owned(),
                    note: what(mount),
                },
                related: vec![Anchor {
                    file: None,
                    location: *said,
                    field: (*field).to_owned(),
                    note: other.clone(),
                }],
                remedy: "whichever mounts second hides the first, and the file does not say which \
                         that is: give each its own path"
                    .to_owned(),
            }
            .at());
        }
        seen.insert(at, (location(&mount.path), "mounts.path", what(mount)));
    }
    Ok(())
}

/// A person's home on a mount -- at it, above it or below it: refused,
/// whatever else the file says (D-20261229-1348). A mount is a filesystem
/// that is there already, and nothing of atomos's encrypts it, so whoever
/// takes its disk reads the person's files, the sessions their browser
/// keeps, and every password the Secret Service saves with the key that
/// opens them (REQ-SECRETS-18). A person's data lies on a pool, encrypted
/// as the standard (Q-585) -- written `encrypted: true` on the pool until
/// encryption is the default (roadmap M19.34), as the help says. A service
/// account has no home, and a mount beside every home holds none.
fn a_mount_holds_no_home(path: &str, config: &Config) -> Result<(), Error> {
    for mount in &config.mounts {
        let at = mount.path.value.as_str();
        let held: Vec<(&User, String, Meeting)> = config
            .users
            .iter()
            .filter_map(|person| {
                let home = person.home()?;
                let meeting = meets(at, &home)?;
                Some((person, home, meeting))
            })
            .collect();
        let (whose, example) = match held.as_slice() {
            [] => continue,
            [(person, home, Meeting::Below)] => (
                format!("part of {}'s home", person.name.value),
                home.clone(),
            ),
            [(person, home, _)] => (format!("{}'s home", person.name.value), home.clone()),
            [several @ .., (last, _, _)] => (
                format!(
                    "the homes of {} and {}",
                    several
                        .iter()
                        .map(|(person, _, _)| person.name.value.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    last.name.value
                ),
                crate::schema::HOMES.to_owned(),
            ),
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{} at {at} would hold {whose}, and nothing encrypts a mount",
                what(mount)
            ),
            primary: Anchor {
                file: None,
                location: location(&mount.path),
                field: "mounts.path".to_owned(),
                note: format!("{} is mounted here", what(mount)),
            },
            related: held
                .iter()
                .map(|(person, home, meeting)| Anchor {
                    file: None,
                    location: location(&person.name),
                    field: "users.name".to_owned(),
                    note: match meeting {
                        Meeting::At => format!("{home}, the mount's path, is this person's home"),
                        Meeting::Above => format!("this person's home, {home}, lies on the mount"),
                        Meeting::Below => {
                            format!("this person's home, {home}, holds the mount")
                        }
                    },
                })
                .collect(),
            remedy: format!(
                "a person's files, the sessions their browser keeps and the passwords they save \
                 lie on a ZFS pool, never on a plain mount, whose disk gives them to whoever \
                 takes it: declare the home as a dataset of a pool written `encrypted: true` -- \
                 `path: {example}` among its `datasets` -- and mount the filesystem outside \
                 every home. Encryption is the standard (Q-585), written on the pool until it \
                 is the default (roadmap M19.34); a home on an encrypted pool stays root's until \
                 roadmap M6.39 gives it to its person after the pool's key ({}) ({})",
                crate::warnings::UNBUILT_ENCRYPTED_HOME.id,
                crate::warnings::HOME_ON_A_MOUNT.id
            ),
        }
        .at());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::what;
    use crate::schema::mounts::Mount;
    use crate::schema::{Meeting, meets};

    #[test]
    fn a_mount_meets_a_home_at_it_above_it_or_in_it_by_whole_directories() {
        // `/` is above every path, though no mount is let there: a mount
        // over the system is refused before homes are asked of it.
        for (at, meeting) in [
            ("/home/ada", Some(Meeting::At)),
            ("/home", Some(Meeting::Above)),
            ("/", Some(Meeting::Above)),
            ("/home/ada/work", Some(Meeting::Below)),
            ("/home/ad", None),
            ("/home/adam", None),
            ("/srv/home/ada", None),
        ] {
            assert_eq!(meets(at, "/home/ada"), meeting, "{at}");
        }
    }

    #[test]
    fn a_mount_is_said_by_what_finds_it_and_its_subvolume() {
        // Read as written, before the file's checks refuse neither.
        let read = |text: &str| atomos_yaml::read::<Mount>(text).expect("a mount");
        assert_eq!(
            what(&read("path: /srv\nuuid: ABCD-1234\nsubvolume: data\n")),
            "the subvolume data of the filesystem ABCD-1234"
        );
        assert_eq!(
            what(&read("path: /srv\nlabel: data\n")),
            "the filesystem labelled data"
        );
        assert_eq!(what(&read("path: /srv\n")), "a filesystem");
    }
}
