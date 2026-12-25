// SPDX-License-Identifier: Apache-2.0

//! Filesystems mounted by their UUID or label (Q-114), against the rest of the
//! file: what they would cover, and what else is mounted where they are.

use std::collections::BTreeMap;

use super::{Anchor, mounted};
use crate::error::{Contradiction, Error, Location};
use crate::schema::mounts::{Found, Mount};
use crate::schema::storage::hides_the_system;
use crate::schema::{Config, at as location};

/// Every check about a mount by identity.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    a_mount_hides_no_system_path(path, config)?;
    one_path_is_one_mount(path, config)?;
    a_mount_hides_no_copied_file(path, config)?;
    Ok(())
}

/// What a mount is, as a person reads it in an error.
fn what(mount: &Mount) -> String {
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
                     system. Data belongs in a directory of its own under /srv, /var/lib, /home \
                     or /mnt"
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

/// A copy into a path a mount covers: the copy succeeds, and the running
/// system never sees it.
fn a_mount_hides_no_copied_file(path: &str, config: &Config) -> Result<(), Error> {
    for file in &config.files {
        let to = file.to.value.as_str();
        for mount in &config.mounts {
            let at = mount.path.value.as_str();
            if to != at && !to.starts_with(&format!("{at}/")) {
                continue;
            }
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("{to} is written into the image and then covered by a mount"),
                primary: Anchor {
                    file: None,
                    location: location(&file.to),
                    field: "files.to".to_owned(),
                    note: format!("copied from {}", file.from.value),
                },
                related: vec![Anchor {
                    file: None,
                    location: location(&mount.path),
                    field: "mounts.path".to_owned(),
                    note: format!("{at} is {}", what(mount)),
                }],
                remedy: "put the file outside the mount point, or onto the filesystem that is \
                         mounted there"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::what;
    use crate::schema::mounts::Mount;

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
