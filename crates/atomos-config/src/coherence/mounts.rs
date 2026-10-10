// SPDX-License-Identifier: Apache-2.0

//! Filesystems mounted by their UUID or label (Q-114), against the rest of the
//! file: what they would cover, and what else is mounted where they are.

use std::collections::BTreeMap;

use super::{Anchor, mounted};
use crate::error::{ConfigError, Contradiction, Location};
use crate::schema::{Config, Mount, at as location, mounts::Found, storage::SYSTEM_PATHS};

/// Every check about a mount by identity.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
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

/// Over a path the image owns: the root filesystem is a read-only squashfs in
/// RAM, and a filesystem mounted at /usr hides the system that is running.
fn a_mount_hides_no_system_path(path: &str, config: &Config) -> Result<(), ConfigError> {
    for mount in &config.mounts {
        let at = mount.path.value.as_str();
        let Some(system) = SYSTEM_PATHS.iter().find(|system| {
            **system == at || (**system != "/" && at.starts_with(&format!("{system}/")))
        }) else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!("{} is mounted over {at}", what(mount)),
            primary: Anchor {
                location: location(&mount.path),
                field: "mounts.path".to_owned(),
                note: if *system == at {
                    format!("{at} belongs to the image")
                } else {
                    format!("{at} is inside {system}, which belongs to the image")
                },
            },
            related: Vec::new(),
            remedy: "the image owns these paths, and mounting over one hides the running \
                     system. Data belongs under /srv, /var/lib, /home or /mnt"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Two filesystems at one path -- two mounts, or a mount and a pool's
/// subvolume: whichever mounts second hides the first.
fn one_path_is_one_mount(path: &str, config: &Config) -> Result<(), ConfigError> {
    let pools = mounted(config);
    let mut seen: BTreeMap<&str, (Location, &'static str, String)> = pools
        .iter()
        .map(|one| {
            (
                one.path.as_str(),
                (
                    one.said,
                    one.field,
                    format!(
                        "the subvolume {} of the pool {}",
                        one.subvolume.name.value, one.pool.name.value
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
                    location: location(&mount.path),
                    field: "mounts.path".to_owned(),
                    note: what(mount),
                },
                related: vec![Anchor {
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
fn a_mount_hides_no_copied_file(path: &str, config: &Config) -> Result<(), ConfigError> {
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
                    location: location(&file.to),
                    field: "files.to".to_owned(),
                    note: format!("copied from {}", file.from.value),
                },
                related: vec![Anchor {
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
