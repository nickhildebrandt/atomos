// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from `mounts` (Q-114).
//!
//! Asked of the running machine with `findmnt`, which reads the kernel's mount
//! table: that something is mounted at the path, that it is the filesystem the
//! configuration names -- by the UUID or the label the kernel's own probe reads
//! off it -- and the subvolume where one is named, and that it is mounted the
//! way every mount of atomos's is, with no device nodes and no set-user-ID.
//! A mount that holds a person's home is asked that the home is theirs.

use super::{Breaker, Check, Expectation, Level, Origin, answers, covered, quoted};
use crate::schema::{Config, mounts::Found};

/// Four claims at most per mount, and a fifth for one that holds a home.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    // A person's home a mount holds is the person's and closed: its top
    // given to them by whoever made the filesystem, once (`mkfs.ext4 -E
    // root_owner=<id>:<id>,root_perms=0700`), and by no start -- broken by
    // the top given to root and opened, mended by giving it back as it was
    // made. A top another's fails it, and stays another's (§11e).
    for (mount, user) in config.mounted_homes() {
        let path = &mount.path.value;
        let person = &user.name.value;
        out.push(Expectation {
            breaker: Breaker::Commands {
                breaks: format!("chown root:root {0} && chmod 0755 {0}", quoted(path)),
                mends: format!(
                    "chown {person}:{person} {0} && chmod 0700 {0}",
                    quoted(path)
                ),
            },
            id: format!("mounts:home{path}"),
            level: Level::Three,
            origin: Origin::declared("mounts.path", mount.path.defined.line()),
            check: answers(
                &format!("stat --format '%U:%G %a' {}", quoted(path)),
                &format!("{person}:{person} 700"),
            ),
        });
    }
    for mount in &config.mounts {
        let path = &mount.path.value;
        let at = Origin::declared("mounts.path", mount.path.defined.line());
        out.push(Expectation {
            // Taken away from under whatever holds a file there, and mounted
            // again by its unit -- a filesystem laid over it would be
            // something mounted there all the same.
            breaker: Breaker::Commands {
                breaks: format!("umount --lazy {}", quoted(path)),
                mends: format!(
                    "systemctl start \"$(systemd-escape --path --suffix=mount {})\"",
                    quoted(path)
                ),
            },
            id: format!("mounts:mounted{path}"),
            level: Level::Three,
            origin: at.clone(),
            check: Check::CommandSucceeds {
                argv: findmnt(path, "TARGET"),
            },
        });
        let (column, value, origin) = match (mount.found(), &mount.uuid, &mount.label) {
            (Some(Found::Uuid(uuid)), Some(written), _) => (
                "UUID",
                uuid,
                Origin::declared("mounts.uuid", written.defined.line()),
            ),
            (Some(Found::Label(label)), _, Some(written)) => (
                "LABEL",
                label,
                Origin::declared("mounts.label", written.defined.line()),
            ),
            _ => continue,
        };
        out.push(answered(
            format!("mounts:filesystem{path}"),
            origin,
            path,
            column,
            value,
        ));
        if let Some(subvolume) = &mount.subvolume {
            out.push(answered(
                format!("mounts:subvolume{path}"),
                Origin::declared("mounts.subvolume", subvolume.defined.line()),
                path,
                "FSROOT",
                &format!("/{}", subvolume.value),
            ));
        }
        out.push(Expectation {
            breaker: covered(path),
            id: format!("mounts:confined{path}"),
            level: Level::Three,
            origin: at,
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    // Of the filesystem seen there, mounted last: one laid
                    // over it is what a program there meets.
                    format!(
                        "o=$(findmnt --noheadings --output OPTIONS --mountpoint {} | tail -n 1) \
                         && printf '%s\\n' \"$o\" | tr , '\\n' | grep -qx nodev && \
                         printf '%s\\n' \"$o\" | tr , '\\n' | grep -qx nosuid",
                        quoted(path)
                    ),
                ],
            },
        });
    }
    out
}

/// `findmnt` asked for one column of what is mounted at `path`, as a command
/// that fails when nothing is.
fn findmnt(path: &str, column: &str) -> Vec<String> {
    [
        "findmnt",
        "--noheadings",
        "--output",
        column,
        "--mountpoint",
        path,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// The claim that `findmnt` answers exactly this for a column -- the whole
/// line, so that a label `scratch` cannot pass on `myscratch`, nor a
/// subvolume `builds` on `/data/builds`.
pub(super) fn answered(
    id: String,
    origin: Origin,
    path: &str,
    column: &str,
    value: &str,
) -> Expectation {
    Expectation {
        breaker: covered(path),
        id,
        level: Level::Three,
        origin,
        check: answers(
            &format!(
                "findmnt --noheadings --output {column} --mountpoint {}",
                quoted(path)
            ),
            value,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::derive;

    #[test]
    fn a_mount_with_nothing_to_find_it_by_is_asked_nothing_of_its_filesystem() {
        // The file's checks refuse it, so the machine read loses its label
        // after them: no claim of a filesystem nothing names.
        let mut config = crate::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "mounts:\n  - path: /srv\n    label: atomos-srv\n",
        )
        .expect("a machine");
        config.mounts[0].label = None;
        assert!(
            derive(&config)
                .iter()
                .all(|claim| !claim.id.starts_with("mounts:filesystem")),
            "{:?}",
            derive(&config)
                .iter()
                .map(|claim| &claim.id)
                .collect::<Vec<_>>()
        );
    }
}
