// SPDX-License-Identifier: Apache-2.0

//! Filesystems mounted by what they are, not where they were found (Q-114).
//!
//! "Always mount the disk with this UUID": a filesystem that exists already --
//! on a disk a hypervisor attaches, a volume a cloud hands a runner, a stick
//! somebody plugs in -- found by its UUID or its label, or a subvolume of a
//! btrfs one, and mounted at a path. It is the one storage feature a machine
//! without pools has: such a machine is stateless, and its other disks, if it
//! has any, are somebody else's to make.
//!
//! Nothing here makes a filesystem. Making one is the installer's or, for a
//! virtual machine's pools, the build's (Q-114): a machine never decides that
//! a disk looks empty and formats it.
//!
//! **No device paths.** `/dev/sdb1` is where the kernel found a disk this
//! boot; the UUID and the label are the filesystem's own, wherever it is.

use std::fmt::Write as _;

use atomos_uuid::Uuid;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// The rules that make a person's home that a filesystem other than the
/// image's holds -- a mount, or a pool's dataset, at the home or above it
/// ([`super::Config::held_homes`]) -- the person's at every start, as
/// `tmpfiles.d(5)` reads `d` once the local filesystems are mounted: the
/// home -- the filesystem's own top, made by whoever made it, root as often
/// as not, or a directory made in it where it is not there yet -- is the
/// person's and closed, `0700`, as the home the image makes is. One name
/// for the module that writes them and the claims whose breakers they mend.
pub const HOMES_OWNED: &str = "/etc/tmpfiles.d/atomos-homes.conf";

/// One filesystem, and where it is mounted.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    /// The absolute path it is mounted at.
    pub path: Spanned<String>,

    /// The filesystem, by the UUID it carries -- as `blkid` and
    /// `/dev/disk/by-uuid` show it. This or `label`, not both.
    #[serde(default)]
    pub uuid: Option<Spanned<String>>,

    /// The filesystem, by its label. This or `uuid`, not both.
    #[serde(default)]
    pub label: Option<Spanned<String>>,

    /// A subvolume of a btrfs filesystem, mounted instead of its top: the
    /// subvolume's path inside it.
    #[serde(default)]
    pub subvolume: Option<Spanned<String>>,
}

impl Described for Mount {
    const BLOCK: &'static Block = {
        let (path, uuid, label, subvolume) = match None::<&Self> {
            Some(Self {
                path,
                uuid,
                label,
                subvolume,
            }) => (Some(path), Some(uuid), Some(label), Some(subvolume)),
            None => (None, None, None, None),
        };
        &Block {
            name: "Mount",
            help: "One filesystem, and where it is mounted.",
            closed: true,
            fields: &[
                Field::of(
                    path,
                    "path",
                    Kind::Fact,
                    Absence::Refused("where the filesystem is mounted; nothing else says it"),
                    "The absolute path it is mounted at.",
                ),
                Field::of(
                    uuid,
                    "uuid",
                    Kind::Fact,
                    Absence::Nothing("none; one of `uuid` and `label` is written"),
                    "The filesystem, by the UUID it carries -- as `blkid` and `/dev/disk/by-uuid` \
                        show it. This or `label`, not both.",
                ),
                Field::of(
                    label,
                    "label",
                    Kind::Fact,
                    Absence::Nothing("none; one of `uuid` and `label` is written"),
                    "The filesystem, by its label. This or `uuid`, not both.",
                ),
                Field::of(
                    subvolume,
                    "subvolume",
                    Kind::Fact,
                    Absence::Filled("its top"),
                    "A subvolume of a btrfs filesystem, mounted instead of its top: the \
                        subvolume's path inside it.",
                ),
            ],
        }
    };
}

/// Which of its two names a mount finds its filesystem by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found<'a> {
    /// By UUID.
    Uuid(&'a str),
    /// By label.
    Label(&'a str),
}

impl Mount {
    /// What the filesystem is found by. A mount with both or neither is
    /// refused when the file is read; the UUID first is a defensive order
    /// alone, for a mount read before that check, which no validated
    /// configuration reaches.
    #[must_use]
    pub fn found(&self) -> Option<Found<'_>> {
        match (&self.uuid, &self.label) {
            (Some(uuid), _) => Some(Found::Uuid(&uuid.value)),
            (None, Some(label)) => Some(Found::Label(&label.value)),
            (None, None) => None,
        }
    }

    /// The device it is, as udev names it: a link under `/dev/disk`.
    #[must_use]
    pub fn device(&self) -> Option<String> {
        self.found().map(|found| match found {
            Found::Uuid(uuid) => format!("/dev/disk/by-uuid/{uuid}"),
            Found::Label(label) => format!("/dev/disk/by-label/{label}"),
        })
    }
}

/// Check every mount on its own terms: a path, one name for the filesystem,
/// and names udev gives a link without escaping anything.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, mounts: &[Mount]) -> Result<(), Error> {
    for mount in mounts {
        super::validate_absolute_path(path, &mount.path, "mounts.path")?;
        validate_mount_point(path, &mount.path, "mounts.path")?;
        match (&mount.uuid, &mount.label) {
            (Some(_), Some(label)) => {
                return Err(invalid(
                    path,
                    label,
                    "mounts.label",
                    "a filesystem named twice, by its UUID and by its label",
                    "`uuid` or `label`, not both",
                    "the two could name two filesystems, and a mount is of one: keep the UUID, \
                     which no other filesystem has",
                ));
            }
            (None, None) => {
                return Err(invalid(
                    path,
                    &mount.path,
                    "mounts.path",
                    "a mount of no filesystem in particular",
                    "`uuid` or `label` beside the path",
                    "a mount finds its filesystem by what the filesystem is called, never by \
                     where the kernel found its disk: `blkid` shows both",
                ));
            }
            (Some(uuid), None) => {
                if !is_uuid(&uuid.value) {
                    return Err(invalid(
                        path,
                        uuid,
                        "mounts.uuid",
                        "not a filesystem UUID",
                        "hex digits and hyphens, as blkid shows it: \
                         0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b, or ABCD-1234 for FAT",
                        "copy it from `blkid` on the machine that has the disk",
                    ));
                }
            }
            (None, Some(label)) => {
                if !is_plain(&label.value, 255)
                    || !nameable(&format!("/dev/disk/by-label/{}", label.value), ".device.d")
                {
                    return Err(invalid(
                        path,
                        label,
                        "mounts.label",
                        "a label udev would write with escapes, or systemd not at all",
                        "letters, digits, dot, underscore and hyphen, short enough for the name \
                         of the device's unit -- each hyphen takes four of its 255 characters",
                        "a label with a space or a slash is linked under /dev/disk/by-label with \
                         escapes in its name; relabel the filesystem, or name it by UUID",
                    ));
                }
            }
        }
        if let Some(subvolume) = &mount.subvolume
            && !is_subvolume(&subvolume.value)
        {
            return Err(invalid(
                path,
                subvolume,
                "mounts.subvolume",
                "not a subvolume's path",
                "its path inside the filesystem without a leading slash, of letters, digits, dot, \
                 underscore, hyphen and slash: builds, or data/builds",
                "no `.` or `..`, no doubled or trailing slash",
            ));
        }
    }
    Ok(())
}

/// A filesystem UUID as `blkid` writes one, which is the name udev links it
/// under: a 128-bit UUID (RFC 9562) in lower case, as blkid writes those, or
/// a shorter serial of hex digits and hyphens -- a FAT volume's in upper
/// case, as it writes that.
fn is_uuid(value: &str) -> bool {
    // Thirty-six characters are a UUID, read by the one reader in the one
    // case blkid writes it: a link in the other case is one udev never makes,
    // and the mount would wait for it at every boot.
    if value.len() == 36 {
        return Uuid::read_lower_case(value).is_ok();
    }
    let shaped = (4..36).contains(&value.len())
        && value.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        && value.chars().any(|c| c.is_ascii_hexdigit())
        && !value.starts_with('-')
        && !value.ends_with('-');
    // A FAT serial, `ABCD-1234`, is the one blkid writes in upper case.
    let fat = value.len() == 9 && value.as_bytes()[4] == b'-';
    shaped && (!fat || !value.chars().any(|c| c.is_ascii_lowercase()))
}

/// Text udev puts into a link's name as it is -- and a name, not `.` or `..`.
fn is_plain(value: &str, longest: usize) -> bool {
    (1..=longest).contains(&value.len())
        && value != "."
        && value != ".."
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// A mount point systemd can say in a unit: no control character, no `%`,
/// which it reads as a specifier, no space at an end, and no backslash at the
/// end, which joins a line to the next. Shared with the pools' mounts.
pub(crate) fn validate_mount_point(
    path: &str,
    value: &Spanned<String>,
    field: &str,
) -> Result<(), Error> {
    let text = &value.value;
    if text.chars().any(char::is_control)
        || text.contains('%')
        || text.trim() != text.as_str()
        || text.ends_with('\\')
    {
        return Err(invalid(
            path,
            value,
            field,
            "a mount point a unit cannot say",
            "a path with no control character, no `%`, no space at either end and no backslash \
             at the end",
            "systemd reads `%` as a specifier and a backslash at the end as a line going on: \
             name the directory without them",
        ));
    }
    if !nameable(text, ".mount") {
        return Err(invalid(
            path,
            value,
            field,
            "a mount point too long to name its unit after",
            "a path whose unit's name, as `systemd-escape --path` writes it, fits in 255 \
             characters -- each character but a letter, a digit, `:`, `_` and `.` taking four",
            "a mount unit is named after its path, and a file has no longer name: mount it \
             higher up, or with fewer hyphens and other escaped characters",
        ));
    }
    Ok(())
}

/// The longest name a unit file can have: the longest a file can.
const LONGEST_UNIT: usize = 255;

/// Whether systemd can name a unit after this path, with this suffix.
fn nameable(path: &str, suffix: &str) -> bool {
    escaped_path(path).len() + suffix.len() <= LONGEST_UNIT
}

/// The name systemd insists a unit for this path has: what `systemd-escape
/// --path` makes of it. Here rather than with the units, because whether a
/// path can be mounted at all is the file's to refuse, before a build.
///
/// The slashes between the path's parts are dashes, and everything that is not
/// a letter, a digit, `:`, `_` or a `.` past the first character -- a dash
/// included -- is written as `\xNN`, byte by byte. `/` alone is `-`.
#[must_use]
pub fn escaped_path(path: &str) -> String {
    let parts: Vec<&str> = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    if parts.is_empty() {
        return "-".to_owned();
    }
    let mut out = String::with_capacity(path.len());
    for (n, byte) in parts.join("/").bytes().enumerate() {
        match byte {
            b'/' => out.push('-'),
            b'.' if n > 0 => out.push('.'),
            byte if byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_') => {
                out.push(char::from(byte));
            }
            byte => {
                let _ = write!(out, "\\x{byte:02x}");
            }
        }
    }
    out
}

/// A subvolume's path inside its filesystem.
fn is_subvolume(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value
            .split('/')
            .all(|part| is_plain(part, 255) && part != "." && part != "..")
}

fn invalid(
    path: &str,
    value: &Spanned<String>,
    field: &str,
    problem: &str,
    expected: &str,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location: at(value),
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found: format!("{:?}", value.value),
        remedy: remedy.to_owned(),
    }
    .at()
}

#[cfg(test)]
mod tests {
    use super::{Found, Mount, is_plain, is_subvolume, is_uuid};

    #[test]
    fn a_mount_is_found_by_its_uuid_before_its_label_and_by_nothing_with_neither() {
        // Read as written, before the file's checks refuse both and neither.
        let read = |text: &str| atomos_yaml::read::<Mount>(text).expect("a mount");
        let both = read("path: /srv\nuuid: ABCD-1234\nlabel: data\n");
        assert_eq!(both.found(), Some(Found::Uuid("ABCD-1234")));
        let label = read("path: /srv\nlabel: data\n");
        assert_eq!(label.found(), Some(Found::Label("data")));
        assert_eq!(read("path: /srv\n").found(), None);
    }

    /// Verifies: REQ-BOOT-232. Technique: partition. Oracle: specification
    /// (RFC 9562 §4, the 8-4-4-4-12 text in the lower case blkid writes; a
    /// FAT serial in upper case and an NTFS serial as blkid writes them).
    /// What blkid writes is taken and every other shape refused: a 36-character
    /// text is a UUID in lower case or nothing, its hyphens at their places.
    #[test]
    fn a_uuid_is_what_blkid_writes() {
        for usable in [
            "0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b",
            "ABCD-1234",
            "1A2B3C4D5E6F7A8B",
        ] {
            assert!(is_uuid(usable), "{usable}");
        }
        for unusable in [
            "",
            "abc",
            "-abcd",
            "abcd-",
            "0e5c/1d2b",
            "----",
            "zzzz-zzzz",
            "0E5C1D2B-9A7F-4E63-8A1B-2C3D4E5F6A7B",
            "0e5c1d2b9-a7f-4e63-8a1b-2c3d4e5f6a7b",
            "0e5c1d2b9a7f4e638a1b2c3d4e5f6a7b0000",
            "abcd-1234",
        ] {
            assert!(!is_uuid(unusable), "{unusable}");
        }
    }

    #[test]
    fn a_label_is_a_name_and_not_a_way_up() {
        assert!(is_plain("scratch", 255));
        assert!(is_plain(".hidden", 255));
        assert!(!is_plain(".", 255));
        assert!(!is_plain("..", 255));
    }

    #[test]
    fn a_subvolume_is_a_path_inside_its_filesystem() {
        assert!(is_subvolume("builds"));
        assert!(is_subvolume("data/builds"));
        for unusable in ["", "/builds", "builds/", "data//builds", "../x", "a b"] {
            assert!(!is_subvolume(unusable), "{unusable}");
        }
    }
}
