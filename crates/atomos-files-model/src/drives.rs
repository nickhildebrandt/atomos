// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `glib`: `gio/gunixmounts.c`; `nautilus`: `src/nautilus-sidebar.c`; ported to Rust over
//! the kernel's mount table read by `atomos-mounts`, mounted file systems only.
//!
//! The drives the sidebar lists: what a person mounted, read from the
//! kernel's mount table, as GIO's `g_unix_mount_guess_should_display`
//! (`gio/gunixmounts.c`, which GNOME Files's sidebar asks through
//! its volume monitor) decides it.
//!
//! A mount is shown where a person reaches it: below `/media` -- one level
//! down, or two where the second is the person's own name, as udisks
//! mounts --, below `/run/media/<person>`, or below the home folder; never
//! the home folder itself, nor a file system of the system's own
//! ([`SYSTEM_KINDS`]), nor -- GIO's first rule -- one whose path holds a
//! hidden part (`/.`), which is there for the purpose of hiding it: a
//! container's overlay below `~/.local/share/containers`, for one. Each is
//! named for the last part of where it is mounted, which udisks makes of the
//! volume's label. The table is read by
//! `atomos-mounts`, the one reader of its format, from the file the
//! program names -- [`MOUNT_TABLE`] on a running system; the program
//! watches it for changes through GIO's mount monitor and asks again.

use std::path::{Path, PathBuf};

use atomos_mounts::Mount;

/// The file systems never listed: the kernel's own and the system's
/// overlays, as GIO's `is_system_fs_type` lists them where a person could
/// meet them below a place shown.
pub const SYSTEM_KINDS: [&str; 22] = [
    "autofs",
    "binfmt_misc",
    "bpf",
    "cgroup",
    "cgroup2",
    "configfs",
    "debugfs",
    "devpts",
    "devtmpfs",
    "fusectl",
    "hugetlbfs",
    "mqueue",
    "nsfs",
    "overlay",
    "proc",
    "pstore",
    "securityfs",
    "squashfs",
    "sysfs",
    "tracefs",
    "efivarfs",
    "rpc_pipefs",
];

/// A drive the sidebar lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drive {
    /// Its name: the last part of where it is mounted.
    pub name: String,
    /// Where it is mounted.
    pub root: PathBuf,
}

/// The drives of `mounts` a person named `user`, at home in `home`,
/// reaches, in the order the table lists them; a place mounted twice is
/// listed once, as the last mount over it is what is seen.
#[must_use]
pub fn shown(mounts: &[Mount], user: &str, home: &Path) -> Vec<Drive> {
    let mut drives: Vec<Drive> = Vec::new();
    for mount in mounts.iter().filter(|mount| reached(mount, user, home)) {
        drives.retain(|drive| drive.root != mount.point);
        let name = mount
            .point
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        drives.push(Drive {
            name,
            root: mount.point.clone(),
        });
    }
    drives
}

/// The kernel's mount table of the process reading it, which
/// `atomos-mounts` names.
pub const MOUNT_TABLE: &str = atomos_mounts::MOUNTINFO;

/// The drives the mount table at `table` ([`MOUNT_TABLE`] on a running
/// system) holds for a person named `user`, at home in `home`.
///
/// # Errors
///
/// [`atomos_mounts::Error`] where the table cannot be read or holds no
/// mount table.
pub fn listed(table: &Path, user: &str, home: &Path) -> Result<Vec<Drive>, atomos_mounts::Error> {
    Ok(shown(&atomos_mounts::table_at(table)?, user, home))
}

/// Whether `point` holds a part whose name starts with a dot: a mount
/// put there to be hidden (`g_unix_mount_guess_should_display`'s
/// `strstr (mount_path, "/.")`).
fn hidden_in(point: &Path) -> bool {
    point
        .components()
        .any(|part| part.as_os_str().as_encoded_bytes().first() == Some(&b'.'))
}

/// Whether a person named `user`, at home in `home`, reaches `mount`.
fn reached(mount: &Mount, user: &str, home: &Path) -> bool {
    let point = &mount.point;
    if SYSTEM_KINDS.contains(&mount.kind.as_str()) || hidden_in(point) {
        return false;
    }
    let below = |root: &Path| {
        point
            .strip_prefix(root)
            .ok()
            .map(|rest| rest.components().count())
    };
    match below(Path::new("/media")) {
        Some(1) => return true,
        Some(2) => {
            return point
                .strip_prefix("/media")
                .is_ok_and(|rest| rest.starts_with(user));
        }
        _ => {}
    }
    if below(&Path::new("/run/media").join(user)) == Some(1) {
        return true;
    }
    below(home).is_some_and(|depth| depth > 0)
}
