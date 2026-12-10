// SPDX-License-Identifier: Apache-2.0

//! Changing an owner -- `chown` and its relatives -- written down rather than
//! given: in the owner attribute on what can carry it, in the table for what
//! cannot; and the access control lists a filesystem without them refuses.

use std::os::fd::{AsRawFd as _, OwnedFd};

use rustix::fs::{AtFlags, Mode, OFlags, StatxFlags};
use rustix::io::Errno;

use super::{
    AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW, ATTRIBUTE, Answer, Answering, Asked, CAP_CHOWN, KEEP,
    S_IFDIR, S_IFMT, S_IFREG, S_ISGID, S_ISUID, S_IXGRP, owner_of, readlink, spelled,
};

impl Answering {
    /// Write an owner on something just made, unless it has one already --
    /// a `chown` that came first is what its maker wanted.
    pub(super) fn own_new(&mut self, made: &OwnedFd, owner: (u32, u32)) {
        let Ok(found) = rustix::fs::statx(made, "", AtFlags::EMPTY_PATH, StatxFlags::TYPE) else {
            return;
        };
        let place = format!("/proc/self/fd/{}", made.as_raw_fd());
        if carries_attribute(u32::from(found.stx_mode)) {
            if owner_of(&place).is_none() {
                let _ = rustix::fs::setxattr(
                    &place,
                    ATTRIBUTE,
                    spelled(owner.0, owner.1).as_bytes(),
                    rustix::fs::XattrFlags::empty(),
                );
            }
        } else if let Ok(path) = readlink(&place) {
            self.report.by_path.entry(path).or_insert(owner);
        }
    }

    /// `chown(2)` and its relatives: the owner written down for what the
    /// call names, rather than given.
    pub(super) fn chown(
        &mut self,
        asked: &Asked<'_>,
        dirfd: i32,
        path: Option<u64>,
        uid: u64,
        gid: u64,
        flags: u64,
    ) -> Result<Answer, Errno> {
        #[expect(clippy::cast_possible_truncation, reason = "ids are 32 bits wide")]
        let (uid, gid) = (uid as u32, gid as u32);
        // Linux 6.11 takes no path for an empty one in the stat calls only.
        if path == Some(0) {
            return Err(Errno::FAULT);
        }
        let who = self.credentials(asked.request.pid);
        let object = asked.object(
            dirfd,
            path,
            flags & AT_SYMLINK_NOFOLLOW == 0,
            flags & AT_EMPTY_PATH != 0,
        )?;
        // `fchown` changes an open file, which a descriptor that only points
        // is not.
        if path.is_none() && rustix::fs::fcntl_getfl(&object)?.contains(OFlags::PATH) {
            return Err(Errno::BADF);
        }
        let found = rustix::fs::statx(&object, "", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS)?;
        let mode = u32::from(found.stx_mode);
        let place = format!("/proc/self/fd/{}", object.as_raw_fd());
        let kept = !carries_attribute(mode);
        let key = if kept { Some(readlink(&place)?) } else { None };
        let old = match &key {
            Some(key) => self.report.by_path.get(key).copied(),
            None => owner_of(&place),
        }
        .unwrap_or((0, 0));
        let new = (
            if uid == KEEP { old.0 } else { uid },
            if gid == KEEP { old.1 } else { gid },
        );
        // Somebody who is not root changes nothing but the group of what is
        // theirs, and only to a group of their own (`chown_ok`, `chgrp_ok`);
        // changing neither id takes set-ID off a file, which only its owner
        // may (`notify_change`, `ATTR_KILL_SUID`).
        let mut who = who;
        who.materialise(asked.request.pid);
        if !who.holds(CAP_CHOWN) {
            let owns = who.uid.fs == old.0;
            let set_id = mode & S_IFMT != S_IFDIR
                && (mode & S_ISUID != 0 || mode & (S_ISGID | S_IXGRP) == S_ISGID | S_IXGRP);
            if (uid != KEEP && (uid != old.0 || !owns))
                || (gid != KEEP && (!owns || (gid != old.1 && !who.in_group(gid))))
                || (uid == KEEP && gid == KEEP && !owns && set_id)
            {
                return Err(Errno::PERM);
            }
        }
        if let Some(key) = key {
            // Changed as the kernel would change it, ids aside: a link the
            // image had is copied up into the run's layer, where its new
            // owner is read back with it.
            rustix::fs::chownat(&object, "", None, None, AtFlags::EMPTY_PATH)?;
            if new == (0, 0) {
                self.report.by_path.remove(&key);
            } else {
                self.report.by_path.insert(key, new);
            }
            return Ok(Answer::Value(0));
        }
        if new == (0, 0) {
            match rustix::fs::removexattr(&place, ATTRIBUTE) {
                Ok(()) | Err(Errno::NODATA) => {}
                Err(error) => return Err(error),
            }
        } else {
            rustix::fs::setxattr(
                &place,
                ATTRIBUTE,
                spelled(new.0, new.1).as_bytes(),
                rustix::fs::XattrFlags::empty(),
            )?;
        }
        // chown(2) takes set-user-ID off anything but a directory, and
        // set-group-ID where group execution is on -- root or not, and even
        // when neither id changes -- and so does this.
        if mode & S_IFMT != S_IFDIR {
            let mut kept_mode = mode & 0o7777 & !S_ISUID;
            if mode & S_IXGRP != 0 {
                kept_mode &= !S_ISGID;
            }
            if kept_mode != mode & 0o7777 {
                rustix::fs::chmod(&place, Mode::from_raw_mode(kept_mode))?;
            }
            // And its capabilities, which belonged to the old owner.
            match rustix::fs::removexattr(&place, "security.capability") {
                Ok(()) | Err(Errno::NODATA) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(Answer::Value(0))
    }
}

/// Whether a file of this type can carry [`ATTRIBUTE`]: the kernel takes a
/// user attribute on a regular file or a directory only.
pub(super) fn carries_attribute(mode: u32) -> bool {
    matches!(mode & S_IFMT, S_IFREG | S_IFDIR)
}

/// What is said of an access control list a program was refused: what kind,
/// on what, and by whom.
pub(super) fn acl_refused(attribute: &str, path: &str, by: &str) -> String {
    let kind = if attribute.ends_with("default") {
        "a default access control list"
    } else {
        "an access control list"
    };
    format!(
        "{by} was refused {kind} on /{path}: none goes into the image, whose filesystem \
         cannot carry one (Q-305)"
    )
}

/// Whether an access control list, as `setxattr` is handed it, says no more
/// than a file's mode: its owner, group and others, and no named user or
/// group, nor the mask that comes with them (acl(5); the kernel's
/// `posix_acl_xattr` layout: a version of 2, then eight bytes an entry, the
/// tag first). A removal says nothing at all.
pub(super) fn only_the_mode(value: &[u8]) -> bool {
    const USER_OBJ: u16 = 0x01;
    const GROUP_OBJ: u16 = 0x04;
    const OTHER: u16 = 0x20;
    let Some(entries) = value.strip_prefix(&2u32.to_le_bytes()) else {
        return false;
    };
    let (whole, rest) = entries.as_chunks::<8>();
    rest.is_empty()
        && whole.iter().all(|entry| {
            matches!(
                u16::from_le_bytes([entry[0], entry[1]]),
                USER_OBJ | GROUP_OBJ | OTHER
            )
        })
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_access_control_list_of_the_mode_alone_is_told_from_one_that_says_more() {
        let acl = |entries: &[(u16, u16, u32)]| {
            let mut value = 2u32.to_le_bytes().to_vec();
            for (tag, permissions, id) in entries {
                value.extend(tag.to_le_bytes());
                value.extend(permissions.to_le_bytes());
                value.extend(id.to_le_bytes());
            }
            value
        };
        let any = u32::MAX;
        assert!(super::only_the_mode(&acl(&[
            (1, 7, any),
            (4, 5, any),
            (0x20, 5, any)
        ])));
        // The journal's: group 4 named, and the mask that comes with it.
        assert!(!super::only_the_mode(&acl(&[
            (1, 7, any),
            (4, 5, any),
            (8, 5, 4),
            (0x10, 5, any),
            (0x20, 5, any)
        ])));
        assert!(!super::only_the_mode(b"\x01\0\0\0"), "another version");
        assert!(!super::only_the_mode(&[2, 0, 0, 0, 1]), "not whole entries");
    }

    #[test]
    fn a_refused_access_control_list_is_said_with_its_path_and_who() {
        assert_eq!(
            super::acl_refused(
                "system.posix_acl_access",
                "var/log/journal",
                "package systemd, in its postinst (systemd-tmpfiles)"
            ),
            "package systemd, in its postinst (systemd-tmpfiles) was refused an access control \
             list on /var/log/journal: none goes into the image, whose filesystem cannot carry \
             one (Q-305)"
        );
        assert!(
            super::acl_refused("system.posix_acl_default", "x", "`setfacl`")
                .starts_with("`setfacl` was refused a default access control list on /x:")
        );
    }
}
