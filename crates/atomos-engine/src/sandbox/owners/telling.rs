// SPDX-License-Identifier: Apache-2.0

//! Telling an owner: the `stat` family and the lists of attributes, answered
//! from what is written down and laid out as the kernel lays out its
//! structures.

use std::os::fd::AsRawFd as _;

use rustix::fs::{AtFlags, OFlags, StatxFlags};
use rustix::io::Errno;

use super::changing::carries_attribute;
use super::{
    AT_EMPTY_PATH, AT_NO_AUTOMOUNT, AT_STATX_SYNC_TYPE, AT_SYMLINK_NOFOLLOW, ATTRIBUTE, Answer,
    Asked, ByPath, STATX_WRITTEN, owner_of, readlink,
};

impl Asked<'_> {
    /// The names of a file's attributes, without the record's.
    pub(super) fn list(
        &self,
        dirfd: i32,
        path: Option<u64>,
        flags: u64,
        buffer: u64,
        size: u64,
    ) -> Result<Answer, Errno> {
        let object = self.object(
            dirfd,
            path,
            flags & AT_SYMLINK_NOFOLLOW == 0,
            flags & AT_EMPTY_PATH != 0,
        )?;
        // `flistxattr` reads an open file, which a descriptor that only
        // points is not.
        if path.is_none() && rustix::fs::fcntl_getfl(&object)?.contains(OFlags::PATH) {
            return Err(Errno::BADF);
        }
        let found = rustix::fs::statx(&object, "", AtFlags::EMPTY_PATH, StatxFlags::TYPE)?;
        if !carries_attribute(u32::from(found.stx_mode)) {
            // It carries no user attribute, so none of the record's: the
            // kernel's own answer is the whole answer.
            return Ok(Answer::Continue);
        }
        let place = format!("/proc/self/fd/{}", object.as_raw_fd());
        let wanted = rustix::fs::listxattr_query(&place)?;
        let mut names = vec![0u8; wanted];
        let length = rustix::fs::listxattr(&place, &mut names)?;
        let record = format!("{ATTRIBUTE}\0");
        let shown: Vec<u8> = names[..length]
            .split_inclusive(|byte| *byte == 0)
            .filter(|name| *name != record.as_bytes())
            .flatten()
            .copied()
            .collect();
        let length = i64::try_from(shown.len()).unwrap_or(i64::MAX);
        if size == 0 {
            return Ok(Answer::Value(length));
        }
        if usize::try_from(size).unwrap_or(usize::MAX) < shown.len() {
            return Err(Errno::RANGE);
        }
        self.put(buffer, &shown)?;
        Ok(Answer::Value(length))
    }

    /// The `stat` family: what the kernel says of the file the call names,
    /// with the owner written down in place of the one it has.
    pub(super) fn stat(
        &self,
        dirfd: i32,
        path: Option<u64>,
        flags: u64,
        buffer: u64,
        mask: Option<u32>,
        by_path: &ByPath,
    ) -> Result<Answer, Errno> {
        let object = self.object(
            dirfd,
            path,
            flags & AT_SYMLINK_NOFOLLOW == 0,
            flags & AT_EMPTY_PATH != 0,
        )?;
        let passed =
            AtFlags::from_bits_truncate((flags & (AT_STATX_SYNC_TYPE | AT_NO_AUTOMOUNT)) as u32);
        let wanted = StatxFlags::from_bits_retain(mask.unwrap_or(StatxFlags::BASIC_STATS.bits()));
        let mut found = rustix::fs::statx(&object, "", AtFlags::EMPTY_PATH | passed, wanted)?;
        let place = self.home.place(&object);
        let owner = if carries_attribute(u32::from(found.stx_mode)) {
            owner_of(&place)
        } else {
            readlink(&place)
                .ok()
                .and_then(|path| by_path.get(&path).copied())
        };
        let (uid, gid) = owner.unwrap_or((0, 0));
        found.stx_uid = uid;
        found.stx_gid = gid;
        found.stx_mask &= STATX_WRITTEN;
        let bytes = if mask.is_some() {
            statx_bytes(&found)
        } else {
            stat_bytes(&found)
        };
        self.put(buffer, &bytes)?;
        Ok(Answer::Value(0))
    }
}

/// The kernel's encoding of a device number in `struct stat`.
fn encode(major: u32, minor: u32) -> u64 {
    u64::from(minor & 0xff)
        | (u64::from(major & 0xfff) << 8)
        | (u64::from(minor & !0xff) << 12)
        | (u64::from(major & !0xfff) << 32)
}

/// `struct stat` as x86-64 lays it out: 144 bytes.
#[cfg(target_arch = "x86_64")]
fn stat_bytes(s: &rustix::fs::Statx) -> Vec<u8> {
    let mut b = Vec::with_capacity(144);
    b.extend(encode(s.stx_dev_major, s.stx_dev_minor).to_ne_bytes());
    b.extend(s.stx_ino.to_ne_bytes());
    b.extend(u64::from(s.stx_nlink).to_ne_bytes());
    b.extend(u32::from(s.stx_mode).to_ne_bytes());
    b.extend(s.stx_uid.to_ne_bytes());
    b.extend(s.stx_gid.to_ne_bytes());
    b.extend(0u32.to_ne_bytes());
    b.extend(encode(s.stx_rdev_major, s.stx_rdev_minor).to_ne_bytes());
    b.extend(s.stx_size.to_ne_bytes());
    b.extend(u64::from(s.stx_blksize).to_ne_bytes());
    b.extend(s.stx_blocks.to_ne_bytes());
    for t in [&s.stx_atime, &s.stx_mtime, &s.stx_ctime] {
        b.extend(t.tv_sec.to_ne_bytes());
        b.extend(u64::from(t.tv_nsec).to_ne_bytes());
    }
    b.extend([0u8; 24]);
    b
}

/// `struct statx`: 256 bytes, the same everywhere.
fn statx_bytes(s: &rustix::fs::Statx) -> Vec<u8> {
    let mut b = Vec::with_capacity(256);
    b.extend(s.stx_mask.to_ne_bytes());
    b.extend(s.stx_blksize.to_ne_bytes());
    b.extend(s.stx_attributes.bits().to_ne_bytes());
    b.extend(s.stx_nlink.to_ne_bytes());
    b.extend(s.stx_uid.to_ne_bytes());
    b.extend(s.stx_gid.to_ne_bytes());
    b.extend(s.stx_mode.to_ne_bytes());
    b.extend(0u16.to_ne_bytes());
    b.extend(s.stx_ino.to_ne_bytes());
    b.extend(s.stx_size.to_ne_bytes());
    b.extend(s.stx_blocks.to_ne_bytes());
    b.extend(s.stx_attributes_mask.bits().to_ne_bytes());
    for t in [&s.stx_atime, &s.stx_btime, &s.stx_ctime, &s.stx_mtime] {
        b.extend(t.tv_sec.to_ne_bytes());
        b.extend(t.tv_nsec.to_ne_bytes());
        b.extend(0i32.to_ne_bytes());
    }
    for value in [
        s.stx_rdev_major,
        s.stx_rdev_minor,
        s.stx_dev_major,
        s.stx_dev_minor,
    ] {
        b.extend(value.to_ne_bytes());
    }
    b.extend(s.stx_mnt_id.to_ne_bytes());
    b.extend(s.stx_dio_mem_align.to_ne_bytes());
    b.extend(s.stx_dio_offset_align.to_ne_bytes());
    b.extend(s.stx_subvol.to_ne_bytes());
    for value in [
        s.stx_atomic_write_unit_min,
        s.stx_atomic_write_unit_max,
        s.stx_atomic_write_segments_max,
        s.stx_dio_read_offset_align,
        s.stx_atomic_write_unit_max_opt,
    ] {
        b.extend(value.to_ne_bytes());
    }
    b.extend([0u8; 4 + 64]);
    b
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_structures_are_the_kernel_s_size() {
        let statx: rustix::fs::Statx = rustix::fs::statx(
            rustix::fs::CWD,
            "/",
            rustix::fs::AtFlags::empty(),
            rustix::fs::StatxFlags::BASIC_STATS,
        )
        .expect("statx of /");
        assert_eq!(super::statx_bytes(&statx).len(), 256);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(super::stat_bytes(&statx).len(), 144);
    }
}
