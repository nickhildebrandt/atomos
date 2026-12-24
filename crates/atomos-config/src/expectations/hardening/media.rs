// SPDX-License-Identifier: Apache-2.0

//! What the image tells udisks and udev of removable media and of the
//! graphics cards: the mount options a person's filesystems are given --
//! UDF read-only alone (Q-636) -- and atomos's rule for the cards' primary
//! nodes (decision 0293); the hardening expectations read them back.

use std::fmt::Write as _;

use atomos_yaml::Spanned;

use crate::schema::Config;

/// Where udisks reads the mount options it is given beside its built-in
/// ones: the one file of its configuration level, read at every mount.
pub const UDISKS_MOUNT_OPTIONS: &str = "/etc/udisks2/mount_options.conf";

/// The package udisks's daemon comes in, the one reader of
/// [`UDISKS_MOUNT_OPTIONS`].
pub const UDISKS_PACKAGE: &str = "udisks2";

/// The package polkit's daemon comes in: what lets a person ask udisks for
/// more than its own root allows.
pub const POLKIT_PACKAGE: &str = "polkitd";

/// Why no image holds udisks beside polkit's daemon (decision 0203, the
/// coordinator's ruling of 2026-12-24): udisks asks polkit one action for a
/// check, a repair and a label alike, so nothing but its prompt's wording
/// could refuse the first two alone, and wording is no wall.
pub const UDISKS_BESIDE_POLKIT: &str = "with both, a person in a seated session checks and \
     repairs a medium through udisks as root, unconfined -- e2fsck and fsck.exfat run in \
     udisksd's own context, and a repair writes with nothing shown first (decision 0203) -- \
     until Files' host-access profile brings the services' own way (M22.23)";

/// Where the configuration installs udisks: its package named in
/// `packages`, the one way it enters an image -- the build refuses an image
/// that would hold it by any other, a dependency of another package or a
/// module's list (decision 0203). Its mount options and their claim follow
/// this declaration, so that a machine without udisks carries no file only
/// udisks reads.
#[must_use]
pub fn udisks_declared(config: &Config) -> Option<&Spanned<String>> {
    config
        .packages
        .iter()
        .find(|package| package.value == UDISKS_PACKAGE)
}

/// What udisks is given: UDF mounted read-only alone (Q-636).
///
/// udisks puts a filesystem's defaults before what a caller asks for and
/// lets the mount have only what the merged allow list holds, the
/// `[defaults]` group's merged into every filesystem's
/// (`calculate_mount_options_for_fs_type`): a UDF list without `rw` does
/// not keep `rw` from UDF while `[defaults]` has it. So `rw` leaves
/// `[defaults]`, comes back in the list of each filesystem a person writes
/// to (`UDISKS_WRITTEN`), and `ro` becomes UDF's default
/// (`UDISKS_PROTECTION`). A caller may name the type itself; where it is
/// not the signature udisks found, udisks reads the lists of
/// `signature:named`, so UDF's are laid under every signature a medium can
/// be found as ([`UDF_SIGNATURES`]).
///
/// Laid by the hardening module where udisks is: where the configuration
/// names its package ([`udisks_declared`]), the one way it enters an image. One text
/// for the module that writes it and the claim that holds the machine to
/// it, its header in it.
#[must_use]
pub fn udisks_mount_options() -> String {
    let mut out = String::from(
        "\
# Written by atomos: §12 and Q-636: UDF is mounted read-only alone.
# Changes here are replaced on the next build; change the configuration instead.
# UDF is mounted read-only, and nothing else (Q-636). Its kernel driver is
# loaded for DVDs, Blu-ray discs and Windows' installation media; writing
# reaches code of it that reading never does.
#
# udisks merges the options [defaults] allows into every filesystem's, so
# rw leaves [defaults] and comes back below in the list of each filesystem
# a person writes to; UDF is read-only by default, and rw in no list it
# merges.
",
    );
    out.push_str(UDISKS_PROTECTION);
    out.push_str(
        "\n# The same where a caller names udf for a medium udisks found as another\n\
         # filesystem: udisks then reads the lists of found:udf.\n",
    );
    for signature in UDF_SIGNATURES {
        let _ = writeln!(out, "{signature}:udf_defaults={UDF_DEFAULTS}");
        let _ = writeln!(out, "{signature}:udf_allow={UDF_ALLOW}");
    }
    out.push_str(UDISKS_WRITTEN);
    out
}

/// Where udev reads atomos's rule for the graphics cards' primary nodes:
/// after systemd's `70-uaccess.rules`, which tags them for the person at
/// the seat, and before `73-seat-late.rules`, whose `uaccess` builtin
/// grants what the tag says (decision 0293, rule 1).
pub const GRAPHICS_DEVICE_RULES: &str = "/etc/udev/rules.d/72-atomos-graphics-device.rules";

/// atomos's rule for the graphics cards' primary nodes (decision 0293,
/// rule 1): no person is granted a card's primary node, `/dev/dri/card*`,
/// so that the one open of a card a person's program holds is the one
/// logind hands the session's compositor (`TakeDevice`), and taken back.
///
/// Debian's `70-uaccess.rules` tags every card for `uaccess`: the person
/// in front of the seat is given an ACL entry on the node, by udev's
/// builtin when the device comes and by logind whenever the seat's active
/// session changes -- both find the nodes by the tag as it is now, udev's
/// current tags, which `TAG-=` takes back. Whoever opens a
/// card while no session holds DRM's master becomes its master, and a
/// master is handed a handle to every framebuffer of the card
/// (`DRM_IOCTL_MODE_GETFB2`), every other session's picture among them
/// (compositortopology's security review, F2). The tag is taken back
/// here (`TAG-=`), between the rule that sets it and the builtin that
/// grants it. The GPUs' render nodes keep theirs: a render node draws and
/// sets no mode, and every app draws on one.
///
/// Laid on every machine by the hardening module: a person at a text
/// console is the seat's active session as much as one at a desktop.
#[must_use]
pub fn graphics_device_rules() -> String {
    String::from(
        "\
# Written by atomos: decision 0293, rule 1: no person is granted a graphics
# card's primary node; the session's compositor is handed it by logind.
# Changes here are replaced on the next build; change the configuration instead.
SUBSYSTEM==\"drm\", KERNEL==\"card[0-9]*\", TAG-=\"uaccess\"
",
    )
}

/// The lines that keep UDF read-only through udisks, one after the other
/// as they are laid and claimed: `[defaults]` allowing no `rw`, and UDF's
/// defaults ending in `ro`.
const UDISKS_PROTECTION: &str = "\
[defaults]
allow=exec,noexec,nodev,nosuid,atime,noatime,nodiratime,relatime,strictatime,lazytime,ro,sync,dirsync,noload,acl,nosymfollow
udf_defaults=uid=$UID,gid=$GID,iocharset=utf8,ro
";

/// UDF's defaults, udisks 2.10's with `ro` added.
const UDF_DEFAULTS: &str = "uid=$UID,gid=$GID,iocharset=utf8,ro";

/// What a caller may ask of UDF: udisks 2.10's list, which holds no `rw`.
const UDF_ALLOW: &str = "uid=$UID,gid=$GID,iocharset,utf8,umask,mode,dmode,unhide,undelete";

/// Every signature a medium udisks offers to mount can be found as: each
/// that libblkid (util-linux 2.41.5, Debian 13's) reports with the usage
/// `filesystem` but `udf` itself, in the lower case udisks looks it up in:
/// udisks 2.10.1's `calculate_fs_type` lowers the probed type
/// (`g_ascii_strdown`) before it names the lists `found:named`, so
/// libblkid's `VMFS` and `ReFS` are read as `vmfs` and `refs`.
pub const UDF_SIGNATURES: &[&str] = &[
    "apfs",
    "bcachefs",
    "befs",
    "bfs",
    "btrfs",
    "cramfs",
    "drbdproxy_datalog",
    "erofs",
    "exfat",
    "exfs",
    "ext2",
    "ext3",
    "ext4",
    "ext4dev",
    "f2fs",
    "gfs",
    "gfs2",
    "hfs",
    "hfsplus",
    "hpfs",
    "iso9660",
    "jfs",
    "minix",
    "mpool",
    "nilfs2",
    "nss",
    "ntfs",
    "ocfs",
    "ocfs2",
    "oracleasm",
    "refs",
    "reiser4",
    "reiserfs",
    "romfs",
    "squashfs",
    "squashfs3",
    "sysv",
    "ubifs",
    "ufs",
    "vfat",
    "vmfs",
    "vxfs",
    "xenix",
    "xfs",
    "zfs_member",
    "zonefs",
];

/// The filesystems a person writes to: udisks 2.10's lists
/// (`data/builtin_mount_options.conf`), each with `rw` added, as each
/// replaces udisks's own.
const UDISKS_WRITTEN: &str = "
# Read and written, as udisks mounts them by default.
vfat_allow=uid=$UID,gid=$GID,flush,utf8,shortname,umask,dmask,fmask,codepage,iocharset,usefree,showexec,rw
exfat_allow=uid=$UID,gid=$GID,dmask,errors,fmask,iocharset,namecase,umask,rw
ntfs:ntfs_allow=uid=$UID,gid=$GID,umask,dmask,fmask,locale,norecover,ignore_case,windows_names,compression,nocompression,big_writes,rw
ntfs:ntfs3_allow=uid=$UID,gid=$GID,umask,dmask,fmask,iocharset,discard,nodiscard,sparse,nosparse,hidden,nohidden,sys_immutable,nosys_immutable,showmeta,noshowmeta,prealloc,noprealloc,hide_dot_files,nohide_dot_files,windows_names,nocase,case,rw
btrfs_allow=compress,compress-force,datacow,nodatacow,datasum,nodatasum,autodefrag,noautodefrag,degraded,device,discard,nodiscard,subvol,subvolid,space_cache,rw
f2fs_allow=discard,nodiscard,compress_algorithm,compress_log_size,compress_extension,alloc_mode,rw
xfs_allow=discard,nodiscard,inode32,largeio,wsync,rw
reiserfs_allow=hashed_relocation,no_unhashed_relocation,noborder,notail,rw
ext2_allow=errors=remount-ro,rw
ext3_allow=errors=remount-ro,rw
ext4_allow=errors=remount-ro,rw
";
