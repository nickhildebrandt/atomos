// SPDX-License-Identifier: Apache-2.0

//! What the image tells udisks and udev of removable media and of the
//! graphics cards: the mount options a person's filesystems are given --
//! UDF read-only alone (Q-636) -- and atomos's rule for the cards' primary
//! nodes (decision 0293); the hardening expectations read them back.
//!
//! The file systems a person's media are mounted as, and the signatures
//! libblkid finds a medium as, are the media service's one table
//! ([`atomos_media_interface::FILE_SYSTEMS`], [`SIGNATURES`]), which it shares with the build through
//! `atomos-media-interface` (CONTRIBUTING §5d rule 4): named here, beside
//! udisks's options, which lay UDF's lists under every signature but `udf`
//! itself.
//!
//! The media service's two units, which the hardening enforces, are named
//! here beside them.

use std::fmt::Write as _;

use atomos_media_interface::SIGNATURES;
use atomos_yaml::Spanned;

use crate::schema::Config;

/// The unit of the media service (the coordinator's R31-11), which the
/// desktop module lays wherever the Desktop root takes `atomos-hotplug`.
pub const MEDIA_UNIT: &str = "atomos-media.service";

/// The unit of the media service's mounter, laid beside it and started by
/// its socket ([`atomos_media_interface::MOUNTER`]).
pub const MOUNTER_UNIT: &str = "atomos-media-mounter.service";

/// The media service and its mounter, wherever a desktop opens a person's
/// session, as the desktop module lays them.
pub(super) fn units(config: &Config) -> Vec<String> {
    if config.desktop.is_some() {
        vec![MEDIA_UNIT.to_owned(), MOUNTER_UNIT.to_owned()]
    } else {
        Vec::new()
    }
}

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
/// be found as ([`SIGNATURES`], `udf` itself left out).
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
    for signature in SIGNATURES.iter().filter(|signature| **signature != "udf") {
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

/// Where udev reads atomos's rule that lets an NVIDIA card sleep (decision
/// 0407): after systemd's `60-autosuspend.rules`, which sets nothing on a
/// PCI function.
pub const UNDRIVEN_GRAPHICS_RULES: &str = "/etc/udev/rules.d/72-atomos-undriven-graphics.rules";

/// atomos's rule for an NVIDIA card, which no driver takes on atomos 1.0
/// (decision 0407; nouveau and nova are refused by the kernel,
/// [`crate::expectations::blocklist`]): its graphics function left to the
/// kernel's runtime power management as it is added, so that the PCI
/// Express port above it may power the card off.
///
/// What the kernel does with it (read at Linux 6.12 and 7.4): the PCI core
/// forbids runtime power management of every function it adds
/// (`pci_pm_init`, `drivers/pci/pci.c`), and lets it again on the HDMI
/// audio, USB and USB-C functions of an NVIDIA card, which it ties to the
/// graphics function (`quirk_gpu_*`, `drivers/pci/quirks.c`): the graphics
/// function alone stays held, by no driver. Once allowed, a function with
/// no driver is suspended at once and left in D0 (`pci_pm_runtime_idle`,
/// `pci_pm_runtime_suspend`, `drivers/pci/pci-driver.c`: "we leave the
/// device in D0, but it may go to D3cold when the bridge above it runtime
/// suspends"), and the port, which the port driver lets suspend itself
/// (`drivers/pci/pcie/portdrv.c`), goes to D3cold once every function
/// below it sleeps -- where the firmware gives the port the ACPI power
/// resources `_PR0` and `_PR3`, as a hybrid laptop's does; without them the
/// port reaches D3hot at most, and the card stays powered. NVIDIA's own
/// rule matches `ACTION=="bind"`, which a function no driver takes never
/// sends; this one matches its addition. systemd's own hwdb sets
/// `power/control` on no PCI function.
///
/// The card the firmware booted on is left as it is: on a machine whose
/// only card is NVIDIA's, the firmware's framebuffer on it carries the
/// console, which a card powered off would take away. The kernel marks it
/// `boot_vga` (`drivers/pci/pci-sysfs.c`), an attribute of a function of
/// the VGA class alone, so the rule asks it of that class and lets every
/// other display function of NVIDIA's -- a 3D controller, as a hybrid
/// laptop's card mostly is -- sleep by its class; udev matches no key of an
/// attribute a device lacks, `!=` included.
#[must_use]
pub fn undriven_graphics_rules() -> String {
    String::from(
        "\
# Written by atomos: decision 0407: no driver takes an NVIDIA card, whose
# graphics function the kernel's runtime power management lets sleep.
# Changes here are replaced on the next build; change the configuration instead.
# The card the firmware booted on keeps the console's framebuffer and stays on.
ACTION==\"add\", SUBSYSTEM==\"pci\", ATTR{vendor}==\"0x10de\", ATTR{class}==\"0x0300*\", ATTR{boot_vga}==\"0\", ATTR{power/control}=\"auto\"
ACTION==\"add\", SUBSYSTEM==\"pci\", ATTR{vendor}==\"0x10de\", ATTR{class}==\"0x03*\", ATTR{class}!=\"0x0300*\", ATTR{power/control}=\"auto\"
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
