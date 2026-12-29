// SPDX-License-Identifier: Apache-2.0

//! Facts a program's unit and the claims about it share: each said once,
//! here, where the unit writer and the claims both read it (archreview-r28
//! R28-15) -- and the systemd that reads the unit, with what it knows.

/// Where udev links the disk the machine started from, `disk`, and each
/// slot's partitions, `a`, `a-verity`, `b` and `b-verity`, as
/// `atomos-update slot-of` names them (decision 0098): what a writer of a
/// slot is granted by name ([`crate::Device::Slot`]), and what the
/// updater's rules make.
pub const SLOT_LINKS: &str = "/dev/disk/atomos";

/// Where a system service's `AppArmor` profile lies, a file named as its
/// unit is: where `AppArmor`'s parser reads a profile's text and the ABI
/// it is written against (`apparmor.d(5)`).
pub const PROFILES: &str = "/etc/apparmor.d";

/// `AppArmor`'s parser, which compiles a profile for the running kernel and
/// loads it (`apparmor_parser(8)`): run by a profile's loader alone
/// ([`profile_loader`]), on an image where a profile is enforced.
pub const PARSER: &str = "/usr/sbin/apparmor_parser";

/// The unit that loads the `AppArmor` profile `profile` into the kernel
/// before the service it confines starts: `atomos-profile@<profile>`, one
/// for each enforced profile (roadmap M4.9), without `.service`.
#[must_use]
pub fn profile_loader(profile: &str) -> String {
    format!("atomos-profile@{profile}")
}

/// The systemd every image ships, as the first line of its
/// `systemctl --version` says it: Debian's, never one built of atomos's own
/// (Q-490), measured on the build machines (measurement 0207). Read here,
/// as a recorded line, until the recipe that builds the image says it
/// (01-systemdrecipe).
pub const SYSTEMD: &str = "systemd 257 (257.13-1~deb13u1)";

/// What [`SYSTEMD`] reads in a unit file: the output of its own
/// `systemd --dump-configuration-items`, kept as it printed it -- each
/// section's header, then a line for each directive it knows there.
const ITEMS: &str = include_str!("../data/systemd-configuration-items.txt");

/// Whether [`SYSTEMD`] knows `directive` in a unit's `[section]`.
///
/// systemd reads a directive it does not know as a warning in the journal,
/// and the unit runs without it: a wall said with a directive newer than
/// the shipped systemd -- `PrivatePIDs=` before 257 -- would be missing
/// with no error at all. The unit writer refuses such a unit as it writes
/// it. A directive beginning `X-` is the reader's and never systemd's: it
/// reads past it by design (systemd.unit(5)), and it is known everywhere.
#[must_use]
pub fn systemd_knows(section: &str, directive: &str) -> bool {
    if directive.starts_with("X-") {
        return true;
    }
    let header = format!("[{section}]");
    ITEMS
        .lines()
        .skip_while(|line| *line != header)
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .any(|line| {
            line.split_once('=')
                .is_some_and(|(name, _)| name == directive)
        })
}
