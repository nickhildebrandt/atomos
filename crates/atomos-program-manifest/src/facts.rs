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
    directive.starts_with("X-") || systemd_directives(section).any(|name| name == directive)
}

/// Every directive [`SYSTEMD`] knows in a unit's `[section]`, in the order
/// it prints them: none for a section it does not know.
pub fn systemd_directives(section: &str) -> impl Iterator<Item = &'static str> {
    systemd_forms(section).map(|(name, _)| name)
}

/// Every directive [`SYSTEMD`] knows in a unit's `[section]` with the form
/// of its value as it prints it -- `PATH [ARGUMENT [...]]` for a command
/// line, `SOCKET [...]` for what a socket listens on, a form ending in
/// `[...]` for a list of what it names, `OTHER` where its table says
/// nothing --, in the order it prints them: none for a section it does
/// not know.
pub fn systemd_forms(section: &str) -> impl Iterator<Item = (&'static str, &'static str)> {
    let header = format!("[{section}]");
    ITEMS
        .lines()
        .skip_while(move |line| *line != header)
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter_map(|line| line.split_once('='))
}

/// The form of `directive`'s value in a unit's `[section]` as [`SYSTEMD`]
/// prints it ([`systemd_forms`]): none for one it does not know there.
#[must_use]
pub fn systemd_form(section: &str, directive: &str) -> Option<&'static str> {
    systemd_forms(section).find_map(|(name, form)| (name == directive).then_some(form))
}
