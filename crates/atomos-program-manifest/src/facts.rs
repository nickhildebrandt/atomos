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

/// The name of `AppArmor`'s parser, [`PARSER`]'s file: what a command that
/// runs it names, by its path or by the `PATH` -- containerd runs it so.
pub const PARSER_NAME: &str = "apparmor_parser";

/// `AppArmor`'s parser, which compiles a profile for the running kernel and
/// loads it (`apparmor_parser(8)`): run by the profiles' loader
/// ([`PROFILES_LOADER`]), on an image where a profile is enforced, and by
/// k3s's containerd, for the profile it gives its containers (roadmap M4.9,
/// measurement 0400). [`PARSER_NAME`] in Debian's `/usr/sbin`, as a test
/// holds.
pub const PARSER: &str = "/usr/sbin/apparmor_parser";

/// The kernel's `AppArmor` policy as the security file system shows it
/// (`apparmor(7)`): what the profiles' loader writes to load them.
pub const POLICY: &str = "/sys/kernel/security/apparmor";

/// The kernel's list of the profiles it holds, a line `<name> (<mode>)`
/// each: `profiles` in [`POLICY`], as a test holds.
pub const POLICY_PROFILES: &str = "/sys/kernel/security/apparmor/profiles";

/// Where a profile's name written takes the profile out of the kernel's
/// policy: `.remove` in [`POLICY`], as a test holds.
pub const POLICY_REMOVE: &str = "/sys/kernel/security/apparmor/.remove";

/// Where a profile that takes them attaches the names no mount of the
/// program's own namespace holds ([`crate::Disconnected`],
/// `attach_disconnected.path=`): a place of no file, which no other rule of
/// any profile grants, so that such a name is never taken for a real one --
/// narrower than attaching them beneath `/`.
pub const DISCONNECTED: &str = "/atomos-disconnected";

/// The unit that loads every enforced `AppArmor` profile of a machine into
/// the kernel, in one run of the parser, before any service it confines
/// starts: one on a machine where a profile is enforced, whatever their
/// number, and none elsewhere (roadmap M4.9; measurement 0558), without
/// `.service`.
pub const PROFILES_LOADER: &str = "atomos-apparmor-profiles";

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

/// A family the test daemon's claims' unit asks the kernel for beyond
/// atomos's closed list of [`crate::AddressFamily`], by the kernel's word
/// and number: one no project's service can be granted, and no shipped
/// image's unit names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    /// Its word, as systemd and the kernel's headers write it.
    pub word: &'static str,
    /// Its number, the first argument of `socket(2)`.
    pub number: u32,
}

/// The families the claims' unit holds the test daemon to, each one the
/// kernel saw a socket opened in by the daemon or a program it ran
/// (measurement 0574).
pub const CLAIMS_FAMILIES: &[crate::AddressFamily] = &[
    crate::AddressFamily::Unix,
    crate::AddressFamily::Inet,
    crate::AddressFamily::Inet6,
    crate::AddressFamily::Netlink,
    crate::AddressFamily::Packet,
];

/// The families the claims' unit asks of the kernel beyond
/// [`CLAIMS_FAMILIES`]: `AF_BLUETOOTH`, which the claim
/// `hardening:bluetooth/no_socket` asks a socket of (decision 0406, the
/// coordinator's ruling of 2027-01-02, measurement 0574). Its unit's
/// `RestrictAddressFamilies=` passes it to the kernel, so that the
/// kernel's `EAFNOSUPPORT` is the claim's witness; the unit's filter
/// answers `EAFNOSUPPORT` for every family it does not pass.
pub const CLAIMS_ASKED: &[Asked] = &[Asked {
    word: "AF_BLUETOOTH",
    number: 31,
}];

/// The families the claims' unit passes to the kernel, by number: its
/// `RestrictAddressFamilies=` and what the test daemon counts as the
/// kernel's answer under that filter, both read from [`CLAIMS_FAMILIES`]
/// and [`CLAIMS_ASKED`] alone, so that the two cannot part. No other wall
/// of the unit answers `socket(2)` with `EAFNOSUPPORT`: a system call
/// filter answers the baseline's `SystemCallErrorNumber=EPERM`.
pub fn claims_passed() -> impl Iterator<Item = u32> {
    CLAIMS_FAMILIES
        .iter()
        .map(|family| family.number())
        .chain(CLAIMS_ASKED.iter().map(|asked| asked.number))
}
