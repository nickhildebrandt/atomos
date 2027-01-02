// SPDX-License-Identifier: Apache-2.0

//! The test's own units (roadmap M3.259, Q-184): what a test image's layer
//! lays beside the image's units -- the daemon that answers the claims, the
//! access points it stands for, the stand-in for atomos Setup, the
//! journal's hand-over to the harness with its socket, and the test's
//! slices -- and the drop-ins it lays over the image's own, rendered here as
//! every unit of atomos's is, through the one writer of unit files' typed
//! form, and read back by the one reader before they are handed on
//! (`unknown_to_systemd`).
//!
//! **A case of its own** ([`Tester`]), neither of root's cases nor an
//! exception: those are a shipped unit's, and each lifts a closed set -- an
//! [`atomos_program_manifest::Exception`] the baseline's directives alone, a
//! [`atomos_program_manifest::Root`] case ownership, with no network and a
//! closed list of capabilities. A unit of the test's answers claims about
//! the whole machine, stands access points up in namespaces of their own,
//! or seals a key to the TPM, so each case says what of the baseline it
//! lifts and why, and the capabilities and address families it keeps: those
//! the kernel recorded it using over the acceptance tier's claims
//! (measurement 0574), and no other.
//!
//! **Rendered, never placed.** No function here writes a tree: each
//! hands back the files a test's layer lays ([`Laid`]), and no shipped
//! module can lay one in an image -- the module kit's tree refuses every
//! file in systemd's directories but through `super::Builder`'s grant,
//! which this module neither takes nor hands out. So the test's units reach
//! the archive a test image carries after the image's own, and no image
//! that ships.

use atomos_modulekit::module::Error;
use atomos_program_manifest::facts::{self, Asked};
use atomos_program_manifest::{AddressFamily, BASELINE, Kind};
use atomos_unit_file::written::{Part, Unit, command_line, literal, quoted};

use super::drop_ins::unit_name;
use super::{ByTheStream, DIRECTORY, ID, unknown_to_systemd};

/// What a unit of the test's begins with: who wrote it, and for what.
const WRITTEN: &str = "Written by atomos for a test: a unit of the test's own, which no image \
                       that ships carries (roadmap M3.259).";

/// What a drop-in of the test's over a unit of the image's begins with.
const WRITTEN_OVER: &str = "Written by atomos for a test: what a test tells a unit of the \
                            image's, in a drop-in no image that ships carries (roadmap M3.259).";

/// Where a test's daemon and its parts say what they are.
const DOCUMENTED: &str = "file:///usr/share/doc/atomos/testd.md";

/// Who a unit of the test's is, and what it is granted: a closed list,
/// each case argued here once, as root's cases and the exceptions are for
/// the image's own units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tester {
    /// The daemon that answers the claims the image was built from
    /// (`atomos-testd`): it reads every process of the machine, asks the
    /// networks, stops and mends the units its claims' breakers break, and
    /// sets what a claim sets -- the clock, a firewall's rule, a pool's
    /// property. A checker held to less than the machine sees answers
    /// another question than the one it was asked: so it is held to the
    /// capabilities and families the kernel recorded it using, and to no
    /// wall of the baseline that would hide from it what it is asked about.
    Claims,
    /// The access points of the WLANs the machine joins (`atomos-testd
    /// air`): radios moved into network namespaces of their own, a bridge
    /// to a card given the machine, and the access point's own daemon on
    /// them, which outlive it.
    AccessPoints,
    /// The stand-in for atomos Setup's installation of the device's key
    /// (`atomos-test-setup tpm|passphrase`): the key made and sealed to the
    /// TPM, or wrapped, once, and written to the ESP.
    SetupStandIn,
    /// The stand-in for atomos Setup's definition of atomos's NV indices
    /// (`atomos-test-setup nv`): the indices defined in the TPM as Setup's
    /// installation does, by the TPM's device alone, writing no file.
    IndicesStandIn,
    /// The journal's hand-over to the harness (the test daemon's
    /// `hand-journal`, handing the connection journald hands its entries to
    /// onto the port the harness gave the machine, the boot's entries
    /// journald forwarded to no one first): root's, so that the machine's
    /// last moment spares it, with no capability and under the baseline but
    /// the one line `journalctl` cannot run under.
    JournalHandOver,
}

/// A wall of the baseline a case lifts, and why: said in its unit where the
/// directive would stand.
type Lift = (&'static str, &'static str);

impl Tester {
    /// Why the unit is the test's own, as its unit says it.
    #[must_use]
    pub const fn because(self) -> &'static str {
        match self {
            Self::Claims => {
                "answers the claims the image was built from, about the whole machine, and \
                 breaks and mends what they are about"
            }
            Self::AccessPoints => "stands for the access points of the WLANs the machine joins",
            Self::SetupStandIn => "stands in for atomos Setup's installation of the device's key",
            Self::IndicesStandIn => {
                "stands in for atomos Setup's definition of atomos's NV indices in the TPM"
            }
            Self::JournalHandOver => "hands the journal to the test's harness as journald takes it",
        }
    }

    /// The capabilities it keeps, as the kernel names them, each one the
    /// kernel recorded it asking for over the acceptance tier's claims
    /// (measurement 0574): its bounding set.
    #[must_use]
    pub const fn capabilities(self) -> &'static [&'static str] {
        match self {
            Self::Claims => CLAIMS_CAPABILITIES,
            Self::AccessPoints => ACCESS_POINTS_CAPABILITIES,
            Self::SetupStandIn => SETUP_CAPABILITIES,
            Self::IndicesStandIn => INDICES_CAPABILITIES,
            Self::JournalHandOver => &[],
        }
    }

    /// The address families it opens sockets in, each one the kernel
    /// recorded it opening (measurement 0574).
    #[must_use]
    pub const fn families(self) -> &'static [AddressFamily] {
        match self {
            Self::Claims => facts::CLAIMS_FAMILIES,
            Self::AccessPoints => ACCESS_POINTS_FAMILIES,
            Self::SetupStandIn | Self::IndicesStandIn => &[],
            Self::JournalHandOver => &[AddressFamily::Unix],
        }
    }

    /// The families it asks of the kernel that the manifest's closed list
    /// does not name ([`facts::CLAIMS_ASKED`]), each by the kernel's word
    /// and number.
    #[must_use]
    pub const fn asked(self) -> &'static [Asked] {
        match self {
            Self::Claims => facts::CLAIMS_ASKED,
            Self::AccessPoints
            | Self::SetupStandIn
            | Self::IndicesStandIn
            | Self::JournalHandOver => &[],
        }
    }

    /// The walls of the baseline it lifts, each with why: every other
    /// directive of the baseline its unit says as the baseline does.
    #[must_use]
    pub const fn lifted(self) -> &'static [Lift] {
        match self {
            Self::Claims => CLAIMS_LIFTED,
            Self::AccessPoints => ACCESS_POINTS_LIFTED,
            Self::JournalHandOver => JOURNAL_LIFTED,
            Self::SetupStandIn | Self::IndicesStandIn => &[],
        }
    }

    /// What it writes beneath `ProtectSystem=strict`, which it keeps: each
    /// path the kernel recorded it writing below (measurement 0574), made
    /// writable to it alone (`ReadWritePaths=`).
    #[must_use]
    pub const fn writes(self) -> &'static [&'static str] {
        match self {
            Self::SetupStandIn => SETUP_WRITES,
            Self::Claims | Self::AccessPoints | Self::IndicesStandIn | Self::JournalHandOver => &[],
        }
    }

    /// The devices it opens under the baseline's closed policy of devices,
    /// each with how -- `r` read, `rw` read and written --: each one the
    /// kernel recorded it opening so (measurement 0574). A case that lifts
    /// the policy opens what it is about.
    #[must_use]
    pub const fn devices(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::AccessPoints => ACCESS_POINTS_DEVICES,
            Self::SetupStandIn => SETUP_DEVICES,
            Self::IndicesStandIn => INDICES_DEVICES,
            Self::Claims | Self::JournalHandOver => &[],
        }
    }

    /// Why it runs among the machine's processes, where it does: the
    /// claims' daemon, which reads and signals them, and the access points,
    /// whose daemons outlive their start and are stopped by their number.
    /// Each other case of root's runs each command as the first process of
    /// a PID namespace of its own, as root's cases of the image's do.
    const fn among_the_machine_s_processes(self) -> Option<&'static str> {
        match self {
            Self::Claims => Some(
                "it answers claims about every process of the machine and runs breakers \
                 against them",
            ),
            Self::AccessPoints => Some("its access points outlive it and are stopped by their PID"),
            Self::SetupStandIn | Self::IndicesStandIn | Self::JournalHandOver => None,
        }
    }

    /// Why it is out of the out-of-memory killer's reach, where it is: the
    /// claims' daemon, which lives through what it breaks, and the
    /// journal's hand-over, which journald waits for.
    const fn unkilled(self) -> Option<&'static str> {
        match self {
            Self::Claims => Some(
                "Out of the out-of-memory killer's reach: the daemon that breaks what bounds the \
                 machine's memory lives through the break and says what it saw (the flagship's \
                 breaking run of 2026-12-27). Everything it starts runs at any process's weight \
                 again.",
            ),
            Self::JournalHandOver => Some(
                "Out of the out-of-memory killer's reach, as the claims' daemon is: journald \
                 waits for the connection it writes to.",
            ),
            Self::AccessPoints | Self::SetupStandIn | Self::IndicesStandIn => None,
        }
    }
}

/// [`Tester::Claims`]'s capabilities: each one the kernel was asked for
/// by the daemon or a program it ran, over the acceptance tier's claims
/// (measurement 0574).
const CLAIMS_CAPABILITIES: &[&str] = &[
    "CAP_AUDIT_CONTROL",
    "CAP_AUDIT_WRITE",
    "CAP_BPF",
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_MAC_ADMIN",
    "CAP_MKNOD",
    "CAP_NET_ADMIN",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_RAW",
    "CAP_PERFMON",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_SETUID",
    "CAP_SYS_ADMIN",
    "CAP_SYS_CHROOT",
    "CAP_SYS_MODULE",
    "CAP_SYS_PTRACE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
];

/// Why a case lifts each wall of the baseline that would start it in a
/// mount namespace of its own (measurement 0339): it runs in the machine's,
/// where a measured image's share is open to it -- the share the build
/// opens before any unit of the test's is laid (`atomos_engine::measured`)
/// -- and where what it reads, writes and mounts is the machine's own.
const THE_MACHINE_S_MOUNTS: &str = "it runs in the machine's mount namespace, where a measured \
                                    image's share is open to it and what it reads, writes and \
                                    mounts is the machine's own";

/// The walls of the baseline that start a unit in a mount namespace of its
/// own (measurement 0339), each lifted for [`THE_MACHINE_S_MOUNTS`].
const MOUNT_NAMESPACE: [Lift; 8] = [
    ("ProtectSystem", THE_MACHINE_S_MOUNTS),
    ("ProtectHome", THE_MACHINE_S_MOUNTS),
    ("PrivateTmp", THE_MACHINE_S_MOUNTS),
    ("TemporaryFileSystem", THE_MACHINE_S_MOUNTS),
    ("ProtectKernelTunables", THE_MACHINE_S_MOUNTS),
    ("ProtectKernelModules", THE_MACHINE_S_MOUNTS),
    ("ProtectKernelLogs", THE_MACHINE_S_MOUNTS),
    ("ProtectControlGroups", THE_MACHINE_S_MOUNTS),
];

/// [`Tester::Claims`]'s lifted walls, in the baseline's order, each with
/// what the kernel recorded of it or what a claim asks (measurement 0574).
/// It keeps `RemoveIPC=`, `RestrictRealtime=`, `LockPersonality=` and
/// `SystemCallErrorNumber=`: nothing it ran asked what they refuse.
const CLAIMS_LIFTED: &[Lift] = &[
    (
        "NoNewPrivileges",
        "the programs it runs as the machine's users run as they run there, a set-user-ID one \
         gaining what it gains for them (mount, run as a user, asked for CAP_SETUID)",
    ),
    MOUNT_NAMESPACE[0],
    MOUNT_NAMESPACE[1],
    MOUNT_NAMESPACE[2],
    MOUNT_NAMESPACE[3],
    (
        "ProtectProc",
        "it answers claims about every process of the machine, which hidepid= would hide from it",
    ),
    (
        "ProcSubset",
        "it answers claims about the kernel's settings and the machine's network, which \
         ProcSubset=pid hides in /proc/sys and /proc/net",
    ),
    MOUNT_NAMESPACE[4],
    MOUNT_NAMESPACE[5],
    MOUNT_NAMESPACE[6],
    MOUNT_NAMESPACE[7],
    (
        "ProtectClock",
        "it sets the clock a claim about time sets (clock_settime, clock_adjtime)",
    ),
    (
        "ProtectHostname",
        "it reads and sets the machine's name as the machine has it now (sethostname), which a \
         namespace of its own would hold at its start",
    ),
    (
        "RestrictSUIDSGID",
        "its breakers and their mends give files the set-user-ID and set-group-ID modes they \
         break and mend (chmod asked for CAP_FSETID)",
    ),
    (
        "RestrictNamespaces",
        "it enters and makes the namespaces a claim is about (unshare, setns, nsenter)",
    ),
    (
        "SystemCallArchitectures",
        "a claim runs a 32-bit program to show the kernel refuses it, which a filter of the \
         native calls alone would refuse first, under the breaker that lets the kernel run it",
    ),
    (
        "SystemCallFilter",
        "it and the machine's tools it runs call outside @system-service: mount, umount, setns, \
         bpf, finit_module, swapoff, sethostname, clock_settime",
    ),
    (
        "MemoryDenyWriteExecute",
        "a tool it runs maps a page written and run (grep's compiler of a pattern)",
    ),
    (
        "UMask",
        "it writes files the machine's services and users read -- the world's authority and \
         zone, pages, a probe a person runs -- asking 0666 of them",
    ),
    (
        "DevicePolicy",
        "it opens the devices a claim is about: disks, loop and mapped devices, zram, ZFS's, \
         the TPM, its ports and the serial lines",
    ),
];

/// [`Tester::AccessPoints`]'s capabilities: each one the kernel was asked
/// for by `ip`, `iw`, `setpriv` or `wpa_supplicant` as it stood the
/// access points up (measurement 0574).
const ACCESS_POINTS_CAPABILITIES: &[&str] = &[
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_SETPCAP",
    "CAP_SYS_ADMIN",
    "CAP_SYS_MODULE",
];

/// [`Tester::AccessPoints`]'s families (measurement 0574).
const ACCESS_POINTS_FAMILIES: &[AddressFamily] = &[
    AddressFamily::Unix,
    AddressFamily::Inet,
    AddressFamily::Netlink,
    AddressFamily::Packet,
];

/// Why the access points lift the walls that would give them a mount
/// namespace of their own: the network namespaces they stand in are
/// mounted under `/run/netns`, where the claims' daemon enters them to take
/// an access point off the air -- a mount only the machine's namespace
/// shares with it.
const THE_MACHINE_S_NETNS: &str = "the network namespaces it stands the access points in are \
                                   mounted under /run/netns, which the claims' daemon enters \
                                   from the machine's mount namespace alone";

/// [`Tester::AccessPoints`]'s lifted walls, in the baseline's order
/// (measurement 0574). It keeps every other: `NoNewPrivileges=`, the clock,
/// the name, set-ID files, realtime, personality, the native calls, no page
/// written and run, the mask, and the closed policy of devices, `/dev/rfkill`
/// its one device beyond it.
const ACCESS_POINTS_LIFTED: &[Lift] = &[
    ("ProtectSystem", THE_MACHINE_S_NETNS),
    ("ProtectHome", THE_MACHINE_S_NETNS),
    ("PrivateTmp", THE_MACHINE_S_NETNS),
    ("TemporaryFileSystem", THE_MACHINE_S_NETNS),
    ("ProtectProc", THE_MACHINE_S_NETNS),
    ("ProcSubset", THE_MACHINE_S_NETNS),
    ("ProtectKernelTunables", THE_MACHINE_S_NETNS),
    (
        "ProtectKernelModules",
        "wpa_supplicant asks the kernel for the module of the bridge it serves on \
         (CAP_SYS_MODULE)",
    ),
    ("ProtectKernelLogs", THE_MACHINE_S_NETNS),
    ("ProtectControlGroups", THE_MACHINE_S_NETNS),
    (
        "RestrictNamespaces",
        "it makes a network namespace for each access point and enters it (ip netns: unshare, \
         setns)",
    ),
    (
        "SystemCallFilter",
        "ip netns mounts and enters the namespaces it makes: mount, umount, setns",
    ),
];

/// [`Tester::AccessPoints`]'s devices: the radios' switch, which
/// `wpa_supplicant` reads (measurement 0574).
const ACCESS_POINTS_DEVICES: &[(&str, &str)] = &[("/dev/rfkill", "r")];

/// [`Tester::JournalHandOver`]'s one lifted wall, as the hand-over by
/// `journalctl` lifted it before it (the coordinator, 2026-12-27, taking
/// this line back of coretech-r15 Q4): `ProcSubset=pid` hides
/// `/proc/sys/kernel/random/boot_id`, which `journalctl` reads for its own
/// boot's id (`sd_id128_get_boot`) even where the entries are matched by
/// their boot's, and it ends at once, "Failed to get boot ID" -- the boot's
/// head then never handed over (QA, 2026-12-27, on ec4642173521).
/// `ProtectProc=invisible` stays: it sees no other process.
const JOURNAL_LIFTED: &[Lift] = &[(
    "ProcSubset",
    "journalctl, which reads the boot's journal for the head journald forwarded to no one, reads \
     its own boot's id in /proc/sys/kernel/random/boot_id, which ProcSubset=pid hides, and ends \
     at once without it; ProtectProc=invisible stays, and it sees no other process",
)];

/// [`Tester::SetupStandIn`]'s capabilities: the TPM's device is its
/// group's, which root opens by overriding its mode, and the seal asks
/// `CAP_SYS_ADMIN` besides (measurement 0574). It opens no socket and lifts
/// no wall of the baseline.
const SETUP_CAPABILITIES: &[&str] = &["CAP_DAC_OVERRIDE", "CAP_SYS_ADMIN"];

/// [`Tester::IndicesStandIn`]'s capability: the TPM's device's mode
/// overridden, the one the kernel recorded it asking (measurement 0574).
const INDICES_CAPABILITIES: &[&str] = &["CAP_DAC_OVERRIDE"];

/// [`Tester::SetupStandIn`]'s writes: the ESP, where it lays the device's
/// key under `/efi/EFI/ATOMOS/vault` as Setup does -- the directory made,
/// each file a temporary one renamed over it -- and nothing else
/// (measurement 0574).
const SETUP_WRITES: &[&str] = &["/efi"];

/// [`Tester::SetupStandIn`]'s devices: the TPM's resource manager, and the
/// disk the ESP lies on, by each driver a test's machine shows one under --
/// SCSI and USB, virtio, `NVMe` --: it begins the ESP's machine record as
/// Setup does, which reads the disk's GPT and writes the partition's own
/// sectors (decision 0304 §3). Without the disk no record is begun, and the
/// machine's seal is opened from the ESP's tree alone (`early_sealed::` on
/// 83708e0baaf, 2027-01-01).
const SETUP_DEVICES: &[(&str, &str)] = &[
    ("/dev/tpmrm0", "rw"),
    ("block-sd", "rw"),
    ("block-virtblk", "rw"),
    ("block-blkext", "rw"),
];

/// [`Tester::IndicesStandIn`]'s device: the TPM's resource manager, the one
/// it opened (measurement 0574).
const INDICES_DEVICES: &[(&str, &str)] = &[("/dev/tpmrm0", "rw")];

/// A word of a test unit's command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Word<'a> {
    /// The word as it is, which the program receives as it is.
    Said(&'a str),
    /// A word whose specifiers systemd expands as it loads the unit -- the
    /// unit's own credential directory, `%d`, the boot's identifier, `%b`
    /// -- and nothing else of which it reads otherwise: no blank, quote,
    /// backslash, `$` or `;`.
    Expanded(&'a str),
}

/// How a unit of the test's laid without systemd's default dependencies
/// meets a stop of the machine, which those dependencies would have
/// ordered for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtTheStop<'a> {
    /// Stopped as the machine stops, and a start of it still queued then
    /// given up (`Conflicts=` and `Before=shutdown.target`): a unit that
    /// runs on, or one started late, would otherwise run inside the stop --
    /// on the console, or as a start the stop's judge refuses (natpools'
    /// shutdown test on 3147001b3c3, Setup's stand-in started by a job
    /// queued before the stop).
    GivesWay,
    /// Lives through the stop, for the reason said beside it in the unit.
    LivesThrough(&'a str),
}

/// A unit of the test's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestUnit<'a> {
    /// Its case.
    pub tester: Tester,
    /// Its unit's name: `atomos-testd.service`.
    pub name: &'a str,
    /// What it is, as `systemctl status` says it.
    pub description: &'a str,
    /// How systemd decides it has started: [`Kind::Exec`] for one that
    /// serves, which nothing waits for; [`Kind::Oneshot`] for one that runs
    /// once and ends, which what is ordered after it waits for;
    /// [`Kind::Standing`] for one that stays active once it ended;
    /// [`Kind::Simple`] for one whose start is its fork. No other kind.
    pub kind: Kind,
    /// The slice it runs in: the test's own, apart from every unit of the
    /// machine's.
    pub slice: &'a str,
    /// Where it does without systemd's default dependencies -- one that
    /// runs before `sysinit.target`, or that a device or a socket starts --,
    /// how it meets a stop of the machine, which they would have ordered.
    pub early: Option<AtTheStop<'a>>,
    /// What it wants started with it (`Wants=`), each with why.
    pub wants: &'a [(&'a str, &'a str)],
    /// What it starts after.
    pub after: &'a [&'a str],
    /// What it starts before.
    pub before: &'a [&'a str],
    /// What it runs while they run, and no longer (`BindsTo=`).
    pub bound_to: &'a [&'a str],
    /// Its conditions, each a directive of systemd's and its value: what
    /// keeps it from starting where its work is done already.
    pub conditions: &'a [(&'a str, &'a str)],
    /// Whether its success starts the machine again (`SuccessAction=`).
    pub restarts: bool,
    /// The credentials it is handed from what the machine was handed at
    /// its start (`ImportCredential=`), by name.
    pub credentials: &'a [&'a str],
    /// Its command, word by word: the program by its absolute path first.
    pub start: &'a [Word<'a>],
    /// The name its program is started by, its first argument, where not
    /// its path: said after systemd's `@`, which hands the program the word
    /// after its path as its name -- one that begins with `@` is spared by
    /// systemd-shutdown as it ends every process left at the machine's
    /// last moment (systemd's "Storage Daemons for the Root File System").
    pub called: Option<&'a str>,
    /// Whether it is an instance for one connection its socket accepted,
    /// which is its standard input (`StandardInput=socket`).
    pub connection: bool,
    /// Where its standard output goes, where not to the journal and the
    /// console: a file -- a port -- systemd opens for it.
    pub output: Option<&'a str>,
    /// The directory under `/run` it keeps what its next run reads in,
    /// where it keeps one: its own alone (`RuntimeDirectoryMode=0700`),
    /// kept as it stops (`RuntimeDirectoryPreserve=yes`) and emptied by the
    /// next boot -- the journal's hand-over's, where an instance keeps the
    /// last entry of the boot it handed over, from which the next
    /// connection's hands over.
    pub runtime: Option<&'a str>,
    /// The target that wants it, where one does; none for one something
    /// else starts.
    pub wanted_by: Option<&'a str>,
}

/// What a file of the test's layer the builder renders is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rendered {
    /// A unit's or a drop-in's text, which anyone may read, as the image's
    /// own units.
    Text(String),
    /// The link that has a target want a unit, to the unit's file beside
    /// it, as `systemctl enable` makes it.
    Link(String),
}

/// A file of the test's layer: its path on the root, and what it is.
pub type Laid = (String, Rendered);

/// The text of `unit` -- what the test lays, `what` -- or the refusal that
/// names it: where the typed form holds what a unit's text cannot carry,
/// or where systemd would read it otherwise than it was written
/// ([`unknown_to_systemd`]).
fn rendered(unit: &Unit, what: &str) -> Result<String, Error> {
    let text = super::text_or_refusal(unit, what)?;
    match unknown_to_systemd(&text) {
        Some(problem) => Err(Error::Unsupported {
            module: ID,
            problem: format!("{what}: {problem}"),
        }),
        None => Ok(text),
    }
}

/// The unit's walls, as its case holds it ([`Tester`]): who it runs as,
/// the baseline but what its case lifts -- each lift said where its
/// directive would stand --, its bounding set of capabilities, its
/// families and what of the network it sees.
fn walls(part: &mut Part, tester: Tester) {
    part.blank().comment(format!(
        "Decided by atomos for the test (roadmap M3.259): this unit {}.",
        tester.because()
    ));
    if let Some(why) = tester.among_the_machine_s_processes() {
        part.directive(atomos_config::accounts::MACHINE_PIDS, why);
    } else {
        if tester == Tester::JournalHandOver {
            part.comment(
                "Root's, so that the machine's last moment leaves it to journald's end: \
                 systemd-shutdown spares a process of root's whose name begins with @.",
            );
        }
        // Root's, in a PID namespace of its own, as every unit of root's
        // is, so stopped by the one signal that reaches it there.
        part.directive("PrivatePIDs", "yes")
            .directive("KillSignal", "SIGKILL");
    }
    for (directive, value) in BASELINE {
        match tester
            .lifted()
            .iter()
            .find(|(lifted, _)| lifted == directive)
        {
            Some((_, why)) => {
                part.comment(format!("{directive}= lifted: {why}."));
            }
            None => {
                part.directive(*directive, *value);
            }
        }
    }
    part.directive("CapabilityBoundingSet", tester.capabilities().join(" "));
    let families = tester.families();
    if families.iter().all(|family| *family == AddressFamily::Unix) {
        // No network but local sockets, bound to a path, which are reached
        // across a namespace of its own.
        part.directive("PrivateNetwork", "yes");
    }
    if !families
        .iter()
        .any(|family| matches!(family, AddressFamily::Inet | AddressFamily::Inet6))
    {
        part.directive("IPAddressDeny", "any");
    }
    part.directive(
        "RestrictAddressFamilies",
        if families.is_empty() {
            "none".to_owned()
        } else {
            families
                .iter()
                .map(|family| family.word())
                .chain(tester.asked().iter().map(|asked| asked.word))
                .collect::<Vec<_>>()
                .join(" ")
        },
    );
    for (device, how) in tester.devices() {
        part.directive("DeviceAllow", format!("{device} {how}"));
    }
    for path in tester.writes() {
        // The one tree it writes below the root `ProtectSystem=strict` keeps
        // read-only to it.
        part.directive("ReadWritePaths", literal(path));
    }
}

/// The command `start` as its unit says it: each word escaped so that the
/// program receives it as it is, a credential's path by systemd's `%d`;
/// where it is `called` by a name of its own, the name after its path,
/// behind systemd's `@`.
fn command(start: &[Word<'_>], called: Option<&str>) -> String {
    let mut words = start.iter().map(|word| match word {
        Word::Said(said) => command_line(&[(*said).to_owned()]),
        Word::Expanded(expanded) => (*expanded).to_owned(),
    });
    match called {
        Some(name) => {
            let program = words.next().unwrap_or_default();
            [format!("@{program}"), command_line(&[name.to_owned()])]
                .into_iter()
                .chain(words)
                .collect::<Vec<_>>()
                .join(" ")
        }
        None => words.collect::<Vec<_>>().join(" "),
    }
}

/// The lines of a `[Unit]` section that lay a unit of the test's without
/// systemd's default dependencies -- the one place they are written --,
/// with how it meets a stop of the machine (`at_the_stop`): given way to by
/// `Conflicts=` and `Before=shutdown.target`, or the reason it lives
/// through it said in a comment.
fn without_default_dependencies(part: &mut Part, at_the_stop: AtTheStop<'_>) {
    match at_the_stop {
        AtTheStop::GivesWay => {
            part.comment(
                "Stopped as the machine stops, and a start of it still queued then given up: it \
                 runs inside no stop of the machine.",
            )
            .directive("DefaultDependencies", "no")
            .directive("Conflicts", "shutdown.target")
            .directive("Before", "shutdown.target");
        }
        AtTheStop::LivesThrough(why) => {
            part.comment(format!("Lives through the stop: {why}"))
                .directive("DefaultDependencies", "no");
        }
    }
}

/// The `[Unit]` section of `unit`.
fn what_it_is(unit: &TestUnit<'_>) -> Part {
    let mut part = Part::new("Unit");
    part.directive("Description", literal(unit.description))
        .directive("Documentation", DOCUMENTED);
    if let Some(at_the_stop) = unit.early {
        without_default_dependencies(&mut part, at_the_stop);
    }
    for (wanted, why) in unit.wants {
        part.comment(*why).directive("Wants", *wanted);
    }
    for (directive, units) in [
        ("BindsTo", unit.bound_to),
        ("After", unit.after),
        ("Before", unit.before),
    ] {
        if !units.is_empty() {
            part.directive(directive, units.join(" "));
        }
    }
    for (directive, value) in unit.conditions {
        part.directive(*directive, literal(value));
    }
    if unit.restarts {
        part.directive("SuccessAction", "reboot");
    }
    part
}

/// The `[Service]` section of `unit`.
fn what_it_does(unit: &TestUnit<'_>) -> Part {
    let mut part = Part::new("Service");
    part.directive("Type", unit.kind.directive());
    if unit.kind == Kind::Standing {
        part.directive("RemainAfterExit", "yes");
    }
    part.comment(
        "Apart from every unit of the machine's, as the test's own: what a claim about the \
         machine's processes passes over.",
    )
    .directive("Slice", unit.slice);
    if let Some(why) = unit.tester.unkilled() {
        part.comment(why).directive("OOMScoreAdjust", "-1000");
    }
    if unit.tester == Tester::Claims {
        part.comment(
            "Every line it says reaches the harness: no rate of the journal's drops a line of \
             a long answer, a service's coverage.",
        )
        .directive("LogRateLimitIntervalSec", "0");
    }
    if let Some(runtime) = unit.runtime {
        part.comment(
            "Where it keeps what its next run reads: its own alone, kept as it stops, emptied by \
             the next boot.",
        )
        .directive("RuntimeDirectory", literal(runtime))
        .directive("RuntimeDirectoryMode", "0700")
        .directive("RuntimeDirectoryPreserve", "yes");
    }
    for credential in unit.credentials {
        part.directive("ImportCredential", literal(credential));
    }
    if unit.connection {
        part.comment("What it takes is the connection its socket accepted.")
            .directive("StandardInput", "socket");
    }
    let lives = matches!(unit.early, Some(AtTheStop::LivesThrough(_)));
    match unit.output {
        Some(file) => {
            part.comment("What it hands on goes to the one file it is for.")
                .directive("StandardOutput", format!("file:{}", literal(file)));
        }
        None if lives => {
            part.directive("StandardOutput", "kmsg");
        }
        None => {
            part.comment(
                "On the console as well as in the journal -- the harness's serial line -- for \
                 whoever reads the machine.",
            )
            .directive("StandardOutput", "journal+console");
        }
    }
    if lives {
        part.comment(
            "What it says of itself goes to the kernel's log, never the console: it lives \
             through the stop, and a unit that holds the console keeps systemd's job lines off \
             it to the end (fe40f2065f2; natpools on 7b51f0c9407).",
        )
        .directive("StandardError", "kmsg");
    } else {
        if unit.output.is_some() {
            part.comment(
                "What it says of itself is on the console, for whoever reads the machine.",
            );
        }
        part.directive("StandardError", "journal+console");
        // What it says reaches the console, which only the stream reaches.
        ByTheStream::ToTheConsole.said(&mut part);
    }
    part.directive("ExecStart", command(unit.start, unit.called));
    walls(&mut part, unit.tester);
    if let Some(device) = unit.output.filter(|file| file.starts_with("/dev/")) {
        // The one device it is granted: what it writes to, which the
        // service manager opens for it under the device policy the baseline
        // closes.
        part.directive("DeviceAllow", format!("{} w", literal(device)));
    }
    part
}

/// The files that lay `unit`, a unit of the test's own: its unit file, and
/// the link that has its target want it, where one does.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is not a service's, a command
/// that names no program by its absolute path, and a text systemd would
/// read otherwise than written, each naming the unit.
pub fn unit(unit: &TestUnit<'_>) -> Result<Vec<Laid>, Error> {
    let what = format!("the test's unit {}", unit.name);
    if !unit_name(unit.name) || !unit.name.ends_with(".service") {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("{what}: not a service's name"),
        });
    }
    if !matches!(
        unit.kind,
        Kind::Simple | Kind::Exec | Kind::Oneshot | Kind::Standing
    ) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{what}: {:?} is no kind a unit of the test's is: it serves, runs once, or \
                 stands once it ran",
                unit.kind
            ),
        });
    }
    if !matches!(unit.start.first(), Some(Word::Said(program)) if program.starts_with('/')) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("{what}: its command names no program by its absolute path"),
        });
    }
    if let Some(Word::Expanded(word)) = unit.start.iter().find(|word| {
        matches!(word, Word::Expanded(expanded)
            if expanded.is_empty() || expanded.contains(|c: char| c.is_whitespace() || "\"\'\\$;".contains(c)))
    }) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("{what}: {word:?} is no word systemd reads as it is but its specifiers"),
        });
    }
    let mut written = Unit::new();
    written.opening(WRITTEN);
    written.push(what_it_is(unit));
    written.push(what_it_does(unit));
    if let Some(target) = unit.wanted_by {
        let mut install = Part::new("Install");
        install.directive("WantedBy", target);
        written.push(install);
    }
    let file = format!("{DIRECTORY}/{}", unit.name);
    let mut laid = vec![(file, Rendered::Text(rendered(&written, &what)?))];
    if let Some(target) = unit.wanted_by {
        laid.push((
            format!("{DIRECTORY}/{target}.wants/{}", unit.name),
            Rendered::Link(format!("../{}", unit.name)),
        ));
    }
    Ok(laid)
}

/// What a test tells a unit of the image's in a drop-in of its own: a
/// closed list, none of which lifts a wall of the unit's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told<'a> {
    /// The authority the world a test stands for certifies its servers by,
    /// in a directory OpenSSL looks up beside the machine's
    /// (`SSL_CERT_DIR`).
    Trusts(&'a str),
    /// The names it resolves, from this file over its `/etc/hosts`.
    Resolves(&'a str),
    /// What it says on its standard error, on the console as well, which
    /// the harness reads.
    SaidOnTheConsole,
    /// Its start held back this many seconds, as a person types a
    /// passphrase late.
    HeldBack(u32),
    /// What of its code ran, written by its runtime into a state
    /// directory of the test's: the directory, and the variable that names
    /// where in it, with its value.
    Measured {
        /// The state directory, below `/var/lib`.
        state: &'a str,
        /// The variable's name.
        variable: &'a str,
        /// Its value.
        value: &'a str,
    },
}

/// The drop-in `name`, without `.conf`, over the image's unit `unit`, which
/// tells it `told`, `because` a line each: its path and its text.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit's or a drop-in's name that is none, a
/// line that is not one line, or a text systemd would read otherwise than
/// written, each naming the drop-in.
pub fn drop_in(
    unit: &str,
    name: &str,
    because: &[&str],
    told: &[Told<'_>],
) -> Result<(String, String), Error> {
    let what = format!("the test's drop-in {name} over {unit}");
    if !unit_name(unit)
        || name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("{what}: not a unit's and a drop-in's name"),
        });
    }
    let mut written = Unit::new();
    written.opening(WRITTEN_OVER);
    for line in because {
        written.opening(*line);
    }
    let mut part = Part::new("Service");
    for said in told {
        match said {
            Told::Trusts(directory) => {
                part.directive(
                    "Environment",
                    quoted(&format!("SSL_CERT_DIR=/etc/ssl/certs:{directory}"), false),
                );
            }
            Told::Resolves(hosts) => {
                part.directive(
                    "BindReadOnlyPaths",
                    format!("{}:/etc/hosts", literal(hosts)),
                );
            }
            Told::SaidOnTheConsole => {
                part.directive("StandardError", "journal+console");
            }
            Told::HeldBack(seconds) => {
                part.directive(
                    "ExecStartPre",
                    command_line(&["/usr/bin/sleep".to_owned(), seconds.to_string()]),
                );
            }
            Told::Measured {
                state,
                variable,
                value,
            } => {
                part.directive("StateDirectory", literal(state))
                    .directive("Environment", quoted(&format!("{variable}={value}"), false));
            }
        }
    }
    written.push(part);
    Ok((
        format!("{DIRECTORY}/{unit}.d/{name}.conf"),
        rendered(&written, &what)?,
    ))
}

/// The drop-in the claims' daemon lays over each unit a claim's breaker
/// stops while the claim is asked, at
/// `/run/systemd/system/<unit>.d/<held>`: its one condition is that the
/// drop-in itself -- `%n` the unit's name, as systemd expands it -- is not
/// there, so that systemd skips every start of the unit while it is,
/// whoever asks (measurement 0392).
///
/// # Errors
///
/// [`Error::Unsupported`] for a `held` that is no drop-in's file name.
pub fn held_stopped(held: &str) -> Result<String, Error> {
    let what = format!("the test's drop-in {held} that holds a unit stopped");
    if held.strip_suffix(".conf").is_none_or(str::is_empty) || held.contains('/') {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("{what}: no drop-in's file name"),
        });
    }
    let mut written = Unit::new();
    written.opening(WRITTEN_OVER).opening(
        "A unit held stopped by atomos-testd while a claim its breaker breaks is asked \
         (docs/boot/testd.md): no start meets this condition until this file is gone.",
    );
    let mut part = Part::new("Unit");
    part.directive(
        "ConditionPathExists",
        format!("!/run/systemd/system/%n.d/{}", literal(held)),
    );
    written.push(part);
    rendered(&written, &what)
}

/// The drop-in the claims' daemon lays over a service while a claim that it
/// is steady is broken, at `/run/systemd/system/<unit>.d/`: each run of the
/// service ends `runs` seconds after it starts (`RuntimeMaxSec=`, its result
/// `timeout`), which the service's `Restart=on-failure` starts again and its
/// manager counts (systemd.service(5)); a program slow to stop is killed
/// `stops` seconds after it is told to (`TimeoutStopSec=`), so that the
/// first restart comes within the breaking run's patience whatever the
/// program does.
///
/// # Errors
///
/// [`Error::Unsupported`] for a text systemd would read otherwise than
/// written.
pub fn ended_after(runs: u32, stops: u32) -> Result<String, Error> {
    let mut written = Unit::new();
    written.opening(WRITTEN_OVER).opening(
        "A service whose runs atomos-testd ends while a claim that it is steady is broken \
         (docs/boot/testd.md): its manager starts it again after each end, and counts it.",
    );
    let mut part = Part::new("Service");
    part.directive("RuntimeMaxSec", format!("{runs}s"))
        .directive("TimeoutStopSec", format!("{stops}s"));
    written.push(part);
    rendered(&written, "the test's drop-in that ends a service's runs")
}

/// A socket of the test's own, which starts an instance of the service of
/// its name for each connection it accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestSocket<'a> {
    /// Its unit's name: `atomos-test-journal.socket`.
    pub name: &'a str,
    /// What it is, as `systemctl status` says it.
    pub description: &'a str,
    /// Where it does without systemd's default dependencies, how it meets
    /// a stop of the machine.
    pub early: Option<AtTheStop<'a>>,
    /// What it listens while they are there, and no longer (`BindsTo=`),
    /// and after.
    pub bound_to: &'a [&'a str],
    /// The path of the stream socket it listens at.
    pub listens: &'a str,
}

/// The file that lays `socket`, a socket of the test's own: a stream
/// socket at a path root's alone, which accepts one connection at a time
/// and starts an instance of the service of its name for it. No target
/// wants it: something else starts it.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is not a socket's, a path that is
/// not absolute, and a text systemd would read otherwise than written, each
/// naming the socket.
pub fn socket(socket: &TestSocket<'_>) -> Result<Laid, Error> {
    let what = format!("the test's socket {}", socket.name);
    if !unit_name(socket.name)
        || !socket.name.ends_with(".socket")
        || !socket.listens.starts_with('/')
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("{what}: not a socket's name and an absolute path"),
        });
    }
    let mut part = Part::new("Unit");
    part.directive("Description", literal(socket.description))
        .directive("Documentation", DOCUMENTED);
    if let Some(at_the_stop) = socket.early {
        without_default_dependencies(&mut part, at_the_stop);
    }
    if !socket.bound_to.is_empty() {
        part.directive("BindsTo", socket.bound_to.join(" "))
            .directive("After", socket.bound_to.join(" "));
    }
    let mut listening = Part::new("Socket");
    listening
        .directive("ListenStream", literal(socket.listens))
        .comment("Root's alone, and one connection at a time.")
        .directive("SocketMode", "0600")
        .directive("Accept", "yes")
        .directive("MaxConnections", "1");
    let mut written = Unit::new();
    written.opening(WRITTEN);
    written.push(part);
    written.push(listening);
    Ok((
        format!("{DIRECTORY}/{}", socket.name),
        Rendered::Text(rendered(&written, &what)?),
    ))
}

/// The file that lays the test's slice `name`, `because` a line each,
/// without systemd's default dependencies, meeting a stop of the machine
/// `at_the_stop`.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is not a slice's, or a text
/// systemd would read otherwise than written, each naming the slice.
pub fn slice(name: &str, because: &[&str], at_the_stop: AtTheStop<'_>) -> Result<Laid, Error> {
    let what = format!("the test's slice {name}");
    if !unit_name(name) || name.strip_suffix(".slice").is_none_or(str::is_empty) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("{what}: not a slice's name"),
        });
    }
    let mut written = Unit::new();
    written.opening(WRITTEN);
    for line in because {
        written.opening(*line);
    }
    let mut part = Part::new("Unit");
    without_default_dependencies(&mut part, at_the_stop);
    written.push(part);
    Ok((
        format!("{DIRECTORY}/{name}"),
        Rendered::Text(rendered(&written, &what)?),
    ))
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the case's own tests render what the test image's layer alone lays \
              (ci/owners.tsv, roadmap M3.259)"
)]
mod tests {
    use atomos_program_manifest::facts;
    use atomos_program_manifest::{AddressFamily, BASELINE, Kind};

    use super::{
        AtTheStop, Laid, Rendered, TestSocket, TestUnit, Tester, Told, Word, drop_in, ended_after,
        held_stopped, slice, socket, unit,
    };

    /// Every case, in the order the enum names them.
    const EVERY: [Tester; 5] = [
        Tester::Claims,
        Tester::AccessPoints,
        Tester::SetupStandIn,
        Tester::IndicesStandIn,
        Tester::JournalHandOver,
    ];

    /// A unit of `tester`'s, wanted by `multi-user.target`.
    fn a_unit(tester: Tester) -> TestUnit<'static> {
        TestUnit {
            tester,
            name: "atomos-test-thing.service",
            description: "Do a thing for a test, 100%",
            kind: Kind::Exec,
            slice: "atomos-test.slice",
            early: None,
            wants: &[],
            after: &["multi-user.target"],
            before: &[],
            bound_to: &[],
            conditions: &[],
            restarts: false,
            credentials: &[],
            start: &[Word::Said("/usr/lib/atomos/thing"), Word::Said("a word")],
            called: None,
            connection: false,
            output: None,
            runtime: None,
            wanted_by: Some("multi-user.target"),
        }
    }

    /// The text of the one unit file `laid` holds, beside the links.
    fn text_of(laid: &[Laid]) -> String {
        let texts: Vec<&str> = laid
            .iter()
            .filter_map(|(_, rendered)| match rendered {
                Rendered::Text(text) => Some(text.as_str()),
                Rendered::Link(_) => None,
            })
            .collect();
        assert_eq!(texts.len(), 1, "{laid:?}");
        texts.concat()
    }

    /// The lines of `text` that set `directive`.
    fn said<'a>(text: &'a str, directive: &str) -> Vec<&'a str> {
        text.lines()
            .filter(|line| {
                line.split_once('=')
                    .is_some_and(|(name, _)| name == directive)
            })
            .collect()
    }

    /// Verifies: REQ-TESTIMAGE-16. Technique: exhaustive, one case a case of
    /// [`Tester`]. Oracle: `atomos_program_manifest::BASELINE`.
    ///
    /// A unit of the test's carries every directive of the baseline its
    /// case does not lift, as the baseline says it, and says each one its
    /// case lifts with why, in a comment where the directive would stand.
    #[test]
    fn a_test_unit_carries_the_baseline_but_what_its_case_lifts_and_says_each_lift() {
        for tester in EVERY {
            let text = text_of(&unit(&a_unit(tester)).expect("laid"));
            for (directive, value) in BASELINE {
                let lift = tester
                    .lifted()
                    .iter()
                    .find(|(lifted, _)| lifted == directive);
                match lift {
                    Some((_, why)) => {
                        assert_eq!(
                            said(&text, directive),
                            Vec::<&str>::new(),
                            "{tester:?}: {text}"
                        );
                        assert!(
                            text.contains(&format!("# {directive}= lifted: {why}.")),
                            "{tester:?}: {text}"
                        );
                    }
                    None => assert_eq!(
                        said(&text, directive),
                        [format!("{directive}={value}")],
                        "{tester:?}"
                    ),
                }
            }
        }
    }

    /// Requirement: every wall a case lifts is one of the baseline's, said
    /// once, with a reason (roadmap M3.259). Technique: one case a case.
    /// Oracle: `atomos_program_manifest::BASELINE`.
    #[test]
    fn a_case_lifts_only_the_baseline_s_walls_each_once_and_why() {
        for tester in EVERY {
            let lifted = tester.lifted();
            for (index, (directive, why)) in lifted.iter().enumerate() {
                assert!(
                    BASELINE.iter().any(|(baseline, _)| baseline == directive),
                    "{tester:?} lifts {directive}, no wall of the baseline"
                );
                assert!(!why.is_empty(), "{tester:?}: {directive}");
                assert!(
                    lifted[..index]
                        .iter()
                        .all(|(earlier, _)| earlier != directive),
                    "{tester:?} lifts {directive} twice"
                );
            }
        }
    }

    /// Requirement: REQ-PERIPHERAL-133 under the coordinator's ruling of
    /// 2027-01-02, (a) (1) and (3) -- the families the claims' unit passes
    /// to the kernel are the ones the test daemon counts the kernel's
    /// answer for under its filter, both read from one list, and no wall of
    /// the unit but that list answers `socket(2)` with `EAFNOSUPPORT`: its
    /// system call filter, where it stands, answers `EPERM`. Technique:
    /// one case. Oracle: `atomos_program_manifest::facts::claims_passed`
    /// and systemd.exec(5) (`RestrictAddressFamilies=`,
    /// `SystemCallErrorNumber=`).
    #[test]
    fn the_claims_unit_passes_the_families_the_daemon_counts_and_no_wall_answers_as_they_do() {
        let text = text_of(&unit(&a_unit(Tester::Claims)).expect("laid"));
        let restricted = said(&text, "RestrictAddressFamilies");
        let [restricted] = restricted.as_slice() else {
            panic!("one RestrictAddressFamilies= in: {text}")
        };
        let passed: Vec<u32> = restricted
            .trim_start_matches("RestrictAddressFamilies=")
            .split(' ')
            .map(|word| {
                AddressFamily::named(word).map_or_else(
                    || {
                        facts::CLAIMS_ASKED
                            .iter()
                            .find(|asked| asked.word == word)
                            .unwrap_or_else(|| panic!("{word} is no family of the lists"))
                            .number
                    },
                    AddressFamily::number,
                )
            })
            .collect();
        assert_eq!(passed, facts::claims_passed().collect::<Vec<_>>());
        assert!(passed.contains(&31), "AF_BLUETOOTH is passed: {restricted}");
        assert_eq!(
            said(&text, "SystemCallErrorNumber"),
            ["SystemCallErrorNumber=EPERM"]
        );
    }

    /// The lines a unit of `tester`'s bounds it by: its capabilities, its
    /// families, its network, its addresses, its devices, what it writes
    /// and the root it writes nothing else of, in that order.
    fn bounds(tester: Tester) -> Vec<String> {
        let text = text_of(&unit(&a_unit(tester)).expect("laid"));
        [
            "CapabilityBoundingSet",
            "PrivateNetwork",
            "IPAddressDeny",
            "RestrictAddressFamilies",
            "DeviceAllow",
            "ReadWritePaths",
            "ProtectSystem",
        ]
        .iter()
        .flat_map(|directive| said(&text, directive))
        .map(str::to_owned)
        .collect()
    }

    /// Verifies: REQ-TESTIMAGE-16. Technique: one case a case of
    /// [`Tester`]. Oracle: measurement 0574 -- the capabilities, families
    /// and devices the kernel recorded each case's units using over the
    /// acceptance tier's claims -- written out here, not read from the
    /// code; systemd.exec(5) and systemd.resource-control(5) for how a unit
    /// says them (`none` for no family).
    #[test]
    fn a_test_unit_is_bounded_to_what_the_kernel_recorded_its_case_using() {
        assert_eq!(
            bounds(Tester::Claims),
            [
                "CapabilityBoundingSet=CAP_AUDIT_CONTROL CAP_AUDIT_WRITE CAP_BPF CAP_CHOWN \
                 CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID CAP_MAC_ADMIN \
                 CAP_MKNOD CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_PERFMON \
                 CAP_SETGID CAP_SETPCAP CAP_SETUID CAP_SYS_ADMIN CAP_SYS_CHROOT CAP_SYS_MODULE \
                 CAP_SYS_PTRACE CAP_SYS_RAWIO CAP_SYS_RESOURCE CAP_SYS_TIME CAP_SYS_TTY_CONFIG",
                "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET \
                 AF_BLUETOOTH",
            ]
        );
        assert_eq!(
            bounds(Tester::AccessPoints),
            [
                "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SETPCAP CAP_SYS_ADMIN \
                 CAP_SYS_MODULE",
                "RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK AF_PACKET",
                "DeviceAllow=/dev/rfkill r",
            ]
        );
        // The seal's stand-in writes the ESP alone, the root else read-only
        // to it (the coordinator's decision 3 on the review of 2026-12-31),
        // and opens the ESP's disk for the machine record (0304 §3).
        assert_eq!(
            bounds(Tester::SetupStandIn),
            [
                "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_SYS_ADMIN",
                "PrivateNetwork=yes",
                "IPAddressDeny=any",
                "RestrictAddressFamilies=none",
                "DeviceAllow=/dev/tpmrm0 rw",
                "DeviceAllow=block-sd rw",
                "DeviceAllow=block-virtblk rw",
                "DeviceAllow=block-blkext rw",
                "ReadWritePaths=/efi",
                "ProtectSystem=strict",
            ]
        );
        // The NV indices' stand-in asked the TPM's device's mode overridden
        // and nothing else: no CAP_SYS_ADMIN, no file written.
        assert_eq!(
            bounds(Tester::IndicesStandIn),
            [
                "CapabilityBoundingSet=CAP_DAC_OVERRIDE",
                "PrivateNetwork=yes",
                "IPAddressDeny=any",
                "RestrictAddressFamilies=none",
                "DeviceAllow=/dev/tpmrm0 rw",
                "ProtectSystem=strict",
            ]
        );
        assert_eq!(
            bounds(Tester::JournalHandOver),
            [
                "CapabilityBoundingSet=",
                "PrivateNetwork=yes",
                "IPAddressDeny=any",
                "RestrictAddressFamilies=AF_UNIX",
                "ProtectSystem=strict",
            ]
        );
    }

    /// Requirement: the claims' daemon's unit serves: its start ends once
    /// its program runs (`Type=exec`), so no start job of the machine's
    /// stays under way for its life (roadmap M0.466); it is out of the
    /// out-of-memory killer's reach and no rate of the journal's drops what
    /// it says; and it is wanted by its target through the link a
    /// `systemctl enable` makes. Technique: example. Oracle:
    /// systemd.service(5), systemd.unit(5) `[Install]`.
    #[test]
    fn the_claims_daemon_s_unit_serves_unkilled_and_is_wanted_by_its_target() {
        let laid = unit(&a_unit(Tester::Claims)).expect("laid");
        let text = text_of(&laid);
        // How systemd tells its start and its end: by its program's start
        // alone, as a service's that serves.
        let how: Vec<&str> = ["Type", "RemainAfterExit", "SuccessExitStatus"]
            .iter()
            .flat_map(|directive| said(&text, directive))
            .collect();
        assert_eq!(how, ["Type=exec"], "{text}");
        assert_eq!(said(&text, "OOMScoreAdjust"), ["OOMScoreAdjust=-1000"]);
        assert_eq!(
            said(&text, "LogRateLimitIntervalSec"),
            ["LogRateLimitIntervalSec=0"]
        );
        assert_eq!(
            said(&text, "Description"),
            ["Description=Do a thing for a test, 100%%"]
        );
        assert_eq!(
            said(&text, "ExecStart"),
            ["ExecStart=/usr/lib/atomos/thing \"a word\""]
        );
        assert!(
            text.ends_with("\n[Install]\nWantedBy=multi-user.target\n"),
            "{text}"
        );
        assert_eq!(
            laid[1].0,
            "/etc/systemd/system/multi-user.target.wants/atomos-test-thing.service"
        );
        assert_eq!(
            laid[1].1,
            Rendered::Link("../atomos-test-thing.service".to_owned())
        );
        assert_eq!(laid.len(), 2);
    }

    /// Requirement: a unit of root's that does not run among the machine's
    /// processes runs each command first in a PID namespace of its own and
    /// is stopped by the one signal that reaches it there; one that does
    /// says why. Technique: one case a case. Oracle:
    /// `pid_namespaces(7)`, systemd.exec(5) `PrivatePIDs=`.
    #[test]
    fn a_test_unit_runs_among_the_machine_s_processes_only_where_its_case_says_why() {
        let pids = |tester| {
            let text = text_of(&unit(&a_unit(tester)).expect("laid"));
            (
                said(&text, "PrivatePIDs").len(),
                said(&text, "KillSignal").len(),
                said(&text, atomos_config::accounts::MACHINE_PIDS).len(),
                said(&text, "DynamicUser").len(),
            )
        };
        assert_eq!(pids(Tester::Claims), (0, 0, 1, 0));
        assert_eq!(pids(Tester::AccessPoints), (0, 0, 1, 0));
        assert_eq!(pids(Tester::SetupStandIn), (1, 1, 0, 0));
        assert_eq!(pids(Tester::IndicesStandIn), (1, 1, 0, 0));
        assert_eq!(pids(Tester::JournalHandOver), (1, 1, 0, 0));
    }

    /// Requirement: a credential is named in a command by the unit's own
    /// credential directory, `%d`, and a unit started by something else
    /// lays no link; its output may go to a device systemd opens for it,
    /// the one it is granted.
    /// Technique: example. Oracle: systemd.unit(5)'s specifiers,
    /// systemd.exec(5) `StandardOutput=file:`.
    #[test]
    fn a_credential_is_named_by_its_directory_and_an_unwanted_unit_lays_no_link() {
        let laid = unit(&TestUnit {
            kind: Kind::Standing,
            early: Some(AtTheStop::GivesWay),
            bound_to: &["dev-port.device"],
            conditions: &[("ConditionPathExists", "!/boot/sealed")],
            restarts: true,
            credentials: &["atomos.setup"],
            start: &[
                Word::Said("/usr/lib/atomos/atomos-test-setup"),
                Word::Expanded("%d/atomos.setup"),
            ],
            output: Some("/dev/port"),
            wanted_by: None,
            ..a_unit(Tester::SetupStandIn)
        })
        .expect("laid");
        assert_eq!(laid.len(), 1);
        let text = text_of(&laid);
        for line in [
            "DefaultDependencies=no",
            "Conflicts=shutdown.target",
            "Before=shutdown.target",
            "BindsTo=dev-port.device",
            "ConditionPathExists=!/boot/sealed",
            "SuccessAction=reboot",
            "Type=oneshot",
            "RemainAfterExit=yes",
            "ImportCredential=atomos.setup",
            "StandardOutput=file:/dev/port",
            "DeviceAllow=/dev/port w",
            "DeviceAllow=/dev/tpmrm0 rw",
            "ExecStart=/usr/lib/atomos/atomos-test-setup %d/atomos.setup",
        ] {
            assert!(text.lines().any(|said| said == line), "{line}: {text}");
        }
        let sections: Vec<&str> = text.lines().filter(|line| line.starts_with('[')).collect();
        assert_eq!(sections, ["[Unit]", "[Service]"], "{text}");
    }

    /// Requirement: a unit whose name is no service's, whose kind is none
    /// of the test's, whose command names no program by its absolute path,
    /// or whose text systemd would read otherwise than written, is refused,
    /// naming it. Technique: partition. Oracle: specification;
    /// systemd.unit(5) for the conditions systemd knows.
    #[test]
    fn a_unit_that_is_no_service_or_names_no_program_is_refused() {
        for refused in [
            TestUnit {
                kind: Kind::Held,
                ..a_unit(Tester::Claims)
            },
            TestUnit {
                conditions: &[("ConditionOfNothing", "/run")],
                ..a_unit(Tester::Claims)
            },
            TestUnit {
                name: "atomos-test-thing.timer",
                ..a_unit(Tester::Claims)
            },
            TestUnit {
                name: "atomos test.service",
                ..a_unit(Tester::Claims)
            },
            TestUnit {
                start: &[Word::Said("thing")],
                ..a_unit(Tester::Claims)
            },
            TestUnit {
                start: &[Word::Expanded("thing")],
                ..a_unit(Tester::Claims)
            },
            TestUnit {
                start: &[Word::Said("/thing"), Word::Expanded("%d/a thing")],
                ..a_unit(Tester::Claims)
            },
            TestUnit {
                start: &[Word::Said("/thing"), Word::Expanded("$HOME")],
                ..a_unit(Tester::Claims)
            },
            TestUnit {
                start: &[Word::Said("/thing"), Word::Expanded("")],
                ..a_unit(Tester::Claims)
            },
            TestUnit {
                start: &[],
                ..a_unit(Tester::Claims)
            },
            TestUnit {
                description: "two\nlines",
                ..a_unit(Tester::Claims)
            },
        ] {
            let refusal = unit(&refused).expect_err("refused").to_string();
            assert!(refusal.contains("the test's unit"), "{refusal}");
        }
    }

    /// Requirement: a drop-in of the test's tells the image's unit what the
    /// test tells it -- each of the closed list said as systemd reads it --
    /// under its own name, and refuses a name that is none. Technique: one
    /// case a variant of [`Told`]. Oracle: systemd.exec(5).
    #[test]
    fn a_drop_in_tells_the_image_s_unit_what_the_test_tells_it_and_nothing_else() {
        let (path, text) = drop_in(
            "atomos-node-journal.service",
            "95-atomos-test-world",
            &["the authority a receiver the shipper refuses is certified by"],
            &[
                Told::Trusts("/usr/lib/atomos/test-world"),
                Told::Resolves("/usr/lib/atomos/test-world/hosts"),
                Told::SaidOnTheConsole,
                Told::HeldBack(5),
                Told::Measured {
                    state: "atomos-coverage/thing",
                    variable: "NODE_V8_COVERAGE",
                    value: "/var/lib/atomos-coverage/thing",
                },
            ],
        )
        .expect("laid");
        assert_eq!(
            path,
            "/etc/systemd/system/atomos-node-journal.service.d/95-atomos-test-world.conf"
        );
        assert!(
            text.ends_with(
                "[Service]\n\
                 Environment=SSL_CERT_DIR=/etc/ssl/certs:/usr/lib/atomos/test-world\n\
                 BindReadOnlyPaths=/usr/lib/atomos/test-world/hosts:/etc/hosts\n\
                 StandardError=journal+console\n\
                 ExecStartPre=/usr/bin/sleep 5\n\
                 StateDirectory=atomos-coverage/thing\n\
                 Environment=NODE_V8_COVERAGE=/var/lib/atomos-coverage/thing\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("# the authority a receiver the shipper refuses is certified by\n"),
            "{text}"
        );
        for (unit, name) in [
            ("no unit", "95-atomos-test"),
            ("unbound.service", ""),
            ("unbound.service", "95 Atomos"),
        ] {
            let refusal = drop_in(unit, name, &[], &[Told::SaidOnTheConsole])
                .expect_err("refused")
                .to_string();
            assert!(refusal.contains("the test's drop-in"), "{refusal}");
        }
    }

    /// Requirement: the drop-in that holds a unit stopped while a claim is
    /// asked conditions every start on its own absence, by the unit's name
    /// as systemd expands it (measurement 0392); a name that is no
    /// drop-in's file is refused. Technique: example and partition.
    /// Oracle: systemd.unit(5), `ConditionPathExists=!` and `%n`.
    #[test]
    fn the_held_drop_in_conditions_every_start_on_its_own_absence() {
        let text = held_stopped("atomos-held.conf").expect("written");
        assert!(
            text.ends_with(
                "[Unit]\nConditionPathExists=!/run/systemd/system/%n.d/atomos-held.conf\n"
            ),
            "{text}"
        );
        for refused in ["atomos-held", "a/atomos-held.conf", ".conf"] {
            assert!(held_stopped(refused).is_err(), "{refused}");
        }
    }

    /// Requirement: a drop-in whose line, or whose value said as it is, is
    /// no one line -- whose tail systemd would read as a directive of its
    /// own -- is refused by the writer of units' text, naming it, and so is
    /// a held drop-in's name that is; a variable's value, quoted whole,
    /// keeps its line break inside its quotes (the review of 2026-12-31,
    /// finding 5). Technique: error guessing, one case a field that reaches
    /// the text. Oracle: systemd.syntax(7): a line is a directive or a
    /// comment; systemd.exec(5) `Environment=`'s quoting.
    #[test]
    fn a_drop_in_whose_line_is_no_one_line_is_refused_naming_it() {
        for (because, told) in [
            (["two\nExecStartPre=/usr/bin/false"], Told::SaidOnTheConsole),
            (
                ["one line"],
                Told::Resolves("/a\nExecStartPre=/usr/bin/false"),
            ),
            (
                ["one line"],
                Told::Measured {
                    state: "atomos-coverage/a\nExecStartPre=/usr/bin/false",
                    variable: "NODE_V8_COVERAGE",
                    value: "/a",
                },
            ),
        ] {
            let refusal = drop_in("unbound.service", "95-atomos-test", &because, &[told])
                .expect_err("refused")
                .to_string();
            assert!(
                refusal.contains("the test's drop-in 95-atomos-test over unbound.service: "),
                "{refusal}"
            );
        }
        // A variable's value is quoted whole, its line break escaped inside
        // the quotes: systemd reads one assignment, no directive of its own.
        let (_, text) = drop_in(
            "unbound.service",
            "95-atomos-test",
            &[],
            &[Told::Measured {
                state: "atomos-coverage/thing",
                variable: "NODE_V8_COVERAGE",
                value: "/a\nExecStartPre=/usr/bin/false",
            }],
        )
        .expect("quoted");
        assert!(
            !text.lines().any(|line| line.starts_with("ExecStartPre=")),
            "{text}"
        );
        let refusal = held_stopped("two\nlines.conf")
            .expect_err("refused")
            .to_string();
        assert!(
            refusal.contains("the test's drop-in two\nlines.conf that holds a unit stopped: "),
            "{refusal}"
        );
    }

    /// Requirement: a unit of the test's that lives through a stop of the
    /// machine says why, keeps no default dependency and holds no console --
    /// what it says goes to the kernel's log, and nothing by the journal's
    /// stream --, so that systemd's job lines reach the harness while the
    /// machine stops; one that gives way is stopped by the stop; an instance
    /// for a connection takes it as its standard input; a directory it
    /// keeps for its next run is its own alone and kept as it stops; a
    /// program called by a name of its own is started by it behind
    /// systemd's `@`; and what a unit wants is said with why. Technique:
    /// example, the journal's hand-over as the test's layer lays it.
    /// Oracle: systemd.unit(5) `DefaultDependencies=`, systemd.exec(5)
    /// `StandardInput=socket`, `StandardError=kmsg`,
    /// `RuntimeDirectoryPreserve=`, systemd.service(5) `ExecStart=`'s `@`.
    #[test]
    fn a_unit_that_lives_through_the_stop_says_why_and_holds_no_console() {
        let laid = unit(&TestUnit {
            name: "atomos-test-journal@.service",
            kind: Kind::Simple,
            early: Some(AtTheStop::LivesThrough(
                "journald hands it every entry to the end",
            )),
            wants: &[(
                "atomos-test-journal.socket",
                "it reads what the socket took",
            )],
            after: &[],
            start: &[
                Word::Said("/usr/lib/atomos/atomos-testd"),
                Word::Said("hand-journal"),
            ],
            called: Some("@atomos-test-journal"),
            connection: true,
            output: Some("/dev/port"),
            runtime: Some("atomos-test-journal"),
            wanted_by: None,
            ..a_unit(Tester::JournalHandOver)
        })
        .expect("laid");
        let text = text_of(&laid);
        for line in [
            "# Lives through the stop: journald hands it every entry to the end",
            "DefaultDependencies=no",
            "# it reads what the socket took",
            "Wants=atomos-test-journal.socket",
            "StandardInput=socket",
            "StandardOutput=file:/dev/port",
            "StandardError=kmsg",
            "OOMScoreAdjust=-1000",
            "DeviceAllow=/dev/port w",
            "RuntimeDirectory=atomos-test-journal",
            "RuntimeDirectoryMode=0700",
            "RuntimeDirectoryPreserve=yes",
            "ExecStart=@/usr/lib/atomos/atomos-testd @atomos-test-journal hand-journal",
        ] {
            assert!(text.lines().any(|said| said == line), "{line}: {text}");
        }
        assert!(
            !text
                .lines()
                .any(|line| !line.starts_with('#') && line.contains("console")),
            "{text}"
        );
        assert_eq!(said(&text, "Conflicts"), Vec::<&str>::new());
        assert_eq!(said(&text, "UnsetEnvironment"), Vec::<&str>::new());
        let gives_way = text_of(
            &unit(&TestUnit {
                early: Some(AtTheStop::GivesWay),
                ..a_unit(Tester::IndicesStandIn)
            })
            .expect("laid"),
        );
        assert_eq!(said(&gives_way, "Conflicts"), ["Conflicts=shutdown.target"]);
        assert_eq!(
            said(&gives_way, "StandardError"),
            ["StandardError=journal+console"]
        );
    }

    /// Requirement: a socket of the test's listens root's alone at its
    /// path, one connection at a time, each handed to an instance of its
    /// service, bound to what it is bound to; a slice of the test's is
    /// laid without default dependencies, saying how it meets the stop;
    /// a name that is none of a socket's or a slice's is refused, naming
    /// it. Technique: example and partition. Oracle: systemd.socket(5),
    /// systemd.slice(5).
    #[test]
    fn a_socket_and_a_slice_of_the_test_s_are_laid_as_systemd_reads_them() {
        let (path, rendered) = socket(&TestSocket {
            name: "atomos-test-journal.socket",
            description: "Take the journal",
            early: Some(AtTheStop::LivesThrough("it listens to the end")),
            bound_to: &["dev-port.device"],
            listens: "/run/atomos-test-journal.socket",
        })
        .expect("laid");
        assert_eq!(path, "/etc/systemd/system/atomos-test-journal.socket");
        let Rendered::Text(text) = &rendered else {
            panic!("{rendered:?}")
        };
        for line in [
            "DefaultDependencies=no",
            "BindsTo=dev-port.device",
            "After=dev-port.device",
            "ListenStream=/run/atomos-test-journal.socket",
            "SocketMode=0600",
            "Accept=yes",
            "MaxConnections=1",
        ] {
            assert!(text.lines().any(|said| said == line), "{line}: {text}");
        }
        for refused in [
            TestSocket {
                name: "atomos-test-journal.service",
                description: "x",
                early: None,
                bound_to: &[],
                listens: "/run/x",
            },
            TestSocket {
                name: "atomos-test-journal.socket",
                description: "x",
                early: None,
                bound_to: &[],
                listens: "run/x",
            },
        ] {
            let refusal = socket(&refused).expect_err("refused").to_string();
            assert!(refusal.contains("the test's socket"), "{refusal}");
        }
        let (path, rendered) = slice(
            "atomos-test.slice",
            &["a slice of the test's"],
            AtTheStop::LivesThrough("the hand-over in it runs to the end"),
        )
        .expect("laid");
        assert_eq!(path, "/etc/systemd/system/atomos-test.slice");
        assert_eq!(
            rendered,
            Rendered::Text(
                "# Written by atomos for a test: a unit of the test's own, which no image that \
                 ships carries (roadmap M3.259).\n\
                 # a slice of the test's\n\
                 [Unit]\n\
                 # Lives through the stop: the hand-over in it runs to the end\n\
                 DefaultDependencies=no\n"
                    .to_owned()
            )
        );
        assert!(slice("atomos-test.service", &[], AtTheStop::GivesWay).is_err());
    }

    /// Requirement: the drop-in the daemon ends a service's runs with while
    /// a claim that it is steady is broken bounds each run and its stop.
    /// Technique: example. Oracle: systemd.service(5) `RuntimeMaxSec=`,
    /// `TimeoutStopSec=`.
    #[test]
    fn the_ended_after_drop_in_bounds_each_run_and_its_stop() {
        let text = ended_after(3, 1).expect("written");
        assert!(
            text.ends_with("[Service]\nRuntimeMaxSec=3s\nTimeoutStopSec=1s\n"),
            "{text}"
        );
    }
}
