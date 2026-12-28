// SPDX-License-Identifier: Apache-2.0

//! A unit's exposure, derived as it is written: the score systemd's own
//! assessment gives the walls the unit says (`systemd-analyze security`,
//! analyze-security(8)), computed by the builder from the unit's text and
//! written into the unit as its ceiling ([`CEILING`]) -- never a number
//! kept by hand beside it (the architecture review's round 4, F-B4).
//!
//! The assessment is systemd's, read from its source for the systemd every
//! image ships ([`atomos_program_manifest::facts::SYSTEMD`]):
//! `src/analyze/analyze-security.c` at v257, its `security_assessor_table`
//! (each check's weight and range), its `assess()` (the sum) and
//! `get_security_info()` (what of the unit each check reads), and
//! `src/core/unit.c`'s `unit_patch_contexts()` (what one setting implies
//! for another as systemd loads the unit). Each check here is one of the
//! table's, by its `json_field`. The step a grant adds is the weight of the
//! checks it moves, so that what a unit is granted and what it scores are
//! one derivation: a capability is its check's weight, the internet its
//! families' and its addresses'. The ceiling is the running machine's
//! reading of the unit, the one its claim asks; `--offline` reads two checks
//! otherwise ([`Reading`], measurement 0506). The oracle tests render
//! every unit of every example image, and a unit of each class of setting,
//! and hold the offline reading equal to what `systemd-analyze security
//! --offline` says of each, check by check: a systemd whose weights differ
//! fails there, at build, where this table is mended with it.
//!
//! **No margin is added.** The ceiling is the score itself: what the walls
//! earn, said where systemd reads the walls, so that a wall taken away on
//! the running machine -- a drop-in laid over the unit -- raises the score
//! above it and fails `hardening:exposure/every_unit_held`. A margin "for a
//! systemd update" would let exactly such a wall go unseen; an update
//! that moves a weight fails the oracle instead. And no ceiling rises
//! unseen: every ceiling an example's unit says stands in one committed
//! table (`tests/golden/hardening/ceilings.txt`) beside the checks its
//! grants leave open beyond the baseline's, so that a grant that widens a
//! unit changes the table, and names there the check it opened.

use atomos_config::expectations::CEILING;
use atomos_unit_file::UnitFile;

/// One of systemd's checks: its `json_field`, its weight and its range,
/// as `security_assessor_table` says them.
#[derive(Debug, Clone, Copy)]
struct Check {
    /// Its `json_field`, the name `--json` prints.
    field: &'static str,
    /// How much it weighs in the sum.
    weight: u64,
    /// The worst badness it can say.
    range: u64,
}

/// `security_assessor_table` of systemd 257, in its order: every check the
/// sum is taken over (analyze-security.c:752-1617 at v257).
const TABLE: [Check; 81] = [
    c("UserOrDynamicUser", 2000, 10),
    c("SupplementaryGroups", 200, 1),
    c("PrivateDevices", 1000, 1),
    c("PrivateMounts", 1000, 1),
    c("PrivateNetwork", 2500, 1),
    c("PrivateTmp", 1000, 1),
    c("PrivateUsers", 1000, 1),
    c("ProtectControlGroups", 1000, 1),
    c("ProtectKernelModules", 1000, 1),
    c("ProtectKernelTunables", 1000, 1),
    c("ProtectKernelLogs", 1000, 1),
    c("ProtectClock", 1000, 1),
    c("ProtectHome", 1000, 10),
    c("ProtectHostname", 50, 1),
    c("ProtectSystem", 1000, 10),
    c("RootDirectoryOrRootImage", 200, 1),
    c("LockPersonality", 100, 1),
    c("MemoryDenyWriteExecute", 100, 1),
    c("NoNewPrivileges", 1000, 1),
    c("CapabilityBoundingSet_CAP_SYS_ADMIN", 1500, 1),
    c("CapabilityBoundingSet_CAP_SET_UID_GID_PCAP", 1500, 1),
    c("CapabilityBoundingSet_CAP_SYS_PTRACE", 1500, 1),
    c("CapabilityBoundingSet_CAP_SYS_TIME", 1000, 1),
    c("CapabilityBoundingSet_CAP_NET_ADMIN", 1000, 1),
    c("CapabilityBoundingSet_CAP_SYS_RAWIO", 1000, 1),
    c("CapabilityBoundingSet_CAP_SYS_MODULE", 1000, 1),
    c("CapabilityBoundingSet_CAP_AUDIT", 500, 1),
    c("CapabilityBoundingSet_CAP_SYSLOG", 500, 1),
    c("CapabilityBoundingSet_CAP_SYS_NICE_RESOURCE", 500, 1),
    c("CapabilityBoundingSet_CAP_MKNOD", 500, 1),
    c("CapabilityBoundingSet_CAP_CHOWN_FSETID_SETFCAP", 1000, 1),
    c("CapabilityBoundingSet_CAP_DAC_FOWNER_IPC_OWNER", 1000, 1),
    c("CapabilityBoundingSet_CAP_KILL", 500, 1),
    c(
        "CapabilityBoundingSet_CAP_NET_BIND_SERVICE_BROADCAST_RAW)",
        500,
        1,
    ),
    c("CapabilityBoundingSet_CAP_SYS_BOOT", 100, 1),
    c("CapabilityBoundingSet_CAP_MAC", 100, 1),
    c("CapabilityBoundingSet_CAP_LINUX_IMMUTABLE", 75, 1),
    c("CapabilityBoundingSet_CAP_IPC_LOCK", 50, 1),
    c("CapabilityBoundingSet_CAP_SYS_CHROOT", 50, 1),
    c("CapabilityBoundingSet_CAP_BLOCK_SUSPEND", 25, 1),
    c("CapabilityBoundingSet_CAP_WAKE_ALARM", 25, 1),
    c("CapabilityBoundingSet_CAP_LEASE", 25, 1),
    c("CapabilityBoundingSet_CAP_SYS_TTY_CONFIG", 25, 1),
    c("CapabilityBoundingSet_CAP_SYS_PACCT", 25, 1),
    c("CapabilityBoundingSet_CAP_BPF", 25, 1),
    c("UMask", 100, 10),
    c("KeyringMode", 1000, 1),
    c("ProtectProc", 1000, 3),
    c("ProcSubset", 10, 1),
    c("NotifyAccess", 1000, 1),
    c("RemoveIPC", 100, 1),
    c("Delegate", 100, 1),
    c("RestrictRealtime", 500, 1),
    c("RestrictSUIDSGID", 1000, 1),
    c("RestrictNamespaces_user", 1500, 1),
    c("RestrictNamespaces_mnt", 500, 1),
    c("RestrictNamespaces_ipc", 500, 1),
    c("RestrictNamespaces_pid", 500, 1),
    c("RestrictNamespaces_cgroup", 500, 1),
    c("RestrictNamespaces_net", 500, 1),
    c("RestrictNamespaces_uts", 100, 1),
    c("RestrictAddressFamilies_AF_INET_INET6", 1500, 1),
    c("RestrictAddressFamilies_AF_UNIX", 25, 1),
    c("RestrictAddressFamilies_AF_NETLINK", 200, 1),
    c("RestrictAddressFamilies_AF_PACKET", 1000, 1),
    c("RestrictAddressFamilies_OTHER", 1250, 1),
    c("SystemCallArchitectures", 1000, 10),
    c("SystemCallFilter_swap", 1000, 10),
    c("SystemCallFilter_obsolete", 250, 10),
    c("SystemCallFilter_clock", 1000, 10),
    c("SystemCallFilter_cpu_emulation", 250, 10),
    c("SystemCallFilter_debug", 1000, 10),
    c("SystemCallFilter_mount", 1000, 10),
    c("SystemCallFilter_module", 1000, 10),
    c("SystemCallFilter_raw_io", 1000, 10),
    c("SystemCallFilter_reboot", 1000, 10),
    c("SystemCallFilter_privileged", 700, 10),
    c("SystemCallFilter_resources", 700, 10),
    c("IPAddressDeny", 1000, 10),
    c("DeviceAllow", 1000, 10),
    c("AmbientCapabilities", 500, 1),
];

/// A row of [`TABLE`].
const fn c(field: &'static str, weight: u64, range: u64) -> Check {
    Check {
        field,
        weight,
        range,
    }
}

/// The checks systemd passes over for a unit of `DefaultDependencies=no`,
/// one that "runs in a special boot phase" (`default_dependencies_only`).
const BOOT_PHASE_ONLY: [&str; 4] = [
    "PrivateTmp",
    "ProtectHome",
    "ProtectSystem",
    "RootDirectoryOrRootImage",
];

/// The checks systemd passes over for a unit that runs as root, where the
/// option "does not apply" (`assess_remove_ipc`,
/// `assess_supplementary_groups`).
const NOT_FOR_ROOT: [&str; 2] = ["SupplementaryGroups", "RemoveIPC"];

/// The kernel's number of each capability a check of [`TABLE`] reads
/// (linux/capability.h), by its name as a unit says it.
const CAPABILITIES: [(&str, u32); 41] = [
    ("CAP_CHOWN", 0),
    ("CAP_DAC_OVERRIDE", 1),
    ("CAP_DAC_READ_SEARCH", 2),
    ("CAP_FOWNER", 3),
    ("CAP_FSETID", 4),
    ("CAP_KILL", 5),
    ("CAP_SETGID", 6),
    ("CAP_SETUID", 7),
    ("CAP_SETPCAP", 8),
    ("CAP_LINUX_IMMUTABLE", 9),
    ("CAP_NET_BIND_SERVICE", 10),
    ("CAP_NET_BROADCAST", 11),
    ("CAP_NET_ADMIN", 12),
    ("CAP_NET_RAW", 13),
    ("CAP_IPC_LOCK", 14),
    ("CAP_IPC_OWNER", 15),
    ("CAP_SYS_MODULE", 16),
    ("CAP_SYS_RAWIO", 17),
    ("CAP_SYS_CHROOT", 18),
    ("CAP_SYS_PTRACE", 19),
    ("CAP_SYS_PACCT", 20),
    ("CAP_SYS_ADMIN", 21),
    ("CAP_SYS_BOOT", 22),
    ("CAP_SYS_NICE", 23),
    ("CAP_SYS_RESOURCE", 24),
    ("CAP_SYS_TIME", 25),
    ("CAP_SYS_TTY_CONFIG", 26),
    ("CAP_MKNOD", 27),
    ("CAP_LEASE", 28),
    ("CAP_AUDIT_WRITE", 29),
    ("CAP_AUDIT_CONTROL", 30),
    ("CAP_SETFCAP", 31),
    ("CAP_MAC_OVERRIDE", 32),
    ("CAP_MAC_ADMIN", 33),
    ("CAP_SYSLOG", 34),
    ("CAP_WAKE_ALARM", 35),
    ("CAP_BLOCK_SUSPEND", 36),
    ("CAP_AUDIT_READ", 37),
    ("CAP_PERFMON", 38),
    ("CAP_BPF", 39),
    ("CAP_CHECKPOINT_RESTORE", 40),
];

/// Every capability there is, as systemd starts a bounding set.
const ALL_CAPABILITIES: u64 = (1 << 41) - 1;

/// The bit of the capability named `name`; none for a name not a
/// capability's.
fn capability(name: &str) -> u64 {
    CAPABILITIES
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map_or(0, |(_, bit)| 1 << bit)
}

/// The capabilities a check of [`TABLE`] holds the bounding set to, by its
/// field: `assess_capability_bounding_set`'s parameter.
fn capability_check(field: &str) -> Option<u64> {
    let names: &[&str] = match field.strip_prefix("CapabilityBoundingSet_")? {
        "CAP_SYS_ADMIN" => &["CAP_SYS_ADMIN"],
        "CAP_SET_UID_GID_PCAP" => &["CAP_SETUID", "CAP_SETGID", "CAP_SETPCAP"],
        "CAP_SYS_PTRACE" => &["CAP_SYS_PTRACE"],
        "CAP_SYS_TIME" => &["CAP_SYS_TIME"],
        "CAP_NET_ADMIN" => &["CAP_NET_ADMIN"],
        "CAP_SYS_RAWIO" => &["CAP_SYS_RAWIO"],
        "CAP_SYS_MODULE" => &["CAP_SYS_MODULE"],
        "CAP_AUDIT" => &["CAP_AUDIT_CONTROL", "CAP_AUDIT_READ", "CAP_AUDIT_WRITE"],
        "CAP_SYSLOG" => &["CAP_SYSLOG"],
        "CAP_SYS_NICE_RESOURCE" => &["CAP_SYS_NICE", "CAP_SYS_RESOURCE"],
        "CAP_MKNOD" => &["CAP_MKNOD"],
        "CAP_CHOWN_FSETID_SETFCAP" => &["CAP_CHOWN", "CAP_FSETID", "CAP_SETFCAP"],
        "CAP_DAC_FOWNER_IPC_OWNER" => &[
            "CAP_DAC_OVERRIDE",
            "CAP_DAC_READ_SEARCH",
            "CAP_FOWNER",
            "CAP_IPC_OWNER",
        ],
        "CAP_KILL" => &["CAP_KILL"],
        "CAP_NET_BIND_SERVICE_BROADCAST_RAW)" => {
            &["CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST", "CAP_NET_RAW"]
        }
        "CAP_SYS_BOOT" => &["CAP_SYS_BOOT"],
        "CAP_MAC" => &["CAP_MAC_ADMIN", "CAP_MAC_OVERRIDE"],
        "CAP_LINUX_IMMUTABLE" => &["CAP_LINUX_IMMUTABLE"],
        "CAP_IPC_LOCK" => &["CAP_IPC_LOCK"],
        "CAP_SYS_CHROOT" => &["CAP_SYS_CHROOT"],
        "CAP_BLOCK_SUSPEND" => &["CAP_BLOCK_SUSPEND"],
        "CAP_WAKE_ALARM" => &["CAP_WAKE_ALARM"],
        "CAP_LEASE" => &["CAP_LEASE"],
        "CAP_SYS_TTY_CONFIG" => &["CAP_SYS_TTY_CONFIG"],
        "CAP_SYS_PACCT" => &["CAP_SYS_PACCT"],
        "CAP_BPF" => &["CAP_BPF"],
        _ => return None,
    };
    Some(names.iter().fold(0, |mask, name| mask | capability(name)))
}

/// The namespaces systemd's `RestrictNamespaces=` names, each its bit here,
/// in the order the checks of [`TABLE`] read them.
const NAMESPACES: [&str; 7] = ["user", "mnt", "ipc", "pid", "cgroup", "net", "uts"];

/// Every namespace allowed: systemd's start, and `RestrictNamespaces=no`.
const ALL_NAMESPACES: u8 = (1 << NAMESPACES.len()) - 1;

/// The bit of the namespace named `name`.
fn namespace(name: &str) -> u8 {
    NAMESPACES
        .iter()
        .position(|known| *known == name)
        .map_or(0, |at| 1 << at)
}

/// What of the system calls the checks of [`TABLE`] read a unit's filter
/// allows, as classes of the groups systemd 257 names
/// (`systemd-analyze syscall-filter`): each a set of calls no other class
/// shares, so that a check is bad exactly where one of its classes is
/// allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Calls {
    /// What `@privileged` holds of `@setuid`: the user calls and
    /// `setgroups`.
    SetUid,
    /// `@chown`, all of which `@privileged` holds.
    Chown,
    /// `capset`.
    Capset,
    /// `bpf`.
    Bpf,
    /// `fanotify_init`.
    FanotifyInit,
    /// `fanotify_mark`.
    FanotifyMark,
    /// `@privileged` but for what the classes beside it hold of it:
    /// `acct`, `quotactl`, `sethostname`, `open_by_handle_at` and the like.
    PrivilegedRest,
    /// `@clock`, all of which `@privileged` holds.
    Clock,
    /// `pivot_root` and `chroot`, which both `@mount` and `@privileged`
    /// hold.
    Rooting,
    /// `@mount` but `pivot_root` and `chroot`.
    Mount,
    /// `@resources`.
    Resources,
    /// `@swap`, all of which `@privileged` holds.
    Swap,
    /// `@module`, all of which `@privileged` holds.
    Module,
    /// `@raw-io`, all of which `@privileged` holds.
    RawIo,
    /// `@reboot`, all of which `@privileged` holds.
    Reboot,
    /// `@debug`.
    Debug,
    /// `@obsolete`.
    Obsolete,
    /// `@cpu-emulation`.
    CpuEmulation,
}

impl Calls {
    /// What `@privileged` holds of the classes.
    const PRIVILEGED: [Self; 13] = [
        Self::SetUid,
        Self::Chown,
        Self::Capset,
        Self::Bpf,
        Self::FanotifyInit,
        Self::FanotifyMark,
        Self::PrivilegedRest,
        Self::Clock,
        Self::Rooting,
        Self::Swap,
        Self::Module,
        Self::RawIo,
        Self::Reboot,
    ];

    /// Each class, as a bit.
    const fn bit(self) -> u32 {
        1 << self as u32
    }

    /// The classes of `classes`, as bits.
    fn mask(classes: &[Self]) -> u32 {
        classes.iter().fold(0, |mask, class| mask | class.bit())
    }

    /// The classes of what a filter's word -- a group, or one call --
    /// names, of those the checks read; none for a word that names
    /// nothing of them, `@sandbox`'s calls among them, or a word this
    /// reading does not know -- which is why every word a unit of
    /// atomos's can say is held to one it knows by a test of its own. `@system-service` holds of
    /// them `@setuid`, `@chown`, `capset` and `@resources`, and nothing of
    /// `@clock`, `@mount`, `@swap`, `@module`, `@raw-io`, `@reboot`,
    /// `@debug`, `@obsolete` or `@cpu-emulation`.
    fn of(word: &str) -> u32 {
        Self::mask(match word {
            "@system-service" => &[Self::SetUid, Self::Chown, Self::Capset, Self::Resources],
            "@privileged" => &Self::PRIVILEGED,
            "@setuid" => &[Self::SetUid],
            "@chown" => &[Self::Chown],
            "capset" => &[Self::Capset],
            "bpf" => &[Self::Bpf],
            "fanotify_init" => &[Self::FanotifyInit],
            "fanotify_mark" => &[Self::FanotifyMark],
            "@clock" => &[Self::Clock],
            "@mount" => &[Self::Mount, Self::Rooting],
            "pivot_root" | "chroot" => &[Self::Rooting],
            "@resources" => &[Self::Resources],
            "@swap" => &[Self::Swap],
            "@module" => &[Self::Module],
            "@raw-io" => &[Self::RawIo],
            "@reboot" => &[Self::Reboot],
            "@debug" => &[Self::Debug],
            "@obsolete" => &[Self::Obsolete],
            "@cpu-emulation" => &[Self::CpuEmulation],
            _ => &[],
        })
    }

    /// The classes the check of `field` reads.
    fn read_by(field: &str) -> Option<u32> {
        let group = field.strip_prefix("SystemCallFilter_")?;
        Some(Self::of(&format!("@{}", group.replace('_', "-"))))
    }
}

/// A unit's filter of system calls, as systemd reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filter {
    /// None at all.
    Unfiltered,
    /// An allow list: what it allows of [`Calls`].
    Allows(u32),
    /// A deny list: what it denies of [`Calls`].
    Denies(u32),
}

/// The address families a unit may open, as systemd reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Families {
    /// Any.
    Unrestricted,
    /// Those of an allow list.
    Allows(Vec<String>),
    /// All but those of a deny list.
    Denies(Vec<String>),
}

/// What `get_security_info()` takes of a unit, as far as the checks read
/// it, once systemd has read every assignment and patched the contexts.
#[derive(Debug, Clone)]
struct Assessed {
    /// `User=`.
    user: Option<String>,
    /// The booleans the checks read as they are, by their `json_field`, and
    /// the facts of [`FACTS`] by their names.
    flags: Vec<(&'static str, bool)>,
    /// `ProtectHome=`.
    protect_home: String,
    /// `ProtectSystem=`.
    protect_system: String,
    /// `PrivateMounts=`, where it is said: a setting of three states, unset
    /// read otherwise than either ([`Reading`]).
    private_mounts: Option<bool>,
    /// The bounding set.
    bounding: u64,
    /// The ambient set.
    ambient: u64,
    /// `UMask=`.
    umask: u32,
    /// `KeyringMode=`.
    keyring_mode: String,
    /// `ProtectProc=`.
    protect_proc: String,
    /// `ProcSubset=`.
    proc_subset: String,
    /// `NotifyAccess=`.
    notify_access: String,
    /// The namespaces it may make, where any assignment said them: every
    /// one where none did.
    namespaces: Option<u8>,
    /// The families it may open.
    families: Families,
    /// `SystemCallArchitectures=`.
    architectures: Vec<String>,
    /// The filter of system calls.
    filter: Filter,
    /// `IPAddressDeny=`: whether it denies every address of IPv4, and of
    /// IPv6, over every assignment.
    denied: (bool, bool),
    /// `IPAddressAllow=`: whether it allows the loopback's, and whether any
    /// other, as each [`Reading`] tells them, the running machine's first.
    allowed: ((bool, bool), (bool, bool)),
    /// `DevicePolicy=`.
    device_policy: String,
    /// `DeviceAllow=`, how many entries.
    devices: usize,
    /// Whether it is handed encrypted credentials, which need the TPM:
    /// loaded, and set.
    encrypted_credentials: (bool, bool),
}

/// The booleans of [`TABLE`] a unit says as they are, each by its
/// directive, which is its check's `json_field` too, read by
/// [`flag_value`].
const BOOLEANS: [&str; 17] = [
    "PrivateDevices",
    "PrivateNetwork",
    "PrivateTmp",
    "PrivateUsers",
    "ProtectControlGroups",
    "ProtectKernelModules",
    "ProtectKernelTunables",
    "ProtectKernelLogs",
    "ProtectClock",
    "ProtectHostname",
    "LockPersonality",
    "MemoryDenyWriteExecute",
    "NoNewPrivileges",
    "RemoveIPC",
    "Delegate",
    "RestrictRealtime",
    "RestrictSUIDSGID",
];

/// What else of a unit the checks read, each a fact said or not, kept
/// beside [`BOOLEANS`]: `DefaultDependencies=` (said unless a unit says
/// otherwise), `DynamicUser=`, any `SupplementaryGroups=`, a
/// `RootDirectory=` or `RootImage=`, a `RootImage=`, an
/// `IPIngressFilterPath=` or `IPEgressFilterPath=`, any `MountImages=`.
const FACTS: [&str; 7] = [
    "DefaultDependencies",
    "DynamicUser",
    "SupplementaryGroups",
    "RootDirectory",
    "RootImage",
    "IPFilters",
    "MountImages",
];

/// `value` as systemd's `parse_boolean()` reads it; none for anything
/// else, nothing among it.
fn boolean(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "yes" | "y" | "true" | "t" | "on" => Some(true),
        "0" | "no" | "n" | "false" | "f" | "off" => Some(false),
        _ => None,
    }
}

/// What a directive of [`BOOLEANS`] is set to by `value`, as its parser
/// reads it; none where systemd passes the assignment over, a value it
/// does not take. Beside a boolean, the values that set it of the
/// directives that take more than one (`PrivateTmp=disconnected`,
/// `PrivateUsers=self`, `ProtectControlGroups=private`); nothing said of
/// `Delegate=` delegates every controller, as systemd 257 read it (the
/// oracle's class of it); nothing said of any other passed over.
fn flag_value(field: &str, value: &str) -> Option<bool> {
    if let Some(said) = boolean(value) {
        return Some(said);
    }
    match (field, value) {
        ("Delegate", _)
        | ("PrivateTmp", "disconnected")
        | ("PrivateUsers", "self" | "identity" | "full")
        | ("ProtectControlGroups", "private" | "strict") => Some(true),
        _ => None,
    }
}

impl Assessed {
    /// What a unit says nothing of: systemd's own defaults for a system
    /// service.
    fn new() -> Self {
        Self {
            user: None,
            flags: BOOLEANS
                .iter()
                .map(|field| (*field, false))
                .chain(
                    FACTS
                        .iter()
                        .map(|fact| (*fact, *fact == "DefaultDependencies")),
                )
                .collect(),
            protect_home: "no".to_owned(),
            protect_system: "no".to_owned(),
            private_mounts: None,
            bounding: ALL_CAPABILITIES,
            ambient: 0,
            umask: 0o022,
            keyring_mode: "private".to_owned(),
            protect_proc: "default".to_owned(),
            proc_subset: "all".to_owned(),
            notify_access: "none".to_owned(),
            namespaces: None,
            families: Families::Unrestricted,
            architectures: Vec::new(),
            filter: Filter::Unfiltered,
            denied: (false, false),
            allowed: ((false, false), (false, false)),
            device_policy: "auto".to_owned(),
            devices: 0,
            encrypted_credentials: (false, false),
        }
    }

    /// The boolean of `field`.
    fn flag(&self, field: &str) -> bool {
        self.flags
            .iter()
            .find(|(known, _)| *known == field)
            .is_some_and(|(_, on)| *on)
    }

    /// Set the boolean of `field`.
    fn set_flag(&mut self, field: &str, on: bool) {
        for entry in self.flags.iter_mut().filter(|(known, _)| *known == field) {
            entry.1 = on;
        }
    }

    /// Read one assignment of `[Unit]`.
    fn unit(&mut self, key: &str, value: &str) {
        if key == "DefaultDependencies"
            && let Some(on) = boolean(value)
        {
            self.set_flag("DefaultDependencies", on);
        }
    }

    /// Read one assignment of `[Service]`, as systemd's parser of it would.
    fn service(&mut self, key: &str, value: &str) {
        if let Some(field) = BOOLEANS.iter().find(|field| **field == key) {
            if let Some(on) = flag_value(field, value) {
                self.set_flag(field, on);
            }
            return;
        }
        match key {
            "User" => self.user = (!value.is_empty()).then(|| value.to_owned()),
            "DynamicUser" => {
                if let Some(on) = boolean(value) {
                    self.set_flag("DynamicUser", on);
                }
            }
            "SupplementaryGroups" => self.set_flag("SupplementaryGroups", !value.is_empty()),
            "ProtectHome" => self.protect_home = boolean_or(value, "yes"),
            "ProtectSystem" => self.protect_system = boolean_or(value, "yes"),
            "RootDirectory" => self.set_flag("RootDirectory", !matches!(value, "" | "/")),
            "RootImage" => {
                self.set_flag("RootDirectory", !value.is_empty());
                self.set_flag("RootImage", !value.is_empty());
            }
            // Nothing makes it unset again, as `config_parse_tristate`.
            "PrivateMounts" => {
                if value.is_empty() {
                    self.private_mounts = None;
                } else if let Some(on) = boolean(value) {
                    self.private_mounts = Some(on);
                }
            }
            "CapabilityBoundingSet" => {
                self.bounding = capabilities(self.bounding, ALL_CAPABILITIES, value);
            }
            "AmbientCapabilities" => self.ambient = capabilities(self.ambient, 0, value),
            "UMask" => self.umask = u32::from_str_radix(value, 8).unwrap_or(self.umask),
            "KeyringMode" => value.clone_into(&mut self.keyring_mode),
            "ProtectProc" => value.clone_into(&mut self.protect_proc),
            "ProcSubset" => value.clone_into(&mut self.proc_subset),
            "NotifyAccess" => value.clone_into(&mut self.notify_access),
            "RestrictNamespaces" => self.namespaces = namespaces(self.namespaces, value),
            "RestrictAddressFamilies" => self.families = families(&self.families, value),
            "SystemCallArchitectures" => {
                if value.is_empty() {
                    self.architectures.clear();
                } else {
                    for architecture in value.split_whitespace() {
                        // A set: each architecture once.
                        if !self.architectures.iter().any(|known| known == architecture) {
                            self.architectures.push(architecture.to_owned());
                        }
                    }
                }
            }
            "SystemCallFilter" => self.filter = filter(self.filter, value),
            "IPAddressDeny" => self.denied = denied(self.denied, value),
            "IPAddressAllow" => self.allowed = allowed(self.allowed, value),
            "IPIngressFilterPath" | "IPEgressFilterPath" => {
                self.set_flag("IPFilters", !value.is_empty());
            }
            "DevicePolicy" => value.clone_into(&mut self.device_policy),
            "DeviceAllow" => {
                self.devices = if value.is_empty() {
                    0
                } else {
                    self.devices + 1
                };
            }
            // Nothing said empties the list both of its directives fill.
            "LoadCredential" | "LoadCredentialEncrypted" => {
                self.encrypted_credentials.0 = !value.is_empty()
                    && (key == "LoadCredentialEncrypted" || self.encrypted_credentials.0);
            }
            "SetCredential" | "SetCredentialEncrypted" => {
                self.encrypted_credentials.1 = !value.is_empty()
                    && (key == "SetCredentialEncrypted" || self.encrypted_credentials.1);
            }
            "MountImages" => self.set_flag("MountImages", !value.is_empty()),
            _ => {}
        }
    }

    /// What systemd sets of one setting for another once every assignment
    /// is read (`unit_patch_contexts()`).
    fn patched(mut self) -> Self {
        if self.flag("PrivateDevices") {
            self.bounding &= !(capability("CAP_MKNOD") | capability("CAP_SYS_RAWIO"));
        }
        if self.flag("ProtectKernelModules") {
            self.bounding &= !capability("CAP_SYS_MODULE");
        }
        if self.flag("ProtectKernelLogs") {
            self.bounding &= !capability("CAP_SYSLOG");
        }
        if self.flag("ProtectClock") {
            self.bounding &= !(capability("CAP_SYS_TIME") | capability("CAP_WAKE_ALARM"));
        }
        if self.flag("DynamicUser") {
            // Its user named after the unit, never root.
            if self.user.is_none() {
                self.user = Some("dynamic".to_owned());
            }
            self.set_flag("PrivateTmp", true);
            self.set_flag("RemoveIPC", true);
            "strict".clone_into(&mut self.protect_system);
            if self.protect_home == "no" {
                "read-only".clone_into(&mut self.protect_home);
            }
            self.set_flag("NoNewPrivileges", true);
            self.set_flag("RestrictSUIDSGID", true);
        }
        if self.flag("PrivateDevices") && self.device_policy == "auto" {
            "closed".clone_into(&mut self.device_policy);
        }
        if self.device_policy != "auto" || self.devices > 0 {
            // The loop and mapper devices an image is mounted by, the
            // real-time clock to read, and the TPM for encrypted
            // credentials: entries of the list.
            if self.flag("RootImage") || self.flag("MountImages") {
                self.devices += 5;
            }
            if self.flag("ProtectClock") {
                self.devices += 1;
            }
            if self.encrypted_credentials != (false, false) {
                self.devices += 1;
            }
        }
        self
    }

    /// Whether a setting of it implies mounts of its own, as the running
    /// machine's reading of the unit has it (`acquire_security_info()`).
    fn mounts_privately(&self) -> bool {
        [
            "PrivateDevices",
            "PrivateTmp",
            "ProtectControlGroups",
            "ProtectKernelTunables",
            "ProtectKernelModules",
        ]
        .iter()
        .any(|field| self.flag(field))
            || self.protect_home != "no"
            || self.protect_system != "no"
            || self.flag("RootImage")
    }

    /// Whether it runs as root (`security_info_runs_privileged()`).
    fn privileged(&self) -> bool {
        match self.user.as_deref() {
            Some("0" | "root") => true,
            Some(_) => false,
            None => !self.flag("DynamicUser"),
        }
    }

    /// The badness the check of `field` gives the unit, out of its range;
    /// none where systemd passes the check over.
    fn badness(&self, field: &str, reading: Reading) -> Option<u64> {
        if !self.flag("DefaultDependencies") && BOOT_PHASE_ONLY.contains(&field) {
            return None;
        }
        if self.privileged() && NOT_FOR_ROOT.contains(&field) {
            return None;
        }
        if let Some(mask) = capability_check(field) {
            return Some(u64::from(self.bounding & mask != 0));
        }
        if let Some(classes) = Calls::read_by(field) {
            return Some(match self.filter {
                Filter::Unfiltered => 10,
                Filter::Allows(allowed) => 9 * u64::from(allowed & classes != 0),
                Filter::Denies(denied) => 10 * u64::from(classes & !denied != 0),
            });
        }
        if let Some(name) = field.strip_prefix("RestrictNamespaces_") {
            let allowed = self.namespaces.unwrap_or(ALL_NAMESPACES);
            return Some(u64::from(allowed & namespace(name) != 0));
        }
        if let Some(family) = field.strip_prefix("RestrictAddressFamilies_") {
            return Some(u64::from(self.may_open(family)));
        }
        Some(match field {
            // `nobody` is shared by whatever runs as it, which systemd
            // counts all but as root.
            "UserOrDynamicUser" if self.user.as_deref() == Some("nobody") => 9,
            "UserOrDynamicUser" => 10 * u64::from(self.privileged()),
            "SupplementaryGroups" => u64::from(self.flag("SupplementaryGroups")),
            "PrivateMounts" => u64::from(match reading {
                Reading::Running => self.private_mounts != Some(true) && !self.mounts_privately(),
                Reading::Offline => self.private_mounts == Some(false),
            }),
            "ProtectHome" => match self.protect_home.as_str() {
                "yes" => 0,
                "read-only" => 5,
                "tmpfs" => 1,
                _ => 10,
            },
            "ProtectSystem" => match self.protect_system.as_str() {
                "strict" => 0,
                "full" => 3,
                "yes" => 5,
                _ => 10,
            },
            "RootDirectoryOrRootImage" => u64::from(!self.flag("RootDirectory")),
            "UMask" => umask_badness(self.umask),
            "KeyringMode" => u64::from(self.keyring_mode != "private"),
            "ProtectProc" => match self.protect_proc.as_str() {
                "noaccess" => 1,
                "invisible" | "ptraceable" => 0,
                _ => 3,
            },
            "ProcSubset" => u64::from(self.proc_subset != "pid"),
            "NotifyAccess" => u64::from(self.notify_access == "all"),
            // Inverted: delegating is the bad one.
            "Delegate" => u64::from(self.flag("Delegate")),
            "SystemCallArchitectures" => match self.architectures.as_slice() {
                [] => 10,
                [only] if only == "native" => 0,
                _ => 8,
            },
            "IPAddressDeny" => {
                if self.flag("IPFilters") {
                    0
                } else if self.denied != (true, true) {
                    10
                } else {
                    let (local, other) = match reading {
                        Reading::Running => self.allowed.0,
                        Reading::Offline => self.allowed.1,
                    };
                    if other {
                        5
                    } else if local {
                        2
                    } else {
                        0
                    }
                }
            }
            "DeviceAllow" => match (self.device_policy.as_str(), self.devices) {
                ("strict" | "closed", 0) => 0,
                ("strict" | "closed", _) => 5,
                _ => 10,
            },
            "AmbientCapabilities" => u64::from(self.ambient != 0),
            boolean => u64::from(!self.flag(boolean)),
        })
    }

    /// Whether it may open a socket of the family a check names: `INET_INET6`,
    /// `UNIX`, `NETLINK`, `PACKET`, or `OTHER`, any other.
    fn may_open(&self, check: &str) -> bool {
        let of_check = |family: &str| -> bool {
            match check {
                "AF_INET_INET6" => matches!(family, "AF_INET" | "AF_INET6"),
                "AF_UNIX" => family == "AF_UNIX",
                "AF_NETLINK" => family == "AF_NETLINK",
                "AF_PACKET" => family == "AF_PACKET",
                _ => !matches!(
                    family,
                    "AF_INET" | "AF_INET6" | "AF_UNIX" | "AF_NETLINK" | "AF_PACKET"
                ),
            }
        };
        match &self.families {
            Families::Unrestricted => true,
            Families::Allows(listed) => listed.iter().any(|family| of_check(family)),
            Families::Denies(listed) => !listed.iter().any(|family| of_check(family)),
        }
    }
}

/// `value` of `ProtectHome=` or `ProtectSystem=` as systemd names it: a
/// boolean as `yes` or `no`, anything else as it is.
fn boolean_or(value: &str, yes: &str) -> String {
    match value {
        "yes" | "true" | "1" | "on" => yes.to_owned(),
        "no" | "false" | "0" | "off" | "" => "no".to_owned(),
        other => other.to_owned(),
    }
}

/// A capability set after one assignment of `value` to it, which started
/// as `initial` (`config_parse_capability_set()`): nothing, or a set that
/// still is its start, replaced; anything else merged.
fn capabilities(current: u64, initial: u64, value: &str) -> u64 {
    let (invert, names) = match value.strip_prefix('~') {
        Some(rest) => (true, rest),
        None => (false, value),
    };
    let sum = names
        .split_whitespace()
        .fold(0, |mask, name| mask | capability(name));
    if sum == 0 || current == initial {
        if invert { ALL_CAPABILITIES & !sum } else { sum }
    } else if invert {
        current & !sum
    } else {
        current | sum
    }
}

/// The namespaces allowed after an assignment of `value` over `current`
/// (`config_parse_restrict_namespaces()`): a boolean or nothing says them
/// all at once; the first list -- or its inverse, after `~` -- sets them,
/// and each list after it adds to them, each inverse takes from them, as
/// systemd 257 read two lines (the oracle's class of them).
fn namespaces(current: Option<u8>, value: &str) -> Option<u8> {
    match boolean(value) {
        Some(true) => return Some(0),
        Some(false) => return Some(ALL_NAMESPACES),
        None if value.is_empty() => return None,
        None => {}
    }
    let (invert, list) = match value.strip_prefix('~') {
        Some(rest) => (true, rest),
        None => (false, value),
    };
    let named = list
        .split_whitespace()
        .fold(0, |mask, name| mask | namespace(name));
    Some(match (current, invert) {
        (None, false) => named,
        (None, true) => ALL_NAMESPACES & !named,
        (Some(allowed), false) => allowed | named,
        (Some(allowed), true) => allowed & !named,
    })
}

/// The families allowed after one assignment of `value`
/// (`config_parse_address_families()`): nothing resets the list; `none`
/// allows none; a list allows, `~` and a list denies, each first one
/// deciding which the list is, and each after it changing it.
fn families(current: &Families, value: &str) -> Families {
    if value.is_empty() {
        return Families::Unrestricted;
    }
    if value == "none" {
        return Families::Allows(Vec::new());
    }
    let (invert, list) = match value.strip_prefix('~') {
        Some(rest) => (true, rest),
        None => (false, value),
    };
    let named: Vec<String> = list.split_whitespace().map(str::to_owned).collect();
    // A list left empty -- `none`, or every family taken back out -- is
    // started anew by the next assignment, as an allow list or a deny list
    // as it says (`config_parse_address_families()`).
    let current = match current {
        Families::Allows(listed) | Families::Denies(listed) if listed.is_empty() => {
            &Families::Unrestricted
        }
        other => other,
    };
    match (current, invert) {
        (Families::Unrestricted, false) => Families::Allows(named),
        (Families::Unrestricted, true) => Families::Denies(named),
        (Families::Allows(listed), false) => {
            Families::Allows(listed.iter().chain(&named).cloned().collect())
        }
        (Families::Allows(listed), true) => Families::Allows(
            listed
                .iter()
                .filter(|family| !named.contains(family))
                .cloned()
                .collect(),
        ),
        (Families::Denies(listed), true) => {
            Families::Denies(listed.iter().chain(&named).cloned().collect())
        }
        (Families::Denies(listed), false) => Families::Denies(
            listed
                .iter()
                .filter(|family| !named.contains(family))
                .cloned()
                .collect(),
        ),
    }
}

/// The filter after one assignment of `value` (`config_parse_syscall_filter()`):
/// nothing resets it; the first list decides whether it allows or denies,
/// and each after it adds to it or takes out of it.
fn filter(current: Filter, value: &str) -> Filter {
    if value.is_empty() {
        return Filter::Unfiltered;
    }
    let (invert, words) = match value.strip_prefix('~') {
        Some(rest) => (true, rest),
        None => (false, value),
    };
    let named = words.split_whitespace().fold(0, |mask, word| {
        // A call's errno after a colon is no part of its name.
        mask | Calls::of(word.split(':').next().unwrap_or(word))
    });
    match (current, invert) {
        (Filter::Unfiltered, false) => Filter::Allows(named),
        (Filter::Unfiltered, true) => Filter::Denies(named),
        (Filter::Allows(allowed), false) => Filter::Allows(allowed | named),
        (Filter::Allows(allowed), true) => Filter::Allows(allowed & !named),
        (Filter::Denies(denied), true) => Filter::Denies(denied | named),
        (Filter::Denies(denied), false) => Filter::Denies(denied & !named),
    }
}

/// Whether every address of IPv4, and of IPv6, is denied after one
/// assignment of `value` to `IPAddressDeny=`, over `current`: `any`, or a
/// family's whole range; nothing said resets the list.
fn denied(current: (bool, bool), value: &str) -> (bool, bool) {
    if value.is_empty() {
        return (false, false);
    }
    value
        .split_whitespace()
        .fold(current, |(v4, v6), word| match word {
            "any" => (true, true),
            "0.0.0.0/0" => (true, v6),
            "::/0" => (v4, true),
            _ => (v4, v6),
        })
}

/// What `IPAddressAllow=` allows after one assignment of `value`, over
/// `current`: the loopback's addresses, and any other, as each
/// [`Reading`] tells them. The running machine reads an entry over the
/// bus as the loopback's only where it is `127.0.0.0/8` or `::1/128`
/// exactly (`property_read_ip_address_allow()`); `--offline` reads any
/// address of the loopback as its (`in_addr_is_localhost()`). Nothing said
/// resets the list.
fn allowed(current: ((bool, bool), (bool, bool)), value: &str) -> ((bool, bool), (bool, bool)) {
    if value.is_empty() {
        return ((false, false), (false, false));
    }
    value
        .split_whitespace()
        .fold(current, |(running, offline), word| {
            let (address, prefix) = match word.split_once('/') {
                Some((address, prefix)) => (address, prefix.parse::<u8>().ok()),
                None => (word, None),
            };
            // `localhost` is the two ranges; `any`, `link-local` and
            // `multicast` are others'.
            let (loopback, whole) = match address {
                "localhost" => (true, true),
                "any" | "link-local" | "multicast" => (false, false),
                v6 if v6.contains(':') => (v6 == "::1", prefix.unwrap_or(128) == 128),
                v4 => (v4.starts_with("127."), prefix.unwrap_or(32) == 8),
            };
            let add = |(local, other): (bool, bool), is_local: bool| {
                if is_local {
                    (true, other)
                } else {
                    (local, true)
                }
            };
            (add(running, loopback && whole), add(offline, loopback))
        })
}

/// `assess_umask()`'s badness of `umask`.
fn umask_badness(umask: u32) -> u64 {
    if umask & 0o002 == 0 {
        10
    } else if umask & 0o004 == 0 {
        5
    } else if umask & 0o020 == 0 {
        2
    } else {
        u64::from(umask & 0o040 == 0)
    }
}

/// A unit's exposure, in tenths, as `systemd-analyze security` prints it:
/// 12 is `1.2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Exposure(pub u32);

impl std::fmt::Display for Exposure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}.{}", self.0 / 10, self.0 % 10)
    }
}

/// Which of systemd's two readings of a unit: they differ in two checks,
/// `PrivateMounts` and what of `IPAddressAllow=` is the loopback's
/// (measurement 0506, `docs/measurements/0506-*.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// The running machine's, over the bus (`acquire_security_info()`):
    /// `PrivateMounts=` unset or `no` reads as set where another setting
    /// implies mounts of its own -- `PrivateTmp=`, `ProtectSystem=` and
    /// the like -- and as unset otherwise. The one the ceiling is: what
    /// `hardening:exposure/every_unit_held` holds the unit to.
    Running,
    /// `--offline`'s, of the unit's files (`get_security_info()`):
    /// `PrivateMounts=` unset reads as set and `no` as unset, whatever
    /// else the unit says. The one the build's oracle can ask.
    Offline,
}

/// The badness each of systemd's checks gives the service a unit file and
/// its drop-ins say, as `reading` reads it, in the order of its table, out
/// of the check's range: none where systemd passes the check over. `texts`
/// are read in the order systemd reads them, the unit's own file first.
#[must_use]
pub fn badnesses(texts: &[&str], reading: Reading) -> Vec<(&'static str, Option<u64>)> {
    let mut assessed = Assessed::new();
    for text in texts {
        for (key, value) in assigned(text, "Unit") {
            assessed.unit(&key, &value);
        }
        for (key, value) in assigned(text, "Service") {
            assessed.service(&key, &value);
        }
    }
    let assessed = assessed.patched();
    TABLE
        .iter()
        .map(|check| (check.field, assessed.badness(check.field, reading)))
        .collect()
}

/// The exposure of the service a unit file and its drop-ins say, as the
/// running machine reads it ([`Reading::Running`]): its ceiling.
#[must_use]
pub fn exposure(texts: &[&str]) -> Exposure {
    exposure_read(texts, Reading::Running)
}

/// The exposure of the service a unit file and its drop-ins say, read as
/// [`badnesses`] reads them: each check's badness weighed as systemd
/// weighs it, each rounded up, and the sum over the weight of the checks
/// it did not pass over, rounded up to a tenth.
#[must_use]
pub fn exposure_read(texts: &[&str], reading: Reading) -> Exposure {
    let (mut badness, mut weight) = (0_u64, 0_u64);
    for (check, (_, bad)) in TABLE.iter().zip(badnesses(texts, reading)) {
        if let Some(bad) = bad {
            badness += (bad * check.weight).div_ceil(check.range);
            weight += check.weight;
        }
    }
    let tenths = (badness * 100).div_ceil(weight.max(1));
    Exposure(u32::try_from(tenths).unwrap_or(u32::MAX))
}

/// The line a unit, or a drop-in over one, says its ceiling in: the
/// exposure of `texts`, as [`exposure`] reads them.
#[must_use]
pub fn ceiling_line(texts: &[&str]) -> String {
    format!("{CEILING}={}\n", exposure(texts))
}

/// The ceiling `text` -- a unit, or a drop-in over one -- says under
/// [`CEILING`], as [`ceiling_line`] writes it: its last, as systemd reads a
/// key said twice; none where it says none, or something that is no score.
#[must_use]
pub fn said(text: &str) -> Option<Exposure> {
    let read = UnitFile::read(text).ok()?;
    let value = read.last("Service", CEILING)?;
    let (whole, tenth) = value.split_once('.')?;
    if tenth.len() != 1 {
        return None;
    }
    Some(Exposure(
        whole.parse::<u32>().ok()?.checked_mul(10)? + tenth.parse::<u32>().ok()?,
    ))
}

/// The assignments of the sections of `text` named `section`, in order,
/// as systemd reads them (`atomos-unit-file`): each key and its value, an
/// empty value too; none of a text systemd would not load.
fn assigned(text: &str, section: &str) -> Vec<(String, String)> {
    UnitFile::read(text).map_or_else(
        |_| Vec::new(),
        |read| {
            read.assigned(section)
                .map(|assignment| (assignment.key.clone(), assignment.value.clone()))
                .collect()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{
        Assessed, Calls, Exposure, Reading, TABLE, assigned, c, capability_check, ceiling_line,
        exposure, said,
    };

    /// What systemd's checks read of `text`, a unit's service and unit
    /// sections, once it has read them and patched the contexts.
    fn assessed(text: &str) -> Assessed {
        let mut assessed = Assessed::new();
        for (key, value) in assigned(text, "Unit") {
            assessed.unit(&key, &value);
        }
        for (key, value) in assigned(text, "Service") {
            assessed.service(&key, &value);
        }
        assessed.patched()
    }

    /// Each check alone, on a unit that says `text`: the check's field and
    /// the badness systemd 257 gives it, none where it passes the check
    /// over ([`each_check_reads_a_unit_as_systemd_257_s_does`]).
    const ROWS: &[(&str, &str, Option<u64>)] = &[
        // assess_user: root, nobody, a transient and a static account.
        ("", "UserOrDynamicUser", Some(10)),
        (
            "User=root\nDynamicUser=yes\n",
            "UserOrDynamicUser",
            Some(10),
        ),
        ("User=0\n", "UserOrDynamicUser", Some(10)),
        ("User=nobody\n", "UserOrDynamicUser", Some(9)),
        ("DynamicUser=yes\n", "UserOrDynamicUser", Some(0)),
        ("User=unbound\n", "UserOrDynamicUser", Some(0)),
        ("User=unbound\nUser=\n", "UserOrDynamicUser", Some(10)),
        // Passed over for root; read for anybody else.
        ("SupplementaryGroups=tss\n", "SupplementaryGroups", None),
        (
            "User=a\nSupplementaryGroups=tss\n",
            "SupplementaryGroups",
            Some(1),
        ),
        (
            "User=a\nSupplementaryGroups=\n",
            "SupplementaryGroups",
            Some(0),
        ),
        ("", "RemoveIPC", None),
        ("User=a\n", "RemoveIPC", Some(1)),
        ("User=a\nRemoveIPC=yes\n", "RemoveIPC", Some(0)),
        // DynamicUser= implies what unit_patch_contexts() says.
        ("DynamicUser=yes\n", "RemoveIPC", Some(0)),
        ("DynamicUser=yes\n", "PrivateTmp", Some(0)),
        ("DynamicUser=yes\n", "ProtectSystem", Some(0)),
        ("DynamicUser=yes\n", "ProtectHome", Some(5)),
        ("DynamicUser=yes\nProtectHome=yes\n", "ProtectHome", Some(0)),
        ("DynamicUser=yes\n", "NoNewPrivileges", Some(0)),
        ("DynamicUser=yes\n", "RestrictSUIDSGID", Some(0)),
        // assess_protect_home and assess_protect_system.
        ("ProtectHome=yes\n", "ProtectHome", Some(0)),
        ("ProtectHome=true\n", "ProtectHome", Some(0)),
        ("ProtectHome=read-only\n", "ProtectHome", Some(5)),
        ("ProtectHome=tmpfs\n", "ProtectHome", Some(1)),
        ("ProtectHome=no\n", "ProtectHome", Some(10)),
        ("ProtectSystem=strict\n", "ProtectSystem", Some(0)),
        ("ProtectSystem=full\n", "ProtectSystem", Some(3)),
        ("ProtectSystem=yes\n", "ProtectSystem", Some(5)),
        ("ProtectSystem=false\n", "ProtectSystem", Some(10)),
        // A unit of a special boot phase is passed over for these.
        (
            "[Unit]\nDefaultDependencies=no\n[Service]\n",
            "ProtectSystem",
            None,
        ),
        (
            "[Unit]\nDefaultDependencies=no\n[Service]\n",
            "PrivateTmp",
            None,
        ),
        (
            "RootDirectory=/srv/root\n",
            "RootDirectoryOrRootImage",
            Some(0),
        ),
        ("RootDirectory=/\n", "RootDirectoryOrRootImage", Some(1)),
        // assess_bool, and Delegate= inverted.
        ("PrivateTmp=disconnected\n", "PrivateTmp", Some(0)),
        ("PrivateUsers=self\n", "PrivateUsers", Some(0)),
        ("PrivateNetwork=off\n", "PrivateNetwork", Some(1)),
        ("Delegate=yes\n", "Delegate", Some(1)),
        ("Delegate=cpu memory\n", "Delegate", Some(1)),
        ("", "Delegate", Some(0)),
        // assess_capability_bounding_set, as config_parse_capability_set
        // merges, and what other settings take out of the set.
        ("", "CapabilityBoundingSet_CAP_SYS_ADMIN", Some(1)),
        (
            "CapabilityBoundingSet=\n",
            "CapabilityBoundingSet_CAP_SYS_ADMIN",
            Some(0),
        ),
        (
            "CapabilityBoundingSet=~CAP_SYS_ADMIN\n",
            "CapabilityBoundingSet_CAP_SYS_ADMIN",
            Some(0),
        ),
        (
            "CapabilityBoundingSet=~CAP_SYS_ADMIN\n",
            "CapabilityBoundingSet_CAP_NET_ADMIN",
            Some(1),
        ),
        (
            "CapabilityBoundingSet=CAP_KILL\nCapabilityBoundingSet=CAP_SETUID\n",
            "CapabilityBoundingSet_CAP_SET_UID_GID_PCAP",
            Some(1),
        ),
        (
            "CapabilityBoundingSet=CAP_KILL CAP_SETUID\nCapabilityBoundingSet=~CAP_SETUID\n",
            "CapabilityBoundingSet_CAP_SET_UID_GID_PCAP",
            Some(0),
        ),
        (
            "CapabilityBoundingSet=CAP_KILL\nCapabilityBoundingSet=~\n",
            "CapabilityBoundingSet_CAP_KILL",
            Some(1),
        ),
        (
            "PrivateDevices=yes\n",
            "CapabilityBoundingSet_CAP_MKNOD",
            Some(0),
        ),
        (
            "ProtectKernelModules=yes\n",
            "CapabilityBoundingSet_CAP_SYS_MODULE",
            Some(0),
        ),
        (
            "ProtectKernelLogs=yes\n",
            "CapabilityBoundingSet_CAP_SYSLOG",
            Some(0),
        ),
        (
            "ProtectClock=yes\n",
            "CapabilityBoundingSet_CAP_WAKE_ALARM",
            Some(0),
        ),
        // assess_ambient_capabilities.
        (
            "AmbientCapabilities=CAP_NET_RAW\n",
            "AmbientCapabilities",
            Some(1),
        ),
        (
            "AmbientCapabilities=CAP_NET_RAW\nAmbientCapabilities=\n",
            "AmbientCapabilities",
            Some(0),
        ),
        // assess_umask.
        ("", "UMask", Some(5)),
        ("UMask=0000\n", "UMask", Some(10)),
        ("UMask=0002\n", "UMask", Some(5)),
        ("UMask=0007\n", "UMask", Some(2)),
        ("UMask=0027\n", "UMask", Some(1)),
        ("UMask=0077\n", "UMask", Some(0)),
        // assess_keyring_mode, assess_protect_proc, assess_proc_subset,
        // assess_notify_access.
        ("", "KeyringMode", Some(0)),
        ("KeyringMode=shared\n", "KeyringMode", Some(1)),
        ("", "ProtectProc", Some(3)),
        ("ProtectProc=noaccess\n", "ProtectProc", Some(1)),
        ("ProtectProc=ptraceable\n", "ProtectProc", Some(0)),
        ("ProcSubset=pid\n", "ProcSubset", Some(0)),
        ("NotifyAccess=all\n", "NotifyAccess", Some(1)),
        ("NotifyAccess=main\n", "NotifyAccess", Some(0)),
        // assess_restrict_namespaces, as config_parse_restrict_namespaces
        // reads a list, its inverse, and a boolean.
        ("", "RestrictNamespaces_user", Some(1)),
        (
            "RestrictNamespaces=yes\n",
            "RestrictNamespaces_user",
            Some(0),
        ),
        (
            "RestrictNamespaces=user net\n",
            "RestrictNamespaces_net",
            Some(1),
        ),
        (
            "RestrictNamespaces=user net\n",
            "RestrictNamespaces_mnt",
            Some(0),
        ),
        (
            "RestrictNamespaces=~user\n",
            "RestrictNamespaces_user",
            Some(0),
        ),
        (
            "RestrictNamespaces=~user\n",
            "RestrictNamespaces_pid",
            Some(1),
        ),
        (
            "RestrictNamespaces=yes\nRestrictNamespaces=no\n",
            "RestrictNamespaces_uts",
            Some(1),
        ),
        // RestrictAddressFamilies=, read into the five checks.
        ("", "RestrictAddressFamilies_AF_UNIX", Some(1)),
        (
            "RestrictAddressFamilies=none\n",
            "RestrictAddressFamilies_OTHER",
            Some(0),
        ),
        (
            "RestrictAddressFamilies=AF_INET6\n",
            "RestrictAddressFamilies_AF_INET_INET6",
            Some(1),
        ),
        (
            "RestrictAddressFamilies=AF_UNIX\n",
            "RestrictAddressFamilies_AF_INET_INET6",
            Some(0),
        ),
        (
            "RestrictAddressFamilies=AF_NETLINK\n",
            "RestrictAddressFamilies_AF_NETLINK",
            Some(1),
        ),
        (
            "RestrictAddressFamilies=AF_PACKET\n",
            "RestrictAddressFamilies_AF_PACKET",
            Some(1),
        ),
        (
            "RestrictAddressFamilies=AF_ALG\n",
            "RestrictAddressFamilies_OTHER",
            Some(1),
        ),
        (
            "RestrictAddressFamilies=AF_UNIX AF_INET\nRestrictAddressFamilies=~AF_INET\n",
            "RestrictAddressFamilies_AF_INET_INET6",
            Some(0),
        ),
        (
            "RestrictAddressFamilies=AF_UNIX\nRestrictAddressFamilies=AF_PACKET\n",
            "RestrictAddressFamilies_AF_PACKET",
            Some(1),
        ),
        (
            "RestrictAddressFamilies=AF_UNIX\nRestrictAddressFamilies=\n",
            "RestrictAddressFamilies_AF_PACKET",
            Some(1),
        ),
        (
            "RestrictAddressFamilies=~AF_PACKET\n",
            "RestrictAddressFamilies_AF_PACKET",
            Some(0),
        ),
        (
            "RestrictAddressFamilies=~AF_PACKET\n",
            "RestrictAddressFamilies_AF_UNIX",
            Some(1),
        ),
        (
            "RestrictAddressFamilies=~AF_PACKET\n",
            "RestrictAddressFamilies_OTHER",
            Some(1),
        ),
        // A deny list that names a family of none of the four named
        // checks restricts the others (get_security_info()).
        (
            "RestrictAddressFamilies=~AF_PACKET AF_ALG\n",
            "RestrictAddressFamilies_OTHER",
            Some(0),
        ),
        // `none`, then a deny list: a deny list anew.
        (
            "RestrictAddressFamilies=none\nRestrictAddressFamilies=~AF_PACKET\n",
            "RestrictAddressFamilies_AF_UNIX",
            Some(1),
        ),
        (
            "RestrictAddressFamilies=none\nRestrictAddressFamilies=~AF_PACKET\n",
            "RestrictAddressFamilies_AF_PACKET",
            Some(0),
        ),
        (
            "RestrictAddressFamilies=~AF_PACKET\nRestrictAddressFamilies=~AF_UNIX\n",
            "RestrictAddressFamilies_AF_UNIX",
            Some(0),
        ),
        (
            "RestrictAddressFamilies=~AF_PACKET\nRestrictAddressFamilies=AF_PACKET\n",
            "RestrictAddressFamilies_AF_PACKET",
            Some(1),
        ),
        // assess_system_call_architectures.
        ("", "SystemCallArchitectures", Some(10)),
        (
            "SystemCallArchitectures=native\n",
            "SystemCallArchitectures",
            Some(0),
        ),
        (
            "SystemCallArchitectures=native x86\n",
            "SystemCallArchitectures",
            Some(8),
        ),
        (
            "SystemCallArchitectures=native\nSystemCallArchitectures=\n",
            "SystemCallArchitectures",
            Some(10),
        ),
        // assess_system_call_filter: none, an allow list and what it
        // takes in or out, a deny list.
        ("", "SystemCallFilter_privileged", Some(10)),
        (
            "SystemCallFilter=@system-service\n",
            "SystemCallFilter_privileged",
            Some(9),
        ),
        (
            "SystemCallFilter=@system-service\n",
            "SystemCallFilter_resources",
            Some(9),
        ),
        (
            "SystemCallFilter=@system-service\n",
            "SystemCallFilter_clock",
            Some(0),
        ),
        (
            "SystemCallFilter=@system-service\n",
            "SystemCallFilter_swap",
            Some(0),
        ),
        (
            "SystemCallFilter=@system-service\nSystemCallFilter=@clock\n",
            "SystemCallFilter_clock",
            Some(9),
        ),
        (
            "SystemCallFilter=@system-service\nSystemCallFilter=@mount\n",
            "SystemCallFilter_mount",
            Some(9),
        ),
        (
            "SystemCallFilter=@system-service\nSystemCallFilter=~@privileged @resources\n",
            "SystemCallFilter_privileged",
            Some(0),
        ),
        (
            "SystemCallFilter=@system-service\nSystemCallFilter=~@privileged @resources\n",
            "SystemCallFilter_resources",
            Some(0),
        ),
        (
            "SystemCallFilter=@system-service\nSystemCallFilter=bpf\n\
             SystemCallFilter=~@privileged\n",
            "SystemCallFilter_privileged",
            Some(0),
        ),
        (
            "SystemCallFilter=@system-service\nSystemCallFilter=~@privileged\n\
             SystemCallFilter=chroot\n",
            "SystemCallFilter_privileged",
            Some(9),
        ),
        // Part of `@privileged` taken out of an allow list leaves the
        // rest of it allowed.
        (
            "SystemCallFilter=@system-service\nSystemCallFilter=~@setuid\n",
            "SystemCallFilter_privileged",
            Some(9),
        ),
        (
            "SystemCallFilter=@system-service\nSystemCallFilter=~bpf\n",
            "SystemCallFilter_privileged",
            Some(9),
        ),
        (
            "SystemCallFilter=@system-service\nSystemCallFilter=~@setuid @chown capset\n",
            "SystemCallFilter_privileged",
            Some(0),
        ),
        // `chroot` is `@mount`'s as well as `@privileged`'s.
        (
            "SystemCallFilter=@system-service\nSystemCallFilter=~@privileged\n\
             SystemCallFilter=chroot\n",
            "SystemCallFilter_mount",
            Some(9),
        ),
        (
            "SystemCallFilter=@system-service\nSystemCallFilter=@mount\n\
             SystemCallFilter=~@privileged\n",
            "SystemCallFilter_privileged",
            Some(0),
        ),
        (
            "SystemCallFilter=@system-service\nSystemCallFilter=@mount\n\
             SystemCallFilter=~@privileged\n",
            "SystemCallFilter_mount",
            Some(9),
        ),
        (
            "SystemCallFilter=@sandbox\n",
            "SystemCallFilter_privileged",
            Some(0),
        ),
        (
            "SystemCallFilter=pivot_root\n",
            "SystemCallFilter_mount",
            Some(9),
        ),
        (
            "SystemCallFilter=@system-service\nSystemCallFilter=\n",
            "SystemCallFilter_privileged",
            Some(10),
        ),
        (
            "SystemCallFilter=~@mount\n",
            "SystemCallFilter_mount",
            Some(0),
        ),
        (
            "SystemCallFilter=~@mount\n",
            "SystemCallFilter_privileged",
            Some(10),
        ),
        // A deny list of each group a check reads, and of `@privileged`,
        // which holds five of them.
        (
            "SystemCallFilter=~@swap\n",
            "SystemCallFilter_swap",
            Some(0),
        ),
        (
            "SystemCallFilter=~@swap\n",
            "SystemCallFilter_reboot",
            Some(10),
        ),
        (
            "SystemCallFilter=~@module\n",
            "SystemCallFilter_module",
            Some(0),
        ),
        (
            "SystemCallFilter=~@raw-io\n",
            "SystemCallFilter_raw_io",
            Some(0),
        ),
        (
            "SystemCallFilter=~@reboot\n",
            "SystemCallFilter_reboot",
            Some(0),
        ),
        (
            "SystemCallFilter=~@debug\n",
            "SystemCallFilter_debug",
            Some(0),
        ),
        (
            "SystemCallFilter=~@obsolete\n",
            "SystemCallFilter_obsolete",
            Some(0),
        ),
        (
            "SystemCallFilter=~@cpu-emulation\n",
            "SystemCallFilter_cpu_emulation",
            Some(0),
        ),
        (
            "SystemCallFilter=~@privileged\n",
            "SystemCallFilter_swap",
            Some(0),
        ),
        (
            "SystemCallFilter=~@privileged\n",
            "SystemCallFilter_raw_io",
            Some(0),
        ),
        (
            "SystemCallFilter=~@privileged\n",
            "SystemCallFilter_debug",
            Some(10),
        ),
        (
            "SystemCallFilter=@debug\n",
            "SystemCallFilter_debug",
            Some(9),
        ),
        (
            "SystemCallFilter=@debug\n",
            "SystemCallFilter_obsolete",
            Some(0),
        ),
        (
            "SystemCallFilter=~@mount\n",
            "SystemCallFilter_swap",
            Some(10),
        ),
        (
            "SystemCallFilter=~@mount @privileged\nSystemCallFilter=pivot_root\n",
            "SystemCallFilter_mount",
            Some(10),
        ),
        // assess_ip_address_allow.
        ("", "IPAddressDeny", Some(10)),
        ("IPAddressDeny=any\n", "IPAddressDeny", Some(0)),
        ("IPAddressDeny=0.0.0.0/0 ::/0\n", "IPAddressDeny", Some(0)),
        ("IPAddressDeny=0.0.0.0/0\n", "IPAddressDeny", Some(10)),
        (
            "IPAddressDeny=any\nIPAddressDeny=\n",
            "IPAddressDeny",
            Some(10),
        ),
        (
            "IPAddressDeny=any\nIPAddressAllow=localhost\n",
            "IPAddressDeny",
            Some(2),
        ),
        (
            "IPAddressDeny=any\nIPAddressAllow=127.0.0.0/8 ::1\n",
            "IPAddressDeny",
            Some(2),
        ),
        (
            "IPAddressDeny=any\nIPAddressAllow=10.0.0.0/8\n",
            "IPAddressDeny",
            Some(5),
        ),
        (
            "IPAddressDeny=any\nIPAddressAllow=10.0.0.0/8\nIPAddressAllow=\n",
            "IPAddressDeny",
            Some(0),
        ),
        (
            "IPIngressFilterPath=/sys/fs/bpf/a\n",
            "IPAddressDeny",
            Some(0),
        ),
        // Each family's whole range denied on a line of its own.
        (
            "IPAddressDeny=0.0.0.0/0\nIPAddressDeny=::/0\n",
            "IPAddressDeny",
            Some(0),
        ),
        // One address of the loopback's is not its range, running.
        (
            "IPAddressDeny=any\nIPAddressAllow=127.0.0.1\n",
            "IPAddressDeny",
            Some(5),
        ),
        (
            "IPAddressDeny=any\nIPAddressAllow=::1/128\n",
            "IPAddressDeny",
            Some(2),
        ),
        // Lists of namespaces said on two lines are one list; an
        // invalid boolean is passed over; nothing said of Delegate=
        // delegates; architectures are a set (systemd 257 itself, the
        // oracle's classes of them).
        (
            "RestrictNamespaces=user\nRestrictNamespaces=pid\n",
            "RestrictNamespaces_user",
            Some(1),
        ),
        (
            "RestrictNamespaces=user\nRestrictNamespaces=pid\n",
            "RestrictNamespaces_net",
            Some(0),
        ),
        (
            "RestrictNamespaces=yes\nRestrictNamespaces=user\n",
            "RestrictNamespaces_user",
            Some(1),
        ),
        (
            "RestrictNamespaces=~user\nRestrictNamespaces=~net\n",
            "RestrictNamespaces_net",
            Some(0),
        ),
        (
            "RestrictNamespaces=~user\nRestrictNamespaces=~net\n",
            "RestrictNamespaces_pid",
            Some(1),
        ),
        (
            "SystemCallArchitectures=native\nSystemCallArchitectures=native\n",
            "SystemCallArchitectures",
            Some(0),
        ),
        ("NoNewPrivileges=maybe\n", "NoNewPrivileges", Some(1)),
        (
            "NoNewPrivileges=yes\nNoNewPrivileges=maybe\n",
            "NoNewPrivileges",
            Some(0),
        ),
        ("NoNewPrivileges=Y\n", "NoNewPrivileges", Some(0)),
        ("Delegate=\n", "Delegate", Some(1)),
        ("Delegate=cpu memory\n", "Delegate", Some(1)),
        ("Delegate=no\n", "Delegate", Some(0)),
        // assess_device_allow, with the entries ProtectClock= and an
        // encrypted credential add where a policy is set.
        ("", "DeviceAllow", Some(10)),
        ("DevicePolicy=closed\n", "DeviceAllow", Some(0)),
        (
            "DevicePolicy=strict\nDeviceAllow=/dev/null rw\n",
            "DeviceAllow",
            Some(5),
        ),
        (
            "DeviceAllow=/dev/null rw\nDeviceAllow=\n",
            "DeviceAllow",
            Some(10),
        ),
        (
            "DevicePolicy=closed\nProtectClock=yes\n",
            "DeviceAllow",
            Some(5),
        ),
        ("ProtectClock=yes\n", "DeviceAllow", Some(10)),
        ("PrivateDevices=yes\n", "DeviceAllow", Some(0)),
        (
            "DevicePolicy=closed\nLoadCredentialEncrypted=key:/k\n",
            "DeviceAllow",
            Some(5),
        ),
        // Nothing said empties the list, the encrypted ones with it.
        (
            "DevicePolicy=closed\nLoadCredentialEncrypted=a:/k\nLoadCredentialEncrypted=\n",
            "DeviceAllow",
            Some(0),
        ),
        (
            "DevicePolicy=closed\nLoadCredentialEncrypted=a:/k\nLoadCredential=b:/l\n",
            "DeviceAllow",
            Some(5),
        ),
        (
            "DevicePolicy=closed\nSetCredentialEncrypted=a:x\nLoadCredential=\n",
            "DeviceAllow",
            Some(5),
        ),
        // An image mounted takes the loop and mapper devices.
        (
            "DevicePolicy=closed\nRootImage=/srv/image.raw\n",
            "DeviceAllow",
            Some(5),
        ),
        // A value systemd does not take, passed over: the setting stays.
        (
            "[Unit]\nDefaultDependencies=maybe\n[Service]\n",
            "PrivateTmp",
            Some(1),
        ),
        ("DynamicUser=maybe\n", "UserOrDynamicUser", Some(10)),
        ("PrivateMounts=maybe\n", "PrivateMounts", Some(1)),
        // An image mounted beside the root takes the loop and mapper
        // devices too.
        (
            "DevicePolicy=closed\nMountImages=/srv/a.raw:/mnt\n",
            "DeviceAllow",
            Some(5),
        ),
        // A deny list said over two lines denies both.
        (
            "SystemCallFilter=~@mount\nSystemCallFilter=~@swap\n",
            "SystemCallFilter_swap",
            Some(0),
        ),
        // A network of a family denied is not the family's whole range.
        ("IPAddressDeny=10.0.0.0/8\n", "IPAddressDeny", Some(10)),
    ];

    /// Requirement: each check reads a unit as systemd 257's does, so that
    /// the ceiling is systemd's own score. Technique: equivalence
    /// partitioning, a value of each class every `assess_*` function of
    /// analyze-security.c tells apart, each check alone. Oracle: those
    /// functions' source at v257 (and `unit_patch_contexts()`'s), the
    /// badness each says; none where it passes the check over.
    #[test]
    fn each_check_reads_a_unit_as_systemd_257_s_does() {
        for (text, field, badness) in ROWS {
            let unit = if text.starts_with('[') {
                (*text).to_owned()
            } else {
                format!("[Service]\n{text}")
            };
            assert_eq!(
                assessed(&unit).badness(field, Reading::Running),
                *badness,
                "{field}: {text}"
            );
        }
    }

    /// Requirement: what of `IPAddressAllow=` is the loopback's is read as
    /// each of systemd's two readings reads it. Technique: equivalence
    /// partitioning -- the loopback's ranges, one address of it, and
    /// another's. Oracle: analyze-security.c at v257,
    /// `property_read_ip_address_allow()` (running: `127.0.0.0/8` and
    /// `::1/128` alone) and `get_security_info()` (offline:
    /// `in_addr_is_localhost()`).
    #[test]
    fn the_loopback_s_addresses_are_read_as_each_of_systemd_s_readings_reads_them() {
        let rows: &[(&str, u64, u64)] = &[
            ("localhost", 2, 2),
            ("127.0.0.0/8", 2, 2),
            ("127.0.0.1", 5, 2),
            ("127.0.0.1/32", 5, 2),
            ("::1", 2, 2),
            ("10.0.0.0/8", 5, 5),
            ("any", 5, 5),
            ("localhost 192.168.0.0/16", 5, 5),
        ];
        for (allowed, running, offline) in rows {
            let unit = assessed(&format!(
                "[Service]\nIPAddressDeny=any\nIPAddressAllow={allowed}\n"
            ));
            assert_eq!(
                (
                    unit.badness("IPAddressDeny", Reading::Running),
                    unit.badness("IPAddressDeny", Reading::Offline)
                ),
                (Some(*running), Some(*offline)),
                "{allowed}"
            );
        }
    }

    /// Requirement: `PrivateMounts` is read as each of systemd's two
    /// readings reads it, the running machine's for the ceiling and
    /// `--offline`'s for the build's oracle. Technique: decision table, the
    /// setting's three states against an implying setting or none. Oracle:
    /// measurement 0506's table, systemd 257 itself, row by row.
    #[test]
    fn private_mounts_is_read_as_each_of_systemd_s_readings_reads_it() {
        let rows: &[(&str, u64, u64)] = &[
            ("", 1, 0),
            ("PrivateTmp=yes\n", 0, 0),
            ("ProtectSystem=full\n", 0, 0),
            ("PrivateMounts=no\nPrivateTmp=yes\n", 0, 1),
            ("PrivateMounts=no\n", 1, 1),
            ("PrivateMounts=yes\n", 0, 0),
            ("PrivateMounts=no\nPrivateMounts=\n", 1, 0),
            ("RootImage=/srv/image.raw\n", 0, 0),
            ("RootDirectory=/srv/root\n", 1, 0),
            ("DynamicUser=yes\n", 0, 0),
        ];
        for (text, running, offline) in rows {
            let unit = assessed(&format!("[Service]\n{text}"));
            assert_eq!(
                (
                    unit.badness("PrivateMounts", Reading::Running),
                    unit.badness("PrivateMounts", Reading::Offline)
                ),
                (Some(*running), Some(*offline)),
                "{text}"
            );
        }
    }

    /// Requirement: the exposure is systemd's sum of the checks it does not
    /// pass over, each weighted, rounded up as `assess()` rounds it.
    /// Technique: boundary values -- every check at its worst, at its best,
    /// and the checks a root unit of a special boot phase passes over.
    /// Oracle: `assess()` at v257 -- 100 at the worst, 0 at the best.
    #[test]
    fn the_exposure_is_systemd_s_weighted_sum() {
        assert_eq!(TABLE.len(), 81);
        // The table's first row as its constructor makes it at run time,
        // and a capability check of no capability systemd knows.
        let first = c("UserOrDynamicUser", 2000, 10);
        assert!(
            TABLE
                .first()
                .is_some_and(|row| (row.field, row.weight, row.range)
                    == (first.field, first.weight, first.range))
        );
        assert_eq!(capability_check("CapabilityBoundingSet_CAP_NONE"), None);
        // Nothing said, and every check that reads a capability or a family
        // at its worst, an ambient capability among them: systemd's 10.0 for
        // root with everything.
        let worst = "[Service]\nUser=root\nDelegate=yes\nNotifyAccess=all\nKeyringMode=shared\n\
                     UMask=0000\nAmbientCapabilities=CAP_SYS_ADMIN\n";
        assert_eq!(exposure(&[worst]), Exposure(100));
        let best = "[Service]\nDynamicUser=yes\nProtectHome=yes\nPrivateDevices=yes\n\
                    PrivateMounts=yes\nPrivateNetwork=yes\nPrivateUsers=yes\n\
                    ProtectControlGroups=yes\nProtectKernelModules=yes\nProtectKernelTunables=yes\n\
                    ProtectKernelLogs=yes\nProtectHostname=yes\nRootDirectory=/srv/root\n\
                    LockPersonality=yes\nMemoryDenyWriteExecute=yes\nCapabilityBoundingSet=\n\
                    UMask=0077\nProtectProc=invisible\nProcSubset=pid\nRestrictRealtime=yes\n\
                    RestrictNamespaces=yes\nRestrictAddressFamilies=none\n\
                    SystemCallArchitectures=native\nSystemCallFilter=@system-service\n\
                    SystemCallFilter=~@privileged @resources\nIPAddressDeny=any\n\
                    ProtectClock=yes\n";
        // ProtectClock= adds the real-time clock to the device list: 5 of
        // DeviceAllow's 10, weight 1000, the one thing left.
        let at_best = exposure(&[best]);
        let total: u64 = TABLE.iter().map(|check| check.weight).sum();
        let left = u32::try_from((500_u64 * 100).div_ceil(total)).unwrap_or(u32::MAX);
        assert_eq!(at_best, Exposure(left));
        // A drop-in read after the unit decides: the user taken back to
        // root is root's score.
        let dropped = exposure(&[best, "[Service]\nDynamicUser=no\n"]);
        assert!(dropped > at_best, "{dropped} {at_best}");
    }

    /// Requirement: the ceiling is written as `systemd-analyze security`
    /// prints a score, and read back as it was written. Technique: round
    /// trip over boundary values, and malformed values. Oracle: the score's
    /// printed form, `x.y` (analyze-security.c's `"%" PRIu64 ".%" PRIu64`).
    #[test]
    fn a_ceiling_is_written_as_systemd_prints_a_score_and_read_back() {
        for tenths in [0, 8, 10, 12, 96, 100] {
            assert_eq!(
                said(&format!("[Service]\n{}", ceiling_line_of(tenths))),
                Some(Exposure(tenths))
            );
        }
        assert_eq!(Exposure(8).to_string(), "0.8");
        assert_eq!(Exposure(100).to_string(), "10.0");
        let line = ceiling_line(&["[Service]\nUser=root\n"]);
        assert!(line.starts_with("X-AtomosExposure="), "{line}");
        assert!(line.ends_with('\n'), "{line}");
        for wrong in ["1", "1.23", "a.b", "1.x", ""] {
            assert_eq!(
                said(&format!("[Service]\nX-AtomosExposure={wrong}\n")),
                None,
                "{wrong}"
            );
        }
        assert_eq!(said("[Service]\nUser=root\n"), None);
    }

    /// The line [`ceiling_line`] writes for a score of `tenths`.
    fn ceiling_line_of(tenths: u32) -> String {
        format!("{}={}\n", super::CEILING, Exposure(tenths))
    }

    /// Requirement: every system call or group a unit of atomos's can name
    /// in `SystemCallFilter=` is one the derivation reads the classes of,
    /// since a word it does not know would be read as holding none of the
    /// checks' groups. Technique: exhaustive, over every word the unit
    /// builder writes -- the baseline's set, each group a grant asks, and
    /// each call of every exception case (a new case fails to compile
    /// here until it is listed). Oracle: systemd 257's groups
    /// (`systemd-analyze syscall-filter`), as the classes say them.
    #[test]
    fn every_call_a_unit_of_atomos_s_names_is_one_the_reading_knows() {
        use atomos_program_manifest::{Exception, SystemCalls};

        let cases = [
            Exception::Browser,
            Exception::PacketFilter,
            Exception::PacketFilterTable,
            Exception::RealtimeGrant,
            Exception::ContainerHost,
            Exception::ChangeFeed,
            Exception::OwnHome,
        ];
        // Exhaustive: a case added to the list of exceptions is a case
        // added here.
        for case in cases {
            match case {
                Exception::Browser
                | Exception::PacketFilter
                | Exception::PacketFilterTable
                | Exception::RealtimeGrant
                | Exception::ContainerHost
                | Exception::ChangeFeed
                | Exception::OwnHome => {}
            }
        }
        let groups = [
            SystemCalls::Mount,
            SystemCalls::Privileged,
            SystemCalls::Resources,
        ];
        for group in groups {
            match group {
                SystemCalls::Mount | SystemCalls::Privileged | SystemCalls::Resources => {}
            }
        }
        let words: Vec<&str> = ["@system-service", "@clock", "@sandbox"]
            .into_iter()
            .chain(groups.map(SystemCalls::group))
            .chain(cases.iter().flat_map(|case| case.calls().iter().copied()))
            .collect();
        for word in words {
            assert!(
                word == "@sandbox" || Calls::of(word) != 0,
                "{word} is read as holding none of the checks' groups"
            );
        }
    }
}
