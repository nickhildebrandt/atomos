// SPDX-License-Identifier: Apache-2.0

//! A unit written from a program's manifest (decision 0323): its walls are
//! the manifest's, compiled once and said in their order; what the
//! manifest says of its start, end and identity reaches the unit; and a
//! stricter manifest never gives a weaker unit (§7, §5d rule 41) -- for
//! any manifest the unit writer takes, and any narrowing of it, what the
//! written unit opens is no more and what it closes no less, read back
//! from the unit's lines alone.

mod common;

use std::collections::BTreeSet;

use atomos_modules::systemd::{Halted, Service, Stage};
use atomos_program_manifest::{
    BASELINE, Capability, ClockAccess, Device, Directories, Exception, Failing, GroupAccess,
    Helpers, Kind, Limits, Memory, Mounting, Network, PASSWORD_QUESTIONS, Patience,
    ProgramManifest, Restart, Root, Shown, Stopped, SystemCalls, User,
};
use proptest::prelude::*;
use proptest::sample::{select, subsequence};

use common::units::unit_of;

/// Whether `lines` appear in `unit` in their order, each a whole line.
fn in_order(unit: &str, lines: &[String]) -> Result<(), String> {
    let mut rest = unit.lines();
    for line in lines {
        if !rest.any(|written| written == line) {
            return Err(format!(
                "{line:?} is not in the unit after the lines before it"
            ));
        }
    }
    Ok(())
}

/// Three programs of different kinds, as the first slice's are: a user of
/// the moment that reaches the network and asks the kernel; an account of
/// its own, ready by `sd_notify`, with a watchdog and a state directory;
/// and a case of root's that holds a key.
fn programs() -> Vec<ProgramManifest> {
    vec![
        ProgramManifest {
            start: vec!["/usr/lib/atomos/thing".to_owned()],
            kind: Kind::Exec,
            network: Network::Internet,
            netlink: true,
            credentials: vec![("secret".to_owned(), "/run/keyring/give".to_owned())],
            limits: Limits::throttled(1 << 20, 4),
            ..ProgramManifest::new("thing", "A thing that reaches out")
        },
        ProgramManifest {
            start: vec!["/usr/lib/atomos/shipper".to_owned(), "ship".to_owned()],
            kind: Kind::Notify,
            watchdog: Some("3min".to_owned()),
            user: User::Fixed("atomos-shipper".to_owned()),
            groups: vec!["systemd-journal".to_owned()],
            readable: vec!["/var/log/journal".to_owned()],
            directories: Directories {
                state: vec!["atomos-shipper".to_owned()],
                ..Directories::default()
            },
            network: Network::Internet,
            limits: Limits::throttled(1 << 20, 4),
            ..ProgramManifest::new("shipper", "A thing that ships")
        },
        ProgramManifest {
            start: vec!["/usr/lib/atomos/keyring".to_owned()],
            kind: Kind::Notify,
            user: User::Root(Root::Vault),
            restart: Restart::Never,
            failing: Failing::Halts,
            network: Network::Unix,
            refused_calls: vec![SystemCalls::Privileged, SystemCalls::Resources],
            private_devices: true,
            start_patience: Some(Patience::APerson),
            limits: Limits::throttled(1 << 20, 4),
            imported_credentials: vec!["atomos.vault".to_owned()],
            ..ProgramManifest::new("keyring", "A thing that holds a key")
        },
    ]
}

#[test]
fn a_unit_written_from_a_manifest_says_its_every_wall_in_order() {
    for program in programs() {
        let lines: Vec<String> = program
            .walls()
            .lines()
            .into_iter()
            .filter(|line| !line.starts_with('#'))
            .collect();
        let mut service = Service::declared(program);
        // A unit whose failure halts the machine says where the machine
        // says why: on its consoles, here (decision 0269 point 3).
        if service.program.failing == Failing::Halts {
            service.halted = Some(Halted::OnItsConsoles);
        }
        let unit = unit_of(&service);
        in_order(&unit, &lines).unwrap_or_else(|why| panic!("{why}\n{unit}"));
    }
}

#[test]
fn what_a_manifest_says_of_its_start_end_and_identity_reaches_its_unit() {
    let unit = unit_of(&Service::declared(ProgramManifest {
        start: vec!["/usr/lib/atomos/thing".to_owned(), "run".to_owned()],
        kind: Kind::Notify,
        restart: Restart::Always,
        watchdog: Some("1min".to_owned()),
        stopped: Stopped::WithinSeconds,
        user: User::Fixed("atomos-thing".to_owned()),
        groups: vec!["other".to_owned()],
        writable: vec!["/srv/thing".to_owned()],
        hidden: vec!["/etc/other".to_owned()],
        devices: vec![Device::Tunnel],
        capabilities: vec![Capability::BindPrivilegedPort],
        limits: Limits {
            memory: Some(Memory::Throttled(64 << 20)),
            tasks: Some(4),
            ..Limits::default()
        },
        imported_credentials: vec!["thing.key".to_owned()],
        optional_credentials: vec!["thing.key".to_owned()],
        ..ProgramManifest::new("thing", "A thing that runs")
    }));
    for line in [
        "ExecStart=/usr/lib/atomos/thing run",
        "Type=notify",
        "Restart=always",
        "WatchdogSec=1min",
        "TimeoutStopSec=5s",
        "User=atomos-thing",
        "SupplementaryGroups=other",
        "ReadWritePaths=/srv/thing",
        "InaccessiblePaths=-/etc/other",
        "DeviceAllow=/dev/net/tun rw",
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
        "MemoryHigh=64M",
        "ImportCredential=thing.key",
        // The default where the keyring gives nothing: the words systemd 257
        // takes, as it takes no empty one (Q-499).
        "SetCredential=thing.key:not given: its source gave nothing at this start",
    ] {
        assert!(
            unit.lines().any(|written| written == line),
            "{line}\n{unit}"
        );
    }
}

#[test]
fn a_program_of_atomos_s_own_is_started_where_its_table_says_it_lies() {
    // Its manifest names it by its entry in the one table of atomos's
    // programs, never by a path of its own: the unit's command line begins
    // with the entry's path, and every argument after it as it was said.
    let program = ProgramManifest::new("atomos-time", "Keep the clock")
        .program(&atomos_programs::TIME, &["synchronise", "100%"])
        .bounded(Limits::throttled(1 << 20, 4));
    assert_eq!(program.own, Some(&atomos_programs::TIME));
    assert_eq!(
        program.argv(),
        [atomos_programs::TIME.path, "synchronise", "100%"]
    );
    let unit = unit_of(&Service::declared(program));
    let line = format!("ExecStart={} synchronise 100%%", atomos_programs::TIME.path);
    assert!(
        unit.lines().any(|written| written == line),
        "{line}\n{unit}"
    );
    // A program that is not atomos's own is named by its path, and running
    // it forgets an entry named before.
    let foreign = ProgramManifest::new("thing", "A thing that runs")
        .program(&atomos_programs::TIME, &["wait"])
        .running(&["/usr/bin/thing", "-x"]);
    assert_eq!(foreign.own, None);
    assert_eq!(foreign.argv(), ["/usr/bin/thing", "-x"]);
}

#[test]
fn a_service_whose_helpers_confine_themselves_is_allowed_the_calls_that_do_it() {
    // F-I1 of the init study: a helper that lays its own Landlock domain
    // and seccomp filter (decision 0139) under a service's unit is refused
    // both by `@system-service` alone, and ends before its work.
    let filters = |helpers| {
        let unit = unit_of(&Service::declared(ProgramManifest {
            start: vec!["/usr/lib/atomos/media".to_owned()],
            helpers,
            refused_calls: vec![SystemCalls::Privileged],
            limits: Limits::throttled(1 << 20, 4),
            ..ProgramManifest::new("media", "A thing that starts confined helpers")
        }));
        unit.lines()
            .filter_map(|line| line.strip_prefix("SystemCallFilter="))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    // Allowed after the set it adds to, and before what is refused:
    // systemd reads the lines in order (systemd.exec(5)).
    assert_eq!(
        filters(Helpers::Confined),
        ["@system-service memfd_secret", "@sandbox", "~@privileged"]
    );
    assert_eq!(
        filters(Helpers::None),
        ["@system-service memfd_secret", "~@privileged"]
    );
}

#[test]
fn a_unit_that_says_what_the_shipped_systemd_does_not_know_is_refused() {
    // A condition mistyped is read past by systemd with a warning, and the
    // unit runs as though it held: refused as it is written, naming it.
    let mut service = Service::declared(ProgramManifest {
        start: vec!["/usr/bin/thing".to_owned()],
        limits: Limits::throttled(1 << 20, 4),
        ..ProgramManifest::new("thing", "A thing that runs")
    });
    service.conditions = vec![("ConditionPathExist".to_owned(), "/etc/thing".to_owned())];
    let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
    let refused =
        atomos_modules::systemd::install(&mut rootfs, atomos_modules::systemd::ID, &service)
            .expect_err("refused before anything is written");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("ConditionPathExist= in [Unit] is not a directive systemd 257 ("),
        "{said}"
    );
    assert!(
        rootfs.read("/etc/systemd/system/thing.service").is_none(),
        "nothing was written"
    );
    // The same condition spelt as systemd knows it is written.
    service.conditions = vec![("ConditionPathExists".to_owned(), "/etc/thing".to_owned())];
    let unit = unit_of(&service);
    assert!(
        unit.contains("\nConditionPathExists=/etc/thing\n"),
        "{unit}"
    );
}

// --- a stricter manifest never gives a weaker unit ---------------------

/// The unit the writer gives `program`, which it takes: the property draws
/// none it refuses.
fn unit_written_from(program: &ProgramManifest) -> String {
    unit_of(&Service::declared(program.clone()))
}

/// What a whole unit opens and closes, read from its lines alone. A wall
/// left unsaid is the widest, as systemd reads it.
#[derive(Debug, PartialEq, Eq)]
struct Exposure {
    /// The families it may open a socket in; every family where no line
    /// says (systemd's default).
    families: Option<BTreeSet<String>>,
    /// Whether it may reach an address.
    addresses: bool,
    /// Whether it sees the machine's network namespace.
    machine_network: bool,
    /// Its capabilities; every capability where no line says.
    capabilities: Option<BTreeSet<String>>,
    /// Its devices.
    devices: BTreeSet<String>,
    /// Whether it sees the machine's `/dev`.
    machine_dev: bool,
    /// The calls it is allowed beside the first filter's set.
    calls: BTreeSet<String>,
    /// The groups it is refused.
    refused: BTreeSet<String>,
    /// The namespaces it may make; every kind where no line says, none for
    /// `yes`.
    namespaces: Option<BTreeSet<String>>,
    /// The bits its files are made without (`UMask=`); systemd's `0022`
    /// where no line says.
    umask: u32,
    /// Who it runs as: 0 a user of the moment, 1 an account of its own,
    /// 2 root.
    user: u8,
    /// The paths it may write beside its own directories.
    writable: BTreeSet<String>,
    /// Its memory's ceiling in bytes; none where no line says.
    memory: Option<u64>,
    /// Its tasks' ceiling; none where no line says.
    tasks: Option<u64>,
    /// Every other directive of the baseline's, as said: what closes
    /// something.
    closed: BTreeSet<String>,
    /// The `/run` it sees: one of its own is a wall for a unit of root's
    /// that may open a local socket alone -- the manager's sockets are
    /// root's, and nothing but a local socket reaches them (decision 0327).
    run: Run,
}

/// The `/run` a unit sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Run {
    /// The machine's.
    Machine,
    /// One of its own (`TemporaryFileSystem=/run`).
    Own,
}

/// `value`, a size systemd reads (`64M`, `1G`), in bytes.
fn bytes(value: &str) -> u64 {
    let (number, unit) = value.split_at(value.len() - 1);
    let factor = match unit {
        "K" => 1 << 10,
        "M" => 1 << 20,
        "G" => 1 << 30,
        "T" => 1 << 40,
        _ => panic!("{value} is no size this property writes"),
    };
    number.parse::<u64>().expect("a number") * factor
}

impl Exposure {
    /// What `unit`, a unit's text, opens and closes.
    fn of(unit: &str) -> Self {
        let mut exposure = Self {
            families: None,
            addresses: true,
            machine_network: true,
            capabilities: None,
            devices: BTreeSet::new(),
            machine_dev: true,
            calls: BTreeSet::new(),
            refused: BTreeSet::new(),
            namespaces: None,
            umask: 0o022,
            user: 0,
            writable: BTreeSet::new(),
            memory: None,
            tasks: None,
            closed: BTreeSet::new(),
            run: Run::Machine,
        };
        let mut filters = 0;
        for line in unit.lines().filter(|line| !line.starts_with('#')) {
            let Some((directive, value)) = line.split_once('=') else {
                continue;
            };
            let words = || {
                value
                    .split(' ')
                    .filter(|word| !word.is_empty())
                    .map(str::to_owned)
            };
            match directive {
                "RestrictAddressFamilies" => {
                    exposure.families = Some(words().filter(|word| word != "none").collect());
                }
                "IPAddressDeny" => exposure.addresses = false,
                "PrivateNetwork" => exposure.machine_network = false,
                "CapabilityBoundingSet" => exposure.capabilities = Some(words().collect()),
                "DeviceAllow" => {
                    exposure.devices.insert(value.to_owned());
                }
                "PrivateDevices" => exposure.machine_dev = false,
                "SystemCallFilter" => {
                    filters += 1;
                    if let Some(refused) = value.strip_prefix('~') {
                        exposure.refused.insert(refused.to_owned());
                    } else if filters > 1 {
                        exposure.calls.extend(words());
                    } else {
                        exposure.closed.insert(line.to_owned());
                    }
                }
                "RestrictNamespaces" => {
                    exposure.namespaces = match value {
                        "yes" => Some(BTreeSet::new()),
                        "no" => None,
                        _ => Some(words().collect()),
                    };
                }
                "UMask" => {
                    exposure.umask = u32::from_str_radix(value, 8).expect("an octal mask");
                }
                "DynamicUser" => exposure.user = 0,
                "User" => exposure.user = if value == "root" { 2 } else { 1 },
                "ReadWritePaths" => exposure.writable.extend(words()),
                // Its memory's bound, a throttle or an end: what it may hold
                // before the kernel takes it back or ends it -- the larger,
                // the end, where it says both.
                "MemoryMax" | "MemoryHigh" => {
                    let said = bytes(value);
                    exposure.memory = Some(exposure.memory.map_or(said, |held| held.max(said)));
                }
                "TasksMax" => exposure.tasks = Some(value.parse().expect("a number")),
                "TemporaryFileSystem" if value == "/run" => exposure.run = Run::Own,
                _ if BASELINE.iter().any(|(said, _)| *said == directive) => {
                    exposure.closed.insert(line.to_owned());
                }
                // What a grant above says with it, and every line that is
                // no wall: its start, its directories, its account's name.
                _ => {}
            }
        }
        exposure
    }

    /// Whether it opens no more than `other` and closes no less.
    fn at_most(&self, other: &Self) -> bool {
        within(self.families.as_ref(), other.families.as_ref())
            && (!self.addresses || other.addresses)
            && (!self.machine_network || other.machine_network)
            && within(self.capabilities.as_ref(), other.capabilities.as_ref())
            && self.devices.is_subset(&other.devices)
            && (!self.machine_dev || other.machine_dev)
            && self.calls.is_subset(&other.calls)
            && self.refused.is_superset(&other.refused)
            && within(self.namespaces.as_ref(), other.namespaces.as_ref())
            && self.umask & other.umask == other.umask
            && self.user <= other.user
            && self.writable.is_subset(&other.writable)
            && ceiling_within(self.memory, other.memory)
            && ceiling_within(self.tasks, other.tasks)
            && self.closed.is_superset(&other.closed)
            && (self.run == Run::Own
                || other.run == Run::Machine
                || !self.local_sockets()
                || self.user < 2)
    }

    /// Whether it may open a local socket: `AF_UNIX` among its families, or
    /// no line that says.
    fn local_sockets(&self) -> bool {
        self.families
            .as_ref()
            .is_none_or(|families| families.contains("AF_UNIX"))
    }
}

/// Whether `some` is within `other`, where `None` is everything.
fn within(some: Option<&BTreeSet<String>>, other: Option<&BTreeSet<String>>) -> bool {
    match (some, other) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(some), Some(other)) => some.is_subset(other),
    }
}

/// Whether the ceiling `some` is no higher than `other`, where `None` is
/// none at all.
fn ceiling_within(some: Option<u64>, other: Option<u64>) -> bool {
    match (some, other) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(some), Some(other)) => some <= other,
    }
}

/// Whether `wider` reaches no less than `narrower`: every family
/// `narrower` opens, the network over IP wherever `narrower` does, and the
/// machine's network namespace wherever `narrower` sees it -- the order the
/// network's narrowing moves down in.
fn covers(wider: Network, narrower: Network) -> bool {
    narrower
        .families()
        .iter()
        .all(|family| wider.families().contains(family))
        && (wider.reaches_ip() || !narrower.reaches_ip())
        && (!wider.namespaced() || narrower.namespaced())
}

const NETWORKS: [Network; 8] = [
    Network::None,
    Network::Unix,
    Network::Internet,
    Network::Interfaces,
    Network::Kernel,
    Network::KernelAndUnix,
    Network::KernelUnixAndFrames,
    Network::Link,
];

const CALLS: [SystemCalls; 3] = [
    SystemCalls::Mount,
    SystemCalls::Privileged,
    SystemCalls::Resources,
];

/// Why a user of the moment that writes beside its directories leaves
/// nothing there, as such a manifest says it.
const LEAVES_NOTHING: &str = "it writes only what it takes away again";

/// `program` made one the unit writer takes, by narrowing it alone: root
/// reaches no network but a local socket its case argues, and runs to its
/// end; only root mounts, and only where it is not refused the calls that
/// do it; a `/dev` of its own holds no device; a user of the moment that
/// writes beside its directories or reaches ZFS says why it leaves
/// nothing, and nobody else says so.
fn taken(mut program: ProgramManifest) -> ProgramManifest {
    if let User::Root(case) = program.user {
        let local = case.local_sockets() && program.network == Network::Unix;
        if !local {
            program.network = Network::None;
        }
        program.netlink = false;
        program.kind = Kind::Oneshot;
    }
    if !matches!(program.user, User::Root(_)) || program.refused_calls.contains(&SystemCalls::Mount)
    {
        program.mounting = Mounting::Never;
    }
    if program.private_devices {
        program.devices.clear();
    }
    program.leaves_nothing = (program.user == User::Dynamic
        && (!program.writable.is_empty() || program.devices.contains(&Device::Zfs)))
    .then(|| LEAVES_NOTHING.to_owned());
    program
}

/// Any manifest the unit writer takes, every input of its unit's walls
/// and of its identity, paths and limits drawn.
fn installable() -> impl Strategy<Value = ProgramManifest> {
    (
        (
            select(NETWORKS.to_vec()),
            any::<bool>(),
            subsequence(
                vec![
                    Capability::BindPrivilegedPort,
                    Capability::ManageNetwork,
                    Capability::SetClock,
                    Capability::WakeAlarm,
                    Capability::Administer,
                ],
                0..=5,
            ),
            subsequence(
                vec![
                    Device::Tunnel,
                    Device::Zfs,
                    Device::SerialLine,
                    Device::PtpClocks,
                    Device::Slot("a"),
                ],
                0..=5,
            ),
            subsequence(CALLS.to_vec(), 0..=3),
            any::<bool>(),
            any::<bool>(),
        ),
        (
            proptest::option::of(select(vec![Exception::Browser, Exception::PacketFilter])),
            select(vec![
                User::Dynamic,
                User::Fixed("atomos-thing".to_owned()),
                User::Root(Root::Vault),
                User::Root(Root::Storage),
            ]),
            select(vec![GroupAccess::None, GroupAccess::Read]),
            any::<bool>(),
            subsequence(vec!["/srv/a".to_owned(), "/srv/b".to_owned()], 0..=2),
            select(vec![64_u64 << 20, 128 << 20, 1 << 30]),
            select(vec![4_u32, 16, 64]),
            select(vec![ClockAccess::Closed, ClockAccess::Read]),
        ),
    )
        .prop_map(
            |(
                (network, netlink, capabilities, devices, refused_calls, confined, private_devices),
                (exception, user, group_access, mounts, writable, memory, tasks, clock),
            )| {
                let mut program = ProgramManifest {
                    start: vec!["/usr/lib/atomos/thing".to_owned()],
                    network,
                    netlink,
                    capabilities,
                    clock,
                    devices,
                    refused_calls,
                    helpers: if confined {
                        Helpers::Confined
                    } else {
                        Helpers::None
                    },
                    private_devices,
                    exception,
                    user,
                    mounting: if mounts {
                        Mounting::OwnNamespace { beneath: "/tmp" }
                    } else {
                        Mounting::Never
                    },
                    writable,
                    // Every program that runs beyond its start is bounded
                    // (decision 0411 item 8): its memory's throttle and its
                    // tasks drawn.
                    limits: Limits {
                        memory: Some(Memory::Throttled(memory)),
                        tasks: Some(tasks),
                        ..Limits::default()
                    },
                    ..ProgramManifest::new("thing", "A thing that runs")
                };
                program.directories.group_access = group_access;
                taken(program)
            },
        )
}

/// One way of narrowing a manifest, chosen by `which` and `pick`, kept one
/// the unit writer takes ([`taken`], which narrows alone).
fn narrowed(mut program: ProgramManifest, which: u8, pick: usize) -> ProgramManifest {
    match which % 14 {
        0 if !program.capabilities.is_empty() => {
            let gone = program
                .capabilities
                .remove(pick % program.capabilities.len());
            program.capabilities.retain(|kept| *kept != gone);
        }
        1 if !program.devices.is_empty() => {
            let gone = program.devices.remove(pick % program.devices.len());
            program.devices.retain(|kept| *kept != gone);
        }
        2 => program.refused_calls.push(CALLS[pick % CALLS.len()]),
        3 => {
            let narrower: Vec<Network> = NETWORKS
                .into_iter()
                .filter(|candidate| covers(program.network, *candidate))
                .collect();
            program.network = narrower[pick % narrower.len()];
        }
        4 => program.netlink = false,
        5 => program.helpers = Helpers::None,
        6 => program.private_devices = true,
        7 => program.exception = None,
        8 => program.directories.group_access = GroupAccess::None,
        9 => {
            program.user = match program.user {
                User::Root(_) => User::Fixed("atomos-thing".to_owned()),
                User::Fixed(_) | User::Dynamic => User::Dynamic,
            };
        }
        10 if !program.writable.is_empty() => {
            program.writable.remove(pick % program.writable.len());
        }
        11 => {
            let lower = [32_u64 << 20, 64 << 20][pick % 2];
            let held = match program.limits.memory {
                Some(Memory::Throttled(most) | Memory::Ended { most, .. }) => Some(most),
                Some(Memory::Persons | Memory::Delegated | Memory::Unthrottled { .. }) | None => {
                    None
                }
            };
            if held.is_none_or(|memory| lower <= memory) {
                program.limits.memory = Some(Memory::Throttled(lower));
            }
            let tasks = program.limits.tasks.map_or(2, |tasks| tasks / 2);
            program.limits.tasks = Some(tasks.max(1));
        }
        12 => program.clock = ClockAccess::Closed,
        _ => program.mounting = Mounting::Never,
    }
    taken(program)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn a_stricter_manifest_never_gives_a_weaker_unit(
        program in installable(),
        steps in prop::collection::vec((any::<u8>(), any::<usize>()), 1..6),
    ) {
        let wide = Exposure::of(&unit_written_from(&program));
        let mut narrow = program;
        for (which, pick) in steps {
            narrow = narrowed(narrow, which, pick);
        }
        let narrow = Exposure::of(&unit_written_from(&narrow));
        prop_assert!(
            narrow.at_most(&wide),
            "the narrower manifest's unit opens more:\n{narrow:#?}\nagainst\n{wide:#?}"
        );
    }

    /// Requirement: decision 0411 item 8 -- a unit handed a secret keeps it
    /// from swap and from a core dump by construction, never by its
    /// caller's word. Technique: property over any manifest the writer
    /// takes, each way of holding a secret drawn -- a credential from
    /// outside `/usr`, one imported, a program that declares it holds one,
    /// a key file it reads, the keyring's socket shown it, the password
    /// agents' questions shown it -- beside a credential the verified
    /// `/usr` holds and a public key read, which are none. Oracle: `MemorySwapMax=0`,
    /// `MemoryZSwapMax=0` and `LimitCORE=0` (systemd.resource-control(5),
    /// systemd.exec(5)) in the unit exactly where the manifest holds a
    /// secret.
    #[test]
    fn a_manifest_handed_a_secret_is_kept_from_swap_whoever_declares_it(
        program in installable(),
        way in 0_u8..8,
    ) {
        let shown = |path: &str| Some(vec![Shown::read(path)]);
        let program = match way {
            0 => ProgramManifest {
                credentials: vec![("key".to_owned(), "/run/atomos-keyring/give".to_owned())],
                ..program
            },
            1 => ProgramManifest {
                imported_credentials: vec!["atomos.vault".to_owned()],
                ..program
            },
            2 => program.program(&atomos_programs::KEYRING, &[]),
            3 => ProgramManifest {
                readable: vec!["/etc/atomos/time/nts.key".to_owned()],
                ..program
            },
            4 => ProgramManifest {
                own_run: shown("/run/atomos-keyring/keep"),
                ..program
            },
            5 => ProgramManifest {
                own_run: shown(PASSWORD_QUESTIONS),
                ..program
            },
            6 => ProgramManifest {
                readable: vec!["/etc/ssh/ssh_host_ed25519_key.pub".to_owned()],
                ..program
            },
            _ => ProgramManifest {
                credentials: vec![("rules".to_owned(), "/usr/share/atomos/rules".to_owned())],
                ..program
            },
        };
        let unit = unit_written_from(&program);
        let unswapped = ["MemorySwapMax=0", "MemoryZSwapMax=0", "LimitCORE=0"]
            .iter()
            .filter(|line| unit.lines().any(|written| written == **line))
            .count();
        prop_assert_eq!(program.holds_a_secret(), way < 6, "{}", unit);
        prop_assert_eq!(unswapped, if way < 6 { 3 } else { 0 }, "{}", unit);
    }

    #[test]
    fn any_manifest_s_walls_are_its_unit_s_in_their_order(program in installable()) {
        let lines: Vec<String> = program.walls().lines();
        let unit = unit_written_from(&program);
        prop_assert!(in_order(&unit, &lines).is_ok(), "{unit}");
    }
}

#[test]
fn the_measure_sees_each_widening_as_wider() {
    // The measure itself, held to a case for each of its parts where one
    // side is plainly wider: without it, a measure that saw nothing would
    // let every case of the property pass.
    // Bounded at the widest a unit says, as every program that runs beyond
    // its start is bounded (decision 0411 item 8).
    let nothing = ProgramManifest {
        start: vec!["/usr/lib/atomos/thing".to_owned()],
        limits: Limits {
            memory: Some(Memory::Throttled(1 << 40)),
            tasks: Some(1 << 20),
            ..Limits::default()
        },
        ..ProgramManifest::new("thing", "A thing that runs")
    };
    let narrow = Exposure::of(&unit_written_from(&nothing));
    let wider = [
        ProgramManifest {
            network: Network::Internet,
            ..nothing.clone()
        },
        ProgramManifest {
            capabilities: vec![Capability::BindPrivilegedPort],
            ..nothing.clone()
        },
        ProgramManifest {
            devices: vec![Device::Tunnel],
            ..nothing.clone()
        },
        ProgramManifest {
            helpers: Helpers::Confined,
            ..nothing.clone()
        },
        // The clock's discipline read: ProtectClock= left out, @clock let.
        ProgramManifest {
            clock: ClockAccess::Read,
            ..nothing.clone()
        },
        // Its namespaces narrowed to a list, its baseline lifted in part.
        nothing.clone().excepted(Exception::Browser),
        ProgramManifest {
            directories: Directories {
                group_access: GroupAccess::Read,
                ..Directories::default()
            },
            ..nothing.clone()
        },
        ProgramManifest {
            user: User::Fixed("atomos-thing".to_owned()),
            ..nothing.clone()
        },
        taken(ProgramManifest {
            writable: vec!["/srv/a".to_owned()],
            ..nothing.clone()
        }),
    ];
    for (index, program) in wider.iter().enumerate() {
        let wide = Exposure::of(&unit_written_from(program));
        assert!(narrow.at_most(&wide), "{index}: {narrow:#?}\n{wide:#?}");
        assert!(!wide.at_most(&narrow), "{index}: {wide:#?}");
    }
    // A ceiling said is narrower than none, and a lower one narrower still.
    let ceiling = |memory: &str, tasks| {
        Exposure::of(&unit_written_from(&ProgramManifest {
            limits: Limits {
                memory: Some(Memory::Throttled(bytes(memory))),
                tasks: Some(tasks),
                ..Limits::default()
            },
            ..nothing.clone()
        }))
    };
    let (low, high) = (ceiling("64M", 4), ceiling("1G", 64));
    assert!(low.at_most(&high) && high.at_most(&narrow));
    assert!(!high.at_most(&low) && !narrow.at_most(&high));
}

#[test]
fn the_measure_reads_a_wall_left_unsaid_as_the_widest() {
    // systemd reads a unit without `RestrictAddressFamilies=`,
    // `CapabilityBoundingSet=`, `RestrictNamespaces=` or `UMask=` as
    // allowing every family, keeping every capability, making every
    // namespace and masking `0022`: the measure must too, or a writer that
    // dropped the line would pass for a narrower one.
    let said = unit_written_from(&ProgramManifest {
        start: vec!["/usr/lib/atomos/thing".to_owned()],
        limits: Limits::throttled(1 << 20, 4),
        ..ProgramManifest::new("thing", "A thing that runs")
    });
    for directive in [
        "RestrictAddressFamilies=",
        "CapabilityBoundingSet=",
        "RestrictNamespaces=",
        "UMask=",
        "ProtectSystem=",
    ] {
        let unsaid = said
            .lines()
            .filter(|line| !line.starts_with(directive))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            Exposure::of(&said).at_most(&Exposure::of(&unsaid)),
            "{directive}"
        );
        assert!(
            !Exposure::of(&unsaid).at_most(&Exposure::of(&said)),
            "{directive}"
        );
    }
}

#[test]
fn the_narrowings_move_down_an_order_of_networks() {
    for network in NETWORKS {
        assert!(covers(network, network), "{network:?} covers itself");
        assert!(covers(network, Network::None), "{network:?} covers none");
    }
    for (wider, narrower) in [
        (Network::Internet, Network::Unix),
        (Network::Link, Network::Unix),
        (Network::Unix, Network::None),
        (Network::Internet, Network::Interfaces),
        (Network::Kernel, Network::Interfaces),
        (Network::KernelAndUnix, Network::Kernel),
        (Network::KernelAndUnix, Network::Unix),
        (Network::KernelUnixAndFrames, Network::KernelAndUnix),
    ] {
        assert!(covers(wider, narrower), "{wider:?} covers {narrower:?}");
        assert!(
            !covers(narrower, wider),
            "{narrower:?} does not cover {wider:?}"
        );
    }
    // A network namespace of its own is narrower than the machine's, so
    // one that keeps it covers nothing that leaves it.
    assert!(!covers(Network::None, Network::Interfaces));
    assert!(!covers(Network::Internet, Network::Kernel));
}

/// A program of atomos's own whose code applies a changed configuration
/// (`atomos_programs::Change::AppliedConfiguration`) and does no act of the
/// owner's: the table's form of a crate that declares
/// `changes = ["applied-configuration"]` alone.
const APPLYING: atomos_programs::Program = atomos_programs::Program {
    name: "atomos-applying",
    package: "atomos-applier",
    role: atomos_programs::Role::Service,
    path: "/usr/lib/atomos/atomos-applying",
    identifier: None,
    data: &[],
    desktop: false,
    set: None,
    needs: &[],
    recommends: &[],
    command: None,
    packages: &[],
    opens: &[],
    reach: atomos_programs::Reach::Carried,
    preview: None,
    plane: false,
    profile: "release",
    undumpable: false,
    opens_beneath: false,
    session: None,
    acts: &[],
    changes: &[atomos_programs::Change::AppliedConfiguration],
    holds_secrets: false,
};

/// The same program, whose crate declares the act of the owner's the
/// change is part of: a staged update applied.
const UPDATING: atomos_programs::Program = atomos_programs::Program {
    acts: &[atomos_programs::Act::StagedUpdate],
    ..APPLYING
};

/// Requirement: a unit is laid for a program that applies a changed
/// configuration only where its crate declares an act of the owner's
/// closed list (CONTRIBUTING §3, "A state is set once"; §11e, "What runs
/// by itself"; D-20261226-1701, D-20261223-0423-2): a boot, a timer and
/// every other start of a unit is the machine's, never a person's command.
/// Technique: state transition -- one program, without its act and with
/// it, started by a boot and started by nothing but the bus. Oracle:
/// CONTRIBUTING's table "What runs by itself", whose rows are
/// `atomos_programs::Act::ALL`.
#[test]
fn a_program_that_applies_a_changed_configuration_is_laid_only_with_an_act_of_the_owner_s() {
    let service = |program: &'static atomos_programs::Program, wanted: bool| {
        let manifest = ProgramManifest::new("atomos-applying", "A thing that applies")
            .program(program, &[])
            .bounded(Limits::throttled(1 << 20, 4));
        let service = Service::declared(manifest);
        if wanted {
            service.at_boot(Stage::MultiUser, "a test's reason")
        } else {
            service
        }
    };
    for wanted in [true, false] {
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        let said = atomos_modules::systemd::install(
            &mut rootfs,
            atomos_modules::systemd::ID,
            &service(&APPLYING, wanted),
        )
        .expect_err("no act allows the change")
        .to_string();
        assert!(
            said.contains(
                "atomos-applying (crate atomos-applier) declares `applied-configuration` in its \
                 `changes` -- its code's calls granted `applied configuration: ` (C-STATE-1) -- \
                 and no act of the owner's"
            ) && atomos_programs::Act::ALL
                .iter()
                .all(|act| said.contains(act.word())),
            "{said}"
        );
        assert!(!rootfs.exists("/etc/systemd/system/atomos-applying.service"));
        let unit = unit_of(&service(&UPDATING, wanted));
        assert!(
            unit.lines()
                .any(|line| line == "ExecStart=/usr/lib/atomos/atomos-applying"),
            "{unit}"
        );
    }
    assert_eq!(
        service(&UPDATING, true).program.acts(),
        &[atomos_programs::Act::StagedUpdate]
    );
    assert_eq!(
        service(&APPLYING, true).program.changes(),
        &[atomos_programs::Change::AppliedConfiguration]
    );
    assert_eq!(
        ProgramManifest::new("thing", "A thing")
            .running(&["/usr/bin/thing"])
            .acts(),
        &[]
    );
}
