// SPDX-License-Identifier: Apache-2.0

//! What the walls compiler writes for any manifest (§7, §5d rule 41): each
//! line a directive the shipped systemd knows in a service's `[Service]`
//! ([`facts::systemd_knows`]) -- a wall said with one it does not know would
//! be read past with a warning, and missing with no error -- and the lines
//! in their one order: what it reaches, its session's, then the baseline as
//! it holds the program. Whether a narrower manifest gives a narrower unit
//! is the unit writer's property, held over the whole unit it writes
//! (`atomos-modules`, `tests/systemd_manifest.rs`).

use std::net::{IpAddr, Ipv4Addr};

use atomos_ip_address::Prefix;
use atomos_program_manifest::{
    Access, AddressFamily, Capability, ClockAccess, Device, Exception, Group, GroupAccess, Handed,
    Helpers, Kind, Mounting, Network, Observed, PersonBus, ProgramManifest, Root, Rule, Screen,
    Session, SocketType, SystemCalls, User, Walls, facts,
};
use proptest::prelude::*;
use proptest::sample::{select, subsequence};

/// The local networks of a reach held to them.
const LOCAL_NETWORKS: [Prefix; 1] = [Prefix::block(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8)];

/// The multicast DNS group of IPv4.
const MDNS: [Group; 1] = [Group::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)))];

/// What any manifest reaches: its network, whether it asks the kernel over
/// netlink, its capabilities, its devices and the calls it is refused.
fn any_reach() -> impl Strategy<
    Value = (
        Network,
        bool,
        Vec<Capability>,
        Vec<Device>,
        Vec<SystemCalls>,
    ),
> {
    (
        select(vec![
            Network::None,
            Network::Unix,
            Network::Internet,
            Network::Interfaces,
            Network::Kernel,
            Network::KernelAndUnix,
            Network::KernelUnixAndFrames,
            Network::Link,
            Network::Ipv4,
            Network::Loopback,
            Network::Local {
                networks: &LOCAL_NETWORKS,
                groups: &MDNS,
            },
        ]),
        any::<bool>(),
        subsequence(
            vec![
                Capability::BindPrivilegedPort,
                Capability::ManageNetwork,
                Capability::Administer,
                Capability::SetClock,
                Capability::WakeAlarm,
                Capability::RaisePriority,
            ],
            0..=6,
        ),
        subsequence(
            vec![
                Device::Tunnel,
                Device::Zfs,
                Device::Slot("a"),
                Device::Disks,
                Device::PtpClocks,
                Device::Framebuffer,
            ],
            0..=6,
        ),
        subsequence(
            vec![
                SystemCalls::Mount,
                SystemCalls::Privileged,
                SystemCalls::Resources,
            ],
            0..=3,
        ),
    )
}

/// Any manifest, its walls' every input drawn: none of them refused here,
/// which is the unit writer's to do.
fn any_program() -> impl Strategy<Value = ProgramManifest> {
    (
        any_reach(),
        (
            any::<bool>(),
            any::<bool>(),
            proptest::option::of(select(vec![
                Exception::Browser,
                Exception::PacketFilter,
                Exception::PacketFilterTable,
                Exception::RealtimeGrant,
            ])),
            select(vec![
                User::Dynamic,
                User::Fixed("atomos-thing".to_owned()),
                User::Root(Root::Vault),
                User::Root(Root::Storage),
                User::Root(Root::JournalRetention),
                User::Root(Root::Consoles),
            ]),
            select(vec![GroupAccess::None, GroupAccess::Read]),
            any::<bool>(),
            proptest::option::of(select(vec![Screen::Text, Screen::NodesFromLogind])),
            select(vec![ClockAccess::Closed, ClockAccess::Read]),
        ),
    )
        .prop_map(
            |(
                (network, netlink, capabilities, devices, refused_calls),
                (confined, private_devices, exception, user, group_access, mounts, screen, clock),
            )| {
                let mut program = ProgramManifest {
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
                    session: screen.map(|screen| Session {
                        pam: "thing".to_owned(),
                        console: 3,
                        screen,
                    }),
                    person_bus: screen.map(|_| PersonBus {
                        uid: 1000,
                        at: "/run/thing/bus".to_owned(),
                    }),
                    ..ProgramManifest::new("thing", "A thing that runs")
                };
                program.directories.group_access = group_access;
                program
            },
        )
}

/// Any manifest with what it writes and is started with drawn beside its
/// walls' inputs -- its directories, its writable paths, how it tells its
/// manager it is up --, and any trace of it.
fn any_profiled() -> impl Strategy<Value = (ProgramManifest, Vec<Observed>)> {
    (
        any_program(),
        subsequence(vec!["thing".to_owned(), "other".to_owned()], 0..=2),
        subsequence(vec!["thing".to_owned()], 0..=1),
        subsequence(vec!["/efi".to_owned(), "-/var/lib/other".to_owned()], 0..=2),
        (
            subsequence(
                vec!["/etc/thing.conf".to_owned(), "-/srv/shared".to_owned()],
                0..=2,
            ),
            subsequence(vec!["thing".to_owned()], 0..=1),
        ),
        select(vec![Kind::Simple, Kind::Notify, Kind::Oneshot, Kind::Act]),
        subsequence(
            vec![
                Observed::Read("/etc/nsswitch.conf".to_owned()),
                Observed::Read("/usr/share/zoneinfo/Etc/UTC".to_owned()),
                Observed::Executed("/usr/sbin/zpool".to_owned()),
                Observed::Executed("/usr/bin/dash".to_owned()),
                Observed::Connected("/run/dbus/system_bus_socket".to_owned()),
            ],
            0..=5,
        ),
    )
        .prop_map(
            |(mut program, state, runtime, writable, (readable, configuration), kind, observed)| {
                program.directories.state = state;
                program.directories.runtime = runtime;
                program.writable = writable;
                program.readable = readable;
                program.directories.configuration = configuration;
                program.kind = kind;
                (program.running(&["/usr/sbin/thingd"]), observed)
            },
        )
}

/// Where `program`'s unit lets it read beside where it writes, read from
/// its manifest as systemd.exec(5) reads each directive: its readable
/// paths and its configuration directories, each with what lies beneath.
fn read_by_its_unit(program: &ProgramManifest) -> Vec<(String, bool)> {
    program
        .readable
        .iter()
        .map(|path| (path.trim_start_matches('-').to_owned(), true))
        .chain(
            program
                .directories
                .configuration
                .iter()
                .map(|name| (format!("/etc/{name}"), true)),
        )
        .collect()
}

/// Where `program`'s unit lets it write, read from its manifest as
/// systemd.exec(5) reads each directive -- its state and runtime
/// directories, its writable paths, the baseline's temporary file
/// systems, the pseudo devices it writes, and the socket it tells its
/// manager on --, each a path and whether what lies beneath it is in too.
fn written_by_its_unit(program: &ProgramManifest) -> Vec<(String, bool)> {
    let state = if program.user == User::Dynamic {
        "/var/lib/private"
    } else {
        "/var/lib"
    };
    let mut places: Vec<(String, bool)> = Vec::new();
    places.extend(
        program
            .directories
            .state
            .iter()
            .map(|name| (format!("{state}/{name}"), true)),
    );
    places.extend(
        program
            .directories
            .runtime
            .iter()
            .map(|name| (format!("/run/{name}"), true)),
    );
    places.extend(
        program
            .writable
            .iter()
            .map(|path| (path.trim_start_matches('-').to_owned(), true)),
    );
    places.extend(["/tmp", "/var/tmp", "/dev/shm"].map(|path| (path.to_owned(), true)));
    places.extend(["/dev/null", "/dev/full"].map(|path| (path.to_owned(), false)));
    if program.kind.tells_its_manager() || program.kept_descriptors.is_some() {
        places.push(("/run/systemd/notify".to_owned(), false));
    }
    places
}

/// Whether `path` -- a rule's -- is one of `places` or, where a place's
/// beneath is in, the directory itself or what lies beneath it.
fn within(places: &[(String, bool)], path: &str) -> bool {
    places.iter().any(|(place, beneath)| {
        path == place
            || (*beneath
                && path
                    .strip_prefix(place.as_str())
                    .is_some_and(|rest| rest == "/" || rest == "/**"))
    })
}

/// What every program reads before its first instruction of its own, as
/// `ld.so(8)` and the C library read it on an amd64 image, and the pseudo
/// devices `DevicePolicy=closed` gives every unit (systemd.resource-control(5)).
const EVERY_PROGRAM_READS: &[&str] = &[
    "/etc/ld.so.cache",
    "/usr/lib/x86_64-linux-gnu/**",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
];

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: STD-SEC-38, M4.9. Technique: property. Oracle: specification.
    ///
    /// The profile never allows more than the unit's description and the
    /// recorded trace (Q-576, "one source"): it writes where the unit lets
    /// it and on the devices it is granted, executes what the trace saw it
    /// execute, holds the capabilities of its unit's bounding set exactly,
    /// reads what the unit and the trace name and what every program reads,
    /// connects to what the trace saw it connect to, opens sockets of its
    /// unit's families -- and of a local one the stream its manager hands
    /// it and the socket it tells its manager on --, mounts only in a
    /// namespace of its own, and reads another's process only where its
    /// unit shows it others' (no `ProtectProc=` among its lines).
    #[test]
    fn a_profile_allows_no_more_than_its_unit_s_description_and_its_trace(
        (program, observed) in any_profiled(),
    ) {
        let profile = program
            .profile(&Handed::default(), &observed)
            .expect("every drawn path is sayable");
        let places = written_by_its_unit(&program);
        // A device it is granted, or the console of a session in text.
        let devices = !program.devices.is_empty() || program.session.is_some();
        let traced = |kind: fn(&Observed) -> Option<&String>| -> Vec<&String> {
            observed.iter().filter_map(kind).collect()
        };
        let executed = traced(|access| match access {
            Observed::Executed(path) => Some(path),
            _ => None,
        });
        let read = traced(|access| match access {
            Observed::Read(path) => Some(path),
            _ => None,
        });
        let connected = traced(|access| match access {
            Observed::Connected(path) => Some(path),
            _ => None,
        });
        let families = program.walls().families();
        let others = !program
            .walls()
            .lines()
            .iter()
            .any(|line| line.starts_with("ProtectProc="));
        let notifies = places.iter().any(|(place, _)| place == "/run/systemd/notify");
        let mut capabilities: Vec<String> = profile
            .rules()
            .filter_map(|rule| match rule {
                Rule::Capability(name) => Some(format!("CAP_{}", name.to_uppercase())),
                _ => None,
            })
            .collect();
        let mut bounding: Vec<String> = program
            .capabilities
            .iter()
            .flat_map(|capability| capability.directive().split(' '))
            .map(ToOwned::to_owned)
            .collect();
        capabilities.sort();
        bounding.sort();
        bounding.dedup();
        prop_assert_eq!(capabilities, bounding);
        for grant in &profile.grants {
            for rule in &grant.rules {
                match rule {
                    Rule::File { path, access, .. } if access.writes() => {
                        let device = devices
                            && grant.because.starts_with("DeviceAllow=")
                            && path.starts_with("/dev/");
                        let connects = *access == Access::WriteOnly && connected.contains(&path);
                        prop_assert!(
                            within(&places, path) || device || connects,
                            "{path} written: {:#?}",
                            profile.grants
                        );
                    }
                    Rule::File { path, access, .. } if access.executes() => {
                        prop_assert!(executed.contains(&path), "{path} executed");
                    }
                    Rule::File { owner, path, .. } if path.starts_with("/proc/") => {
                        prop_assert!(*owner || others, "{path} read of others' processes");
                    }
                    Rule::File { path, .. } => {
                        // A device's node, and of ZFS's control node what
                        // libzfs reads of its module before it opens it.
                        let device = devices
                            && grant.because.starts_with("DeviceAllow=")
                            && (path.starts_with("/dev/")
                                || (program.devices.contains(&Device::Zfs)
                                    && path.starts_with("/sys/module/zfs/")));
                        prop_assert!(
                            within(&places, path)
                                || within(&read_by_its_unit(&program), path)
                                || read.contains(&path)
                                || EVERY_PROGRAM_READS.contains(&path.as_str())
                                || *path == "/usr/sbin/thingd"
                                || device,
                            "{path} read: {:#?}",
                            profile.grants
                        );
                    }
                    Rule::Network { family, kind } => prop_assert!(
                        families.contains(family)
                            || (*family == AddressFamily::Unix
                                && (*kind == SocketType::Stream
                                    || (*kind == SocketType::Dgram && notifies))),
                        "{family:?} {kind:?} beside {families:?}"
                    ),
                    Rule::Unix | Rule::Dbus => {
                        prop_assert!(families.contains(&AddressFamily::Unix));
                    }
                    // Only where it mounts, and only directly beneath the
                    // directory its manifest names.
                    Rule::Mount { at, .. } | Rule::Umount { at } => {
                        prop_assert_eq!(program.mounting, Mounting::OwnNamespace { beneath: "/tmp" });
                        prop_assert_eq!(at, "/tmp/*/");
                    }
                    Rule::TraceRead => prop_assert!(others, "{:?}", program.user),
                    // Only where its manifest says it reaches what no mount
                    // of its namespace holds.
                    Rule::Disconnected => prop_assert!(program.disconnected.is_some()),
                    // Only for one that mounts for the machine.
                    Rule::Deny { .. } => {
                        let machine_s = matches!(program.mounting, Mounting::TheMachines { .. });
                        prop_assert!(machine_s, "{:?}", program.mounting);
                    }
                    Rule::Capability(_)
                    | Rule::ReadBy
                    | Rule::SignalFromItsManager
                    | Rule::SignalWithin => {}
                }
            }
        }
    }

    /// Verifies: STD-SEC-38, M4.9. Technique: property. Oracle: specification.
    ///
    /// Every profile is one text the parser reads as one profile: the ABI,
    /// then the profile of the program's name, each line inside it a
    /// comment or a rule ending with a comma.
    #[test]
    fn every_profile_s_text_is_one_profile_of_comments_and_rules(
        (program, observed) in any_profiled(),
    ) {
        let text = program
            .profile(&Handed::default(), &observed)
            .expect("every drawn path is sayable")
            .text();
        let header = format!("abi <{}>,\n\nprofile \"thing\" {{\n", atomos_program_manifest::ABI);
        let (_, inside) = text.split_once(&header).expect("the ABI and the profile");
        let inside = inside.strip_suffix("}\n").expect("closed once");
        for line in inside.lines() {
            prop_assert!(
                line.starts_with("  # ") || (line.starts_with("  ") && line.ends_with(',')),
                "{line:?}"
            );
        }
    }

    #[test]
    fn every_wall_a_manifest_compiles_to_is_a_directive_the_shipped_systemd_knows(
        program in any_program(),
    ) {
        for line in program.walls().lines() {
            if line.starts_with('#') {
                continue;
            }
            let (directive, _) = line.split_once('=').expect("a directive's line");
            prop_assert!(
                Walls::directives().any(|said| said == directive),
                "{line} is not among the directives walls say (Walls::directives)"
            );
            prop_assert!(
                facts::systemd_knows("Service", directive),
                "{line} is not a directive {} knows in [Service]",
                facts::SYSTEMD
            );
        }
    }

    #[test]
    fn a_manifest_s_walls_are_its_reach_its_session_s_and_its_baseline_in_order(
        program in any_program(),
    ) {
        let walls = program.walls();
        let (reach, decided) = (walls.reach(), walls.decided());
        let lines = walls.lines();
        prop_assert!(lines.starts_with(&reach), "{lines:#?}");
        prop_assert!(lines.ends_with(&decided), "{lines:#?}");
        // Between them its session's alone: a `/dev` of its own, with its
        // console in it for a session in text -- a compositor's is its
        // holder's (decision 0293, rule 2) -- and nothing for a program
        // that has none.
        let between = &lines[reach.len()..lines.len() - decided.len()];
        match &program.session {
            Some(session) => {
                let first = match session.screen {
                    Screen::Text => format!("DeviceAllow=/dev/tty{} rw", session.console),
                    Screen::NodesFromLogind => "PrivateDevices=yes".to_owned(),
                };
                prop_assert_eq!(between.first(), Some(&first));
            }
            None => prop_assert!(between.is_empty(), "{between:#?}"),
        }
    }
}

#[test]
fn the_shipped_systemd_is_the_recorded_one_and_knows_its_own_directives_alone() {
    assert!(
        facts::SYSTEMD.starts_with("systemd 257 ("),
        "{}",
        facts::SYSTEMD
    );
    for (section, directive) in [
        ("Service", "PrivatePIDs"),
        ("Service", "RestartSteps"),
        ("Service", "SystemCallFilter"),
        ("Unit", "ConditionPathExists"),
        ("Unit", "Description"),
        ("Socket", "ListenSequentialPacket"),
        ("Timer", "OnCalendar"),
        ("Install", "WantedBy"),
        // The reader's own, which systemd reads past by design.
        ("Service", "X-AtomosLeavesNothing"),
    ] {
        assert!(
            facts::systemd_knows(section, directive),
            "{directive}= in [{section}]"
        );
    }
    for (section, directive) in [
        // A timer's, said in a service: systemd reads it in no other.
        ("Service", "OnCalendar"),
        // A condition mistyped, which systemd would read past.
        ("Unit", "ConditionPathExist"),
        // Not among 257's directives.
        ("Service", "PrivateBPF"),
        // A section systemd 257 has none of.
        ("Nothing", "Description"),
        // A section's name is no directive.
        ("Unit", "[Service]"),
    ] {
        assert!(
            !facts::systemd_knows(section, directive),
            "{directive}= in [{section}]"
        );
    }
    // A section's directives, as the dump prints them: an automount's
    // four, and none of a section systemd 257 has none of.
    assert_eq!(
        facts::systemd_directives("Automount").collect::<Vec<_>>(),
        ["Where", "ExtraOptions", "DirectoryMode", "TimeoutIdleSec"]
    );
    assert_eq!(facts::systemd_directives("Nothing").count(), 0);
    // Each directive's form as the dump prints it, by its section: a
    // command line, a listener, a list, a scalar; none of a directive or a
    // section systemd 257 has none of.
    for (section, directive, form) in [
        ("Service", "ExecStart", Some("PATH [ARGUMENT [...]]")),
        ("Socket", "ExecStopPre", Some("PATH [ARGUMENT [...]]")),
        ("Socket", "ListenUSBFunction", Some("SOCKET [...]")),
        ("Service", "ReadWriteDirectories", Some("PATH [...]")),
        ("Service", "ExecSearchPath", Some("PATH")),
        ("Service", "OnCalendar", None),
        ("Nothing", "Description", None),
    ] {
        assert_eq!(
            facts::systemd_form(section, directive),
            form,
            "{directive}= in [{section}]"
        );
    }
    assert_eq!(
        facts::systemd_forms("Automount").collect::<Vec<_>>(),
        [
            ("Where", "PATH"),
            ("ExtraOptions", "STRING"),
            ("DirectoryMode", "MODE"),
            ("TimeoutIdleSec", "OTHER")
        ]
    );
}
