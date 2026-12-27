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
    Capability, ClockAccess, Device, Exception, Group, GroupAccess, Helpers, Mounting, Network,
    PersonBus, ProgramManifest, Root, Screen, Session, SystemCalls, User, Walls, facts,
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
                Exception::Authority,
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
                        Mounting::OwnNamespace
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

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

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
