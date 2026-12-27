// SPDX-License-Identifier: Apache-2.0

//! The compiler of a program's walls, held to what systemd's manuals say
//! each directive does: a manifest at the closed end gives the whole
//! baseline and nothing else; each grant opens exactly its own line; a
//! program whose helpers confine themselves is allowed the calls that do
//! it; and the claims are the unit's wall lines, in their order, without
//! the comments.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_ip_address::Prefix;
use atomos_program_manifest::{
    AddressFamily, BASELINE, Capability, ClockAccess, Device, Exception, Group, GroupAccess,
    Helpers, Kind, Mounting, Network, PersonBus, PersonsOwn, ProgramManifest, RENDER_NODES,
    Restart, Root, Screen, Session, SessionEnvironment, SystemCalls, User, facts,
};

/// A program that asks for nothing.
fn plain() -> ProgramManifest {
    ProgramManifest::new("thing", "A thing that runs")
}

/// The baseline as a program's unit says it, each directive's lines as
/// `said` gives them: what a case lifts, narrows or adds, written out in
/// full rather than looked for.
fn baseline_as(said: impl Fn(&str, &str) -> Vec<String>) -> Vec<String> {
    BASELINE
        .iter()
        .flat_map(|(directive, value)| said(directive, value))
        .collect()
}

/// A baseline directive's line, as it stands.
fn kept(directive: &str, value: &str) -> Vec<String> {
    vec![format!("{directive}={value}")]
}

/// The lines of `lines` that set `directive`, each value as written.
fn values<'a>(lines: &'a [String], directive: &str) -> Vec<&'a str> {
    let prefix = format!("{directive}=");
    lines
        .iter()
        .filter_map(|line| line.strip_prefix(prefix.as_str()))
        .collect()
}

#[test]
fn a_program_that_asks_for_nothing_gets_the_whole_baseline_and_reaches_nothing() {
    let program = plain();
    let walls = program.walls();
    assert_eq!(
        walls.reach(),
        [
            "PrivateNetwork=yes",
            "IPAddressDeny=any",
            "RestrictAddressFamilies=none",
            "CapabilityBoundingSet=",
        ]
    );
    let decided: Vec<String> = BASELINE
        .iter()
        .map(|(directive, value)| format!("{directive}={value}"))
        .collect();
    assert_eq!(walls.decided(), decided);
}

#[test]
fn the_baseline_closes_what_section_12_names_and_allows_the_service_set() {
    for (directive, value) in [
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "strict"),
        ("SystemCallFilter", "@system-service memfd_secret"),
        ("SystemCallErrorNumber", "EPERM"),
        ("MemoryDenyWriteExecute", "yes"),
        ("DevicePolicy", "closed"),
        ("UMask", "0077"),
    ] {
        assert!(
            BASELINE.contains(&(directive, value)),
            "the baseline says {directive}={value}"
        );
    }
}

#[test]
fn a_program_whose_helpers_confine_themselves_is_allowed_the_calls_that_do_it() {
    let program = ProgramManifest {
        helpers: Helpers::Confined,
        refused_calls: vec![SystemCalls::Privileged],
        ..plain()
    };
    let decided = program.walls().decided();
    let filters = values(&decided, "SystemCallFilter");
    // Added to the allow list the baseline begins, and before what is
    // refused: systemd reads the lines in order (systemd.exec(5)).
    assert_eq!(
        filters,
        ["@system-service memfd_secret", "@sandbox", "~@privileged"]
    );
    assert_eq!(Helpers::SANDBOX, "@sandbox");
    assert_eq!(
        values(&plain().walls().decided(), "SystemCallFilter"),
        ["@system-service memfd_secret"]
    );
}

/// The local networks and groups of a reach held to them, as the scan
/// service's are (decision 0224).
const LOCAL_NETWORKS: [Prefix; 2] = [
    Prefix::block(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    Prefix::block(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
];

/// The multicast DNS group of IPv4, as a browse asks at it.
const MDNS: [Group; 1] = [Group::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)))];

// Requirement: a program held to the local networks reaches IP's families
// in the machine's namespace, every address refused but its networks' and
// its groups', each written as systemd reads it (decision 0224). Technique:
// the one case against the internet's reach. Oracle:
// systemd.resource-control(5) (`IPAddressDeny=`, `IPAddressAllow=`).
#[test]
fn a_reach_held_to_the_local_networks_allows_their_addresses_alone() {
    let network = Network::Local {
        networks: &LOCAL_NETWORKS,
        groups: &MDNS,
    };
    let reach = ProgramManifest { network, ..plain() }.walls().reach();
    assert_eq!(
        values(&reach, "RestrictAddressFamilies"),
        ["AF_UNIX AF_INET AF_INET6"]
    );
    assert_eq!(values(&reach, "IPAddressDeny"), ["any"]);
    assert_eq!(
        values(&reach, "IPAddressAllow"),
        ["192.168.0.0/16 fe80::/10 224.0.0.251"]
    );
    assert!(!reach.contains(&"PrivateNetwork=yes".to_owned()));
    assert!(network.reaches_ip());
    assert!(!network.namespaced());
    let internet = ProgramManifest {
        network: Network::Internet,
        ..plain()
    }
    .walls()
    .reach();
    assert_eq!(values(&internet, "IPAddressAllow"), Vec::<&str>::new());
}

// Requirement: a program held to the machine's own loopback reaches IPv4
// in the machine's namespace, every address refused but the loopback's
// (roadmap M5.244: the updater's admission asks the cluster's etcd on the
// server alone). Technique: the one case. Oracle:
// systemd.resource-control(5) (`IPAddressDeny=`, `IPAddressAllow=`).
#[test]
fn a_reach_held_to_the_loopback_allows_its_addresses_alone() {
    let reach = ProgramManifest {
        network: Network::Loopback,
        ..plain()
    }
    .walls()
    .reach();
    assert_eq!(
        values(&reach, "RestrictAddressFamilies"),
        ["AF_UNIX AF_INET"]
    );
    assert_eq!(values(&reach, "IPAddressDeny"), ["any"]);
    assert_eq!(values(&reach, "IPAddressAllow"), ["127.0.0.0/8"]);
    assert!(!reach.contains(&"PrivateNetwork=yes".to_owned()));
    assert!(Network::Loopback.reaches_ip());
}

#[test]
fn each_network_opens_its_own_families_and_its_namespace_and_addresses_follow() {
    let cases = [
        (Network::None, "none", true, true),
        (Network::Unix, "AF_UNIX", true, true),
        (Network::Internet, "AF_UNIX AF_INET AF_INET6", false, false),
        (Network::Interfaces, "none", false, true),
        (Network::Kernel, "AF_NETLINK", false, true),
        (Network::Links, "AF_UNIX AF_NETLINK", false, true),
        (Network::Link, "AF_UNIX AF_INET AF_PACKET", false, false),
        (Network::Ipv4, "AF_UNIX AF_INET", false, false),
        (Network::KernelAndUnix, "AF_UNIX AF_NETLINK", true, true),
    ];
    for (network, families, private, no_address) in cases {
        let reach = ProgramManifest { network, ..plain() }.walls().reach();
        assert_eq!(
            values(&reach, "RestrictAddressFamilies"),
            [families],
            "{network:?}"
        );
        assert_eq!(
            reach.contains(&"PrivateNetwork=yes".to_owned()),
            private,
            "{network:?}"
        );
        assert_eq!(
            reach.contains(&"IPAddressDeny=any".to_owned()),
            no_address,
            "{network:?}"
        );
        assert_eq!(network.namespaced(), private);
        assert_eq!(network.reaches_ip(), !no_address);
    }
}

#[test]
fn netlink_is_added_to_what_the_network_opens_and_said_once() {
    let program = ProgramManifest {
        network: Network::Internet,
        netlink: true,
        ..plain()
    };
    assert_eq!(
        values(&program.walls().reach(), "RestrictAddressFamilies"),
        ["AF_UNIX AF_INET AF_INET6 AF_NETLINK"]
    );
    // A family already open is not said twice, and `none` gives way: a
    // session on the screen opens a local socket and netlink whatever it
    // reaches.
    let on_screen = |network| ProgramManifest {
        network,
        session: Some(session(Screen::NodesFromLogind)),
        ..plain()
    };
    assert_eq!(
        on_screen(Network::Unix).walls().families(),
        [AddressFamily::Unix, AddressFamily::Netlink]
    );
    assert_eq!(
        on_screen(Network::Internet).walls().families(),
        [
            AddressFamily::Unix,
            AddressFamily::Inet,
            AddressFamily::Inet6,
            AddressFamily::Netlink
        ]
    );
    let asking = ProgramManifest {
        netlink: true,
        ..plain()
    };
    assert_eq!(
        values(&asking.walls().reach(), "RestrictAddressFamilies"),
        ["AF_NETLINK"]
    );
}

/// Requirement (decision 0220, D-20261223-0822): a program of a person's
/// session talks on the person's bus, a local socket, whatever else it
/// reaches -- the sound stack's session manager hears udev by netlink in
/// the machine's namespace and talks on the bus. Technique: partition by
/// network, with and without the person's own. Oracle: the person's bus is
/// a socket bound to a path (dbus-daemon(1)), opened as `AF_UNIX`.
#[test]
fn a_program_of_a_person_s_session_opens_a_local_socket_beside_its_network_s() {
    let own = |network| ProgramManifest {
        network,
        user: User::Fixed("ada".to_owned()),
        persons_own: Some(PersonsOwn {
            uid: 1000,
            home: "/home/ada".to_owned(),
            places: &[],
        }),
        ..plain()
    };
    assert_eq!(
        own(Network::Kernel).walls().families(),
        [AddressFamily::Netlink, AddressFamily::Unix]
    );
    assert_eq!(own(Network::Unix).walls().families(), [AddressFamily::Unix]);
    assert_eq!(own(Network::None).walls().families(), [AddressFamily::Unix]);
    // The control: without the person's own, the kernel's view alone.
    let kernel = ProgramManifest {
        network: Network::Kernel,
        ..plain()
    };
    assert_eq!(kernel.walls().families(), [AddressFamily::Netlink]);
}

/// Requirement (01-sessionunits item 4): the session's environment is one
/// typed list, each variable once, in a fixed order. Technique: one list
/// read back whole. Oracle: the variables' own documents --
/// `WAYLAND_DISPLAY` (wayland-client), `XDG_SESSION_TYPE` (`pam_systemd(8)`),
/// `GSETTINGS_SCHEMA_DIR` (GIO's `GSettingsSchemaSource`) and
/// `GST_PLUGIN_FEATURE_RANK` (GStreamer's running guide).
#[test]
fn the_session_s_environment_says_each_variable_once_in_its_order() {
    let session = SessionEnvironment {
        display: "/run/desk/wayland-1".to_owned(),
        schemas: "/usr/share/schemas".to_owned(),
        decoder_ranks: "vp8dec:NONE".to_owned(),
    };
    assert_eq!(
        session
            .variables()
            .into_iter()
            .map(|(name, value)| (name.word().to_owned(), value))
            .collect::<Vec<_>>(),
        [
            ("WAYLAND_DISPLAY", "/run/desk/wayland-1"),
            ("XDG_SESSION_TYPE", "wayland"),
            ("GSETTINGS_SCHEMA_DIR", "/usr/share/schemas"),
            ("GST_PLUGIN_FEATURE_RANK", "vp8dec:NONE"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
    );
}

/// A session on console 2 through the PAM service `kiosk`, drawn by
/// `screen`.
fn session(screen: Screen) -> Session {
    Session {
        pam: "kiosk".to_owned(),
        console: 2,
        screen,
    }
}

#[test]
fn a_session_s_walls_hold_its_console_and_what_draws_on_it_between_reach_and_baseline() {
    // A text session's console the one device it opens, in a `/dev` of its
    // own; a compositor's `/dev` without its console, which its holder
    // holds (decision 0293, rule 2), its render nodes bound in where they
    // are; the person's bus read-only where it is given (systemd.exec(5),
    // BindPaths=).
    let text = ProgramManifest {
        session: Some(session(Screen::Text)),
        ..plain()
    };
    let walls = text.walls();
    let session_lines = [
        "DeviceAllow=/dev/tty2 rw",
        "PrivateDevices=yes",
        "BindPaths=/dev/tty2",
    ];
    let expected: Vec<String> = walls
        .reach()
        .into_iter()
        .chain(session_lines.map(str::to_owned))
        .chain(walls.decided())
        .collect();
    assert_eq!(walls.lines(), expected);

    let nodes: Vec<String> = (128..=191)
        .map(|number| format!("-/dev/dri/renderD{number}"))
        .collect();
    let compositor = ProgramManifest {
        session: Some(session(Screen::NodesFromLogind)),
        person_bus: Some(PersonBus {
            uid: 1000,
            at: "/run/kiosk/bus".to_owned(),
        }),
        ..plain()
    };
    let walls = compositor.walls();
    let expected: Vec<String> = walls
        .reach()
        .into_iter()
        .chain([
            "PrivateDevices=yes".to_owned(),
            format!("BindPaths={}", nodes.join(" ")),
            "Environment=MESA_SHADER_CACHE_DISABLE=true".to_owned(),
            "BindReadOnlyPaths=-/run/user/1000/bus:/run/kiosk/bus".to_owned(),
        ])
        .chain(walls.decided())
        .collect();
    assert_eq!(walls.lines(), expected);
    assert_eq!(RENDER_NODES, 128..=191);
    // And one with no session has its reach and its baseline alone.
    let program = plain();
    let walls = program.walls();
    let expected: Vec<String> = walls.reach().into_iter().chain(walls.decided()).collect();
    assert_eq!(walls.lines(), expected);
}

#[test]
fn every_address_family_is_named_and_numbered_as_the_kernel_does() {
    let expected = [
        ("AF_UNIX", 1),
        ("AF_INET", 2),
        ("AF_INET6", 10),
        ("AF_NETLINK", 16),
        ("AF_PACKET", 17),
        ("AF_PPPOX", 24),
    ];
    let said: Vec<(&str, u32)> = AddressFamily::ALL
        .iter()
        .map(|family| (family.word(), family.number()))
        .collect();
    assert_eq!(said, expected);
    for family in AddressFamily::ALL {
        assert_eq!(AddressFamily::named(family.word()), Some(family));
    }
    assert_eq!(AddressFamily::named("AF_CAN"), None);
}

#[test]
fn capabilities_are_bounded_and_given_once_each_in_one_order() {
    let all = [
        (Capability::BindPrivilegedPort, "CAP_NET_BIND_SERVICE"),
        (Capability::ManageNetwork, "CAP_NET_ADMIN"),
        (Capability::RawSocket, "CAP_NET_RAW"),
        (Capability::ChangeOwner, "CAP_CHOWN"),
        (Capability::SwitchUser, "CAP_SETUID CAP_SETGID"),
        (Capability::SetClock, "CAP_SYS_TIME"),
        (Capability::OverridePermissions, "CAP_DAC_OVERRIDE"),
        (Capability::SignalOthers, "CAP_KILL"),
        (Capability::WriteAudit, "CAP_AUDIT_WRITE"),
        (Capability::Administer, "CAP_SYS_ADMIN"),
        (Capability::ReachHardware, "CAP_SYS_RAWIO"),
        (Capability::ReadEverything, "CAP_DAC_READ_SEARCH"),
        (Capability::LoadPrograms, "CAP_BPF"),
        (Capability::WakeAlarm, "CAP_WAKE_ALARM"),
        (Capability::RaisePriority, "CAP_SYS_NICE"),
    ];
    for (capability, name) in all {
        assert_eq!(capability.directive(), name);
    }
    let program = ProgramManifest {
        capabilities: vec![
            Capability::SetClock,
            Capability::BindPrivilegedPort,
            Capability::SetClock,
        ],
        ..plain()
    };
    let reach = program.walls().reach();
    assert_eq!(
        values(&reach, "CapabilityBoundingSet"),
        ["CAP_NET_BIND_SERVICE CAP_SYS_TIME"]
    );
    assert_eq!(
        values(&reach, "AmbientCapabilities"),
        ["CAP_NET_BIND_SERVICE CAP_SYS_TIME"]
    );
}

#[test]
fn devices_are_allowed_one_line_each_and_a_slot_by_its_links() {
    let cases: [(Device, &[&str]); 12] = [
        (Device::Tunnel, &["/dev/net/tun rw"]),
        (Device::Virtualisation, &["/dev/kvm rw"]),
        (Device::Tpm, &["/dev/tpmrm0 rw"]),
        (Device::GraphicsCompute, &["/dev/dri/renderD128 rw"]),
        (Device::Zfs, &["/dev/zfs rw"]),
        (
            Device::Disks,
            &[
                "block-sd rw",
                "block-virtblk rw",
                "block-blkext rw",
                "block-mmc rw",
            ],
        ),
        (
            Device::DiskCommands,
            &[
                "block-sd r",
                "block-virtblk r",
                "block-blkext r",
                "block-mmc r",
            ],
        ),
        (Device::PtpClocks, &["char-ptp r"]),
        (Device::SerialLine, &["/dev/ttyS0 rw"]),
        (Device::Framebuffer, &["/dev/fb0 w"]),
        (Device::VerifiedSystem, &["block-device-mapper r"]),
        (Device::Slot("b"), &[]),
    ];
    for (device, lines) in cases {
        if let Device::Slot(slot) = device {
            assert_eq!(
                device.directives(),
                [
                    format!("{}/{slot} rw", facts::SLOT_LINKS),
                    format!("{}/{slot}-verity rw", facts::SLOT_LINKS),
                ]
            );
        } else {
            assert_eq!(device.directives(), lines, "{device:?}");
        }
    }
    assert_eq!(facts::SLOT_LINKS, "/dev/disk/atomos");
    // A device granted twice, and two words of different lines that admit
    // one of them alike: each line once.
    let program = ProgramManifest {
        devices: vec![
            Device::Zfs,
            Device::Word(&["char-alsa rw", "char-video4linux rw"]),
            Device::Tunnel,
            Device::Zfs,
            Device::Word(&["char-alsa rw"]),
        ],
        private_devices: true,
        ..plain()
    };
    let reach = program.walls().reach();
    assert_eq!(
        values(&reach, "DeviceAllow"),
        [
            "/dev/net/tun rw",
            "/dev/zfs rw",
            "char-alsa rw",
            "char-video4linux rw"
        ]
    );
    assert_eq!(values(&reach, "PrivateDevices"), ["yes"]);
}

/// Requirement decision 0323, one definition of each device: every device
/// named by a fixed node is in [`Device::NAMED`], which the device
/// vocabulary's words are held to, each once. Technique: partition over
/// every variant -- the match names each, so a device added fails to
/// build here until it is placed -- oracle: the variant's own kind.
#[test]
fn every_device_named_by_a_fixed_node_is_in_the_named_list_once() {
    let named = |device: Device| match device {
        Device::Tunnel
        | Device::Virtualisation
        | Device::Tpm
        | Device::GraphicsCompute
        | Device::Zfs
        | Device::Disks
        | Device::DiskCommands
        | Device::PtpClocks
        | Device::SerialLine
        | Device::Framebuffer => true,
        // A class of devices, no fixed node: the device-mapper's, which the
        // kernel numbers at the start.
        Device::Slot(_) | Device::Word(_) | Device::VerifiedSystem => false,
    };
    for device in Device::NAMED {
        assert!(named(device), "{device:?}");
        assert_eq!(
            Device::NAMED
                .iter()
                .filter(|other| **other == device)
                .count(),
            1,
            "{device:?}"
        );
    }
    assert_eq!(
        Device::NAMED.len(),
        [
            Device::Tunnel,
            Device::Virtualisation,
            Device::Tpm,
            Device::GraphicsCompute,
            Device::Zfs,
            Device::Disks,
            Device::DiskCommands,
            Device::PtpClocks,
            Device::SerialLine,
            Device::Framebuffer,
            Device::Slot("b"),
            Device::Word(&[]),
        ]
        .into_iter()
        .filter(|device| named(*device))
        .count()
    );
}

#[test]
fn an_exception_lifts_narrows_and_adds_only_what_its_case_names() {
    let browser = ProgramManifest {
        exception: Some(Exception::Browser),
        ..plain()
    };
    // It compiles while it runs and reads the machine from /proc: both
    // directives lifted, its namespaces narrowed to its sandbox's three,
    // and chroot added to the calls it may make.
    assert_eq!(
        browser.walls().decided(),
        baseline_as(|directive, value| match directive {
            "MemoryDenyWriteExecute" | "ProcSubset" => Vec::new(),
            "RestrictNamespaces" => kept(directive, "net pid user"),
            "SystemCallFilter" => vec![
                "SystemCallFilter=@system-service memfd_secret".to_owned(),
                "SystemCallFilter=chroot".to_owned(),
            ],
            _ => kept(directive, value),
        })
    );
    for exception in [Exception::PacketFilter, Exception::PacketFilterTable] {
        let decided = ProgramManifest {
            exception: Some(exception),
            ..plain()
        }
        .walls()
        .decided();
        // Nothing of the baseline lifted or narrowed: one call added.
        assert_eq!(
            decided,
            baseline_as(|directive, value| match directive {
                "SystemCallFilter" => vec![
                    "SystemCallFilter=@system-service memfd_secret".to_owned(),
                    "SystemCallFilter=bpf".to_owned(),
                ],
                _ => kept(directive, value),
            })
        );
        assert!(exception.because().contains("bpf system call"));
    }
    assert!(Exception::Browser.because().contains("chroot"));
    // The grant of realtime scheduling: the realtime policies it sets and
    // the other users' processes it reads of lifted, ProcSubset kept, and
    // no call beyond the baseline's.
    let grant = ProgramManifest {
        exception: Some(Exception::RealtimeGrant),
        ..plain()
    };
    assert_eq!(
        grant.walls().decided(),
        baseline_as(|directive, value| match directive {
            "RestrictRealtime" | "ProtectProc" => Vec::new(),
            _ => kept(directive, value),
        })
    );
    assert!(
        Exception::RealtimeGrant
            .because()
            .contains("ProcSubset=pid stays")
    );
}

#[test]
fn a_root_case_that_reads_the_machine_s_processes_keeps_them_and_says_why() {
    for case in [Root::Vault, Root::EarlyKey, Root::PasswordAgent] {
        let program = ProgramManifest {
            user: User::Root(case),
            ..plain()
        };
        assert_eq!(
            program.walls().decided(),
            baseline_as(|directive, value| match directive {
                "ProtectProc" => vec![
                    "# ProtectProc= left out: it reads the machine's processes by number, \
                     which hidepid= would hide from it."
                        .to_owned(),
                ],
                _ => kept(directive, value),
            }),
            "{case:?}"
        );
        assert!(case.shares_processes().is_some());
        assert_eq!(case.sockets(), Some(Network::Unix));
    }
    for case in [
        Root::Storage,
        Root::JournalRetention,
        Root::HostKey,
        Root::Update,
        Root::Consoles,
        Root::DiskSelfTest,
    ] {
        let program = ProgramManifest {
            user: User::Root(case),
            ..plain()
        };
        assert_eq!(
            values(&program.walls().decided(), "ProtectProc"),
            ["invisible"]
        );
        assert_eq!(case.shares_processes(), None);
        assert_eq!(case.sockets(), None);
    }
    for case in [
        Root::Storage,
        Root::JournalRetention,
        Root::HostKey,
        Root::Vault,
        Root::EarlyKey,
        Root::PasswordAgent,
        Root::Update,
        Root::Consoles,
        Root::DiskSelfTest,
    ] {
        assert!(case.because().contains("root"), "{case:?} says why");
    }
}

#[test]
fn a_wake_alarm_keeps_its_capability_and_its_group_reads_what_it_writes() {
    let program = ProgramManifest {
        capabilities: vec![Capability::WakeAlarm],
        directories: atomos_program_manifest::Directories {
            group_access: GroupAccess::Read,
            ..atomos_program_manifest::Directories::default()
        },
        ..plain()
    };
    assert_eq!(
        program.walls().decided(),
        baseline_as(|directive, value| match directive {
            "ProtectClock" => vec![
                "# ProtectClock= left out: it would take CAP_WAKE_ALARM away again; the \
                 clock's calls and device stay closed to it."
                    .to_owned(),
            ],
            "UMask" => kept(directive, "0027"),
            _ => kept(directive, value),
        })
    );
}

#[test]
fn the_clock_is_closed_but_to_a_program_granted_it_and_each_says_why() {
    // Setting it (CAP_SYS_TIME), waking by it (CAP_WAKE_ALARM) or reading
    // its discipline: ProtectClock= would take each away again
    // (systemd.exec(5)), and is left out, said why; the calls that set or
    // read it (@clock, outside @system-service) are allowed to the one that
    // sets it and the one that reads it, never to the one that wakes by it.
    let left_out = |why: &str| format!("# ProtectClock= left out: {why}");
    for (program, why, calls) in [
        (
            ProgramManifest {
                capabilities: vec![Capability::SetClock],
                ..plain()
            },
            "setting the clock is what this unit is for; the real-time clock's device stays \
             closed to it.",
            &["@system-service memfd_secret", "@clock"][..],
        ),
        (
            ProgramManifest {
                capabilities: vec![Capability::WakeAlarm],
                ..plain()
            },
            "it would take CAP_WAKE_ALARM away again; the clock's calls and device stay closed \
             to it.",
            &["@system-service memfd_secret"][..],
        ),
        (
            ProgramManifest {
                clock: ClockAccess::Read,
                ..plain()
            },
            "it reads the kernel's discipline of the clock, which ProtectClock= refuses; \
             without CAP_SYS_TIME the kernel refuses every change.",
            &["@system-service memfd_secret", "@clock"][..],
        ),
    ] {
        let decided = program.walls().decided();
        assert!(decided.contains(&left_out(why)), "{decided:?}");
        assert_eq!(values(&decided, "ProtectClock"), Vec::<&str>::new());
        assert_eq!(values(&decided, "SystemCallFilter"), calls);
    }
    let closed = plain().walls().decided();
    assert_eq!(values(&closed, "ProtectClock"), ["yes"]);
    assert_eq!(
        values(&closed, "SystemCallFilter"),
        ["@system-service memfd_secret"]
    );
}

#[test]
fn a_program_that_mounts_is_given_its_calls_and_a_namespace_of_its_own() {
    let mounting = ProgramManifest {
        mounting: Mounting::OwnNamespace,
        ..plain()
    };
    let decided = mounting.walls().decided();
    assert_eq!(
        values(&decided, "SystemCallFilter"),
        ["@system-service memfd_secret", "@mount"]
    );
    assert_eq!(values(&decided, "PrivateMounts"), ["yes"]);
    assert_eq!(SystemCalls::Mount.group(), "@mount");
    assert_eq!(SystemCalls::Resources.group(), "@resources");
}

#[test]
fn start_and_end_are_said_as_systemd_names_them() {
    for (kind, said) in [
        (Kind::Simple, "simple"),
        (Kind::Exec, "exec"),
        (Kind::Oneshot, "oneshot"),
        (Kind::Standing, "oneshot"),
        (Kind::Held, "oneshot"),
        (Kind::Notify, "notify"),
        (Kind::Forking, "forking"),
    ] {
        assert_eq!(kind.directive(), said);
    }
    let recovery = atomos_program_manifest::Recovery {
        first: "1s",
        steps: 3,
        last: "1min",
    };
    let backoff = atomos_program_manifest::Backoff {
        status: 75,
        first: "1min",
        steps: 3,
        last: "8min",
    };
    for (restart, said) in [
        (Restart::Never, "no"),
        (Restart::OnceABoot, "no"),
        (Restart::Backing(backoff), "no"),
        (Restart::Always, "always"),
        (Restart::Persisting(recovery), "always"),
        (Restart::OnFailure, "on-failure"),
        (Restart::Recovering(recovery), "on-failure"),
    ] {
        assert_eq!(restart.directive(), said);
    }
}
