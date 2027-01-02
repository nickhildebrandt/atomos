// SPDX-License-Identifier: Apache-2.0

//! The compiler of a program's walls, held to what systemd's manuals say
//! each directive does: a manifest at the closed end gives the whole
//! baseline and nothing else; each grant opens exactly its own line; a
//! program whose helpers confine themselves is allowed the calls that do
//! it; and the claims are the unit's wall lines, in their order, without
//! the comments.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_ip_address::Prefix;
use atomos_program_manifest::{
    AddressFamily, BASELINE, COMPOSITOR_OWN, COMPOSITOR_TOLD, Capability, ClockAccess, Command,
    Device, Exception, Group, GroupAccess, HANDED_BACK, Helpers, Input, Kind, Mounting, Network,
    PersonBus, PersonsOwn, ProgramManifest, Restart, Root, Screen, Session, SessionEnvironment,
    Stopped, SystemCalls, User, WRITE_XOR_EXECUTE, facts, written_places_unexecuted,
};

use common::plain;

/// The baseline as a program's unit says it, each directive's lines as
/// `said` gives them: what a case lifts, narrows or adds, written out in
/// full rather than looked for.
fn baseline_as(said: impl Fn(&str, &str) -> Vec<String>) -> Vec<String> {
    BASELINE
        .iter()
        .flat_map(|(directive, value)| said(directive, value))
        .collect()
}

/// A baseline directive's line, as it stands: `MemoryDenyWriteExecute=`'s
/// followed by what holds it ([`WRITE_XOR_EXECUTE`]), which goes with it.
fn kept(directive: &str, value: &str) -> Vec<String> {
    let mut lines = vec![format!("{directive}={value}")];
    if directive == "MemoryDenyWriteExecute" {
        lines.extend(
            WRITE_XOR_EXECUTE
                .iter()
                .map(|(directive, value)| format!("{directive}={value}")),
        );
    }
    lines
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
    assert_eq!(walls.decided(), baseline_as(kept));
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
        [
            "@system-service memfd_secret",
            "@sandbox",
            "~@privileged",
            "~shmat shmget"
        ]
    );
    assert_eq!(Helpers::SANDBOX, "@sandbox");
    assert_eq!(
        values(&plain().walls().decided(), "SystemCallFilter"),
        ["@system-service memfd_secret", "~shmat shmget"]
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
        (Network::KernelAndUnix, "AF_UNIX AF_NETLINK", false, true),
        (
            Network::KernelUnixAndFrames,
            "AF_UNIX AF_NETLINK AF_PACKET",
            false,
            true,
        ),
        (Network::Link, "AF_UNIX AF_INET AF_PACKET", false, false),
        (Network::Ipv4, "AF_UNIX AF_INET", false, false),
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
        families: vec![atomos_program_manifest::AddressFamily::Netlink],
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
        families: vec![atomos_program_manifest::AddressFamily::Netlink],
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
            runtime: true,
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

/// Requirement (01-sessionunits item 4; accessbusclosed item 1): the
/// session's environment is one typed list, each variable once, in a fixed
/// order, GTK's and Chromium's accessibility among it as off. Technique:
/// one list read back whole. Oracle: the variables' own documents --
/// `WAYLAND_DISPLAY` (wayland-client), `XDG_SESSION_TYPE`
/// (`pam_systemd(8)`), `GSETTINGS_SCHEMA_DIR` (GIO's
/// `GSettingsSchemaSource`), `GST_PLUGIN_FEATURE_RANK` (GStreamer's running
/// guide), `GTK_A11Y` (GTK's "Running and debugging GTK applications":
/// `none`) -- and Chromium's `ACCESSIBILITY_ENABLED` as the desktop image
/// measured it (`0`: nothing asked of `org.a11y.Bus`).
#[test]
fn the_session_s_environment_says_each_variable_once_in_its_order() {
    let session = SessionEnvironment {
        display: "/run/desk/wayland-1".to_owned(),
        schemas: "/usr/share/schemas".to_owned(),
        decoder_ranks: "vp8dec:NONE".to_owned(),
    };
    // By the names the documents give them, not the crate's constants.
    let said: Vec<(String, String)> = session
        .variables()
        .into_iter()
        .map(|(variable, value)| (variable.to_string(), value))
        .collect();
    assert_eq!(
        said,
        [
            ("WAYLAND_DISPLAY", "/run/desk/wayland-1"),
            ("XDG_SESSION_TYPE", "wayland"),
            ("GSETTINGS_SCHEMA_DIR", "/usr/share/schemas"),
            ("GST_PLUGIN_FEATURE_RANK", "vp8dec:NONE"),
            ("GTK_A11Y", "none"),
            ("ACCESSIBILITY_ENABLED", "0"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
    );
}

/// Verifies: M24.107. Technique: partition. Oracle: specification
/// (`sd_notify(3)`: the manager hears a service on a local datagram socket).
///
/// One that holds and one that says its act done tell systemd over a
/// local socket, the one family either opens beside its network's, and
/// once where its network opens it already; every other kind opens what
/// its network opens alone.
#[test]
fn a_program_that_says_its_act_done_opens_a_local_socket_beside_its_network() {
    for kind in [Kind::Holding, Kind::Act] {
        let telling = ProgramManifest { kind, ..plain() };
        assert_eq!(
            telling.walls().families(),
            [AddressFamily::Unix],
            "{kind:?}"
        );
        assert_eq!(
            values(&telling.walls().reach(), "RestrictAddressFamilies"),
            ["AF_UNIX"],
            "{kind:?}"
        );
        // Its network's own namespace kept: no network, a namespace of its
        // own, across which a socket bound to a path is reached.
        assert_eq!(
            values(&telling.walls().reach(), "PrivateNetwork"),
            ["yes"],
            "{kind:?}"
        );
        let reaching = ProgramManifest {
            kind,
            network: Network::Ipv4,
            ..plain()
        };
        assert_eq!(
            reaching.walls().families(),
            [AddressFamily::Unix, AddressFamily::Inet],
            "{kind:?}"
        );
    }
    for kind in [Kind::Oneshot, Kind::Standing, Kind::Notify] {
        let quiet = ProgramManifest { kind, ..plain() };
        assert_eq!(quiet.walls().families(), [], "{kind:?}");
    }
}

/// Verifies: M24.107. Technique: decision table. Oracle: specification
/// (systemd.service(5): `Type=`, `RemainAfterExit=`).
///
/// Every kind: whether its program tells its manager over `sd_notify`,
/// whether its start is its run, and whether its program ends by itself
/// -- the one that says its act done all three, as no other is.
#[test]
fn each_kind_says_whether_it_tells_its_manager_starts_as_it_runs_and_ends() {
    for (kind, tells, starts_as_it_runs, ends) in [
        (Kind::Simple, false, false, false),
        (Kind::Exec, false, false, false),
        (Kind::Batch, false, false, true),
        (Kind::StandingBatch, false, false, true),
        (Kind::Oneshot, false, true, true),
        (Kind::Standing, false, true, true),
        (Kind::Held, false, true, true),
        (Kind::Notify, true, false, false),
        (Kind::Holding, true, false, false),
        (Kind::Act, true, true, true),
        (Kind::Forking, false, false, false),
    ] {
        assert_eq!(kind.tells_its_manager(), tells, "{kind:?}");
        assert_eq!(kind.starts_as_it_runs(), starts_as_it_runs, "{kind:?}");
        assert_eq!(kind.ends(), ends, "{kind:?}");
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BUS-176. Technique: property, over the values a
    /// session's list is made of, read back by the variables' own names.
    /// Oracle: GTK's documented switch (`GTK_A11Y`, `none`) and Chromium's
    /// as measured.
    ///
    /// Whatever the session's display, schemas and ranks say, its list
    /// tells every program of the session `GTK_A11Y=none` and
    /// `ACCESSIBILITY_ENABLED=0`, each once -- so that neither a GTK
    /// program nor Chromium asks whoever owns `org.a11y.Bus` (accessbusclosed
    /// items 1 and 2, attack-r62-1) --, and each of its words names one
    /// variable once.
    #[test]
    fn every_session_s_list_says_accessibility_off_once(
        display in "[ -~]{0,40}",
        schemas in "[ -~]{0,40}",
        decoder_ranks in "[ -~]{0,40}",
    ) {
        let said: Vec<(String, String)> = SessionEnvironment {
            display,
            schemas,
            decoder_ranks,
        }
        .variables()
        .into_iter()
        .map(|(variable, value)| (variable.to_string(), value))
        .collect();
        for (switch, off) in [("GTK_A11Y", "none"), ("ACCESSIBILITY_ENABLED", "0")] {
            let said_of: Vec<&str> = said
                .iter()
                .filter(|(name, _)| name == switch)
                .map(|(_, value)| value.as_str())
                .collect();
            proptest::prop_assert_eq!(said_of, [off]);
        }
        let mut names: Vec<&str> = said.iter().map(|(name, _)| name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        proptest::prop_assert_eq!(names.len(), said.len());
    }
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

/// Verifies: REQ-COMPOSITOR-22, REQ-SEC-141. Technique: partition. Oracle: specification.
///
/// What draws on a session's screen: a compositor's environment names no
/// place of the person's home (decision 0297, point 2), so `HOME`, which
/// systemd sets for its `User=` (systemd.exec(5), "Environment Variables in
/// Spawned Processes"), is taken out with the variables PAM sets, and its
/// memory, which holds every key typed into the dialog, is never dumped
/// (REQ-SEC-141); a text session keeps its home, and its limit.
#[test]
fn a_compositor_s_session_takes_its_home_out_and_is_never_dumped_and_a_text_one_is_not() {
    let compositor = session(Screen::NodesFromLogind);
    assert_eq!(
        compositor.unset(),
        ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "HOME"]
    );
    assert!(compositor.undumped());
    let text = session(Screen::Text);
    assert_eq!(
        text.unset(),
        ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"]
    );
    assert!(!text.undumped());
}

/// Verifies: REQ-COMPOSITOR-22. Technique: exhaustive, over every name of
/// both lists. Oracle: specification -- decision 0297, point 2: no
/// variable that names the person's home, their runtime directory or bus,
/// or a library or module to load.
///
/// What a compositor is told by its manager and what its unit may say are
/// apart, each name once, and none of them is one its unit takes out
/// (`Session::unset`), the dynamic loader's (`LD_*`), a library's or
/// module's path (`*_PATH` beside systemd's own `PATH`), or a base
/// directory of the person's (`XDG_*_HOME` beside its own state's, bound
/// below its runtime directory); the descriptor handed back is among what
/// its manager tells it.
#[test]
fn what_a_compositor_is_told_is_its_manager_s_and_its_unit_s_and_names_nothing_of_the_person_s() {
    let unset = session(Screen::NodesFromLogind).unset();
    let mut seen = std::collections::BTreeSet::new();
    for name in COMPOSITOR_TOLD.iter().chain(&COMPOSITOR_OWN) {
        assert!(seen.insert(*name), "{name} twice");
        assert!(!unset.contains(name), "{name} is taken out");
        assert!(!name.starts_with("LD_"), "{name}");
        assert!(*name == "PATH" || !name.ends_with("_PATH"), "{name}");
        assert!(
            *name == "XDG_STATE_HOME" || !(name.starts_with("XDG_") && name.ends_with("_HOME")),
            "{name}"
        );
    }
    for name in HANDED_BACK {
        assert!(COMPOSITOR_TOLD.contains(&name), "{name}");
    }
}

#[test]
fn a_session_s_walls_hold_its_console_and_what_draws_on_it_between_reach_and_baseline() {
    // A text session's console the one device it opens, in a `/dev` of its
    // own; a compositor's `/dev` without its console, which its holder
    // holds (decision 0293, rule 2), the GPUs' nodes bound in where they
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

    let nodes: Vec<String> = (0..=63)
        .map(|number| format!("-/dev/dri/card{number}"))
        .chain((128..=191).map(|number| format!("-/dev/dri/renderD{number}")))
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
        ("AF_ALG", 38),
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
        (Capability::SetImmutable, "CAP_LINUX_IMMUTABLE"),
        (Capability::LoadPrograms, "CAP_BPF"),
        (Capability::WakeAlarm, "CAP_WAKE_ALARM"),
        (Capability::RaisePriority, "CAP_SYS_NICE"),
        (Capability::LoadConfinement, "CAP_MAC_ADMIN"),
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
    let cases: [(Device, &[&str]); 11] = [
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
        (Device::PtpClocks, &["char-ptp r"]),
        (Device::SerialLine, &["/dev/ttyS0 rw"]),
        (Device::Framebuffer, &["/dev/char/29:0 w"]),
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

#[test]
fn an_ipc_namespace_of_its_own_is_written_where_asked_and_no_user_namespace_with_it() {
    // Requirement (archreview-r129 R129-2): a program granted an IPC
    // namespace of its own says it, and one that asks for none does not;
    // neither says a user namespace of its own, which would hide every
    // client of a server from it under the baseline's
    // `ProtectProc=invisible` (docs/modules/media.md). Technique:
    // partition of the switch. Oracle: systemd.exec(5)'s `PrivateIPC=`
    // and `PrivateUsers=`.
    for on in [false, true] {
        let program = ProgramManifest {
            private_ipc: on,
            ..plain()
        };
        let reach = program.walls().reach();
        let written = if on { vec!["yes"] } else { Vec::new() };
        assert_eq!(values(&reach, "PrivateIPC"), written, "{on}");
        assert!(values(&reach, "PrivateUsers").is_empty(), "{on}");
    }
}

/// Verifies: decision 0253 (realtime refused to every confined unit, by
/// its realtime limit where it is granted from outside). Technique:
/// partition of the switch. Oracle: the coordinator's ruling of
/// 2026-12-30 on denialsall's review -- the one form or the other, never
/// both, never neither, the limit said why where it stands, in the filter's
/// place; systemd.exec(5)'s `LimitRTPRIO=` and `RestrictRealtime=`.
#[test]
fn realtime_is_refused_by_the_limit_where_it_is_granted_from_outside_and_else_by_the_filter() {
    use atomos_program_manifest::{REALTIME_LIMITED_BECAUSE, Realtime};

    let filtered = plain().walls().decided();
    assert_eq!(values(&filtered, "RestrictRealtime"), ["yes"]);
    assert_eq!(values(&filtered, "LimitRTPRIO"), Vec::<&str>::new());
    let limited = ProgramManifest {
        realtime: Realtime::Limited,
        ..plain()
    }
    .walls()
    .decided();
    assert_eq!(values(&limited, "LimitRTPRIO"), ["0"]);
    assert_eq!(values(&limited, "RestrictRealtime"), Vec::<&str>::new());
    // In the filter's place, the reason said above it, every other line of
    // the baseline as it was.
    let because: Vec<String> = REALTIME_LIMITED_BECAUSE
        .iter()
        .map(|line| format!("# {line}"))
        .chain(["LimitRTPRIO=0".to_owned()])
        .collect();
    let at = filtered
        .iter()
        .position(|line| line == "RestrictRealtime=yes")
        .expect("the filter");
    let mut expected = filtered.clone();
    expected.splice(at..=at, because);
    assert_eq!(limited, expected);
}

#[test]
fn a_program_a_person_answers_at_the_console_is_granted_the_console_alone() {
    // Requirement: realuse-r4-1 (the independent review's finding 7) -- the
    // console a person answers on is granted within the unit's closed
    // device policy, once, beside the devices the program names, and only
    // where it reads it. Technique: partition -- the console with a device
    // beside it, and nothing, the default. Oracle: systemd.resource-control(5)'s
    // `DeviceAllow=`, which systemd opens the console's terminal within.
    let console = ProgramManifest {
        standard_input: Input::Console,
        devices: vec![Device::Tpm],
        ..plain()
    };
    let reach = console.walls().reach();
    assert_eq!(
        values(&reach, "DeviceAllow"),
        ["/dev/tpmrm0 rw", "/dev/console rw"]
    );
    let nothing = ProgramManifest {
        devices: vec![Device::Tpm],
        ..plain()
    };
    assert_eq!(
        values(&nothing.walls().reach(), "DeviceAllow"),
        ["/dev/tpmrm0 rw"]
    );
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
    // and chroot and the memory protection keys V8 guards its code with
    // added to the calls it may make.
    assert_eq!(
        browser.walls().decided(),
        baseline_as(|directive, value| match directive {
            "MemoryDenyWriteExecute" | "ProcSubset" => Vec::new(),
            "RestrictNamespaces" => kept(directive, "net pid user"),
            "SystemCallFilter" => vec![
                "SystemCallFilter=@system-service memfd_secret".to_owned(),
                "SystemCallFilter=chroot @pkey".to_owned(),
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
    assert!(Exception::Browser.because().contains("@pkey"));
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
    ); // atomos's own polkit: the other users' processes it decides for
    // lifted, ProcSubset kept, and no call beyond the baseline's.
    let authority = ProgramManifest {
        exception: Some(Exception::Authority),
        ..plain()
    };
    assert_eq!(
        authority.walls().decided(),
        baseline_as(|directive, value| match directive {
            "ProtectProc" => Vec::new(),
            _ => kept(directive, value),
        })
    );
    assert!(
        Exception::Authority
            .because()
            .contains("ProcSubset=pid stays")
    );
}

/// The walls' line that leaves `RestrictSUIDSGID=` out for a program that
/// opens beneath a directory and writes nowhere, as the compiler is to say
/// it: the reason every such unit says, and why it costs a system unit
/// nothing.
fn beneath_left_out() -> String {
    format!(
        "# RestrictSUIDSGID= left out: {}; harmless, as it writes nowhere but what is its own \
         unit's alone and gone when it stops -- ProtectSystem=strict, no writable path and no \
         directory of its own -- so that no file it could make set-user-ID is there for \
         another, and NoNewPrivileges=yes keeps whatever it runs from gaining by one.",
        atomos_program_manifest::OPENS_BENEATH
    )
}

/// Whether `program`'s walls hold the baseline's `RestrictSUIDSGID=yes`.
fn restricts(program: &ProgramManifest) -> bool {
    program
        .walls()
        .decided()
        .iter()
        .any(|line| line == "RestrictSUIDSGID=yes")
}

/// Verifies: REQ-PERM-280. Technique: decision table over the property
/// and every way a unit writes -- none, a writable path, a state
/// directory, a runtime directory, a place of the person's bound in, a
/// session, the person's bus -- the user of the moment, and a case that
/// lifts `NoNewPrivileges=` (decisions 0114 and 0205, roadmap M0.512).
/// Oracle: systemd.exec(5): `RestrictSUIDSGID=`'s seccomp rule answers
/// `openat2(2)` `ENOSYS` whole, and `DynamicUser=` implies it; the lift
/// costs nothing only where no set-user-ID file the unit makes outlasts it
/// and `NoNewPrivileges=yes` holds. A unit refused keeps the directive in
/// its walls where its case does not lift it, as no unit of it is
/// written.
#[test]
fn a_program_that_opens_beneath_writing_nowhere_has_restrict_suid_sgid_left_out_and_says_why() {
    // The feed of a home's changes opens beneath with openat2 (its row of
    // the table of programs), as its account of its own.
    let feed = ProgramManifest {
        user: User::Fixed("atomos-search-feed".to_owned()),
        ..plain().program(&atomos_programs::SEARCH_FEED, &[])
    };
    const { assert!(atomos_programs::SEARCH_FEED.opens_beneath) };
    assert!(feed.opens_beneath());
    assert_eq!(feed.walls().beneath_unlifted(), None);
    assert_eq!(
        feed.walls().decided(),
        baseline_as(|directive, value| match directive {
            "RestrictSUIDSGID" => vec![beneath_left_out()],
            _ => kept(directive, value),
        })
    );
    // One that does not open beneath keeps the whole baseline, and has
    // nothing to be refused: by the table, and as no program of atomos's.
    for program in [
        ProgramManifest {
            user: User::Fixed("atomos-clocks".to_owned()),
            ..plain().program(&atomos_programs::CLOCKS, &[])
        },
        plain().running(&["/usr/sbin/thing"]),
    ] {
        assert!(!program.opens_beneath(), "{program:?}");
        assert_eq!(program.walls().beneath_unlifted(), None);
        assert_eq!(program.walls().decided(), baseline_as(kept));
    }
    // A user of the moment carries the directive whatever its unit says.
    let dynamic = ProgramManifest {
        user: User::Dynamic,
        ..feed.clone()
    };
    assert!(
        dynamic
            .walls()
            .beneath_unlifted()
            .is_some_and(|why| why.contains("a user fixed in the image")),
        "{dynamic:?}"
    );
    assert!(restricts(&dynamic), "{dynamic:?}");
    // A case that lifts NoNewPrivileges= leaves the lift a gain.
    let uncontained = ProgramManifest {
        exception: Some(Exception::ContainerHost),
        ..feed.clone()
    };
    assert!(
        uncontained
            .walls()
            .beneath_unlifted()
            .is_some_and(|why| why.contains("NoNewPrivileges")),
        "{uncontained:?}"
    );
    // Every way a unit writes somewhere is refused, each alone.
    let mut writing = Vec::new();
    let mut with = feed.clone();
    with.writable = vec!["/var/lib/elsewhere".to_owned()];
    writing.push(with);
    let mut with = feed.clone();
    with.directories.state = vec!["feed".to_owned()];
    writing.push(with);
    let mut with = feed.clone();
    with.directories.runtime = vec!["feed".to_owned()];
    writing.push(with);
    let mut with = feed.clone();
    with.persons_own = Some(atomos_program_manifest::PersonsOwn {
        uid: 1000,
        home: "/home/ada".to_owned(),
        places: &atomos_programs::SHELL_HOME_PLACES,
        runtime: true,
    });
    writing.push(with);
    let mut with = feed.clone();
    with.session = Some(session(Screen::Text));
    writing.push(with);
    let mut with = feed.clone();
    with.person_bus = Some(PersonBus {
        uid: 1000,
        at: "/run/kiosk/bus".to_owned(),
    });
    writing.push(with);
    // Its account's home bound in writable (Exception::OwnHome).
    let mut with = feed.clone();
    with.exception = Some(Exception::OwnHome);
    writing.push(with);
    for program in writing {
        assert!(
            program
                .walls()
                .beneath_unlifted()
                .is_some_and(|why| why.contains("writes somewhere")),
            "{program:?}"
        );
        assert!(restricts(&program), "{program:?}");
    }
}

/// Verifies: REQ-PERM-280. Technique: equivalence partitioning of the ways
/// a manifest names a program its unit runs -- by its row, by its path as
/// the start, as a oneshot's step, before the start, after it, once it has
/// stopped and on a reload -- each with a program whose row says it opens
/// beneath and one whose row does not (roadmap M0.512, review fix 2 of
/// 2026-12-27). Oracle: the table of programs' rows: every program a unit
/// runs is under the one seccomp filter, so that the row of each is read
/// however it is named.
#[test]
fn a_program_of_atomos_s_own_named_by_its_path_opens_beneath_as_its_row_says() {
    let feed = atomos_programs::SEARCH_FEED.path;
    let clocks = atomos_programs::CLOCKS.path;
    let fixed = |manifest: ProgramManifest| ProgramManifest {
        user: User::Fixed("atomos-search-feed".to_owned()),
        ..manifest
    };
    let named = |path: &str| {
        let line = vec![path.to_owned(), "x".to_owned()];
        let mut ways = vec![
            plain().running(&[path, "serve"]),
            ProgramManifest {
                kind: Kind::Oneshot,
                commands: vec![Command::of(&[path, "x"])],
                ..plain()
            },
        ];
        for field in 0..4 {
            let mut way = plain().running(&["/usr/bin/true"]);
            match field {
                0 => way.start_before = vec![line.clone()],
                1 => way.start_after = vec![line.clone()],
                2 => way.stop_after = vec![line.clone()],
                _ => way.reload.clone_from(&line),
            }
            ways.push(way);
        }
        ways.into_iter().map(fixed).collect::<Vec<_>>()
    };
    for way in named(feed) {
        assert!(way.opens_beneath(), "{way:?}");
        assert_eq!(way.walls().beneath_unlifted(), None, "{way:?}");
        assert!(
            way.walls().decided().contains(&beneath_left_out()),
            "{way:?}"
        );
        // Started by its path and writing somewhere, it is refused as by
        // its row.
        let writing = ProgramManifest {
            writable: vec!["/var/lib/elsewhere".to_owned()],
            ..way.clone()
        };
        assert!(
            writing
                .walls()
                .beneath_unlifted()
                .is_some_and(|why| why.contains("writes somewhere")),
            "{writing:?}"
        );
    }
    for way in named(clocks) {
        assert!(!way.opens_beneath(), "{way:?}");
        assert!(restricts(&way), "{way:?}");
    }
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
        assert!(case.local_sockets());
    }
    for case in [
        Root::Storage,
        Root::PoolUpkeep,
        Root::JournalRetention,
        Root::HostKey,
        Root::Update,
        Root::Consoles,
        Root::Policy,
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
        assert!(!case.local_sockets());
    }
    // The barrier before the pools asks systemd's measuring service over a
    // local socket (roadmap M4.60), and is the one case that does; it reads
    // no process, each command the first of a PID namespace of its own.
    let barrier = ProgramManifest {
        user: User::Root(Root::Barrier),
        ..plain()
    };
    assert_eq!(
        values(&barrier.walls().decided(), "ProtectProc"),
        ["invisible"]
    );
    assert_eq!(Root::Barrier.shares_processes(), None);
    assert!(Root::Barrier.local_sockets());
    assert!(Root::Barrier.asks_for_a_measurement());
    for case in [Root::Vault, Root::EarlyKey, Root::Storage, Root::Install] {
        assert!(!case.asks_for_a_measurement(), "{case:?}");
    }
    // The device vault's two units tell or ask the keyring over its socket,
    // and read no process but their own (D-20261225-0413-3); the one that
    // reads its pool's record alone runs in the machine's user namespace,
    // where ZFS answers, and says why (decision 0327 as amended 2026-12-29).
    for case in [Root::DeviceVault, Root::DeviceVaultRecord] {
        let asking = ProgramManifest {
            user: User::Root(case),
            ..plain()
        };
        assert_eq!(
            values(&asking.walls().decided(), "ProtectProc"),
            ["invisible"]
        );
        assert_eq!(case.shares_processes(), None);
        assert!(case.local_sockets());
        assert_eq!(case.acts_on_the_manager(), None);
    }
    assert_eq!(Root::DeviceVault.machine_users(), None);
    assert!(
        Root::DeviceVaultRecord
            .machine_users()
            .is_some_and(|why| why.contains("ZFS answers"))
    );
    for case in [
        Root::Storage,
        Root::Vault,
        Root::VaultOpened,
        Root::EarlyKey,
        Root::PasswordAgent,
        Root::Power,
    ] {
        assert_eq!(case.machine_users(), None, "{case:?}");
    }
    for case in [
        Root::Storage,
        Root::PoolUpkeep,
        Root::JournalRetention,
        Root::HostKey,
        Root::Barrier,
        Root::Vault,
        Root::EarlyKey,
        Root::PasswordAgent,
        Root::DeviceVault,
        Root::DeviceVaultRecord,
        Root::Update,
        Root::Consoles,
        Root::Policy,
    ] {
        assert!(case.because().contains("root"), "{case:?} says why");
    }
}

/// Requirement: ESC-57 and section 12b -- what has journald write the
/// journal to the pool again once its mount is back asks journald over its
/// Varlink socket, a local socket of root's alone, and is the one case of
/// root that does; it measures nothing, reads no process and acts on no
/// manager. Technique: equivalence partitioning over the cases of root.
/// Oracle: specification.
#[test]
fn the_journal_s_return_alone_asks_journald() {
    assert!(Root::JournalBack.local_sockets());
    assert!(Root::JournalBack.asks_journald());
    assert!(!Root::JournalBack.asks_for_a_measurement());
    assert_eq!(Root::JournalBack.shares_processes(), None);
    assert_eq!(Root::JournalBack.acts_on_the_manager(), None);
    assert!(Root::JournalBack.because().contains("root"));
    for case in [Root::Barrier, Root::Vault, Root::JournalRetention] {
        assert!(!case.asks_journald(), "{case:?}");
    }
}

/// Requirement: section 12b -- a daemon a package ships that its unit runs
/// as root is one of four cases of the closed list, never one a unit atomos
/// writes runs as, each saying why, running among the machine's processes
/// as its package's unit runs it, and opening only the sockets its case
/// argues: netlink where it hears the kernel, the network NetworkManager's
/// alone beside the container host's. Technique: equivalence partitioning
/// over every case of the closed list. Oracle: CONTRIBUTING section 12b.
#[test]
fn a_package_s_daemon_runs_as_root_for_one_of_four_cases_that_argue_their_sockets() {
    let packaged = [
        (Root::NetworkManager, "NetworkManager", true, true),
        (Root::DiskHealth, "smartd", false, false),
        (Root::PoolEvents, "zed", true, false),
        (Root::HostKeyMaking, "SSH host key", false, false),
    ];
    for (case, names, hears, reaches) in packaged {
        assert!(case.packaged(), "{case:?}");
        assert!(
            case.because().contains(names),
            "{case:?}: {}",
            case.because()
        );
        assert!(
            case.shares_processes()
                .is_some_and(|why| why.contains("as its package's unit runs it")),
            "{case:?}"
        );
        assert!(case.local_sockets(), "{case:?}");
        assert_eq!(case.hears_the_kernel(), hears, "{case:?}");
        assert_eq!(case.reaches_the_network(), reaches, "{case:?}");
        assert_eq!(case.answers_its_stop(), None, "{case:?}");
    }
    for case in [
        Root::Storage,
        Root::PoolUpkeep,
        Root::JournalRetention,
        Root::HostKey,
        Root::Vault,
        Root::VaultOpened,
        Root::EarlyKey,
        Root::PasswordAgent,
        Root::Update,
        Root::Consoles,
        Root::ConsoleHolder,
        Root::Power,
        Root::KernelParameters,
        Root::ClusterAuthorities,
        Root::ContainerHost,
        Root::Install,
    ] {
        assert!(!case.packaged(), "{case:?}");
        assert_eq!(
            case.reaches_the_network(),
            case == Root::ContainerHost,
            "{case:?}"
        );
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

/// Verifies: REQ-PERM-295. Technique: decision table over whether the
/// program runs in a session (a console's, or among the person's own) and
/// whether its group reads what it writes. Oracle: systemd.exec(5)'s
/// `UMask=`, and the coordinator's decision of 2027-01-01 (attack-r60-2):
/// whatever a program of a person's makes has no bit for the group or for
/// others.
#[test]
fn a_program_of_a_session_starts_with_the_person_s_mask_whatever_its_group_reads() {
    let reading = atomos_program_manifest::Directories {
        group_access: GroupAccess::Read,
        ..atomos_program_manifest::Directories::default()
    };
    let own = PersonsOwn {
        uid: 1000,
        home: "/home/ada".to_owned(),
        places: &[],
        runtime: true,
    };
    for (program, mask) in [
        (
            ProgramManifest {
                session: Some(session(Screen::NodesFromLogind)),
                ..plain()
            },
            atomos_program_manifest::PERSON_UMASK,
        ),
        (
            ProgramManifest {
                session: Some(session(Screen::Text)),
                directories: reading.clone(),
                ..plain()
            },
            atomos_program_manifest::PERSON_UMASK,
        ),
        (
            ProgramManifest {
                user: User::Fixed("ada".to_owned()),
                persons_own: Some(own),
                directories: reading.clone(),
                ..plain()
            },
            atomos_program_manifest::PERSON_UMASK,
        ),
        // The controls: a service of the machine's keeps the baseline's
        // mask, or its group's where its group reads what it writes.
        (plain(), "0077"),
        (
            ProgramManifest {
                directories: reading,
                ..plain()
            },
            "0027",
        ),
    ] {
        assert_eq!(
            values(&program.walls().decided(), "UMask"),
            [mask],
            "{program:?}"
        );
    }
    // The person's mask takes every bit of the group's and of others'.
    assert_eq!(
        u32::from_str_radix(atomos_program_manifest::PERSON_UMASK, 8),
        Ok(0o077)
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
        // What it is allowed, then what write-xor-execute refuses.
        let mut held = calls.to_vec();
        held.push("~shmat shmget");
        assert_eq!(values(&decided, "SystemCallFilter"), held);
    }
    let closed = plain().walls().decided();
    assert_eq!(values(&closed, "ProtectClock"), ["yes"]);
    assert_eq!(
        values(&closed, "SystemCallFilter"),
        ["@system-service memfd_secret", "~shmat shmget"]
    );
}

#[test]
fn a_program_that_mounts_is_given_its_calls_and_a_namespace_of_its_own() {
    let mounting = ProgramManifest {
        mounting: Mounting::OwnNamespace { beneath: "/tmp" },
        ..plain()
    };
    let decided = mounting.walls().decided();
    assert_eq!(
        values(&decided, "SystemCallFilter"),
        ["@system-service memfd_secret", "@mount", "~shmat shmget"]
    );
    assert_eq!(values(&decided, "PrivateMounts"), ["yes"]);
    assert_eq!(SystemCalls::Mount.group(), "@mount");
    assert_eq!(SystemCalls::Resources.group(), "@resources");
}

/// Technique: equivalence partitioning over every kind: the four that
/// stand -- a oneshot, one held for another, a batch run, and one whose
/// program says its act done -- and the seven that do not. Oracle:
/// systemd.service(5)'s `RemainAfterExit=`, which keeps a unit active once
/// its last process ended.
#[test]
fn only_a_kind_that_stands_stays_active_once_its_program_ended() {
    for kind in [Kind::Standing, Kind::Held, Kind::StandingBatch, Kind::Act] {
        assert!(kind.stays(), "{kind:?}");
    }
    for kind in [
        Kind::Simple,
        Kind::Exec,
        Kind::Batch,
        Kind::Oneshot,
        Kind::Notify,
        Kind::Holding,
        Kind::Forking,
    ] {
        assert!(!kind.stays(), "{kind:?}");
    }
}

#[test]
fn start_and_end_are_said_as_systemd_names_them() {
    for (kind, said) in [
        (Kind::Simple, "simple"),
        (Kind::Exec, "exec"),
        (Kind::Batch, "exec"),
        (Kind::StandingBatch, "exec"),
        (Kind::Oneshot, "oneshot"),
        (Kind::Standing, "oneshot"),
        (Kind::Held, "oneshot"),
        (Kind::Notify, "notify"),
        (Kind::Holding, "notify"),
        (Kind::Act, "notify"),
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

/// Verifies: REQ-SEC-258. A program's manifest names what it reads of
/// `/proc` beside its own processes, and a unit whose walls hide one of
/// them is refused before it is written; one its manager hands it, read
/// from the same path as a credential or opened for it, or one under an
/// exception that lifts `ProcSubset=`, reaches it, and the declaration
/// lifts nothing. Technique: equivalence partitioning (no read; a read
/// hidden; handed; handed another file; opened for it, at its path or
/// another; lifted by a case; kept by a case; a path of a process's own,
/// or none under `/proc`). Oracle: proc(5) on `subset=pid` ("hide all
/// top-level files and directories in the procfs that are not related to
/// tasks") and systemd.exec(5) on `LoadCredential=` and `OpenFile=`, which
/// the manager reads and opens as it starts the unit.
#[test]
fn a_read_of_proc_its_walls_hide_is_refused_and_one_handed_or_lifted_is_not() {
    let reader = |reads: &[&str]| ProgramManifest {
        proc_reads: reads.iter().map(|path| (*path).to_owned()).collect(),
        ..plain()
    };
    assert_eq!(plain().walls().proc_unreached(), None);
    let hidden = reader(&["/proc/cmdline"]);
    assert_eq!(
        hidden.walls().proc_unreached().as_deref(),
        Some(
            "thing reads /proc/cmdline of /proc, which ProcSubset=pid hides from it: have its \
             manager hand it in, a credential read from /proc/cmdline as it starts it, where it \
             holds for the boot, or the file opened for it before its walls stand (OpenFile=), \
             read again from its start; read it where its walls show it -- uname(2), \
             sysinfo(2), CPUID, sysfs; or, where it can be neither, ask the coordinator for an \
             exception that lifts ProcSubset= (CONTRIBUTING §15), never lifted by a unit of its \
             own"
        )
    );
    // The declaration lifts nothing: its walls are the baseline whole.
    assert_eq!(hidden.walls().decided(), baseline_as(kept));
    let mut handed = hidden.clone();
    handed.credentials = vec![("kernel-command-line".to_owned(), "/proc/cmdline".to_owned())];
    assert_eq!(handed.walls().proc_unreached(), None);
    assert_eq!(handed.walls().decided(), baseline_as(kept));
    // A file opened for it at that path hands it too; one opened at
    // another, not.
    let mut opened = reader(&["/proc/stat"]);
    opened.open_files = vec![("processors".to_owned(), "/proc/stat".to_owned())];
    assert_eq!(opened.walls().proc_unreached(), None);
    assert_eq!(opened.walls().decided(), baseline_as(kept));
    opened.open_files = vec![("processors".to_owned(), "/proc/meminfo".to_owned())];
    assert!(
        opened
            .walls()
            .proc_unreached()
            .is_some_and(|why| why.starts_with("thing reads /proc/stat of /proc")),
        "{opened:?}"
    );
    // A credential of another file hands it not this one.
    let mut elsewhere = hidden.clone();
    elsewhere.credentials = vec![(
        "release".to_owned(),
        "/proc/sys/kernel/osrelease".to_owned(),
    )];
    assert!(
        elsewhere.walls().proc_unreached().is_some(),
        "{elsewhere:?}"
    );
    // A second read hidden beside one handed is refused all the same.
    let mut both = handed.clone();
    both.proc_reads.push("/proc/meminfo".to_owned());
    assert!(
        both.walls()
            .proc_unreached()
            .is_some_and(|why| why.starts_with("thing reads /proc/meminfo of /proc")),
        "{both:?}"
    );
    // A case whose exception lifts ProcSubset= sees it; one that keeps it,
    // not.
    let browser = ProgramManifest {
        exception: Some(Exception::Browser),
        ..hidden.clone()
    };
    assert_eq!(browser.walls().proc_unreached(), None);
    let realtime = ProgramManifest {
        exception: Some(Exception::RealtimeGrant),
        ..hidden.clone()
    };
    assert!(realtime.walls().proc_unreached().is_some(), "{realtime:?}");
    for path in [
        "/proc/self/status",
        "/proc/thread-self/stat",
        "/proc/1/cmdline",
    ] {
        assert_eq!(
            reader(&[path]).walls().proc_unreached(),
            Some(format!(
                "thing reads {path:?} of /proc, which is a process's: ProcSubset=pid leaves the \
                 processes shown, and a read of one is no read to declare"
            )),
        );
    }
    for path in [
        "/proc/",
        "/proc//cmdline",
        "/proc/sys/../cmdline",
        "/proc/./cmdline",
        "/proc/1/../cmdline",
    ] {
        assert_eq!(
            reader(&[path]).walls().proc_unreached(),
            Some(format!(
                "thing reads {path:?} of /proc, which is no plain path: each part of it names a \
                 file, none empty, `.` or `..`"
            )),
        );
    }
    for path in ["/sys/kernel/cmdline", "proc/cmdline", "/procx/cmdline"] {
        assert_eq!(
            reader(&[path]).walls().proc_unreached(),
            Some(format!(
                "thing reads {path:?} of /proc, which is no path under /proc"
            )),
        );
    }
}

/// Requirement: the lines a console's holder and a person's own say, as the
/// unit module writes them. Technique: one example of each, a place read
/// and one written. Oracle: systemd.exec(5)'s directives, the values the
/// documentation of each function names.
#[test]
fn a_console_s_holder_and_a_person_s_own_say_their_lines() {
    use atomos_program_manifest::{PersonsOwn, console_held};
    use atomos_programs::{HomeBase, HomePlace};
    use atomos_unit_file::written::Line;
    const PLACES: [HomePlace; 2] = [
        HomePlace {
            base: HomeBase::Config,
            name: "dconf",
            writes: false,
        },
        HomePlace {
            base: HomeBase::Cache,
            name: "fontconfig",
            writes: true,
        },
    ];
    let text = |lines: Vec<Line>| lines.iter().map(Line::text).collect::<Vec<_>>();
    assert_eq!(
        text(console_held(2)),
        [
            "TTYPath=/dev/tty2",
            "TTYReset=yes",
            "TTYVHangup=yes",
            "TTYVTDisallocate=yes",
            "StandardInput=tty-fail",
            "StandardOutput=journal",
            "StandardError=journal",
        ]
    );
    let own = PersonsOwn {
        uid: 1000,
        home: "/home/ada".to_owned(),
        places: &PLACES,
        runtime: true,
    };
    assert_eq!(
        text(own.binds("/run/thing")),
        [
            "BindPaths=/run/user/1000:/run/thing/runtime",
            "BindReadOnlyPaths=-/home/ada/.config/dconf:/run/thing/config/dconf",
            "BindPaths=-/home/ada/.cache/fontconfig:/run/thing/cache/fontconfig",
        ]
    );
}

/// The directives of `lines` as (name, value), comments left out.
fn directives(lines: &[String]) -> Vec<(&str, &str)> {
    lines
        .iter()
        .filter_map(|line| line.split_once('='))
        .filter(|(name, _)| !name.starts_with('#'))
        .collect()
}

// Requirement: REQ-SEC-37 (amended): write-xor-execute is held by refused
// calls and places mapped executable nowhere, beside the directive. Technique:
// a case for each way the walls are compiled -- the baseline alone, more
// calls allowed and refused, a case that lifts the directive and one that
// lifts every directive. Oracle: systemd.exec(5) -- a refusal after the
// allow list takes calls out of it, one before it would make the list the
// calls refused (measured on atomos-build3, 2026-12-31: `~shmat shmget`
// before `@system-service` left `shmget` allowed).
#[test]
fn what_holds_write_xor_execute_follows_the_directive_after_every_allowed_call() {
    // The three closures, and the shared memory's file system made
    // unexecutable where it is made.
    assert_eq!(
        WRITE_XOR_EXECUTE,
        [
            ("SystemCallFilter", "~shmat shmget"),
            ("NoExecPaths", "/ /dev /tmp /var/tmp"),
            ("ExecPaths", "/usr"),
        ]
    );
    assert!(BASELINE.contains(&("MemoryDenyWriteExecute", "yes")));
    assert!(BASELINE.contains(&("TemporaryFileSystem", "/dev/shm:mode=1777,noexec")));
    for program in [
        plain(),
        ProgramManifest {
            helpers: Helpers::Confined,
            clock: ClockAccess::Read,
            mounting: Mounting::OwnNamespace { beneath: "/tmp/m" },
            refused_calls: vec![SystemCalls::Privileged, SystemCalls::Resources],
            exception: Some(Exception::PacketFilter),
            ..plain()
        },
    ] {
        let decided = program.walls().decided();
        let said = directives(&decided);
        let at = said
            .iter()
            .position(|directive| *directive == ("MemoryDenyWriteExecute", "yes"))
            .expect("the directive");
        let held: Vec<(&str, &str)> = WRITE_XOR_EXECUTE.to_vec();
        assert_eq!(said[at + 1..at + 1 + held.len()], held[..], "{decided:?}");
        // Every call refused after every call allowed.
        let filters = values(&decided, "SystemCallFilter");
        let first_refused = filters
            .iter()
            .position(|filter| filter.starts_with('~'))
            .expect("a refusal");
        assert!(
            filters[first_refused..]
                .iter()
                .all(|filter| filter.starts_with('~')),
            "{filters:?}"
        );
        assert!(!filters[0].starts_with('~'), "{filters:?}");
    }
    // Lifted with the directive by the case that lifts it, and by the one
    // that lifts every directive.
    for exception in [Exception::Browser, Exception::ContainerHost] {
        let decided = ProgramManifest {
            exception: Some(exception),
            ..plain()
        }
        .walls()
        .decided();
        for (directive, value) in WRITE_XOR_EXECUTE {
            assert!(
                !decided.contains(&format!("{directive}={value}")),
                "{exception:?}: {decided:?}"
            );
        }
    }
}

/// `written_places_unexecuted` of a section of `lines`, as text.
fn unexecuted(lines: &[(&str, &str)]) -> Option<String> {
    let lines: Vec<atomos_unit_file::written::Line> = lines
        .iter()
        .map(|(name, value)| atomos_unit_file::written::Line::directive(*name, *value))
        .chain([atomos_unit_file::written::Line::Comment("said".to_owned())])
        .collect();
    written_places_unexecuted(&lines).map(|line| line.text())
}

// Requirement: REQ-SEC-37 (amended): every place a unit holding the
// directive is granted to write is mapped executable nowhere. Technique:
// one case each grant systemd makes a mount of -- each directory it makes,
// a writable path, a bind written through, optional or not, with a
// destination and options or none -- an empty assignment, a place granted
// twice, and the sections it says nothing of. Oracle: systemd.exec(5) --
// each directory's root by its specifier, `[-]source[:destination[:options]]`,
// an empty assignment resetting its list; and the measurement on
// atomos-build10, 2026-12-31: each place named in `NoExecPaths=` stayed
// writable and refused a mapping executable `EPERM`.
#[test]
fn every_place_a_unit_writes_is_named_unexecutable_and_nothing_without_the_directive() {
    let held = ("MemoryDenyWriteExecute", "yes");
    assert_eq!(
        unexecuted(&[
            held,
            ("StateDirectory", "keeper keeper/journal:link"),
            ("RuntimeDirectory", "keeper"),
            ("CacheDirectory", "keeper"),
            ("LogsDirectory", "keeper"),
            ("ConfigurationDirectory", "keeper"),
            ("ReadWritePaths", "/srv/keep -/var/spool/keep"),
            (
                "BindPaths",
                "/dev/tty3 -/run/user/1000:/run/x/runtime /a:/b:rbind"
            ),
            ("BindReadOnlyPaths", "/etc/keeper"),
            ("ReadWritePaths", "/srv/keep"),
        ])
        .as_deref(),
        Some(
            "NoExecPaths=%S/keeper %S/keeper/journal %t/keeper %C/keeper %L/keeper /srv/keep \
             -/var/spool/keep /dev/tty3 -/run/x/runtime /b"
        )
    );
    // A word as its grant writes it, quoted and escaped (`listed`): kept
    // so, a directory's below its root inside its quote.
    assert_eq!(
        unexecuted(&[
            held,
            ("StateDirectory", r#""a b" "c\:d\'e""#),
            ("ReadWritePaths", r#""/srv/a b"  /srv/x"#),
            ("BindPaths", r#"-"/srv/s t":"/run/d\:e":rbind"#),
        ])
        .as_deref(),
        Some(r#"NoExecPaths="%S/a b" "%S/c\:d\'e" "/srv/a b" /srv/x -"/run/d\:e""#)
    );
    // A colon inside a quote parts the word as one outside it does, once
    // systemd has taken the quotes away: each part keeps its quote.
    assert_eq!(
        unexecuted(&[
            held,
            ("StateDirectory", r#""x:y""#),
            ("BindPaths", r#""/a b:/c d" '/e:/f g:norbind'"#),
        ])
        .as_deref(),
        Some(r#"NoExecPaths="%S/x" "/c d" '/f g'"#)
    );
    // An empty assignment takes back what its directive granted before.
    assert_eq!(
        unexecuted(&[
            ("ReadWritePaths", "/package/wrote"),
            held,
            ("ReadWritePaths", ""),
            ("ReadWritePaths", "/etc/ssh"),
            ("SystemCallFilter", ""),
        ])
        .as_deref(),
        Some("NoExecPaths=/etc/ssh")
    );
    // Nothing granted, or a directive not held: nothing said.
    assert_eq!(unexecuted(&[held, ("ReadOnlyPaths", "/etc")]), None);
    assert_eq!(unexecuted(&[("StateDirectory", "keeper")]), None);
    assert_eq!(
        unexecuted(&[
            ("MemoryDenyWriteExecute", "no"),
            ("StateDirectory", "keeper")
        ]),
        None
    );
}

// Requirement: REQ-SEC-37 (amended): a unit whose `/run` is a temporary
// one of its own mounted `noexec` has its runtime directories named
// nowhere, every other place it writes still named; a `/run` of its own
// that is not `noexec`, another place's temporary file system, or one
// taken back by an empty assignment leaves them named. Technique:
// partition over the temporary file systems a unit holds. Oracle:
// systemd.exec(5) -- `TemporaryFileSystem=` with its mount options, an
// empty assignment resetting its list -- and the measurement on
// atomos-build20, 2027-01-02, systemd 257: a dynamic user's runtime
// directory kept across restarts under `/run:noexec`, named in
// `NoExecPaths=`, fails the unit 226/NAMESPACE; left out, the unit starts
// and a program copied there is refused its start (EACCES).
#[test]
fn a_unit_s_own_noexec_run_leaves_its_runtime_directories_unnamed() {
    let held = ("MemoryDenyWriteExecute", "yes");
    let granted = [
        ("StateDirectory", "agent"),
        ("RuntimeDirectory", "agent"),
        ("ReadWritePaths", "/srv/agent"),
    ];
    let with = |temporary: &[(&'static str, &'static str)]| {
        let mut lines = vec![held];
        lines.extend_from_slice(temporary);
        lines.extend_from_slice(&granted);
        unexecuted(&lines)
    };
    let all = Some("NoExecPaths=%S/agent %t/agent /srv/agent".to_owned());
    let own = Some("NoExecPaths=%S/agent /srv/agent".to_owned());
    assert_eq!(with(&[("TemporaryFileSystem", "/run:noexec")]), own);
    assert_eq!(
        with(&[(
            "TemporaryFileSystem",
            "/dev/shm:mode=1777,noexec /run:mode=0755,noexec"
        )]),
        own
    );
    assert_eq!(with(&[]), all);
    assert_eq!(with(&[("TemporaryFileSystem", "/run")]), all);
    assert_eq!(with(&[("TemporaryFileSystem", "/run:mode=0755")]), all);
    assert_eq!(with(&[("TemporaryFileSystem", "/run/agent:noexec")]), all);
    assert_eq!(
        with(&[("TemporaryFileSystem", "/dev/shm:mode=1777,noexec")]),
        all
    );
    assert_eq!(
        with(&[
            ("TemporaryFileSystem", "/run:noexec"),
            ("TemporaryFileSystem", ""),
        ]),
        all
    );
}

/// Verifies: M19.76. Technique: partition over the ways a program is
/// stopped, by whether `SIGTERM` is sent and handled. Oracle:
/// specification -- `signal(7)` (`SIGKILL` is neither caught nor ignored)
/// and `pid_namespaces(7)` (the first process of a PID namespace takes no
/// signal it has no handler for).
///
/// Nothing is said of a `SIGTERM` handler where none is sent: a program
/// killed within seconds -- the pool's looks, root's, the first process of
/// a namespace of their own -- is sent `SIGKILL` alone, as one stopped as
/// anything is ended by the default action; each other way names its
/// handler.
#[test]
fn a_program_killed_within_seconds_answers_no_sigterm() {
    for stopped in [Stopped::AsAnything, Stopped::KilledWithinSeconds] {
        assert_eq!(stopped.answered(), None, "{stopped:?}");
    }
    for stopped in [
        Stopped::AsAnSshAgent,
        Stopped::Within(std::time::Duration::from_secs(5)),
        Stopped::HeldOff,
    ] {
        assert!(
            stopped
                .answered()
                .is_some_and(|why| why.contains("SIGTERM")),
            "{stopped:?}"
        );
    }
}

/// Requirement: M4.283 -- a refusal a program's walls give it by design is
/// declared beside them, by program, enforcer, answer and call, each with
/// why; the browser's alone, and none of another case. Technique:
/// exhaustive over the cases. Oracle: the signin row's serial line on
/// 7b51f0c9407 (mincore and socket refused with errno to
/// /usr/lib/chromium/chromium).
#[test]
fn the_refusals_a_program_bears_are_the_browser_s_and_each_says_why() {
    use atomos_program_manifest::{A_BROWSER_BEARS, BROWSER_PROGRAM};
    assert_eq!(Exception::Browser.bears(), A_BROWSER_BEARS);
    assert_eq!(
        A_BROWSER_BEARS
            .iter()
            .map(|borne| (borne.program, borne.enforcer, borne.wall, borne.call))
            .collect::<Vec<_>>(),
        [
            (BROWSER_PROGRAM, "seccomp", "errno", "mincore"),
            (BROWSER_PROGRAM, "seccomp", "errno", "socket"),
        ]
    );
    for borne in A_BROWSER_BEARS {
        assert!(!borne.because.is_empty(), "{}", borne.call);
    }
    // The family the browser asks for is said, and that the record cannot
    // tell families apart.
    let socket = A_BROWSER_BEARS
        .iter()
        .find(|borne| borne.call == "socket")
        .expect("declared");
    assert!(socket.because.contains("AF_NETLINK"), "{}", socket.because);
    assert!(
        socket.because.contains("carries no argument"),
        "{}",
        socket.because
    );
    // The browser's own calls are no refusal it bears.
    for call in Exception::Browser.calls() {
        assert!(
            !A_BROWSER_BEARS.iter().any(|borne| borne.call == *call),
            "{call}"
        );
    }
    for exception in Exception::ALL
        .into_iter()
        .filter(|exception| *exception != Exception::Browser)
    {
        assert!(exception.bears().is_empty(), "{exception:?}");
    }
}

/// Requirement: M4.283 -- every refusal a program bears by design is
/// declared once, in one of the lists beside the walls, by program,
/// enforcer, answer and call, and says why: a socket's says the family the
/// program was measured to ask for and that the record cannot tell families
/// apart. Technique: exhaustive over the declarations. Oracle: QA's list of
/// the refusals of cut 7's items on 7b51f0c9407
/// (`c7-refusals-7b51f0c940.tsv`) and strace -k of each program on Debian 13.
#[test]
fn every_refusal_borne_is_declared_once_and_says_the_family_it_holds() {
    use atomos_program_manifest::{
        A_BROWSER_BEARS, A_NODE_SERVICE_BEARS, AN_ACCOUNT_LOOK_UP_BEARS, AN_EGL_PROGRAM_BEARS,
        AN_SSH_SERVER_BEARS, BORNE, THE_LOGIN_DAEMON_BEARS, borne,
    };
    assert_eq!(
        BORNE,
        [
            A_BROWSER_BEARS,
            AN_EGL_PROGRAM_BEARS,
            AN_ACCOUNT_LOOK_UP_BEARS,
            AN_SSH_SERVER_BEARS,
            A_NODE_SERVICE_BEARS,
            THE_LOGIN_DAEMON_BEARS
        ]
    );
    let declared: Vec<_> = borne()
        .map(|borne| (borne.program, borne.enforcer, borne.wall, borne.call))
        .collect();
    assert_eq!(
        declared,
        [
            ("/usr/lib/chromium/chromium", "seccomp", "errno", "mincore"),
            ("/usr/lib/chromium/chromium", "seccomp", "errno", "socket"),
            ("/usr/bin/zenity", "seccomp", "errno", "mincore"),
            ("/usr/bin/bash", "seccomp", "errno", "socket"),
            ("/usr/bin/ssh-keygen", "seccomp", "errno", "socket"),
            ("/usr/bin/systemd-tmpfiles", "seccomp", "errno", "socket"),
            (
                "/usr/lib/systemd/systemd-executor",
                "seccomp",
                "errno",
                "socket"
            ),
            ("/usr/sbin/zfs", "seccomp", "errno", "socket"),
            ("/usr/sbin/sshd", "seccomp", "errno", "socket"),
            (
                "/usr/lib/openssh/sshd-session",
                "seccomp",
                "errno",
                "socket"
            ),
            ("/usr/lib/openssh/sshd-auth", "seccomp", "errno", "socket"),
            ("/usr/bin/node", "seccomp", "errno", "pkey_alloc"),
            ("/usr/lib/atomos/atomos-login", "seccomp", "errno", "socket"),
            ("/usr/sbin/unix_chkpwd", "seccomp", "errno", "socket"),
        ]
    );
    for (at, one) in declared.iter().enumerate() {
        assert!(!declared[..at].contains(one), "{one:?} declared twice");
    }
    for borne in borne().filter(|borne| borne.call == "socket") {
        assert!(
            ["AF_NETLINK", "AF_UNIX"]
                .iter()
                .any(|family| borne.because.contains(family)),
            "{}",
            borne.program
        );
        assert!(
            borne.because.contains("carries no argument"),
            "{}",
            borne.program
        );
    }
    assert!(
        AN_ACCOUNT_LOOK_UP_BEARS
            .iter()
            .all(|borne| borne.because.contains("AF_UNIX"))
    );
    assert!(
        AN_SSH_SERVER_BEARS
            .iter()
            .all(|borne| borne.because.contains("NETLINK_ROUTE"))
    );
    // What EGL asks is Mesa's, whatever program starts it: each of its
    // entries is mincore, says the function that asks it, and names no
    // unit as the one it holds in.
    for borne in AN_EGL_PROGRAM_BEARS {
        assert_eq!(borne.call, "mincore", "{}", borne.program);
        assert!(
            borne.because.contains("_eglPointerIsDereferenceable"),
            "{}",
            borne.because
        );
        assert!(borne.because.contains("in any unit"), "{}", borne.because);
    }
    // The families read from the record and not traced say so.
    for program in ["/usr/sbin/zfs", "/usr/lib/systemd/systemd-executor"] {
        let untraced = borne()
            .find(|borne| borne.program == program)
            .expect("declared");
        assert!(
            untraced.because.contains("the record, not traced"),
            "{}",
            untraced.because
        );
    }
}

/// Requirement: M4.283 -- the login daemon's two refusals borne, its own
/// and its helper's, each say the family it holds and where it was read.
/// Technique: exhaustive over `THE_LOGIN_DAEMON_BEARS`. Oracle: Linux-PAM's
/// `pam_unix` and `unix_chkpwd`, which open the kernel's audit
/// (`NETLINK_AUDIT`) to write their record, and the record of the login
/// daemon's guest.
#[test]
fn the_login_daemon_s_refusals_borne_say_the_audit_they_ask_for() {
    use atomos_program_manifest::THE_LOGIN_DAEMON_BEARS;
    // The login daemon's two, read from Linux-PAM's source and the record,
    // each the kernel's audit it asks for.
    for borne in THE_LOGIN_DAEMON_BEARS {
        assert!(
            borne.because.contains("NETLINK_AUDIT")
                && borne.because.contains("the record, not traced"),
            "{}",
            borne.because
        );
    }
}

/// Verifies: row d5f9030a48 (a unit runs its command's program and what
/// that starts of its own). Technique: exhaustive over [`RUNS`] and
/// scenario -- OpenSSH's server, the login daemon, and a program that
/// starts nothing. Oracle: OpenSSH 10.0p1 on Debian 13, whose server's
/// three programs `AN_SSH_SERVER_BEARS` names alike; Linux-PAM's `pam_unix`,
/// whose helper the login daemon starts, the two `THE_LOGIN_DAEMON_BEARS`
/// names alike.
#[test]
fn a_unit_runs_its_command_s_program_and_what_it_starts_of_its_own() {
    use atomos_program_manifest::{AN_SSH_SERVER_BEARS, RUNS, THE_LOGIN_DAEMON_BEARS, run_by};
    for runs in RUNS {
        assert!(
            std::iter::once(runs.program)
                .chain(runs.runs.iter().copied())
                .all(|path| path.starts_with('/')),
            "{runs:?}"
        );
        assert!(!runs.because.is_empty(), "{runs:?}");
    }
    let server: Vec<&str> = run_by("/usr/sbin/sshd").collect();
    let borne: Vec<&str> = AN_SSH_SERVER_BEARS
        .iter()
        .map(|borne| borne.program)
        .collect();
    assert_eq!(server, borne);
    let login: Vec<&str> = run_by("/usr/lib/atomos/atomos-login").collect();
    let borne: Vec<&str> = THE_LOGIN_DAEMON_BEARS
        .iter()
        .map(|borne| borne.program)
        .collect();
    assert_eq!(login, borne);
    assert_eq!(
        run_by("/usr/bin/other").collect::<Vec<_>>(),
        ["/usr/bin/other"]
    );
}

/// Verifies: M4.346 -- a refusal of a call that guards compiled code is
/// borne only where nothing is compiled: the baseline keeps
/// `MemoryDenyWriteExecute` and its filter grants no call of `@pkey`, and
/// each case of the closed list that lifts the directive grants `@pkey` or
/// lifts the filter with it, so a unit refused `pkey_alloc` is one under
/// which V8 compiles nothing and runs no WebAssembly. The declaration names
/// the one program and the one call. Technique: exhaustive over the closed
/// list of cases as `Exception::ALL` holds it, to which a case added to the
/// enum is added by hand -- each case's verdict on the key is written in a
/// `match` without a wildcard, so a new case does not compile until its own
/// is written here. Oracle: systemd 263's `@system-service`, which holds no
/// call of `@pkey` (src/shared/seccomp-util.c), and Node.js 20.19.2 run
/// under the directive on Debian 13: without `--jitless` it ended as it
/// started, with it `WebAssembly` was not defined. Escape: ESC-77.
#[test]
fn a_refusal_borne_of_the_key_stands_only_where_no_case_lets_its_program_compile() {
    use atomos_program_manifest::{A_NODE_SERVICE_BEARS, NODE_PROGRAM};
    // The baseline keeps the directive, and its filter grants no call of
    // `@pkey`: the refusal a unit under it gives.
    assert!(BASELINE.contains(&("MemoryDenyWriteExecute", "yes")));
    let filters: Vec<&str> = BASELINE
        .iter()
        .filter(|(directive, _)| *directive == "SystemCallFilter")
        .map(|(_, value)| *value)
        .collect();
    assert_ne!(filters, [] as [&str; 0]);
    assert!(
        filters.iter().all(|value| !value.contains("pkey")),
        "{filters:?}"
    );
    // Each case's verdict: it keeps the directive, or it lets its program
    // compile and is granted the key, or it has no filter to refuse it.
    let holds = |exception: Exception| match exception {
        Exception::Browser => {
            exception.lifts("MemoryDenyWriteExecute") && exception.calls().contains(&"@pkey")
        }
        Exception::ContainerHost => {
            exception.lifts("MemoryDenyWriteExecute") && exception.lifts("SystemCallFilter")
        }
        Exception::PacketFilter
        | Exception::PacketFilterTable
        | Exception::RealtimeGrant
        | Exception::Authority
        | Exception::ChangeFeed
        | Exception::OwnHome => !exception.lifts("MemoryDenyWriteExecute"),
    };
    for exception in Exception::ALL {
        assert!(holds(exception), "{exception:?}");
    }
    // The one program and the one call, and why.
    assert_eq!(
        A_NODE_SERVICE_BEARS
            .iter()
            .map(|borne| (borne.program, borne.enforcer, borne.wall, borne.call))
            .collect::<Vec<_>>(),
        [(NODE_PROGRAM, "seccomp", "errno", "pkey_alloc")]
    );
    assert_eq!(NODE_PROGRAM, "/usr/bin/node");
    let [node] = A_NODE_SERVICE_BEARS else {
        panic!("one declaration");
    };
    let because = node.because;
    for said in [
        "--jitless",
        "WebAssembly",
        "MemoryDenyWriteExecute",
        "V8 11.3",
    ] {
        assert!(because.contains(said), "{said}: {because}");
    }
}

/// Requirement M3.242 (D-30): a program held to the image runs code from
/// `/usr` and `/opt` alone -- `/` closed to running code and the image's
/// trees open again, `/opt` where the image lays it -- and a path is one of
/// them only below a tree, never the tree itself nor a lookalike; a
/// program not held so says nothing and admits any path. Technique:
/// boundary on the trees and partition over the two cases; oracle: D-30
/// and systemd.exec(5) (`ExecPaths=`, `NoExecPaths=`, a `-` for a path
/// that may not be there).
#[test]
fn a_program_held_to_the_image_runs_code_from_its_trees_alone() {
    use atomos_program_manifest::Executes;
    let said = |executes: Executes| {
        executes
            .directives()
            .iter()
            .map(atomos_unit_file::written::Line::text)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        said(Executes::TheImage),
        ["ExecPaths=/usr -/opt", "NoExecPaths=/"]
    );
    assert_eq!(said(Executes::AnyPathItMayRead), Vec::<String>::new());
    for (path, admitted) in [
        ("/usr/bin/tunnel", true),
        ("/opt/tunnel/bin/tunnel", true),
        ("/usr", false),
        ("/opt", false),
        ("/usrlocal/bin/tunnel", false),
        ("/optional/tunnel", false),
        ("/var/lib/tunnel/bin/tunnel", false),
        ("/tmp/tunnel", false),
    ] {
        assert_eq!(Executes::TheImage.admits(path), admitted, "{path}");
        assert!(Executes::AnyPathItMayRead.admits(path), "{path}");
    }
}

/// Requirement M3.242 (the owner's F2): root a project grants its own
/// service reaches the network as any service does, says in its unit that
/// it is full root and a finding its project acknowledged, and claims no
/// handler of `SIGTERM` for a program atomos did not write, no local
/// socket of its case's and no bus to the manager. The other cases of
/// root's are partitioned by
/// `a_package_s_daemon_runs_as_root_for_one_of_four_cases_that_argue_their_sockets`.
/// Technique: partition over the cases of root's; oracle: F2 and §12b.
#[test]
fn root_a_project_grants_reaches_the_network_and_says_it_is_full_root() {
    assert!(Root::Granted.reaches_the_network());
    assert!(!Root::Granted.packaged());
    assert!(Root::Granted.because().contains("full root"));
    assert!(Root::Granted.because().contains("F2"));
    assert_eq!(Root::Granted.answers_its_stop(), None);
    assert_eq!(Root::Granted.shares_processes(), None);
    assert_eq!(Root::Granted.acts_on_the_manager(), None);
    assert!(!Root::Granted.local_sockets());
    assert!(!Root::Granted.hears_the_kernel());
}
