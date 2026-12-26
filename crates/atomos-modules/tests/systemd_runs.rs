// SPDX-License-Identifier: Apache-2.0

//! What a unit runs, as whom, and what of the machine it sees: the steps of
//! a oneshot and what decides whether it runs, root's cases that keep
//! running or open a local socket, a PID namespace of a service account's,
//! the `/run` and `/dev` a unit is shown, and what it says of its start,
//! its stop and what follows it -- each held to systemd's manuals, and what
//! a unit cannot say refused with nothing written (sections 12 and 12b).

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Accepting, Address, Answers, Deadline, Service, Starts};
use atomos_program_manifest::{
    Capability, Command, DevSeen, Device, Directories, Entered, Exception, Group, GroupAccess,
    Kind, Limits, Network, Patience, Pids, Prefix, ProgramManifest, Recovery, Restart, Root, Shown,
    Stopped, SystemCalls, User,
};

use common::units::{plain, unit_of, values_of};

/// What `install` says as it refuses `service`, once it is clear that
/// nothing was written.
fn refused(service: &Service) -> String {
    let mut rootfs = Rootfs::new();
    let error = systemd::install(&mut rootfs, atomos_modules::systemd::ID, service)
        .expect_err("it cannot be said");
    assert!(!rootfs.exists(&format!(
        "/etc/systemd/system/{}.service",
        service.program.name
    )));
    error.to_string()
}

/// [`plain`], a oneshot of root's for the updater that runs `commands`
/// and no program of its own.
fn update_steps(commands: Vec<Command>) -> ProgramManifest {
    ProgramManifest {
        start: Vec::new(),
        kind: Kind::Oneshot,
        restart: Restart::Never,
        user: User::Root(Root::Update),
        commands,
        ..plain()
    }
}

// --- the steps of a oneshot, and what decides whether it runs -----------

/// CONTRIBUTING section 12b: a oneshot runs its steps in order, what
/// decides whether it runs first. The cases: one representative of every
/// command a unit has, the order of their lines compared; decided by
/// systemd.service(5) -- `ExecCondition=` runs before `ExecStartPre=`,
/// several `ExecStart=` of a oneshot run one after another, and `-`
/// ignores a failure.
#[test]
fn a_oneshot_runs_its_steps_in_order_after_what_decides_whether_it_runs() {
    let service = Service {
        run_if: vec![Command::of(&["/usr/bin/test", "-e", "/run/x"])],
        ..Service::declared(ProgramManifest {
            start_before: vec![vec!["/usr/bin/pre".to_owned()]],
            start_after: vec![vec!["/usr/bin/post".to_owned()]],
            ..update_steps(vec![
                Command::of(&["/usr/bin/first"]),
                Command::of(&["/usr/bin/second", "a b"]).may_fail(),
            ])
        })
    };
    let unit = unit_of(&service);
    let commands: Vec<&str> = unit
        .lines()
        .filter(|line| line.starts_with("Exec"))
        .collect();
    assert_eq!(
        commands,
        [
            "ExecCondition=/usr/bin/test -e /run/x",
            "ExecStartPre=/usr/bin/pre",
            "ExecStart=/usr/bin/first",
            "ExecStart=-/usr/bin/second \"a b\"",
            "ExecStartPost=/usr/bin/post",
        ],
        "{unit}"
    );
}

/// CONTRIBUTING section 12b: a step is a oneshot's alone, and named by
/// its path. The cases: each rule's partitions, a case each way it is
/// broken; decided by systemd.service(5) -- several `ExecStart=`
/// only for `Type=oneshot`; a command is an absolute path (or one systemd
/// looks up, which a unit of atomos's does not rely on).
#[test]
fn a_step_a_unit_cannot_run_as_it_was_described_is_refused() {
    let at = |argv: &[&str]| Command::of(argv);
    for (service, named) in [
        (
            Service::declared(ProgramManifest {
                start: vec!["/usr/bin/thing".to_owned()],
                ..update_steps(vec![at(&["/usr/bin/a"])])
            }),
            "steps beside its program",
        ),
        (
            // A user of the moment's, as root's that keeps running is
            // refused before its steps are read.
            Service::declared(ProgramManifest {
                kind: Kind::Simple,
                user: User::Dynamic,
                ..update_steps(vec![at(&["/usr/bin/a"])])
            }),
            "steps beside its program",
        ),
        (
            Service::declared(update_steps(vec![at(&["bin/a"])])),
            "[\"bin/a\"] does not name its program by its path",
        ),
        (
            Service {
                run_if: vec![at(&[])],
                ..Service::declared(plain())
            },
            "[] does not name its program by its path",
        ),
        (
            Service::declared(update_steps(vec![at(&["/usr/bin/a", "\0"])])),
            "NUL",
        ),
        (
            Service {
                run_if: vec![at(&["/usr/bin/a", "b\0"])],
                ..Service::declared(plain())
            },
            "NUL",
        ),
    ] {
        let said = refused(&service);
        assert!(
            said.contains("the thing service: ") && said.contains(named),
            "{named}: {said}"
        );
    }
}

/// CONTRIBUTING section 12b: a user of the moment makes no pool or
/// dataset, in a step or in what decides whether it runs. The cases: the
/// two command lists the second guard has to read; decided by
/// zfs-create(8) and zpool-create(8) -- what they make belongs to
/// the user that makes it.
#[test]
fn a_step_of_a_user_of_the_moment_that_makes_a_dataset_is_refused() {
    let dynamic = |program: ProgramManifest| ProgramManifest {
        user: User::Dynamic,
        ..program
    };
    for (service, named) in [
        (
            Service::declared(dynamic(update_steps(vec![Command::of(&[
                "/usr/sbin/zfs",
                "create",
                "tank/x",
            ])]))),
            "zfs create",
        ),
        (
            Service {
                run_if: vec![Command::of(&["/usr/sbin/zpool", "create", "tank"])],
                ..Service::declared(dynamic(plain()))
            },
            "zpool create",
        ),
    ] {
        let said = refused(&service);
        assert!(
            said.contains(named) && said.contains("user of the moment"),
            "{said}"
        );
    }
}

// --- root's cases ---------------------------------------------------------

/// Verifies: REQ-PERM-22, REQ-PERM-20. Technique: partition. Oracle: specification.
///
/// CONTRIBUTING section 12b: each case of root's says why in its unit,
/// runs as root by name, and either among the machine's processes, saying
/// why where the build's audit reads it, or each process the first of a
/// PID namespace of its own. The cases: the five cases of root's, each its
/// whole account compared; decided by systemd.exec(5) --
/// `User=`, `Group=`, `PrivatePIDs=` (systemd 257) -- and systemd.unit(5),
/// which reads past a key starting with `X-`.
#[test]
fn each_case_of_root_s_says_why_and_whose_processes_it_runs_among() {
    for (case, kind, why, network) in [
        (Root::Vault, Kind::Notify, "vault", Network::Unix),
        (Root::EarlyKey, Kind::Simple, "early key", Network::Unix),
        (
            Root::PasswordAgent,
            Kind::Simple,
            "passphrase",
            Network::Unix,
        ),
        (Root::Update, Kind::Oneshot, "versions", Network::None),
        (Root::Power, Kind::Notify, "power profiles", Network::Unix),
    ] {
        let service = Service::declared(ProgramManifest {
            user: User::Root(case),
            kind,
            restart: Restart::Never,
            netlink: case == Root::Power,
            ..plain().reaching(network)
        });
        let unit = unit_of(&service);
        let because = unit
            .lines()
            .find_map(|line| line.strip_prefix("# As root (\u{a7}12b): this unit "))
            .unwrap_or_else(|| panic!("{case:?} says why: {unit}"));
        assert!(because.contains(why) && because.ends_with('.'), "{because}");
        assert!(unit.contains("\nUser=root\nGroup=root\n"), "{unit}");
        let machine = values_of(&unit, atomos_config::accounts::MACHINE_PIDS);
        if matches!(case, Root::Update | Root::Power) {
            assert!(machine.is_empty(), "{unit}");
            assert_eq!(values_of(&unit, "PrivatePIDs"), ["yes"], "{unit}");
        } else {
            assert_eq!(machine.len(), 1, "{unit}");
            // How it names the process it judges: the keyring's two by the
            // pidfd the kernel gives (decision 0216), the agent by the number
            // the question it answers carries.
            let names = if case == Root::PasswordAgent {
                "by the number the question gives"
            } else {
                "the process the kernel names by its pidfd"
            };
            assert!(machine[0].contains(names), "{unit}");
            assert!(values_of(&unit, "PrivatePIDs").is_empty(), "{unit}");
        }
        assert_eq!(
            values_of(&unit, "RestrictAddressFamilies"),
            [match (case, network) {
                // It hears the kernel's announcements of a power supply.
                (Root::Power, _) => "AF_UNIX AF_NETLINK",
                (_, Network::Unix) => "AF_UNIX",
                _ => "none",
            }],
            "{unit}"
        );
    }
}

/// Verifies: REQ-PERM-20, REQ-PERM-23. Technique: partition. Oracle: specification.
///
/// CONTRIBUTING section 12b: root opens a local socket only where its
/// case says why or its `/run` is its own, never the network, and keeps
/// running only among the machine's processes. The cases: a case of no
/// socket with a local one, with and without a `/run` of its own, and with
/// the network beside one; a case of local sockets with the network and
/// with netlink beside; and a case of its own namespace that keeps running
/// -- with the sayable boundary beside each, the power service's netlink
/// and its run in a namespace of its own, ended by `SIGTERM`, among them;
/// decided by `pid_namespaces(7)` -- the first process of a namespace is
/// given no signal it has no handler for -- and systemd.exec(5)'s
/// `RestrictAddressFamilies=`.
#[test]
fn root_with_a_socket_its_case_does_not_argue_or_running_on_in_a_namespace_is_refused() {
    let root = |case: Root, kind: Kind, network: Network| ProgramManifest {
        user: User::Root(case),
        kind,
        restart: Restart::Never,
        ..plain().reaching(network)
    };
    for (program, named) in [
        (
            root(Root::Storage, Kind::Oneshot, Network::Unix),
            "may open sockets (AF_UNIX)",
        ),
        // The updater's case argues no socket: a unit of it opens a local
        // one only with a `/run` of its own.
        (
            root(Root::Update, Kind::Oneshot, Network::Unix),
            "may open sockets (AF_UNIX)",
        ),
        (
            ProgramManifest {
                own_run: Some(Vec::new()),
                ..root(Root::Update, Kind::Oneshot, Network::Internet)
            },
            "may open sockets (AF_UNIX AF_INET AF_INET6)",
        ),
        // A `/run` of its own that shows systemd's or D-Bus's sockets is
        // no way around the rule.
        (
            ProgramManifest {
                own_run: Some(vec![Shown {
                    path: "/run/systemd/private".to_owned(),
                    needed: true,
                }]),
                ..root(Root::Update, Kind::Oneshot, Network::Unix)
            },
            "may open sockets (AF_UNIX)",
        ),
        (
            ProgramManifest {
                own_run: Some(vec![Shown {
                    path: "/run/dbus/system_bus_socket".to_owned(),
                    needed: true,
                }]),
                ..root(Root::Update, Kind::Oneshot, Network::Unix)
            },
            "may open sockets (AF_UNIX)",
        ),
        (
            root(Root::Vault, Kind::Simple, Network::Internet),
            "may open sockets (AF_UNIX AF_INET AF_INET6)",
        ),
        (
            ProgramManifest {
                netlink: true,
                ..root(Root::Vault, Kind::Simple, Network::Unix)
            },
            "may open sockets (AF_UNIX AF_NETLINK)",
        ),
        // The power service hears the kernel, and reaches no network.
        (
            ProgramManifest {
                netlink: true,
                ..root(Root::Power, Kind::Notify, Network::Internet)
            },
            "may open sockets (AF_UNIX AF_INET AF_INET6 AF_NETLINK)",
        ),
        (
            root(Root::Update, Kind::Simple, Network::None),
            "runs as root and keeps running",
        ),
        (
            root(Root::HostKey, Kind::Notify, Network::None),
            "runs as root and keeps running",
        ),
    ] {
        let said = refused(&Service::declared(program));
        assert!(said.contains(named), "{named}: {said}");
    }
    for sayable in [
        root(Root::Update, Kind::Standing, Network::None),
        root(Root::PasswordAgent, Kind::Notify, Network::None),
        root(Root::PasswordAgent, Kind::Notify, Network::Unix),
        // Its own namespace, and running on: its program ends at SIGTERM.
        ProgramManifest {
            netlink: true,
            ..root(Root::Power, Kind::Notify, Network::Unix)
        },
    ] {
        let mut rootfs = Rootfs::new();
        systemd::install(
            &mut rootfs,
            atomos_modules::systemd::ID,
            &Service::declared(sayable),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

/// Requirement: section 12b and the owner's D-20261225-0926-5 -- root
/// opens a local socket its case does not argue in one case alone: the
/// updater's units asking the time service, shown its socket in a `/run` of
/// their own and nothing else but the directories the updater's units keep
/// for one another, with a network and a PID namespace of their own.
/// Technique: equivalence partitioning around that case -- another socket,
/// a path beside it, the kept directories without the socket, another
/// case. Oracle: section 12b's argument -- no socket of systemd's or
/// D-Bus's is there to reach.
#[test]
fn the_one_case_of_root_s_with_a_socket_is_the_time_service_s_alone() {
    let root = |case: Root, kind: Kind, network: Network| ProgramManifest {
        user: User::Root(case),
        kind,
        restart: Restart::Never,
        ..plain().reaching(network)
    };
    let time_service_socket = || {
        atomos_time::program::Context::of_the_machine()
            .interface
            .display()
            .to_string()
    };
    // The directories of `/run` the updater's units keep for one another,
    // which a writer of a push reads.
    let kept = || -> Vec<Shown> {
        atomos_modules::systemd::KEPT_BY_THE_UPDATER
            .map(|path| Shown {
                path: path.to_owned(),
                needed: false,
            })
            .to_vec()
    };
    for (program, named) in [
        (
            ProgramManifest {
                own_run: Some(vec![Shown {
                    path: "/run/thing/socket".to_owned(),
                    needed: false,
                }]),
                ..root(Root::Update, Kind::Oneshot, Network::Unix)
            },
            "may open sockets (AF_UNIX)",
        ),
        (
            ProgramManifest {
                own_run: Some(vec![
                    Shown {
                        path: time_service_socket(),
                        needed: false,
                    },
                    Shown {
                        path: "/run/thing/socket".to_owned(),
                        needed: false,
                    },
                ]),
                ..root(Root::Update, Kind::Oneshot, Network::Unix)
            },
            "may open sockets (AF_UNIX)",
        ),
        (
            ProgramManifest {
                own_run: Some(vec![Shown {
                    path: time_service_socket(),
                    needed: false,
                }]),
                ..root(Root::Storage, Kind::Oneshot, Network::Unix)
            },
            "may open sockets (AF_UNIX)",
        ),
        // What the updater's units keep, without the time service's socket:
        // no question of the clock, and so no socket to open.
        (
            ProgramManifest {
                own_run: Some(kept()),
                ..root(Root::Update, Kind::Oneshot, Network::Unix)
            },
            "may open sockets (AF_UNIX)",
        ),
    ] {
        let said = refused(&Service::declared(program));
        assert!(said.contains(named), "{named}: {said}");
    }
    let socket = Shown {
        path: time_service_socket(),
        needed: false,
    };
    for shown in [vec![socket.clone()], [kept(), vec![socket]].concat()] {
        let asking = Service::declared(ProgramManifest {
            own_run: Some(shown),
            ..root(Root::Update, Kind::Oneshot, Network::Unix)
        });
        let mut rootfs = Rootfs::new();
        systemd::install(&mut rootfs, atomos_modules::systemd::ID, &asking)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

/// Requirement: REQ-PERIPHERAL-20, section 12b and decision 0310 -- the
/// admission service's case is root with no capability and no device, the kernel's
/// announcements and local sockets alone, and the one root unit that keeps
/// running as the first of a PID namespace of its own. Technique:
/// equivalence partitioning -- the case as its argument allows it, each
/// property taken away in turn (a capability, a device, the machine's
/// `/dev`, the network, netlink beside local sockets asked another way),
/// and the opening's case, which opens no socket and runs to its end (the
/// next test, with the module tables the service reads, which
/// `ProtectKernelModules=` would hide). Oracle: section 12b, the
/// coordinator's rulings of 2026-12-24 03:21 and 10:05 (a network
/// namespace of its own), and systemd.exec(5).
#[test]
fn the_admission_service_s_root_holds_nothing_hears_the_kernel_and_handles_its_stop() {
    let unit = unit_of(&Service::declared(peripherals(Network::KernelAndUnix)));
    assert_eq!(values_of(&unit, "User"), ["root"], "{unit}");
    assert_eq!(values_of(&unit, "CapabilityBoundingSet"), [""], "{unit}");
    assert!(values_of(&unit, "AmbientCapabilities").is_empty(), "{unit}");
    assert_eq!(
        values_of(&unit, "RestrictAddressFamilies"),
        ["AF_UNIX AF_NETLINK"],
        "{unit}"
    );
    // A network namespace of its own, which the kernel's announcements
    // reach since Linux 4.18 -- measured in `qemu::admitted`.
    assert_eq!(values_of(&unit, "PrivateNetwork"), ["yes"], "{unit}");
    // What stays writable beyond the switches, named where the unit says
    // why it runs as root (decision 0310's table).
    assert!(
        unit.contains(
            "below the USB controllers it may also write what drivers make there -- a USB disk's \
             delete, rescan and state, a block device's queue, an input device's inhibited, an \
             LED's brightness and trigger"
        ),
        "{unit}"
    );
    assert_eq!(values_of(&unit, "IPAddressDeny"), ["any"], "{unit}");
    assert_eq!(values_of(&unit, "PrivateDevices"), ["yes"], "{unit}");
    assert_eq!(values_of(&unit, "DevicePolicy"), ["closed"], "{unit}");
    assert!(values_of(&unit, "DeviceAllow").is_empty(), "{unit}");
    assert_eq!(values_of(&unit, "PrivatePIDs"), ["yes"], "{unit}");
    assert_eq!(
        values_of(&unit, "SystemCallFilter"),
        [
            "@system-service",
            "landlock_create_ruleset landlock_add_rule landlock_restrict_self"
        ],
        "{unit}"
    );
    for (program, named) in [
        (
            ProgramManifest {
                capabilities: vec![Capability::OverridePermissions],
                ..peripherals(Network::KernelAndUnix)
            },
            "holds no capability and no device",
        ),
        (
            ProgramManifest {
                devices: vec![Device::Disks],
                private_devices: false,
                ..peripherals(Network::KernelAndUnix)
            },
            "holds no capability and no device",
        ),
        (
            ProgramManifest {
                private_devices: false,
                ..peripherals(Network::KernelAndUnix)
            },
            "sees a /dev of its own",
        ),
        (
            peripherals(Network::Internet),
            "may open sockets (AF_UNIX AF_INET AF_INET6)",
        ),
        // The same two families asked another way, netlink beside local
        // sockets: not the network its case names.
        (
            ProgramManifest {
                netlink: true,
                ..peripherals(Network::Unix)
            },
            "may open sockets (AF_UNIX AF_NETLINK)",
        ),
        (
            ProgramManifest {
                user: User::Root(Root::PeripheralsOpening),
                ..peripherals(Network::None)
            },
            "runs as root and keeps running",
        ),
        (
            ProgramManifest {
                user: User::Root(Root::PeripheralsOpening),
                kind: Kind::Oneshot,
                restart: Restart::Never,
                ..peripherals(Network::Unix)
            },
            "may open sockets (AF_UNIX)",
        ),
    ] {
        let said = refused(&Service::declared(program));
        assert!(said.contains(named), "{named}: {said}");
    }
}

/// The admission service of section 12b's case `Peripherals`, reaching
/// `network`.
fn peripherals(network: Network) -> ProgramManifest {
    ProgramManifest {
        user: User::Root(Root::Peripherals),
        kind: Kind::Notify,
        restart: Restart::Always,
        private_devices: true,
        ..plain().reaching(network)
    }
}

/// Requirement: REQ-PERIPHERAL-20, section 12b -- the opening's case opens
/// no socket, holds no capability and runs in a PID namespace of its own;
/// the service reads the kernel's module tables and the opening none.
/// Technique: equivalence partitioning over the two root cases. Oracle:
/// section 12b and systemd.exec(5)'s `ProtectKernelModules=`.
#[test]
fn the_admission_opening_opens_no_socket_and_the_service_alone_sees_the_module_tables() {
    let unit = unit_of(&Service::declared(peripherals(Network::KernelAndUnix)));
    let opening = unit_of(&Service::declared(ProgramManifest {
        user: User::Root(Root::PeripheralsOpening),
        kind: Kind::Oneshot,
        restart: Restart::Never,
        ..peripherals(Network::None)
    }));
    assert_eq!(
        values_of(&opening, "RestrictAddressFamilies"),
        ["none"],
        "{opening}"
    );
    assert_eq!(values_of(&opening, "PrivatePIDs"), ["yes"], "{opening}");
    assert_eq!(
        values_of(&opening, "CapabilityBoundingSet"),
        [""],
        "{opening}"
    );
    // The service reads the kernel's module tables, which
    // ProtectKernelModules= would hide; the opening reads none, and keeps
    // the directive. Loading a module stays closed to both.
    assert!(
        values_of(&unit, "ProtectKernelModules").is_empty(),
        "{unit}"
    );
    assert!(
        unit.contains(
            "# ProtectKernelModules= left out: it reads the kernel's module tables, which it \
             would hide; loading a module stays closed to it.\n"
        ),
        "{unit}"
    );
    assert_eq!(
        values_of(&opening, "ProtectKernelModules"),
        ["yes"],
        "{opening}"
    );
}

/// Requirement: REQ-PERIPHERAL-132, section 12b, decision 0310 ("The unit")
/// -- a case of root's that serves a local socket to one account alone runs
/// in that account's group, and nothing else runs in a group in place of
/// its user's own. Technique: equivalence partitioning -- the admission
/// service in its relay's group and in root's, root's case of no socket and
/// one of a socket served to no one account, a service account and a user
/// of the moment in another's group, root's own group by name and by
/// number, a group of people's, and an empty name. Oracle: systemd.exec(5)'s `Group=`, which
/// the unit says once, and section 12b's account whose group holds it
/// alone.
#[test]
fn a_root_case_that_serves_one_account_runs_in_its_group_and_nothing_else_in_another_s() {
    let relayed = unit_of(&Service::declared(ProgramManifest {
        peer_group: Some("atomos-hotplug-relay".to_owned()),
        ..peripherals(Network::KernelAndUnix)
    }));
    assert_eq!(values_of(&relayed, "User"), ["root"], "{relayed}");
    assert_eq!(
        values_of(&relayed, "Group"),
        ["atomos-hotplug-relay"],
        "{relayed}"
    );
    let unrelayed = unit_of(&Service::declared(peripherals(Network::KernelAndUnix)));
    assert_eq!(values_of(&unrelayed, "Group"), ["root"], "{unrelayed}");
    let grouped = |program: ProgramManifest| ProgramManifest {
        peer_group: Some("atomos-hotplug-relay".to_owned()),
        ..program
    };
    for refused_service in [
        grouped(ProgramManifest {
            user: User::Root(Root::PeripheralsOpening),
            kind: Kind::Oneshot,
            restart: Restart::Never,
            ..peripherals(Network::None)
        }),
        grouped(ProgramManifest {
            user: User::Fixed("atomos-hotplug-relay".to_owned()),
            ..plain()
        }),
        grouped(plain()),
        ProgramManifest {
            peer_group: Some("root".to_owned()),
            ..peripherals(Network::KernelAndUnix)
        },
        ProgramManifest {
            peer_group: Some(String::new()),
            ..peripherals(Network::KernelAndUnix)
        },
        // Root's group by its number, and a group of people's.
        ProgramManifest {
            peer_group: Some("0".to_owned()),
            ..peripherals(Network::KernelAndUnix)
        },
        ProgramManifest {
            peer_group: Some("users".to_owned()),
            ..peripherals(Network::KernelAndUnix)
        },
        // A case of root's that serves a local socket, but to no one
        // account alone.
        grouped(ProgramManifest {
            user: User::Root(Root::Vault),
            ..peripherals(Network::Unix)
        }),
    ] {
        let said = refused(&Service::declared(refused_service));
        assert!(
            said.contains("in place of its user's own, which only a case of root's that serves a local socket does"),
            "{said}"
        );
    }
}

/// CONTRIBUTING section 12b: a PID namespace of its own is a service
/// account's to ask for. The cases: the three kinds of user; decided by
/// systemd.exec(5)'s `PrivatePIDs=`, and
/// section 12b's argument: a user of the moment shares its uid with
/// nobody, and root's namespace is its case's.
#[test]
fn a_service_account_may_run_in_a_pid_namespace_of_its_own_and_nobody_else_asks() {
    let account = |pids: Pids| {
        Service::declared(ProgramManifest {
            user: User::Fixed("thing".to_owned()),
            pids,
            ..plain()
        })
    };
    assert!(
        unit_of(&account(Pids::Own)).contains("\nUser=thing\nGroup=thing\nPrivatePIDs=yes\n"),
        "{}",
        unit_of(&account(Pids::Own))
    );
    assert_eq!(
        values_of(&unit_of(&account(Pids::Machine)), "PrivatePIDs"),
        Vec::<&str>::new()
    );
    for user in [User::Dynamic, User::Root(Root::Update)] {
        let said = refused(&Service::declared(ProgramManifest {
            user,
            pids: Pids::Own,
            kind: Kind::Oneshot,
            ..plain()
        }));
        assert!(
            said.contains("a PID namespace of its own is a service account's"),
            "{said}"
        );
    }
}

/// Verifies: REQ-TPM-10. Technique: partition. Oracle: specification.
/// Over the three kinds of user and the reason given, against proc(5)'s
/// `hidepid=` and section 12b's argument: root's namespace is its case's.
#[test]
fn a_service_account_that_reads_its_callers_sees_the_machine_s_processes_and_says_why() {
    let reading = |user: User, why: &'static str| {
        Service::declared(ProgramManifest {
            user,
            pids: Pids::Callers(why),
            kind: Kind::Oneshot,
            ..plain()
        })
    };
    let unit = unit_of(&reading(
        User::Fixed("thing".to_owned()),
        "it reads its callers",
    ));
    assert!(
        unit.contains("\nUser=thing\nGroup=thing\nX-AtomosMachinePIDs=it reads its callers\n"),
        "{unit}"
    );
    assert_eq!(values_of(&unit, "ProtectProc"), Vec::<&str>::new());
    assert_eq!(values_of(&unit, "ProcSubset"), ["pid"]);
    assert_eq!(values_of(&unit, "PrivatePIDs"), Vec::<&str>::new());
    assert!(
        unit.contains("# ProtectProc= left out: it reads the machine's processes by number"),
        "{unit}"
    );
    for user in [User::Dynamic, User::Root(Root::Update)] {
        let said = refused(&reading(user, "it reads its callers"));
        assert!(
            said.contains(
                "reading its callers among the machine's processes is a service \
                           account's"
            ),
            "{said}"
        );
    }
    let said = refused(&reading(User::Fixed("thing".to_owned()), " "));
    assert!(
        said.contains("a service that reads its callers says why"),
        "{said}"
    );
}

/// Requirement: a watched service that is the first of a PID namespace of
/// its own is killed by its watchdog with `SIGKILL`, the one signal such a
/// process takes without a handler; one among the machine's processes
/// keeps systemd's `SIGABRT`. Technique: equivalence partitioning over
/// where its processes run -- an account's namespace of its own, root's
/// case's, the machine's, a user of the moment's. Oracle:
/// `pid_namespaces(7)` (the first process of a namespace is given only the
/// signals it has a handler for, `SIGKILL` and `SIGSTOP` from an ancestor
/// namespace aside), systemd.service(5)'s `WatchdogSignal=`.
#[test]
fn a_watched_service_first_of_its_own_namespace_is_killed_by_its_watchdog_with_sigkill() {
    let watched = |user: User, pids: Pids| {
        Service::declared(ProgramManifest {
            user,
            pids,
            kind: Kind::Notify,
            watchdog: Some("1min".to_owned()),
            ..plain()
        })
    };
    let cases: [(Service, &[&str]); 4] = [
        (
            watched(User::Fixed("thing".to_owned()), Pids::Own),
            &["SIGKILL"],
        ),
        (
            watched(User::Root(Root::Power), Pids::Machine),
            &["SIGKILL"],
        ),
        (watched(User::Fixed("thing".to_owned()), Pids::Machine), &[]),
        (watched(User::Dynamic, Pids::Machine), &[]),
    ];
    for (service, signal) in cases {
        let unit = unit_of(&service);
        assert_eq!(values_of(&unit, "WatchdogSec"), ["1min"], "{unit}");
        assert_eq!(values_of(&unit, "WatchdogSignal"), signal, "{unit}");
    }
}

// --- what it sees -------------------------------------------------------

/// CONTRIBUTING section 12: a unit sees of `/run` only what it is shown,
/// each path required or not, and `/dev` read-only where it asks for it.
/// The cases: shown paths of both kinds, none at all, and `/run` left as
/// the baseline leaves it; decided by systemd.exec(5) --
/// `TemporaryFileSystem=` mounts an empty tmpfs, `BindReadOnlyPaths=` binds
/// a path read-only into it, and a source prefixed `-` is ignored where it
/// does not exist.
#[test]
fn a_unit_sees_of_run_what_it_is_shown_and_of_dev_nothing_it_may_write() {
    let shown = |path: &str, needed: bool| Shown {
        path: path.to_owned(),
        needed,
    };
    let service = Service::declared(ProgramManifest {
        own_run: Some(vec![
            shown("/run/systemd/journal/socket", true),
            shown("/run/dbus/system_bus_socket", false),
        ]),
        dev: DevSeen::ReadOnly,
        ..plain()
    });
    let unit = unit_of(&service);
    assert!(
        unit.contains(
            "TemporaryFileSystem=/run\nBindReadOnlyPaths=/run/systemd/journal/socket\n\
             BindReadOnlyPaths=-/run/dbus/system_bus_socket\nBindReadOnlyPaths=/dev\n"
        ),
        "{unit}"
    );
    let empty = unit_of(&Service::declared(ProgramManifest {
        own_run: Some(Vec::new()),
        ..plain()
    }));
    // Before the baseline's own `/dev/shm`, which the list adds to.
    assert_eq!(
        values_of(&empty, "TemporaryFileSystem"),
        ["/run", "/dev/shm:mode=1777"],
        "{empty}"
    );
    assert!(values_of(&empty, "BindReadOnlyPaths").is_empty(), "{empty}");
    let left = unit_of(&Service::declared(plain()));
    assert_eq!(
        values_of(&left, "TemporaryFileSystem"),
        ["/dev/shm:mode=1777"],
        "{left}"
    );
    assert!(values_of(&left, "BindReadOnlyPaths").is_empty(), "{left}");
}

/// CONTRIBUTING section 12: a path is shown as it is or not at all. The
/// cases: a path outside `/run`, a relative one, and each character a
/// unit's list of paths reads otherwise; decided by systemd.exec(5) --
/// `BindReadOnlyPaths=` is a space-separated list, a `%` starts a specifier
/// and a `\` an escape (systemd.unit(5)).
#[test]
fn a_path_of_run_a_unit_cannot_show_as_it_is_is_refused() {
    for path in [
        "/var/run/x",
        "run/x",
        "/run/a b",
        "/run/a\nb",
        "/run/a%b",
        "/run/a\\b",
    ] {
        let said = refused(&Service::declared(ProgramManifest {
            own_run: Some(vec![Shown {
                path: path.to_owned(),
                needed: true,
            }]),
            ..plain()
        }));
        assert!(
            said.contains(&format!("{path:?} is not a path of /run a unit can show")),
            "{said}"
        );
    }
}

/// CONTRIBUTING section 12: a runtime directory of a service's own alone,
/// and never one its group reaches as well. The cases: the three group
/// accesses; decided by systemd.exec(5) --
/// `RuntimeDirectoryMode=` is one mode for the directory; a later line
/// replaces an earlier one, so two would say one of them.
#[test]
fn a_runtime_directory_of_its_own_alone_is_its_own_and_no_group_s() {
    let private = |group_access: GroupAccess| {
        Service::declared(ProgramManifest {
            user: User::Fixed("thing".to_owned()),
            directories: Directories {
                runtime: vec!["thing".to_owned()],
                runtime_preserved: true,
                private_runtime: true,
                group_access,
                ..Directories::default()
            },
            ..plain()
        })
    };
    let unit = unit_of(&private(GroupAccess::None));
    assert!(
        unit.contains("RuntimeDirectoryPreserve=yes\nRuntimeDirectoryMode=0700\n"),
        "{unit}"
    );
    assert_eq!(values_of(&unit, "RuntimeDirectoryMode"), ["0700"], "{unit}");
    for group_access in [GroupAccess::Read, GroupAccess::RuntimeRequests] {
        let said = refused(&private(group_access));
        assert!(said.contains("its own alone, and its group's"), "{said}");
    }
}

/// Requirement: a state directory of a service's own alone is said as
/// such, `StateDirectoryMode=0700`, once; and one that is its group's to
/// reach as well is refused rather than written with two modes, of which
/// systemd would take the later. Technique: equivalence classes of the
/// group's access, none against each other. Oracle: the unit's text.
#[test]
fn a_state_directory_of_its_own_alone_is_its_own_and_no_group_s() {
    let private = |group_access: GroupAccess| {
        Service::declared(ProgramManifest {
            user: User::Fixed("thing".to_owned()),
            directories: Directories {
                state: vec!["thing".to_owned()],
                state_entered: Entered::OwnAlone,
                group_access,
                ..Directories::default()
            },
            ..plain()
        })
    };
    let unit = unit_of(&private(GroupAccess::None));
    assert!(
        unit.contains("StateDirectory=thing\n") && unit.contains("StateDirectoryMode=0700\n"),
        "{unit}"
    );
    assert_eq!(values_of(&unit, "StateDirectoryMode"), ["0700"], "{unit}");
    for group_access in [
        GroupAccess::Read,
        GroupAccess::RuntimeRequests,
        GroupAccess::Connect,
    ] {
        let said = refused(&private(group_access));
        assert!(
            said.contains("its state directory is its own alone"),
            "{said}"
        );
    }
}

/// CONTRIBUTING section 12: a credential is imported by its name, and
/// the boot's identifier handed in by the variable a program reads. The
/// cases: a credential's name and a variable's, each way a name is broken;
/// decided by systemd.exec(5) --
/// `ImportCredential=` takes a name or a glob of names, which are file
/// names; `Environment=` a variable's name of letters, digits and `_` --
/// and systemd.unit(5)'s `%b`, the boot's identifier.
#[test]
fn credentials_are_imported_by_name_and_the_boot_handed_in_by_its_variable() {
    let service = Service::declared(ProgramManifest {
        imported_credentials: vec!["atomos.key".to_owned(), "atomos.*".to_owned()],
        boot_in: Some("ATOMOS_BOOT".to_owned()),
        ..plain()
    });
    let unit = unit_of(&service);
    assert_eq!(
        values_of(&unit, "ImportCredential"),
        ["atomos.key", "atomos.*"],
        "{unit}"
    );
    assert_eq!(
        values_of(&unit, "Environment"),
        ["ATOMOS_BOOT=%b"],
        "{unit}"
    );
    for name in ["", "a/b", "a b", "a\u{e4}"] {
        let said = refused(&Service::declared(ProgramManifest {
            imported_credentials: vec![name.to_owned()],
            ..plain()
        }));
        assert!(
            said.contains(&format!("{name:?} is not a credential's name")),
            "{said}"
        );
    }
    for name in ["", "1ST", "A-B"] {
        let said = refused(&Service::declared(ProgramManifest {
            boot_in: Some(name.to_owned()),
            ..plain()
        }));
        assert!(
            said.contains(&format!("the environment variable {name:?} is not a name")),
            "{said}"
        );
    }
}

/// Verifies: REQ-PERM-53. Technique: partition. Oracle: specification (one `DeviceAllow=` for
/// each node of each device granted, once).
///
/// CONTRIBUTING section 12: a device is granted by name, and a slot is
/// its root's partition and its verity's, nothing else of the disk
/// (decision 0098). The cases: one of each new device, the lines in the
/// order devices are sorted; decided by systemd.resource-control(5) --
/// `DeviceAllow=` takes a node's path and its access, `rw`.
#[test]
fn a_slot_and_the_serial_line_are_granted_as_the_nodes_they_are() {
    let service = Service::declared(ProgramManifest {
        devices: vec![Device::SerialLine, Device::Slot("b"), Device::SerialLine],
        ..plain()
    });
    let unit = unit_of(&service);
    assert_eq!(
        values_of(&unit, "DeviceAllow"),
        [
            "/dev/disk/atomos/b rw",
            "/dev/disk/atomos/b-verity rw",
            "/dev/ttyS0 rw",
        ],
        "{unit}"
    );
}

/// CONTRIBUTING section 12: a group of system calls refused by name,
/// once each. The cases: every group, duplicated and out of order; decided
/// by systemd.exec(5) -- `SystemCallFilter=~` refuses the group it names,
/// `@privileged` and `@resources` among systemd's groups.
#[test]
fn each_group_of_calls_refused_is_said_once_in_order() {
    let service = Service::declared(ProgramManifest {
        refused_calls: vec![
            SystemCalls::Resources,
            SystemCalls::Privileged,
            SystemCalls::Mount,
            SystemCalls::Resources,
        ],
        ..plain()
    });
    let unit = unit_of(&service);
    let refused: Vec<&str> = values_of(&unit, "SystemCallFilter")
        .into_iter()
        .filter(|value| value.starts_with('~'))
        .collect();
    assert_eq!(
        refused,
        ["~@mount", "~@privileged", "~@resources"],
        "{unit}"
    );
}

/// CONTRIBUTING section 12: a service whose memory holds a secret leaves
/// none of it in swap, in the compressed cache or in a core dump; and one
/// that reaches no IP says so where the kernel holds it. The cases: every
/// network; decided by systemd.resource-control(5) -- `MemorySwapMax=`, `MemoryZSwapMax=`,
/// `IPAddressDeny=any` -- and systemd.exec(5)'s `LimitCORE=`.
#[test]
fn a_secret_s_memory_leaves_it_nowhere_and_a_unit_without_ip_reaches_no_address() {
    let unswapped = unit_of(&Service::declared(ProgramManifest {
        limits: Limits {
            unswapped: true,
            ..Limits::default()
        },
        ..plain()
    }));
    assert!(
        unswapped.contains("MemorySwapMax=0\nMemoryZSwapMax=0\nLimitCORE=0\n"),
        "{unswapped}"
    );
    for (network, denied) in [
        (Network::None, true),
        (Network::Unix, true),
        (Network::Interfaces, true),
        (Network::Kernel, true),
        (Network::Internet, false),
        (Network::Link, false),
        (Network::Ipv4, false),
        // Every address but those it is allowed, which the next test holds.
        (LOCAL, true),
    ] {
        let unit = unit_of(&Service::declared(plain().reaching(network)));
        let expected: &[&str] = if denied { &["any"] } else { &[] };
        assert_eq!(
            values_of(&unit, "IPAddressDeny"),
            expected,
            "{network:?}: {unit}"
        );
    }
    assert!(
        unit_of(&Service::declared(plain()))
            .contains("PrivateNetwork=yes\nIPAddressDeny=any\nRestrictAddressFamilies="),
        "said beside the namespace"
    );
}

/// A reach of the local networks as the scan service's: two networks, one
/// of each family, and the two multicast DNS groups.
const LOCAL: Network = Network::Local {
    networks: &[
        Prefix::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
        Prefix::new(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
    ],
    groups: MDNS_GROUPS,
};

/// The two multicast DNS groups (RFC 6762 section 3).
const MDNS_GROUPS: &[Group] = &[
    Group::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251))),
    Group::new(IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb))),
];

/// Requirement: a service held to the local networks reaches their
/// addresses and its multicast groups over IP, and no other address
/// (decision 0224, SC-18). Technique: one representative of the partition,
/// read for every directive that decides what it reaches. Oracle:
/// systemd.resource-control(5) -- `IPAddressAllow=` takes precedence over
/// `IPAddressDeny=`, which `any` makes every other address -- and
/// systemd.exec(5)'s `RestrictAddressFamilies=` and `PrivateNetwork=`.
#[test]
fn a_service_held_to_the_local_networks_reaches_their_addresses_and_its_groups_alone() {
    let unit = unit_of(&Service::declared(plain().reaching(LOCAL)));
    assert_eq!(values_of(&unit, "IPAddressDeny"), ["any"], "{unit}");
    assert_eq!(
        values_of(&unit, "IPAddressAllow"),
        ["192.168.0.0/16 fc00::/7 224.0.0.251 ff02::fb"],
        "{unit}"
    );
    assert_eq!(
        values_of(&unit, "RestrictAddressFamilies"),
        ["AF_UNIX AF_INET AF_INET6"],
        "{unit}"
    );
    // The machine's own network namespace: the networks are its cards'.
    assert_eq!(values_of(&unit, "PrivateNetwork"), Vec::<&str>::new());
    // A reach of the internet allows every address: no list at all.
    let internet = unit_of(&Service::declared(plain().reaching(Network::Internet)));
    assert_eq!(values_of(&internet, "IPAddressAllow"), Vec::<&str>::new());
}

/// Requirement: a reach of the local networks is written as systemd reads
/// it, or refused with nothing written. Technique: boundary -- a prefix of
/// each family's full length and of one bit, and a list of no network.
/// Oracle: systemd.resource-control(5) -- an address with an optional
/// prefix length, `IPAddressAllow=` emptied by an empty list. A prefix or
/// a group systemd would read otherwise is never made: `Prefix` and
/// `Group` refuse one as they are constructed, which
/// atomos-program-manifest's tests hold.
#[test]
fn a_reach_of_the_local_networks_systemd_would_read_otherwise_is_refused() {
    let held = |networks: &'static [Prefix], groups: &'static [Group]| {
        Service::declared(plain().reaching(Network::Local { networks, groups }))
    };
    // Each boundary that holds, written as it is.
    for (networks, groups, said) in [
        (
            vec![
                Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 32),
                Prefix::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), 128),
                Prefix::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1),
            ],
            vec![Group::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)))],
            "10.0.0.1/32 fe80::1/128 ::/1 239.255.255.250",
        ),
        (
            vec![Prefix::new(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1)],
            vec![],
            "128.0.0.0/1",
        ),
    ] {
        let unit = unit_of(&held(networks.leak(), groups.leak()));
        assert_eq!(values_of(&unit, "IPAddressAllow"), [said], "{unit}");
    }
    let nothing = refused(&held(&[], MDNS_GROUPS));
    assert!(nothing.contains("names none"), "{nothing}");
}

/// Requirement: measurement 0240 -- a service whose reads and writes are
/// counted says so in its unit, which makes systemd say, as it stops, what
/// it held at most; every other is left to systemd's default. Technique:
/// equivalence partitioning over the switch. Oracle:
/// systemd.resource-control(5)'s `IOAccounting=`.
#[test]
fn a_service_whose_reads_and_writes_are_counted_says_so_and_no_other_does() {
    let counted = unit_of(&Service::declared(ProgramManifest {
        limits: Limits {
            io_counted: true,
            ..Limits::default()
        },
        ..plain()
    }));
    assert_eq!(values_of(&counted, "IOAccounting"), ["yes"], "{counted}");
    let plain = unit_of(&Service::declared(plain()));
    assert!(values_of(&plain, "IOAccounting").is_empty(), "{plain}");
}

// --- its start, its stop, and what follows -------------------------------

/// What a unit says of its start, its stop and its end is what it was
/// given. The cases: partitions with boundary values -- a status of nought
/// and of 255, a span of nought and without its unit, a person's patience;
/// decided by systemd.service(5) --
/// `SuccessExitStatus=` adds statuses, `TimeoutStartSec=` takes a span or
/// `infinity` and bounds a oneshot's run already -- and systemd.kill(5)'s
/// `KillSignal=`.
#[test]
fn a_unit_says_how_it_is_stopped_what_ends_it_well_and_how_long_its_start_takes() {
    let unit = unit_of(&Service::declared(ProgramManifest {
        kind: Kind::Notify,
        stopped: Stopped::AtOnce,
        refused_status: Some(255),
        start_patience: Some(Patience::Span("90s")),
        ..plain()
    }));
    assert_eq!(values_of(&unit, "KillSignal"), ["SIGKILL"], "{unit}");
    assert_eq!(values_of(&unit, "SuccessExitStatus"), ["255"], "{unit}");
    assert_eq!(values_of(&unit, "TimeoutStartSec"), ["90s"], "{unit}");
    // Beside an agent's own status, both: the list adds up.
    let unit = unit_of(&Service::declared(ProgramManifest {
        stopped: Stopped::AsAnSshAgent,
        refused_status: Some(3),
        start_patience: Some(Patience::APerson),
        ..plain()
    }));
    assert_eq!(values_of(&unit, "SuccessExitStatus"), ["2", "3"], "{unit}");
    assert_eq!(values_of(&unit, "TimeoutStartSec"), ["infinity"], "{unit}");
    for (program, named) in [
        (
            ProgramManifest {
                refused_status: Some(0),
                ..plain()
            },
            "status 0 is a success already",
        ),
        (
            ProgramManifest {
                kind: Kind::Oneshot,
                start_patience: Some(Patience::APerson),
                ..plain()
            },
            "its start is its run",
        ),
        (
            ProgramManifest {
                start_patience: Some(Patience::Span("0s")),
                ..plain()
            },
            "\"0s\" is not a span",
        ),
        (
            ProgramManifest {
                start_patience: Some(Patience::Span("90")),
                ..plain()
            },
            "\"90\" is not a span",
        ),
    ] {
        let said = refused(&Service::declared(program));
        assert!(said.contains(named), "{named}: {said}");
    }
}

/// A unit started again without end where it asks so, or recovers, says
/// so once; what it conflicts with -- an early unit's `shutdown.target` --
/// is said in its place. The cases: the two reasons, alone and together,
/// and neither; decided by systemd.unit(5) -- `StartLimitIntervalSec=0`
/// turns the start limit off; `Conflicts=` is a dependency among the
/// others.
#[test]
fn a_unit_without_a_start_limit_says_so_once_and_its_conflicts_among_its_dependencies() {
    let recovering = Restart::Recovering(Recovery {
        first: "1s",
        steps: 3,
        last: "1min",
    });
    for (starts, restart, lines) in [
        (Starts::Unlimited, Restart::OnFailure, 1),
        (Starts::Limited, recovering, 1),
        (Starts::Unlimited, recovering, 1),
        (Starts::Limited, Restart::OnFailure, 0),
    ] {
        let unit = unit_of(&Service {
            starts,
            ..Service::declared(ProgramManifest { restart, ..plain() })
        });
        assert_eq!(
            values_of(&unit, "StartLimitIntervalSec").len(),
            lines,
            "{unit}"
        );
    }
    let unit = unit_of(&Service {
        requires: vec!["r.service".to_owned()],
        early: true,
        bound_to: vec!["x.service".to_owned()],
        ..Service::declared(plain())
    });
    assert!(
        unit.contains("\nRequires=r.service\nConflicts=shutdown.target\nBindsTo=x.service\n"),
        "{unit}"
    );
}

/// Requirement: a unit started at most so many times in a window says the
/// window and the count, once each; a window or a count of nought, and a
/// limit beside a restart that sets its own, are refused, said.
/// Technique: equivalence partitioning -- a limit with a restart on
/// failure; nought starts, nought seconds; a limit beside a recovering
/// restart and beside one a boot. Oracle: systemd.unit(5) --
/// `StartLimitIntervalSec=` and `StartLimitBurst=`, nought turning the
/// limit off, the last line read held.
#[test]
fn a_unit_started_at_most_so_often_says_its_window_and_its_count() {
    let unit = unit_of(&Service {
        starts: Starts::AtMost {
            starts: 3,
            seconds: 60,
        },
        ..Service::declared(ProgramManifest {
            restart: Restart::OnFailure,
            ..plain()
        })
    });
    assert_eq!(values_of(&unit, "StartLimitIntervalSec"), ["60"], "{unit}");
    assert_eq!(values_of(&unit, "StartLimitBurst"), ["3"], "{unit}");
    let recovering = Restart::Recovering(Recovery {
        first: "1s",
        steps: 3,
        last: "1min",
    });
    for (starts, seconds, restart, said) in [
        (0, 60, Restart::OnFailure, "a limit of nought"),
        (3, 0, Restart::OnFailure, "a limit of nought"),
        (3, 60, recovering, "a start limit of its own"),
        (3, 60, Restart::OnceABoot, "a start limit of its own"),
    ] {
        let problem = refused(&Service {
            starts: Starts::AtMost { starts, seconds },
            ..Service::declared(ProgramManifest { restart, ..plain() })
        });
        assert!(problem.contains(said), "{starts} in {seconds}: {problem}");
    }
}

/// Requirement: a unit started again after a span it names on its failure
/// says the span once, and one whose span is none systemd reads is
/// refused, said. Technique: equivalence partitioning -- a span, and a
/// word that is none. Oracle: systemd.service(5) -- `RestartSec=` takes a
/// time span.
#[test]
fn a_unit_started_again_after_a_span_says_it_once() {
    let unit = unit_of(&Service {
        ..Service::declared(ProgramManifest {
            restart: Restart::OnFailureAfter("1s"),
            ..plain()
        })
    });
    assert_eq!(values_of(&unit, "Restart"), ["on-failure"], "{unit}");
    assert_eq!(values_of(&unit, "RestartSec"), ["1s"], "{unit}");
    let problem = refused(&Service {
        ..Service::declared(ProgramManifest {
            restart: Restart::OnFailureAfter("soon"),
            ..plain()
        })
    });
    assert!(problem.contains("is not a span of time"), "{problem}");
}

/// Requirement: a unit started again after a span restarts alone, and one
/// that starts others on its failure does so whatever its restart; a unit
/// started again otherwise without either, or never, says neither.
/// Technique: equivalence partitioning over the two reasons, alone and
/// together, and neither. Oracle: systemd.service(5) --
/// `RestartMode=direct` passes no failed state and restarts no unit bound
/// to it.
#[test]
fn a_unit_that_restarts_alone_restarts_directly() {
    for (restart, on_failure, lines) in [
        (Restart::OnFailureAfter("1s"), false, 1),
        (Restart::OnFailure, true, 1),
        (Restart::OnFailureAfter("1s"), true, 1),
        (Restart::OnFailure, false, 0),
        (Restart::Never, true, 0),
    ] {
        let unit = unit_of(&Service {
            on_failure: if on_failure {
                vec!["atomos-consoles.service".to_owned()]
            } else {
                Vec::new()
            },
            ..Service::declared(ProgramManifest { restart, ..plain() })
        });
        assert_eq!(
            values_of(&unit, "RestartMode"),
            vec!["direct"; lines],
            "{unit}"
        );
    }
}

/// What follows a unit's success is a service or a target systemd starts
/// by its whole name, a template's instance among them. The cases: a
/// unit's name -- a service's, an instance's, a target's; empty, a space, a
/// bare template, a `/`, no suffix, a suffix of another kind, a suffix
/// alone; decided by systemd.unit(5) -- `OnSuccess=` and a unit name's
/// characters.
#[test]
fn what_follows_a_success_is_a_service_or_a_target_named_as_systemd_starts_it() {
    for then in [
        "atomos-after_1.x.service",
        "atomos-after@one.service",
        "atomos-after.target",
    ] {
        let unit = unit_of(&Service {
            then_starts: Some(then.to_owned()),
            ..Service::declared(plain())
        });
        assert_eq!(values_of(&unit, "OnSuccess"), [then], "{unit}");
    }
    for then in [
        "",
        "a b.service",
        "a@.service",
        "a/b.service",
        "a",
        "a.timer",
        ".target",
    ] {
        let said = refused(&Service {
            then_starts: Some(then.to_owned()),
            ..Service::declared(plain())
        });
        assert!(
            said.contains(&format!("{then:?} is not a service's or a target's name")),
            "{said}"
        );
    }
}

// --- the oracle -----------------------------------------------------------

/// What the oracle below verifies: a service that accepts connections at a
/// port, one at a path, one at a path every account may connect to -- a
/// user of the moment with a capability, the change feed's case -- and a
/// oneshot of root's update case with steps, what decides whether it runs,
/// and every new directive of what it sees.
fn verified_shapes() -> [Service; 4] {
    let program = |name: &str| ProgramManifest::new(name, "One shape").running(&["/usr/bin/true"]);
    let at_a_port = Service {
        accepting: Some(Accepting {
            at: Address::Port {
                port: 9999,
                per_source: 2,
            },
            connections: 4,
            answers: Answers::OverTheConnection,
        }),
        ..Service::declared(program("port-thing"))
    };
    let at_a_path = Service {
        accepting: Some(Accepting {
            at: Address::Path {
                path: "/run/path-thing/socket".to_owned(),
                account: "path-thing".to_owned(),
            },
            connections: 2,
            answers: Answers::InTheJournal,
        }),
        ..Service::declared(ProgramManifest {
            user: User::Fixed("path-thing".to_owned()),
            ..program("path-thing")
        })
    };
    let at_a_shared_path = Service {
        accepting: Some(Accepting {
            at: Address::Shared {
                path: "/run/shared-thing/socket".to_owned(),
                per_account: 2,
            },
            connections: 8,
            answers: Answers::InTheJournal,
        }),
        ..Service::declared(ProgramManifest {
            capabilities: vec![Capability::Administer],
            ..program("shared-thing").excepted(Exception::ChangeFeed)
        })
    };
    let update = Service {
        run_if: vec![Command::of(&["/usr/bin/true", "if"])],
        starts: Starts::Unlimited,
        ..Service::declared(ProgramManifest {
            name: "atomos-update-raise".to_owned(),
            network: Network::None,
            own_run: Some(vec![
                Shown {
                    path: "/run/systemd/journal".to_owned(),
                    needed: true,
                },
                Shown {
                    path: "/run/atomos-nothing-here".to_owned(),
                    needed: false,
                },
            ]),
            dev: DevSeen::ReadOnly,
            imported_credentials: vec!["atomos.key".to_owned()],
            boot_in: Some("ATOMOS_BOOT".to_owned()),
            refused_calls: vec![SystemCalls::Privileged, SystemCalls::Resources],
            refused_status: Some(3),
            stopped: Stopped::AtOnce,
            limits: Limits {
                unswapped: true,
                ..Limits::default()
            },
            ..update_steps(vec![
                Command::of(&["/usr/bin/true", "first"]),
                Command::of(&["/usr/bin/true", "second"]).may_fail(),
            ])
        })
    };
    [at_a_port, at_a_path, at_a_shared_path, update]
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_sockets_that_accept_steps_and_a_deadline() {
    // CONTRIBUTING sections 12 and 12b: every new directive read as
    // written. The cases: one unit of each shape the steps, root's update
    // case and the accepting sockets give; decided by `systemd-analyze
    // verify`, which loads each unit as the manager would and says what it
    // cannot read.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-runs-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let mut rootfs = Rootfs::new();
    for service in &verified_shapes() {
        systemd::install(&mut rootfs, atomos_modules::systemd::ID, service)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    systemd::deadline(
        &mut rootfs,
        atomos_modules::systemd::ID,
        &Deadline {
            service: "atomos-update-raise",
            description: "Run the steps by now",
            after: &["port-thing.socket"],
            span: "15min",
            because: "the steps are due by then",
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let names = [
        "port-thing@.service",
        "port-thing.socket",
        "path-thing@.service",
        "path-thing.socket",
        "shared-thing@.service",
        "shared-thing.socket",
        "atomos-update-raise.service",
        "atomos-update-raise.timer",
    ];
    for name in names {
        let unit = rootfs
            .read(&format!("/etc/systemd/system/{name}"))
            .unwrap_or_else(|| panic!("{name} is written"));
        std::fs::write(directory.join(name), unit).expect("the unit is written");
    }
    let files: Vec<_> = names.iter().map(|name| directory.join(name)).collect();
    let argv = atomos_testkit::systemd::verify(&files);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("systemd-analyze runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success() && said.trim().is_empty(),
        "systemd-analyze verify:\n{said}"
    );
}
