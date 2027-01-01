// SPDX-License-Identifier: Apache-2.0

//! What a unit runs, as whom, and what of the machine it sees: the steps of
//! a oneshot and what decides whether it runs, root's cases that keep
//! running or open a local socket, a PID namespace of a service account's,
//! the `/run` and `/dev` a unit is shown, and what it says of its start,
//! its stop and what follows it -- each held to systemd's manuals, and what
//! a unit cannot say refused with nothing written (sections 12 and 12b).

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use atomos_ip_address::Prefix;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::signer::BOOT;
use atomos_modules::systemd::{
    self, Accepting, Address, Answers, Deadline, Service, Starts, Together,
};
use atomos_program_manifest::{
    Backoff, Capability, Command, DevSeen, Device, Directories, Exception, Group, GroupAccess,
    Kind, Limits, Network, Patience, Pids, ProgramManifest, Recovery, Restart, Root, Shown,
    Stopped, SystemCalls, Tries, User,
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

/// Requirement: section 12b -- a oneshot runs its steps in order, what
/// decides whether it runs first. Technique: one representative of every
/// command a unit has, the order of their lines compared. Oracle:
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
        .filter(|line| line.starts_with("Exec") && !line.starts_with("ExecPaths="))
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

/// Requirement: section 12b -- a step is a oneshot's alone, and named by
/// its path. Technique: equivalence partitioning of each rule, a case each
/// way it is broken. Oracle: systemd.service(5) -- several `ExecStart=`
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

/// Requirement: section 12b -- a user of the moment makes no pool or
/// dataset, in a step or in what decides whether it runs. Technique: error
/// guessing at the two command lists the second guard has to read.
/// Oracle: zfs-create(8) and zpool-create(8) -- what they make belongs to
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

/// Requirement: section 12b -- each case of root's says why in its unit,
/// runs as root by name, and either among the machine's processes, saying
/// why where the build's audit reads it, or each process the first of a
/// PID namespace of its own; and the two that reach the manager over the
/// bus say why (decision 0327). Technique: equivalence partitioning over
/// the five cases, each its whole account compared. Oracle:
/// systemd.exec(5) -- `User=`, `Group=`, `PrivatePIDs=` (systemd 257) --
/// systemd.unit(5), which reads past a key starting with `X-`, and
/// decision 0327's table.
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
            families: (case == Root::Power)
                .then_some(atomos_program_manifest::AddressFamily::Netlink)
                .into_iter()
                .collect(),
            ..plain().reaching(network)
        });
        let unit = unit_of(&service);
        let because = unit
            .lines()
            .find_map(|line| line.strip_prefix("# As root (\u{a7}12b): this unit "))
            .unwrap_or_else(|| panic!("{case:?} says why: {unit}"));
        assert!(because.contains(why) && because.ends_with('.'), "{because}");
        assert!(unit.contains("\nUser=root\nGroup=root\n"), "{unit}");
        // Why it reaches the manager over the bus, where its case does: the
        // keyring and the power service (decision 0327's table).
        assert_eq!(
            values_of(&unit, "X-AtomosManagerByBus").len(),
            usize::from(matches!(case, Root::Vault | Root::Power)),
            "{unit}"
        );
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

/// Requirement: section 12b -- root opens a local socket only where its
/// case says why or its `/run` is its own, never the network, and keeps
/// running only among the machine's processes. Technique: equivalence
/// partitioning -- a case of no socket with a local one, with and without
/// a `/run` of its own, and with the network beside one; a case of local
/// sockets with the network and with netlink beside; and a case of its own
/// namespace that keeps running -- with the sayable boundary beside each, the power service's
/// netlink and its run in a namespace of its own, ended by `SIGTERM`,
/// among them. Oracle:
/// `pid_namespaces(7)` -- the first process of a namespace is given no
/// signal it has no handler for -- and systemd.exec(5)'s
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
                    needed: true,
                    ..Shown::read("/run/systemd/private")
                }]),
                ..root(Root::Update, Kind::Oneshot, Network::Unix)
            },
            "may open sockets (AF_UNIX)",
        ),
        (
            ProgramManifest {
                own_run: Some(vec![Shown {
                    needed: true,
                    ..Shown::read("/run/dbus/system_bus_socket")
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
                families: vec![atomos_program_manifest::AddressFamily::Netlink],
                ..root(Root::Vault, Kind::Simple, Network::Unix)
            },
            "may open sockets (AF_UNIX AF_NETLINK)",
        ),
        // The power service hears the kernel, and reaches no network.
        (
            ProgramManifest {
                families: vec![atomos_program_manifest::AddressFamily::Netlink],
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
        // A package's daemon's case, whatever else the unit says.
        (
            root(Root::HostKeyMaking, Kind::Oneshot, Network::None),
            "HostKeyMaking, the case of a daemon a package ships",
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
            families: vec![atomos_program_manifest::AddressFamily::Netlink],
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
/// for one another, every tree beyond `/run` where another daemon may
/// listen hidden, with a network and a PID namespace of their own.
/// Technique: equivalence partitioning around that case -- another socket,
/// a path beside it, the kept directories without the socket, a tree left
/// seen, another case. Oracle: section 12b's argument -- no socket of
/// systemd's, D-Bus's or another daemon's is there to reach, a socket being
/// reached by its path on a read-only mount too.
#[test]
fn the_one_case_of_root_s_with_a_socket_is_the_time_service_s_alone() {
    let root = |case: Root, kind: Kind, network: Network| ProgramManifest {
        user: User::Root(case),
        kind,
        restart: Restart::Never,
        hidden: atomos_modules::systemd::HIDDEN_FROM_THE_UPDATER
            .map(str::to_owned)
            .to_vec(),
        ..plain().reaching(network)
    };
    let time_service_socket = || {
        Shown::read(
            &atomos_time::program::Context::of_the_machine()
                .interface
                .display()
                .to_string(),
        )
    };
    // The directories of `/run` the updater's units keep for one another,
    // which a writer of a push reads.
    let kept = || -> Vec<Shown> {
        atomos_modules::systemd::KEPT_BY_THE_UPDATER
            .map(Shown::read)
            .to_vec()
    };
    for (program, named) in [
        (
            ProgramManifest {
                own_run: Some(vec![Shown::read("/run/thing/socket")]),
                ..root(Root::Update, Kind::Oneshot, Network::Unix)
            },
            "may open sockets (AF_UNIX)",
        ),
        (
            ProgramManifest {
                own_run: Some(vec![
                    time_service_socket(),
                    Shown::read("/run/thing/socket"),
                ]),
                ..root(Root::Update, Kind::Oneshot, Network::Unix)
            },
            "may open sockets (AF_UNIX)",
        ),
        (
            ProgramManifest {
                own_run: Some(vec![time_service_socket()]),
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
        // The socket alone in its /run, but the kubelet's tree left seen:
        // its sockets there reached by their paths.
        (
            ProgramManifest {
                own_run: Some(vec![time_service_socket()]),
                hidden: atomos_modules::systemd::HIDDEN_FROM_THE_UPDATER
                    .into_iter()
                    .filter(|tree| *tree != "/var/lib")
                    .map(str::to_owned)
                    .collect(),
                ..root(Root::Update, Kind::Oneshot, Network::Unix)
            },
            "every tree beyond it where another daemon may listen hidden",
        ),
    ] {
        let said = refused(&Service::declared(program));
        assert!(said.contains(named), "{named}: {said}");
    }
    let socket = time_service_socket();
    for shown in [vec![socket.clone()], [kept(), vec![socket]].concat()] {
        let asking = ProgramManifest {
            own_run: Some(shown),
            ..root(Root::Update, Kind::Oneshot, Network::Unix)
        };
        let mut rootfs = Rootfs::new();
        systemd::install(
            &mut rootfs,
            atomos_modules::systemd::ID,
            &Service::declared(asking),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

/// Requirement: a stop reaches what it stops -- a halt or a shutdown is
/// held up by no unit whose program its signal cannot end (measurement
/// 0358: the minimum's wait for the clock, the first of a PID namespace of
/// its own, held every halt during its run, for up to its two minutes).
/// Technique: equivalence partitioning over who a service runs as and in
/// whose PID namespace -- a user of the moment, a service account in the
/// machine's and in its own, root's case among the machine's processes and
/// in a namespace of its own, one whose program handles no `SIGTERM` and
/// those whose programs do (the power service's, Setup's) -- crossed with
/// each way it is stopped. Oracle: `pid_namespaces(7)` -- from an ancestor's
/// namespace the first process of one is given no signal it has no
/// handler for but `SIGKILL` and `SIGSTOP`, and one it has a handler for
/// -- and systemd.kill(5)'s `KillSignal=`, `SIGTERM` where it is not
/// written.
#[test]
fn a_stop_reaches_the_first_process_of_a_pid_namespace_by_the_signal_it_takes() {
    let thing = || User::Fixed("thing".to_owned());
    for (user, pids, first, handles) in [
        (User::Dynamic, Pids::Machine, false, false),
        (thing(), Pids::Machine, false, false),
        (thing(), Pids::Own, true, false),
        (User::Root(Root::Vault), Pids::Machine, false, false),
        (User::Root(Root::Update), Pids::Machine, true, false),
        (User::Root(Root::Power), Pids::Machine, true, true),
        (User::Root(Root::Install), Pids::Machine, true, true),
    ] {
        let service = |stopped| {
            Service::declared(ProgramManifest {
                user: user.clone(),
                pids,
                kind: Kind::Oneshot,
                restart: Restart::Never,
                stopped,
                ..plain()
            })
        };
        // Stopped as anything: ended as `SIGTERM`'s default action ends a
        // program -- by `SIGKILL` where nothing else reaches it -- or by
        // the handler of a program that has one, which `SIGTERM` reaches
        // in its own namespace too, said there for the build's audit.
        let unit = unit_of(&service(Stopped::AsAnything));
        assert_eq!(
            values_of(&unit, "PrivatePIDs").contains(&"yes"),
            first,
            "{unit}"
        );
        let killed: &[&str] = if first && !handles { &["SIGKILL"] } else { &[] };
        assert_eq!(values_of(&unit, "KillSignal"), killed, "{unit}");
        let said = values_of(&unit, "X-AtomosStopAnswered");
        assert_eq!(said.len(), usize::from(first && handles), "{unit}");
        assert!(said.iter().all(|why| why.contains("SIGTERM")), "{unit}");
        // A program that answers `SIGTERM` is sent it, in either namespace:
        // its handler lets it reach the first of one, which the unit says,
        // there alone, for the build's audit.
        for stopped in [
            Stopped::AsAnSshAgent,
            Stopped::Within(Duration::from_secs(5)),
            Stopped::HeldOff,
        ] {
            let unit = unit_of(&service(stopped));
            assert_eq!(values_of(&unit, "KillSignal"), Vec::<&str>::new(), "{unit}");
            let said = values_of(&unit, "X-AtomosStopAnswered");
            assert_eq!(said.len(), usize::from(first), "{unit}");
            assert!(said.iter().all(|why| why.contains("SIGTERM")), "{unit}");
        }
        // Killed within seconds: `SIGKILL` at once, whatever the program
        // handles, in either namespace, each phase of the stop bounded at
        // five seconds where the kernel holds the process -- so that nothing
        // is said of a `SIGTERM` it is never sent.
        let unit = unit_of(&service(Stopped::KilledWithinSeconds));
        assert_eq!(values_of(&unit, "KillSignal"), ["SIGKILL"], "{unit}");
        assert_eq!(values_of(&unit, "TimeoutStopSec"), ["5s"], "{unit}");
        assert_eq!(
            values_of(&unit, "X-AtomosStopAnswered"),
            Vec::<&str>::new(),
            "{unit}"
        );
        // Stopped at once: `SIGKILL`, in either namespace, whatever its
        // program handles -- a waiter whose stop must be no success, as an
        // end by `SIGTERM` would be (systemd.service(5)).
        let unit = unit_of(&service(Stopped::AtOnce));
        assert_eq!(values_of(&unit, "KillSignal"), ["SIGKILL"], "{unit}");
    }
}

/// Requirement: section 12b -- a PID namespace of its own is a service
/// account's to ask for. Technique: equivalence partitioning over the
/// three kinds of user. Oracle: systemd.exec(5)'s `PrivatePIDs=`, and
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
            restart: Restart::Never,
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

/// Requirement: section 12 -- a unit sees of `/run` only what it is shown,
/// each path required or not, and `/dev` read-only where it asks for it.
/// Technique: equivalence partitioning -- shown paths of each kind (needed,
/// left out where absent, to write), none at all, and `/run` left as the
/// baseline leaves it. Oracle: systemd.exec(5) -- `TemporaryFileSystem=`
/// mounts an empty tmpfs, `BindReadOnlyPaths=` binds a path read-only into
/// it and `BindPaths=` to write, and a source prefixed `-` is ignored where
/// it does not exist.
#[test]
fn a_unit_sees_of_run_what_it_is_shown_and_of_dev_nothing_it_may_write() {
    let service = Service::declared(ProgramManifest {
        own_run: Some(vec![
            Shown {
                needed: true,
                ..Shown::read("/run/atomos-update/sockets")
            },
            Shown::read("/run/atomos-update-floor"),
            Shown::written(atomos_program_manifest::PASSWORD_QUESTIONS),
        ]),
        dev: DevSeen::ReadOnly,
        ..plain()
    });
    let unit = unit_of(&service);
    assert!(
        unit.contains(
            "TemporaryFileSystem=/run:noexec\nBindReadOnlyPaths=/run/atomos-update/sockets\n\
             BindReadOnlyPaths=-/run/atomos-update-floor\nBindPaths=-/run/systemd/ask-password\n\
             BindReadOnlyPaths=/dev\n"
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
        ["/run:noexec", "/dev/shm:mode=1777,noexec"],
        "{empty}"
    );
    assert!(values_of(&empty, "BindReadOnlyPaths").is_empty(), "{empty}");
    let left = unit_of(&Service::declared(plain()));
    assert_eq!(
        values_of(&left, "TemporaryFileSystem"),
        ["/dev/shm:mode=1777,noexec"],
        "{left}"
    );
    assert!(values_of(&left, "BindReadOnlyPaths").is_empty(), "{left}");
}

/// Requirement: section 12 -- a path is shown as it is or not at all.
/// Technique: equivalence partitioning of a path: outside `/run`, relative,
/// and each character a unit's list of paths reads otherwise. Oracle:
/// systemd.exec(5) -- `BindReadOnlyPaths=` is a space-separated list, a
/// `%` starts a specifier and a `\` an escape (systemd.unit(5)).
#[test]
fn a_path_of_run_a_unit_cannot_show_as_it_is_is_refused() {
    for path in [
        "/var/run/x",
        "run/x",
        "/run/a b",
        "/run/a\nb",
        "/run/a%b",
        "/run/a\\b",
        "/run/",
        "/run//x",
        "/run/./systemd/private",
        "/run/x/../systemd/private",
    ] {
        let said = refused(&Service::declared(ProgramManifest {
            own_run: Some(vec![Shown {
                needed: true,
                ..Shown::read(path)
            }]),
            ..plain()
        }));
        assert!(
            said.contains(&format!("{path:?} is not a path of /run a unit can show")),
            "{said}"
        );
    }
}

/// A service of root's `case`, of `kind`, that its caller shows nothing of
/// `/run`.
fn of_root(case: Root, kind: Kind) -> ProgramManifest {
    ProgramManifest {
        user: User::Root(case),
        kind,
        restart: Restart::Never,
        network: if matches!(case, Root::Vault | Root::EarlyKey | Root::PasswordAgent) {
            Network::Unix
        } else {
            Network::None
        },
        ..plain()
    }
}

/// Requirement: decision 0327 and section 12b -- a case of root's that may
/// open a local socket sees a `/run` of its own whatever its caller says,
/// in which the manager's sockets are not: the notify socket shown where
/// systemd waits for it to say it is ready, the bus's directory where its
/// case acts on the manager over the bus -- bound always, never left out
/// where it is not there yet (decision 0327 as amended 2026-12-28) -- and
/// said why in its unit; and it
/// runs in a user namespace of its own, but where it reads ZFS's datasets.
/// Technique: equivalence partitioning over the cases (local socket and
/// the bus, local socket alone, none) and the kinds (notify, simple), with
/// a caller's own path beside. Oracle: systemd.exec(5) -- a tmpfs over
/// `/run` leaves nothing of the machine's there but what is bound into it
/// -- and systemd 257's namespace.c, which binds the notify socket alone
/// where the unit has a root directory of its own; the measurement of
/// 2026-12-23 on 257.13 (a user namespace of its own: the vault written,
/// the bus, the notify socket and the asker's cgroup reached; `zfs get`
/// answered "dataset does not exist").
#[test]
fn a_case_of_root_s_with_a_local_socket_sees_a_run_of_its_own_whatever_its_caller_says() {
    let keyring = unit_of(&Service::declared(of_root(Root::Vault, Kind::Notify)));
    assert_eq!(
        values_of(&keyring, "TemporaryFileSystem"),
        ["/run:noexec", "/dev/shm:mode=1777,noexec"],
        "{keyring}"
    );
    assert_eq!(
        values_of(&keyring, "BindReadOnlyPaths"),
        ["/run/systemd/notify", "/run/dbus"],
        "{keyring}"
    );
    assert_eq!(
        values_of(&keyring, "X-AtomosManagerByBus"),
        [concat!(
            "it restarts a unit whose credential it renewed (TryRestartUnit), and answers ",
            "NetworkManager, over the system bus"
        )],
        "{keyring}"
    );
    let agent = unit_of(&Service::declared(ProgramManifest {
        own_run: Some(vec![Shown::read(
            atomos_program_manifest::PASSWORD_QUESTIONS,
        )]),
        ..of_root(Root::PasswordAgent, Kind::Simple)
    }));
    assert_eq!(
        values_of(&agent, "BindReadOnlyPaths"),
        ["-/run/systemd/ask-password"],
        "{agent}"
    );
    assert!(
        values_of(&agent, "X-AtomosManagerByBus").is_empty(),
        "{agent}"
    );
    let early = unit_of(&Service::declared(of_root(Root::EarlyKey, Kind::Notify)));
    assert_eq!(
        values_of(&early, "BindReadOnlyPaths"),
        ["/run/systemd/notify"],
        "{early}"
    );
    assert!(values_of(&early, "BindPaths").is_empty(), "{early}");
    // A user namespace of its own, in which no other process's root opens
    // to it: the early key reads no pool's datasets since it is derived
    // (decision 0258 as amended 2026-12-23).
    assert_eq!(values_of(&keyring, "PrivateUsers"), ["yes"], "{keyring}");
    assert_eq!(values_of(&agent, "PrivateUsers"), ["yes"], "{agent}");
    assert_eq!(values_of(&early, "PrivateUsers"), ["yes"], "{early}");
    // A case of root's that opens no socket sees the machine's /run where
    // its caller shows nothing: it cannot connect to anything there.
    let storage = unit_of(&Service::declared(of_root(Root::Storage, Kind::Oneshot)));
    assert_eq!(
        values_of(&storage, "TemporaryFileSystem"),
        ["/dev/shm:mode=1777,noexec"],
        "{storage}"
    );
    assert_eq!(values_of(&storage, "RestrictAddressFamilies"), ["none"]);
    assert!(values_of(&storage, "PrivateUsers").is_empty(), "{storage}");
}

/// Requirement: decision 0327 -- of systemd's directory a caller shows the
/// password agents' and, to read, the image's signed PCR policy (decision
/// 0258 as amended 2026-12-23), logind's records and the user database's
/// multiplexer (decision 0317 point 7) -- each itself, nothing above or
/// below it -- alone, and nothing of the bus's or
/// the users': the notify socket and the bus are the unit module's to
/// show, by kind and case, and the manager's own sockets, and each user
/// manager's, nobody's. Technique: equivalence partitioning -- the
/// directories themselves, a socket in each, a name that only begins like
/// one, the paths a caller may show, a record below logind's directories,
/// the policy's files, logind's records and the multiplexer shown to
/// write, and the manager's own socket beside the multiplexer. Oracle: the
/// decision's table, and systemd 257's sockets under /run/systemd.
#[test]
fn a_caller_shows_of_systemd_s_directory_the_agents_the_pcr_policy_and_logind_s_records() {
    for shown in [
        "/run/systemd",
        "/run/systemd/private",
        "/run/systemd/io.systemd.ManagedOOM",
        "/run/systemd/userdb",
        "/run/systemd/userdb/io.systemd.DynamicUser",
        "/run/systemd/userdb/io.systemd.Multiplexerx",
        "/run/systemd/notify",
        "/run/systemd/ask-password/sck.x",
        "/run/systemd/sessions/c1",
        "/run/systemd/users/1000",
        "/run/systemd/seats",
        "/run/dbus",
        "/run/dbus/system_bus_socket",
        "/run/user",
        "/run/user/0/systemd/private",
    ]
    .into_iter()
    .map(Shown::read)
    .chain(
        atomos_program_manifest::PCR_POLICY
            .into_iter()
            .chain(atomos_program_manifest::SESSION_RECORDS)
            .chain([atomos_program_manifest::USER_DATABASE])
            .map(Shown::written),
    ) {
        let path = shown.path.clone();
        let said = refused(&Service::declared(ProgramManifest {
            own_run: Some(vec![shown]),
            ..plain()
        }));
        assert!(
            said.contains(&format!(
                "{path:?} is the manager's, a user manager's or the bus's"
            )),
            "{said}"
        );
    }
    for path in [
        atomos_program_manifest::PASSWORD_QUESTIONS,
        atomos_program_manifest::PCR_POLICY[0],
        atomos_program_manifest::PCR_POLICY[1],
        atomos_program_manifest::SESSION_RECORDS[0],
        atomos_program_manifest::SESSION_RECORDS[1],
        atomos_program_manifest::USER_DATABASE,
        "/run/systemdx",
        "/run/dbusy/socket",
        "/run/users",
    ] {
        let unit = unit_of(&Service::declared(ProgramManifest {
            own_run: Some(vec![Shown::read(path)]),
            ..plain()
        }));
        assert_eq!(
            values_of(&unit, "BindReadOnlyPaths"),
            [format!("-{path}")],
            "{unit}"
        );
    }
}

/// A name of one component of a path under `/run`: never `.` or `..`, which
/// name another place.
fn component() -> impl proptest::strategy::Strategy<Value = String> {
    use proptest::strategy::Strategy as _;
    "[a-z0-9._-]{1,8}".prop_filter("a name", |name| name != "." && name != "..")
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Requirement: decision 0327, point 2 -- of `/run` a caller shows
    /// anything but systemd's directory, the bus's and the users', each
    /// component its own name, of which the password agents' directory
    /// alone; and nothing with an empty component, which a doubled or a
    /// trailing slash makes. Technique: property-based testing over
    /// generated paths -- a first component one of the three guarded names
    /// or any other, then up to four more, an empty one put in at any place
    /// or none. Oracle: the decision's rule, said of the path's components:
    /// guarded where its first is `systemd`, `dbus` or `user` and it is not
    /// the password agents' directory; bound as given otherwise.
    #[test]
    fn a_caller_shows_of_run_anything_but_the_manager_s_the_bus_s_and_the_users(
        first in proptest::prop_oneof![
            proptest::sample::select(vec![
                "systemd".to_owned(),
                "dbus".to_owned(),
                "user".to_owned(),
            ]),
            component(),
        ],
        rest in proptest::prop_oneof![
            proptest::collection::vec(component(), 0..4),
            proptest::strategy::Just(vec!["ask-password".to_owned()]),
        ],
        empty in proptest::option::of(0usize..6),
    ) {
        let mut components = vec![first.clone()];
        components.extend(rest);
        if let Some(at) = empty {
            components.insert(at.min(components.len()), String::new());
        }
        let path = format!("/run/{}", components.join("/"));
        let service = Service::declared(ProgramManifest {
            own_run: Some(vec![Shown::read(&path)]),
            ..plain()
        });
        if empty.is_some() {
            let said = refused(&service);
            proptest::prop_assert!(
                said.contains(&format!("{path:?} is not a path of /run a unit can show as it is")),
                "{}", said
            );
        } else if ["systemd", "dbus", "user"].contains(&first.as_str())
            && path != atomos_program_manifest::PASSWORD_QUESTIONS
        {
            let said = refused(&service);
            proptest::prop_assert!(
                said.contains(&format!(
                    "{path:?} is the manager's, a user manager's or the bus's"
                )),
                "{}", said
            );
        } else {
            let unit = unit_of(&service);
            proptest::prop_assert_eq!(
                values_of(&unit, "BindReadOnlyPaths"),
                [format!("-{path}")]
            );
        }
    }
}

/// Requirement: decision 0327 -- a service with a `/run` of its own reads
/// and writes in the machine's by what it is shown, which binds it there; a
/// path of `/run` listed to write, to read or to hide would name a path of
/// its own tmpfs. Technique: partition -- a `/run` of its own given, or its
/// case's, or none; each of the three lists. Oracle: systemd.exec(5) --
/// `ReadWritePaths=`, `ReadOnlyPaths=` and `InaccessiblePaths=` change how
/// a path that is there is mounted, and bind nothing.
#[test]
fn a_service_with_a_run_of_its_own_is_shown_what_it_writes_there() {
    for service in [
        Service::declared(ProgramManifest {
            own_run: Some(Vec::new()),
            writable: vec!["/run/atomos-vault".to_owned()],
            ..plain()
        }),
        Service::declared(ProgramManifest {
            writable: vec!["-/run/atomos-vault".to_owned()],
            ..of_root(Root::Vault, Kind::Notify)
        }),
        Service::declared(ProgramManifest {
            readable: vec!["/run/atomos-ingress/bpf".to_owned()],
            ..of_root(Root::Vault, Kind::Notify)
        }),
        Service::declared(ProgramManifest {
            hidden: vec!["-/run/kea".to_owned()],
            ..of_root(Root::PasswordAgent, Kind::Simple)
        }),
    ] {
        let said = refused(&service);
        assert!(
            said.contains(
                "is a path of the machine's /run, and it sees one of its own: shown to read or \
                 to write, never listed"
            ),
            "{said}"
        );
    }
    let machine_s = unit_of(&Service::declared(ProgramManifest {
        writable: vec!["/run/atomos-vault".to_owned(), "/efi".to_owned()],
        leaves_nothing: Some("it writes what another unit made".to_owned()),
        ..plain()
    }));
    assert_eq!(
        values_of(&machine_s, "ReadWritePaths"),
        ["/run/atomos-vault /efi"],
        "{machine_s}"
    );
}

/// Requirement: section 12 -- a runtime directory of a service's own alone,
/// and never one its group reaches as well. Technique: equivalence
/// partitioning over the three group accesses. Oracle: systemd.exec(5) --
/// `RuntimeDirectoryMode=` is one mode for the directory; a later line
/// replaces an earlier one, so two would say one of them.
#[test]
fn a_runtime_directory_of_its_own_alone_is_its_own_and_no_group_s() {
    let private = |group_access: GroupAccess| {
        Service::declared(ProgramManifest {
            user: User::Fixed("thing".to_owned()),
            directories: Directories {
                runtime: vec!["thing".to_owned()],
                runtime_preserved: atomos_program_manifest::Preserved::Yes,
                alone: atomos_program_manifest::Alone {
                    runtime: true,
                    ..atomos_program_manifest::Alone::default()
                },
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

/// Requirement: section 12 -- what a project's service keeps is its own
/// alone to enter, and never its group's as well. Technique: equivalence
/// partitioning over the three group accesses. Oracle: systemd.exec(5) --
/// `StateDirectoryMode=` is one mode for the directory.
#[test]
fn a_state_directory_of_its_own_alone_is_its_own_and_no_group_s() {
    let private = |group_access: GroupAccess| {
        Service::declared(ProgramManifest {
            user: User::Fixed("thing".to_owned()),
            directories: Directories {
                state: vec!["thing".to_owned()],
                alone: atomos_program_manifest::Alone {
                    state: true,
                    ..atomos_program_manifest::Alone::default()
                },
                group_access,
                ..Directories::default()
            },
            ..plain()
        })
    };
    let unit = unit_of(&private(GroupAccess::None));
    assert_eq!(values_of(&unit, "StateDirectoryMode"), ["0700"], "{unit}");
    for group_access in [GroupAccess::Read, GroupAccess::RuntimeRequests] {
        let said = refused(&private(group_access));
        assert!(said.contains("its own alone, and its group's"), "{said}");
    }
}

/// Verifies: REQ-PERM-295. Technique: equivalence partitioning over the
/// three group accesses of a program that sees a person's own. Oracle:
/// the coordinator's decision of 2027-01-01 (attack-r60-2) -- what a
/// program of a person's makes has no bit for the group -- and
/// systemd.exec(5)'s `UMask=`.
#[test]
fn a_program_of_a_session_whose_group_reads_what_it_writes_is_refused() {
    let of_the_person = |group_access: GroupAccess| {
        Service::declared(ProgramManifest {
            user: User::Fixed("ada".to_owned()),
            persons_own: Some(atomos_program_manifest::PersonsOwn {
                uid: 1000,
                home: "/home/ada".to_owned(),
                places: &[],
                runtime: true,
            }),
            directories: Directories {
                runtime: vec!["ada-thing".to_owned()],
                group_access,
                ..Directories::default()
            },
            ..plain()
        })
    };
    for group_access in [GroupAccess::None, GroupAccess::RuntimeRequests] {
        let unit = unit_of(&of_the_person(group_access));
        assert_eq!(
            values_of(&unit, "UMask"),
            [atomos_program_manifest::PERSON_UMASK],
            "{unit}"
        );
    }
    let said = refused(&of_the_person(GroupAccess::Read));
    assert!(
        said.contains("a program of a login session") && said.contains("REQ-PERM-295"),
        "{said}"
    );
}

/// Requirement: section 12 -- a credential is imported by its name, and
/// the boot's identifier handed in by the variable a program reads.
/// Technique: equivalence partitioning of a credential's name, each way a
/// name is broken (a variable's name is a `Variable`, its cases its own).
/// Oracle: systemd.exec(5) -- `ImportCredential=` takes a name or a glob of
/// names, which are file names -- and systemd.unit(5)'s `%b`, the boot's
/// identifier.
#[test]
fn credentials_are_imported_by_name_and_the_boot_handed_in_by_its_variable() {
    let service = Service::declared(ProgramManifest {
        imported_credentials: vec!["atomos.key".to_owned(), "atomos.*".to_owned()],
        boot_in: Some(BOOT),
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
}

/// Requirement: a credential a program starts without has a default
/// beside the source it is loaded from (systemd.exec(5), `SetCredential=`
/// "will act as default if the former cannot be retrieved"). Technique:
/// error guessing -- a default of a credential loaded from nothing, and
/// one loaded by a name alone. Oracle: the refusals' words.
#[test]
fn a_credential_s_default_stands_beside_a_source_read_by_its_path() {
    let said = refused(&Service::declared(ProgramManifest {
        optional_credentials: vec!["atomos.k".to_owned()],
        ..plain()
    }));
    assert!(
        said.contains("the credential \"atomos.k\" has a default and is loaded from nothing"),
        "{said}"
    );
    let said = refused(&Service::declared(ProgramManifest {
        credentials: vec![("atomos.k".to_owned(), "atomos.k".to_owned())],
        optional_credentials: vec!["atomos.k".to_owned()],
        ..plain()
    }));
    assert!(said.contains("read from an absolute path"), "{said}");
}

/// Requirement: section 12 -- a device is granted by name, and a slot is
/// its root's partition and its verity's, nothing else of the disk
/// (decision 0098). Technique: one case of each new device, the lines in
/// the order devices are sorted. Oracle: systemd.resource-control(5) --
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

/// Requirement: section 12 -- a group of system calls refused by name,
/// once each. Technique: every group, duplicated and out of order. Oracle:
/// systemd.exec(5) -- `SystemCallFilter=~` refuses the group it names,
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
        ["~@mount", "~@privileged", "~@resources", "~shmat shmget"],
        "{unit}"
    );
}

/// Requirement: section 12 -- a service whose memory holds a secret leaves
/// none of it in swap, in the compressed cache or in a core dump; and one
/// that reaches no IP says so where the kernel holds it. Technique:
/// equivalence partitioning over every network. Oracle:
/// systemd.resource-control(5) -- `MemorySwapMax=`, `MemoryZSwapMax=`,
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
        (Network::KernelAndUnix, true),
        (Network::KernelUnixAndFrames, true),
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
        Prefix::block(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
        Prefix::block(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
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
/// prefix length, `IPAddressAllow=` emptied by an empty list, a host's
/// address read as its network. A group systemd would read otherwise is
/// never made: `Group` refuses one as it is constructed, which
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
                Prefix::block(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 32),
                Prefix::block(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), 128),
                Prefix::block(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1),
            ],
            vec![Group::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)))],
            "10.0.0.1/32 fe80::1/128 ::/1 239.255.255.250",
        ),
        (
            vec![Prefix::block(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1)],
            vec![],
            "128.0.0.0/1",
        ),
    ] {
        let unit = unit_of(&held(networks.leak(), groups.leak()));
        assert_eq!(values_of(&unit, "IPAddressAllow"), [said], "{unit}");
    }
    let nothing = refused(&held(&[], MDNS_GROUPS));
    assert!(nothing.contains("names none"), "{nothing}");
    // Every address of a family is the internet's, and a host's address on
    // its network is read as the network around it: neither is written.
    for (networks, said) in [
        (
            vec![Prefix::every(atomos_ip_address::Family::Ipv6)],
            "names ::/0, every address of its family",
        ),
        (
            vec![
                Prefix::block(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
                Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8).expect("a prefix"),
            ],
            "names 10.0.0.1/8, an address with a bit set past its prefix, which systemd reads \
             as the network 10.0.0.0/8",
        ),
    ] {
        let refusal = refused(&held(networks.leak(), MDNS_GROUPS));
        assert!(refusal.contains(said), "{refusal}");
    }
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

/// Requirement: what a unit says of its start, its stop and its end is
/// what it was given. Technique: equivalence partitioning with boundary
/// values -- a status of nought and of 255, a span of nought and without
/// its unit, a person's patience. Oracle: systemd.service(5) --
/// `SuccessExitStatus=` adds statuses, `TimeoutStartSec=` takes a span or
/// `infinity` and bounds a oneshot's run already -- and systemd.kill(5)'s
/// `KillSignal=`.
#[test]
fn a_unit_says_how_it_is_stopped_what_ends_it_well_and_how_long_its_start_takes() {
    let unit = unit_of(&Service::declared(ProgramManifest {
        kind: Kind::Notify,
        restart: Restart::Never,
        declared_status: Some(255),
        start_patience: Some(Patience::Span("90s")),
        ..plain()
    }));
    assert_eq!(values_of(&unit, "SuccessExitStatus"), ["255"], "{unit}");
    assert_eq!(values_of(&unit, "TimeoutStartSec"), ["90s"], "{unit}");
    // Beside an agent's own status, both: the list adds up.
    let unit = unit_of(&Service::declared(ProgramManifest {
        stopped: Stopped::AsAnSshAgent,
        declared_status: Some(3),
        start_patience: Some(Patience::APerson),
        ..plain()
    }));
    assert_eq!(values_of(&unit, "SuccessExitStatus"), ["2", "3"], "{unit}");
    assert_eq!(values_of(&unit, "TimeoutStartSec"), ["infinity"], "{unit}");
    for (program, named) in [
        (
            ProgramManifest {
                declared_status: Some(0),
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

/// Requirement: a unit started again without end where it asks so, or
/// recovers, says so once; what it conflicts with -- an early unit's
/// `shutdown.target` -- is said in its place.
/// Technique: equivalence partitioning over the two reasons, alone and
/// together, and neither. Oracle: systemd.unit(5) -- `StartLimitIntervalSec=0`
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
        ordering: atomos_modules::systemd::Ordering::Early,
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

/// Requirement: a start that never comes up is ended at its timeout, at
/// once, and tried its count of times within one window of the start
/// limit, three stop timeouts of the unit's for each try among it (the
/// brief sessionhang). Technique: equivalence partitioning of a try's
/// length -- whole seconds, a part of one, less than a millisecond -- and
/// of the unit's stop -- as anything, within seconds. Oracle:
/// systemd.service(5) (`TimeoutStartSec=`, `TimeoutStartFailureMode=kill`,
/// `TimeoutStopSec=`, ninety seconds by default), systemd.unit(5)
/// (`StartLimitIntervalSec=`, `StartLimitBurst=`) and systemd.time(7)'s
/// spans; the window [`Tries::window`], worked by hand.
#[test]
fn a_start_that_hangs_is_killed_at_its_timeout_and_its_tries_fill_one_window() {
    for (each, count, stopped, timeout, stop, window) in [
        (
            Duration::from_secs(30),
            5,
            Stopped::Within(Duration::from_secs(5)),
            "30s",
            &["5s"][..],
            "235s",
        ),
        (
            Duration::from_secs(30),
            5,
            Stopped::AsAnything,
            "30s",
            &[][..],
            "1510s",
        ),
        (
            Duration::from_millis(1_500),
            2,
            Stopped::Within(Duration::from_secs(5)),
            "1500ms",
            &["5s"][..],
            "37s",
        ),
        (
            Duration::from_micros(999),
            2,
            Stopped::Within(Duration::from_secs(5)),
            "1ms",
            &["5s"][..],
            "34002ms",
        ),
    ] {
        let unit = unit_of(&Service::declared(ProgramManifest {
            kind: Kind::Notify,
            restart: Restart::Always,
            start_patience: Some(Patience::Tried(Tries { each, count })),
            stopped,
            ..plain()
        }));
        assert_eq!(values_of(&unit, "TimeoutStartSec"), [timeout], "{unit}");
        assert_eq!(
            values_of(&unit, "TimeoutStartFailureMode"),
            ["kill"],
            "{unit}"
        );
        assert_eq!(values_of(&unit, "TimeoutStopSec"), stop, "{unit}");
        assert_eq!(
            values_of(&unit, "StartLimitIntervalSec"),
            [window],
            "{unit}"
        );
        assert_eq!(
            values_of(&unit, "StartLimitBurst"),
            [count.to_string()],
            "{unit}"
        );
    }
}

/// Requirement: a unit systemd waits to hear is up and starts again within
/// its start limit says how often a start that hangs is tried, or is one
/// started again for ever by its kind of restart or its starts; tries are
/// counted of such a unit alone, each of them one start at least and of
/// some length, and they write the start limit alone (the brief
/// sessionhang: a hang ends, never loops). Technique: equivalence
/// partitioning over the kinds systemd waits for and those it does not,
/// the restarts within the limit -- systemd's or the unit's own --, for
/// ever and never, the patiences, and the boundaries of tries -- none,
/// and a timeout of nought. Oracle: systemd.unit(5) (the default start limit,
/// five starts in ten seconds), systemd.service(5) (`Restart=` restarts a
/// start that timed out; `TimeoutStartSec=0` waits for ever).
#[test]
fn a_unit_started_again_after_a_start_it_waits_for_is_tried_or_tried_for_ever() {
    const UNTRIED: &str =
        "a start that hangs would be waited for, and started again at each timeout, for ever";
    const MISPLACED: &str = "its starts are tried a counted number of times, which counts only";
    let tries = Tries {
        each: Duration::from_secs(10),
        count: 3,
    };
    let recovery = Recovery {
        first: "1s",
        steps: 3,
        last: "1min",
    };
    let service = |kind, restart, start_patience| {
        Service::declared(ProgramManifest {
            kind,
            restart,
            start_patience,
            ..plain()
        })
    };
    for kind in [Kind::Notify, Kind::Holding, Kind::Forking] {
        for restart in [
            Restart::Always,
            Restart::OnFailure,
            Restart::OnFailureAfter("1s"),
        ] {
            for patience in [
                None,
                Some(Patience::Span("1min")),
                Some(Patience::APerson),
                Some(Patience::ItsReadiness),
            ] {
                let said = refused(&service(kind, restart, patience));
                assert!(
                    said.contains(UNTRIED),
                    "{kind:?} {restart:?} {patience:?}: {said}"
                );
            }
            // Its tries said.
            unit_of(&service(kind, restart, Some(Patience::Tried(tries))));
            // Or started again for ever, however often it is asked.
            unit_of(&Service {
                starts: Starts::Unlimited,
                ..service(kind, restart, None)
            });
        }
        // Started again for ever by its kind of restart, or never.
        for restart in [
            Restart::Recovering(recovery),
            Restart::Persisting(recovery),
            Restart::Backing(Backoff {
                status: 75,
                first: "1s",
                steps: 3,
                last: "1min",
            }),
            Restart::Never,
            Restart::OnceABoot,
        ] {
            unit_of(&service(kind, restart, None));
            let said = refused(&service(kind, restart, Some(Patience::Tried(tries))));
            assert!(said.contains(MISPLACED), "{kind:?} {restart:?}: {said}");
        }
        let said = refused(&Service {
            starts: Starts::Unlimited,
            ..service(kind, Restart::Always, Some(Patience::Tried(tries)))
        });
        assert!(said.contains(MISPLACED), "{kind:?} unlimited: {said}");
        // A limit of its own knows a start that hangs no more than
        // systemd's does, and its tries write the limit.
        let at_most = Starts::AtMost {
            starts: 3,
            seconds: 60,
        };
        for (patience, problem) in [
            (None, UNTRIED),
            (Some(Patience::Tried(tries)), "it says its own start limit"),
        ] {
            let said = refused(&Service {
                starts: at_most,
                ..service(kind, Restart::OnFailure, patience)
            });
            assert!(said.contains(problem), "{kind:?} at most: {said}");
        }
        for (each, count) in [(Duration::from_secs(10), 0), (Duration::ZERO, 3)] {
            let said = refused(&service(
                kind,
                Restart::Always,
                Some(Patience::Tried(Tries { each, count })),
            ));
            assert!(said.contains("are no tries"), "{each:?} {count}: {said}");
        }
    }
    // A unit up as soon as it runs has no start to wait for: started again
    // within the default limit, and never tried.
    for kind in [Kind::Simple, Kind::Exec] {
        unit_of(&service(kind, Restart::Always, None));
        let said = refused(&service(
            kind,
            Restart::Always,
            Some(Patience::Tried(tries)),
        ));
        assert!(said.contains(MISPLACED), "{kind:?}: {said}");
    }
}

/// Requirement: a stop's bound is a bound: a unit stopped within nought is
/// refused, as systemd reads `TimeoutStopSec=0` as no bound at all, and
/// the least bound, a millisecond, is written as one. Technique: boundary
/// values. Oracle: systemd.service(5) (`TimeoutStopSec=`, "0" disables the
/// timeout) and systemd.time(7)'s spans.
#[test]
fn a_stop_bound_of_nought_is_refused_and_a_millisecond_is_one() {
    let stopped = |bound| {
        Service::declared(ProgramManifest {
            stopped: Stopped::Within(bound),
            ..plain()
        })
    };
    let said = refused(&stopped(Duration::ZERO));
    assert!(said.contains("within a bound of nought"), "{said}");
    let unit = unit_of(&stopped(Duration::from_millis(1)));
    assert_eq!(values_of(&unit, "TimeoutStopSec"), ["1ms"], "{unit}");
}

/// Requirement: a unit's tries bound its start as one timeout and its
/// stop as the window counts it: a start that runs commands before or
/// after its program or a condition, a unit that runs a command after its
/// stop, or a holding unit whose time is bounded besides, is refused its
/// tries (the brief sessionhang). Technique: equivalence partitioning over
/// the kinds systemd waits for, a command before, one after, a condition
/// and one after the stop, and a bounded time on a holding unit and on the
/// others, whose time bounds their run. Oracle: systemd.service(5)
/// (`TimeoutStartSec=` bounds each of `ExecCondition=`, `ExecStartPre=`,
/// `ExecStart=` and `ExecStartPost=` on its own; `ExecStopPost=` runs
/// after a start's kill too, under `TimeoutStopSec=` of its own; a
/// oneshot's and so a holding unit's time is its `TimeoutStartSec=`).
#[test]
fn tries_bound_a_start_of_its_program_alone() {
    let tries = Tries {
        each: Duration::from_secs(10),
        count: 3,
    };
    for kind in [Kind::Notify, Kind::Holding, Kind::Forking] {
        // A start of more than its program is timed once for each command.
        let waited_for = || ProgramManifest {
            kind,
            restart: Restart::Always,
            start_patience: Some(Patience::Tried(tries)),
            ..plain()
        };
        let command = vec![vec!["/usr/bin/true".to_owned()]];
        for program in [
            ProgramManifest {
                start_before: command.clone(),
                ..waited_for()
            },
            ProgramManifest {
                start_after: command,
                ..waited_for()
            },
        ] {
            let said = refused(&Service::declared(program));
            assert!(
                said.contains("a try would take a timeout for each"),
                "{kind:?}: {said}"
            );
        }
        let said = refused(&Service {
            run_if: vec![Command::of(&["/usr/bin/test", "-e", "/run/x"])],
            ..Service::declared(waited_for())
        });
        assert!(
            said.contains("a try would take a timeout for each"),
            "{kind:?}: {said}"
        );
        // A command after the stop runs after a try's kill, under a stop
        // timeout of its own.
        let said = refused(&Service::declared(ProgramManifest {
            stop_after: vec![vec!["/usr/bin/true".to_owned()]],
            ..waited_for()
        }));
        assert!(said.contains("after a try's kill too"), "{kind:?}: {said}");
        // A holding unit's time is its start's timeout too.
        let bounded = ProgramManifest {
            limits: Limits {
                time: Some("1min".to_owned()),
                ..Limits::default()
            },
            ..waited_for()
        };
        if kind == Kind::Holding {
            let said = refused(&Service::declared(bounded));
            assert!(said.contains("its time is bounded"), "{said}");
        } else {
            unit_of(&Service::declared(bounded));
        }
    }
}

/// Requirement: what follows a unit's success is a service systemd starts
/// by its name, a template's instance among them. Technique: equivalence
/// partitioning of a service's name -- one that is, an instance, empty, a
/// space, a bare template, a `/`, one with its suffix. Oracle:
/// systemd.unit(5) -- `OnSuccess=` and a unit name's characters.
#[test]
fn what_follows_a_success_is_a_service_named_as_systemd_starts_it() {
    for (then, written) in [
        ("atomos-after_1.x", "atomos-after_1.x.service"),
        ("atomos-after@one", "atomos-after@one.service"),
    ] {
        let unit = unit_of(&Service {
            then_starts: Some(then.to_owned()),
            ..Service::declared(plain())
        });
        assert_eq!(values_of(&unit, "OnSuccess"), [written], "{unit}");
    }
    for then in ["", "a b", "a@", "a/b", "a.service"] {
        let said = refused(&Service {
            then_starts: Some(then.to_owned()),
            ..Service::declared(plain())
        });
        assert!(
            said.contains(&format!("{then:?} is not a service's name")),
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
                interfaces: vec!["lan".to_owned()],
            },
            connections: 4,
            answers: Answers::OverTheConnection,
            together: Some(Together {
                mebibytes: 16,
                tasks: 8,
            }),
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
            together: None,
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
            together: None,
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
                    needed: true,
                    ..Shown::read("/run/atomos-update-floor")
                },
                Shown::read("/run/atomos-nothing-here"),
            ]),
            dev: DevSeen::ReadOnly,
            imported_credentials: vec!["atomos.key".to_owned()],
            boot_in: Some(BOOT),
            refused_calls: vec![SystemCalls::Privileged, SystemCalls::Resources],
            declared_status: Some(3),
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
    // Requirement: sections 12 and 12b, every new directive read as written.
    // Technique: one unit of each shape the steps, root's update case and
    // the accepting sockets give. Oracle: `systemd-analyze verify`, which
    // loads each unit as the manager would and says what it cannot read.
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
            after: &["port-thing@lan.socket"],
            span: "15min",
            because: "the steps are due by then",
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let names = [
        "port-thing@.service",
        "port-thing@lan.socket",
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
