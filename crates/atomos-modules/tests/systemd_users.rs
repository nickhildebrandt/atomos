// SPDX-License-Identifier: Apache-2.0

//! Who a service runs as (§12b): a user of its own by default, a named
//! account where it owns what it leaves, root only as one of the cases the
//! unit module argues -- without a socket, in a PID namespace of its own and
//! for what runs to its end -- and a user of the moment that leaves nothing
//! behind it. What reaches beyond the service's own processes is root's
//! alone, and narrower still: a mount, in a namespace of its own; a start of
//! the machine again, by a oneshot that runs no command at all and starts
//! on a condition of systemd's alone.

mod common;

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{
    self, Backoff, Capability, Device, Kind, Mounting, Network, Recovery, Restart, Root, Service,
    Succeeding, SystemCalls, User,
};

use common::units::{directives, plain, unit_of};

#[test]
fn a_service_runs_as_a_user_of_its_own() {
    // The decision that makes every other hardening decision smaller: root is
    // a case of this module's, never the default and never a name.
    let rendered = directives(&unit_of(&plain()));
    assert_eq!(rendered.get("DynamicUser").map(String::as_str), Some("yes"));
    assert!(!rendered.contains_key("User"), "nothing names an account");
    // Its uid is nobody else's, so `kill(-1)` reaches nothing of anybody's:
    // the PID namespace of its own is root's alone.
    assert!(!rendered.contains_key("PrivatePIDs"), "{rendered:?}");
}

#[test]
fn root_is_one_of_the_cases_argued_here_said_in_the_unit_and_never_a_name() {
    let unit = unit_of(&Service {
        user: User::Root(Root::Storage),
        capabilities: vec![Capability::Administer],
        kind: Kind::Oneshot,
        ..plain()
    });
    let rendered = directives(&unit);
    assert_eq!(rendered.get("User").map(String::as_str), Some("root"));
    assert_eq!(rendered.get("Group").map(String::as_str), Some("root"));
    // Each process the first of a PID namespace of its own: `kill(-1)`
    // from root reaches nothing.
    assert_eq!(rendered.get("PrivatePIDs").map(String::as_str), Some("yes"));
    assert!(!rendered.contains_key("DynamicUser"), "{unit}");
    // Said where a reader of the unit finds it, with why.
    assert!(
        unit.contains("# As root (§12b): this unit makes pools and datasets"),
        "{unit}"
    );
    // Its powers stay its grant, under the whole baseline.
    assert_eq!(
        rendered.get("CapabilityBoundingSet").map(String::as_str),
        Some("CAP_SYS_ADMIN")
    );
    assert_eq!(
        rendered.get("NoNewPrivileges").map(String::as_str),
        Some("yes")
    );
    assert_eq!(
        rendered.get("ProtectSystem").map(String::as_str),
        Some("strict")
    );
    // And no socket of any family.
    assert_eq!(
        rendered.get("RestrictAddressFamilies").map(String::as_str),
        Some("none")
    );
    // Root with a socket of any family is refused: a process of root's that
    // reaches systemd or D-Bus is an administrator.
    let rooted = |service: Service| Service {
        user: User::Root(Root::Storage),
        kind: Kind::Oneshot,
        ..service
    };
    for (service, families) in [
        (plain().reaching(Network::Unix), "AF_UNIX"),
        (
            plain().reaching(Network::Internet),
            "AF_UNIX AF_INET AF_INET6",
        ),
        (
            Service {
                netlink: true,
                ..plain()
            },
            "AF_NETLINK",
        ),
    ] {
        let refused = systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &rooted(service),
        )
        .expect_err("root with a socket")
        .to_string();
        assert!(
            refused.contains(&format!(
                "it runs as root and may open sockets ({families}), and a process of root's \
                 that reaches systemd or D-Bus is an administrator"
            )),
            "{refused}"
        );
    }
    // Root by its name, or by its number, is refused: the case is the
    // argument, never the account.
    for name in ["root", "0", "00"] {
        let refused = systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &Service {
                user: User::Fixed(name.to_owned()),
                ..plain()
            },
        )
        .expect_err("root by a name");
        assert!(
            refused.to_string().contains(&format!(
                "{name:?} is root, which is never a name a service is given"
            )),
            "{}",
            atomos_error::said(&refused)
        );
    }
}

#[test]
fn root_runs_only_what_runs_to_its_end() {
    // Root that keeps running is refused: the first process of a PID
    // namespace is given no signal it has no handler for.
    for kind in [Kind::Simple, Kind::Exec, Kind::Notify, Kind::Forking] {
        let refused = systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &Service {
                kind,
                user: User::Root(Root::Storage),
                ..plain()
            },
        )
        .expect_err("root that keeps running")
        .to_string();
        assert!(
            refused.contains(
                "it runs as root and keeps running, and root runs each process the first of a \
                 PID namespace of its own"
            ),
            "{kind:?}: {refused}"
        );
    }
    // What runs to its end is root's to run, in a namespace of its own.
    for kind in [Kind::Oneshot, Kind::Standing, Kind::Held] {
        let unit = unit_of(&Service {
            kind,
            user: User::Root(Root::Storage),
            restart: Restart::Never,
            ..plain()
        });
        assert!(unit.contains("\nPrivatePIDs=yes\n"), "{kind:?}: {unit}");
    }
}

#[test]
fn a_user_of_the_moment_says_why_it_leaves_nothing_behind() {
    let refused = |service: &Service, rootfs: &mut Rootfs| {
        systemd::install(rootfs, atomos_modules::systemd::ID, service)
            .expect_err("left behind")
            .to_string()
    };
    // A path it may write, or ZFS, without a word of why it leaves nothing
    // there.
    let writing = Service {
        writable: vec!["/srv/data".to_owned()],
        ..plain()
    };
    assert!(refused(&writing, &mut Rootfs::new()).contains(
        "a user of the moment may write /srv/data, and says nothing of why it leaves nothing \
         there"
    ));
    let zfs = Service {
        devices: vec![Device::Zfs],
        ..plain()
    };
    assert!(
        refused(&zfs, &mut Rootfs::new()).contains("a user of the moment reaches ZFS, whose"),
        "{}",
        refused(&zfs, &mut Rootfs::new())
    );
    // A runtime directory kept past its run, whatever it says: only an
    // account that owns what it keeps keeps one, and its unit says so.
    let preserved = Service {
        directories: systemd::Directories {
            runtime: vec!["kept".to_owned()],
            runtime_preserved: true,
            ..systemd::Directories::default()
        },
        leaves_nothing: Some("it says so".to_owned()),
        ..plain()
    };
    assert!(
        refused(&preserved, &mut Rootfs::new())
            .contains("a user of the moment keeps its runtime directory past its run"),
        "{}",
        refused(&preserved, &mut Rootfs::new())
    );
    let owned = unit_of(&Service {
        user: User::Fixed("keeper".to_owned()),
        leaves_nothing: None,
        ..preserved
    });
    assert!(
        owned.contains("\nRuntimeDirectory=kept\nRuntimeDirectoryPreserve=yes\n"),
        "{owned}"
    );
    assert!(!owned.contains("RuntimeDirectoryMode="), "{owned}");
    // Said, it is let through, and the unit says it.
    for service in [writing, zfs] {
        let declared = Service {
            leaves_nothing: Some("it takes snapshots, which own no directory".to_owned()),
            ..service
        };
        let unit = unit_of(&declared);
        assert_eq!(
            directives(&unit)
                .get("X-AtomosLeavesNothing")
                .map(String::as_str),
            Some("it takes snapshots, which own no directory"),
            "{unit}"
        );
    }
    // Making a dataset is refused whatever it says.
    let making = Service {
        devices: vec![Device::Zfs],
        leaves_nothing: Some("it makes nothing".to_owned()),
        ..plain()
    }
    .running(&["/bin/sh", "-c", "zfs create data/home"]);
    assert!(refused(&making, &mut Rootfs::new()).contains("`zfs create`"));
    // Only a user of the moment says it, and in a line that says something.
    for (user, why, problem) in [
        (
            User::Fixed("thing".to_owned()),
            "x",
            "only a user of the moment says it leaves nothing behind",
        ),
        (User::Root(Root::Storage), "x", "only a user of the moment"),
        (User::Dynamic, " ", "is not one line that says something"),
        (User::Dynamic, "a\nb", "is not one line that says something"),
    ] {
        let service = Service {
            user,
            leaves_nothing: Some(why.to_owned()),
            kind: Kind::Oneshot,
            ..plain()
        };
        assert!(
            refused(&service, &mut Rootfs::new()).contains(problem),
            "{why:?}"
        );
    }
}

#[test]
fn a_user_of_the_moment_leaves_nothing_behind_it() {
    // Its uid is the next service's once it stops: a path it may write
    // beside systemd's own directories for it, or a dataset it may make,
    // would be left to that one.
    let refused = |service: &Service, rootfs: &mut Rootfs| {
        systemd::install(rootfs, atomos_modules::systemd::ID, service)
            .expect_err("left behind")
            .to_string()
    };
    // Every way a command makes a pool or a dataset, inline -- however it
    // is joined to what is around it, and by whatever path it is named.
    for script in [
        "/usr/sbin/zfs create data/home",
        "x=1;zfs create -u data/home",
        "{ /usr/sbin/zpool create data /dev/vda6; }",
        "true && zpool split data more",
        "zfs clone data/home@a data/copy",
        "zfs receive data/home < /dev/null",
        "a | zfs recv data/home",
    ] {
        let service = Service {
            capabilities: vec![Capability::Administer],
            ..plain()
        }
        .running(&["/bin/sh", "-c", script]);
        assert!(
            refused(&service, &mut Rootfs::new()).contains("a user of the moment runs `z"),
            "{script}"
        );
    }
    // Before it, after it, and in a script of atomos's own the step wrote.
    let before = Service {
        start_before: vec![vec!["/usr/sbin/zfs".to_owned(), "create".to_owned()]],
        ..plain()
    };
    assert!(refused(&before, &mut Rootfs::new()).contains("`zfs create`"));
    let once_up = Service {
        start_after: vec![vec!["/usr/sbin/zfs".to_owned(), "clone".to_owned()]],
        ..plain()
    };
    assert!(refused(&once_up, &mut Rootfs::new()).contains("`zfs clone`"));
    let after = Service {
        stop_after: vec![vec!["/usr/sbin/zpool".to_owned(), "create".to_owned()]],
        ..plain()
    };
    assert!(refused(&after, &mut Rootfs::new()).contains("`zpool create`"));
    let mut written = Rootfs::new();
    written
        .write(
            "/usr/lib/atomos/make",
            b"#!/bin/sh\nzfs create \"$1/x\"\n",
            0o755,
        )
        .expect("a writable tree");
    let scripted = plain().running(&["/usr/lib/atomos/make", "data"]);
    assert!(refused(&scripted, &mut written).contains("`zfs create`"));

    // What makes nothing is let through: another subcommand, the words
    // apart, a program that only ends in the name, a file that is no script,
    // and a script the step did not write -- which the image was given, and
    // which this step neither reads nor answers for.
    for script in [
        "zfs snapshot data/home@a",
        "zfs list -H -o name; echo create",
        "/usr/sbin/notzfs create x",
        "zpool status data",
    ] {
        // In a unit the closed list of makeshifts still admits a shell in.
        let service = Service {
            name: "atomos-memory-errors".to_owned(),
            ..plain().running(&["/bin/sh", "-c", script])
        };
        systemd::install(&mut Rootfs::new(), atomos_modules::systemd::ID, &service)
            .unwrap_or_else(|error| panic!("{script}: {}", atomos_error::said(&error)));
    }
    let mut binary = Rootfs::new();
    binary
        .write("/usr/lib/atomos/make", b"\x7fELF zfs create", 0o755)
        .expect("a writable tree");
    systemd::install(&mut binary, atomos_modules::systemd::ID, &scripted).expect("no script");
    let mut given = Rootfs::new();
    given
        .write(
            "/usr/lib/atomos/make",
            b"#!/bin/sh\nzfs create \"$1/x\"\n",
            0o755,
        )
        .expect("a writable tree");
    let _ = given.take_changes();
    systemd::install(&mut given, atomos_modules::systemd::ID, &scripted)
        .expect("a script the image was given");
    assert!(
        !given.take_looked_at().paths.contains("usr/lib/atomos/make"),
        "a script the step did not write is not read"
    );

    // Root, and a named account, may write and make: what they leave is
    // theirs.
    for user in [User::Root(Root::Storage), User::Fixed("thing".to_owned())] {
        let service = Service {
            user,
            writable: vec!["/srv/data".to_owned()],
            kind: Kind::Oneshot,
            ..plain()
        }
        .running(&["/usr/sbin/zfs", "create", "-u", "data/home"]);
        systemd::install(&mut Rootfs::new(), atomos_modules::systemd::ID, &service)
            .expect("its own");
    }
}

#[test]
fn a_named_account_is_rendered_for_a_service_that_owns_files() {
    let service = Service {
        user: User::Fixed("www-data".to_owned()),
        ..plain()
    };
    let rendered = directives(&unit_of(&service));
    assert_eq!(rendered.get("User").map(String::as_str), Some("www-data"));
    assert_eq!(rendered.get("Group").map(String::as_str), Some("www-data"));
    assert!(!rendered.contains_key("DynamicUser"));
}

// --- what the caller can say -------------------------------------------

/// A backoff as the threat feeds' fetcher has one.
const BACKOFF: Backoff = Backoff {
    status: 75,
    first: "1min",
    steps: 3,
    last: "8min",
};

#[test]
fn a_unit_that_backs_off_is_started_again_on_its_status_alone() {
    // After waits that double, and never on a failure of its own.
    let rendered = directives(&unit_of(&Service {
        restart: Restart::Backing(BACKOFF),
        ..plain()
    }));
    for (directive, expected) in [
        ("Restart", "no"),
        ("RestartForceExitStatus", "75"),
        ("RestartSec", "1min"),
        ("RestartSteps", "3"),
        ("RestartMaxDelaySec", "8min"),
    ] {
        assert_eq!(rendered[directive], expected, "{directive}");
    }
}

#[test]
fn a_unit_that_mounts_or_backs_off_where_it_may_not_is_refused() {
    for (service, named) in [
        // Mounting, by an account that is not root, or by root refused every
        // call that mounts.
        (
            Service {
                mounting: Mounting::OwnNamespace,
                ..plain()
            },
            "it mounts, which only root does",
        ),
        (
            Service {
                mounting: Mounting::OwnNamespace,
                user: User::Root(Root::Storage),
                kind: Kind::Oneshot,
                restart: Restart::Never,
                refused_calls: vec![SystemCalls::Mount],
                ..plain()
            },
            "only where it is not refused every call that mounts",
        ),
        // Backing off, where the start is the run, or after a wait that is
        // no span.
        (
            Service {
                kind: Kind::Oneshot,
                restart: Restart::Backing(BACKOFF),
                ..plain()
            },
            "a unit that backs off is up once its program was executed",
        ),
        (
            Service {
                kind: Kind::Exec,
                restart: Restart::Backing(Backoff {
                    last: "soon",
                    ..BACKOFF
                }),
                ..plain()
            },
            "\"soon\" is not a span of time a unit waits",
        ),
        (
            Service {
                kind: Kind::Exec,
                restart: Restart::Backing(Backoff {
                    first: "0s",
                    ..BACKOFF
                }),
                ..plain()
            },
            "\"0s\" is not a span of time a unit waits",
        ),
        // Recovering after a wait that is no span; watched for a sign of
        // life it never gives, or for one no span long.
        (
            Service {
                kind: Kind::Notify,
                restart: Restart::Recovering(Recovery {
                    first: "1s",
                    steps: 6,
                    last: "later",
                }),
                ..plain()
            },
            "\"later\" is not a span of time a unit waits",
        ),
        (
            Service {
                kind: Kind::Exec,
                watchdog: Some("1min".to_owned()),
                ..plain()
            },
            "only a unit that tells systemd over sd_notify gives",
        ),
        (
            Service {
                kind: Kind::Notify,
                watchdog: Some("a while".to_owned()),
                ..plain()
            },
            "\"a while\" is not a span of time a unit waits",
        ),
    ] {
        refused_saying(&service, named);
    }
}

/// Requirement: decisions 0067 and 0098, Q-300 -- a unit starts the
/// machine again as it succeeds only with no command at all, as a oneshot,
/// on a condition of systemd's; the updater's restart alone runs one, its
/// case of root's (`Root::Restart`, M9.63), which the updates module's
/// tests install. Technique: equivalence partitioning over each kind of
/// command a unit has, the kind of unit, and no condition.
/// Oracle: systemd.unit(5) (`SuccessAction=`, `OnSuccess=` on entering
/// "inactive") and the measurement of 2026-12-23 on systemd 257 (a unit
/// skipped by its `ExecCondition=` triggers both).
#[test]
fn a_unit_that_starts_the_machine_again_with_a_command_or_on_nothing_is_refused() {
    for (service, named) in [
        // Starting the machine again after a command, one that decides
        // among them, where it is no oneshot, or on no condition of
        // systemd's.
        (
            Service {
                succeeding: Succeeding::Restarts,
                ..restarting()
            }
            .running(&["/usr/bin/thing"]),
            "no command at all but the updater's restart",
        ),
        (
            Service {
                run_if: vec![systemd::Command::of(&["/usr/bin/thing"])],
                ..restarting()
            },
            "no command at all but the updater's restart",
        ),
        (
            Service {
                commands: vec![systemd::Command::of(&["/usr/bin/thing"])],
                ..restarting()
            },
            "no command at all but the updater's restart",
        ),
        (
            Service {
                start_before: vec![vec!["/usr/bin/thing".to_owned()]],
                ..restarting()
            },
            "no command at all but the updater's restart",
        ),
        (
            Service {
                stop_after: vec![vec!["/usr/bin/thing".to_owned()]],
                ..restarting()
            },
            "no command at all but the updater's restart",
        ),
        (
            Service {
                reload: vec!["/usr/bin/thing".to_owned()],
                ..restarting()
            },
            "no command at all but the updater's restart",
        ),
        (
            Service {
                kind: Kind::Standing,
                ..restarting()
            },
            "no command at all but the updater's restart",
        ),
        (
            Service {
                conditions: Vec::new(),
                ..restarting()
            },
            "with no condition, every start would",
        ),
    ] {
        refused_saying(&service, named);
    }
}

/// Requirement: decision 0067, M9.63 -- the one command a unit that starts
/// the machine again as it succeeds runs is the updater's restart, as its
/// case of root's (`Root::Restart`), word for word. Technique: equivalence
/// partitioning -- that case running another command, another of the
/// updater's modes, the restart with a word more; the restart run as
/// another case. Oracle: the review of 2026-12-26 (finding 5: a later unit
/// of the case with `ExecStart=/bin/true` would start the machine again at
/// every start).
#[test]
fn a_unit_that_starts_the_machine_again_runs_the_updater_s_restart_alone_and_as_its_case() {
    for (service, named) in [
        (
            Service {
                user: User::Root(Root::Restart),
                ..restarting()
            }
            .running(&["/usr/bin/true"]),
            "no command at all but the updater's restart",
        ),
        (
            Service {
                user: User::Root(Root::Restart),
                ..restarting()
            }
            .running(&[atomos_config::schema::update::PROGRAM, "trial"]),
            "no command at all but the updater's restart",
        ),
        (
            Service {
                user: User::Root(Root::Restart),
                ..restarting()
            }
            .running(&[atomos_config::schema::update::PROGRAM, "restart", "now"]),
            "no command at all but the updater's restart",
        ),
        (
            Service {
                user: User::Root(Root::Update),
                ..restarting()
            }
            .running(&[atomos_config::schema::update::PROGRAM, "restart"]),
            "no command at all but the updater's restart",
        ),
    ] {
        refused_saying(&service, named);
    }
}

/// `service`, of the name `thing`, refused by the unit module, which says
/// `named` of it, and nothing installed.
fn refused_saying(service: &Service, named: &str) {
    let mut rootfs = Rootfs::new();
    let said = systemd::install(&mut rootfs, atomos_modules::systemd::ID, service)
        .expect_err("it cannot be said")
        .to_string();
    assert!(said.contains("thing") && said.contains(named), "{said}");
    assert!(!rootfs.exists("/etc/systemd/system/thing.service"));
}

/// A oneshot that starts the machine again: no command at all, started
/// on a condition of systemd's alone, which another unit left for it.
fn restarting() -> Service {
    Service {
        kind: Kind::Oneshot,
        restart: Restart::Never,
        succeeding: Succeeding::Restarts,
        conditions: vec![(
            "ConditionDirectoryNotEmpty".to_owned(),
            "/run/thing-reasons".to_owned(),
        )],
        ..Service::new(
            "thing",
            "Start the machine again where a thing left a reason",
        )
    }
}

/// Requirement: a unit starts the machine again as it succeeds only where
/// no command of its own could decide otherwise -- systemd's condition
/// alone does (decisions 0067 and 0098, Q-300). Technique: the one shape
/// the builder takes, rendered, beside the refusals above. Oracle:
/// systemd.unit(5) (`SuccessAction=`, `Condition*=`) and systemd.service(5),
/// which takes a oneshot with `SuccessAction=` and no `ExecStart=`
/// (`systemd-analyze verify`, systemd 257: measurement 0234).
#[test]
fn a_unit_that_starts_the_machine_again_runs_nothing_and_starts_on_its_condition() {
    let unit = unit_of(&restarting());
    for line in [
        "SuccessAction=reboot",
        "ConditionDirectoryNotEmpty=/run/thing-reasons",
        "Type=oneshot",
    ] {
        assert!(
            unit.lines().any(|written| written == line),
            "{line}:\n{unit}"
        );
    }
    let commands: Vec<&str> = unit
        .lines()
        .filter(|line| line.starts_with("Exec"))
        .collect();
    assert_eq!(commands, Vec::<&str>::new(), "{unit}");
}

#[test]
fn a_runtime_directory_shared_with_its_group_is_an_account_s_alone() {
    // One its group's members may leave and take requests in: an
    // account's, whose group other services are given, and never a user
    // of the moment's, whose group is its own.
    let shared = Service {
        directories: systemd::Directories {
            runtime: vec!["asked".to_owned()],
            runtime_preserved: true,
            group_access: systemd::GroupAccess::RuntimeRequests,
            ..systemd::Directories::default()
        },
        user: User::Fixed("asker".to_owned()),
        ..plain()
    };
    let asked = unit_of(&shared);
    assert!(
        asked.contains(
            "\nRuntimeDirectory=asked\nRuntimeDirectoryPreserve=yes\nRuntimeDirectoryMode=0770\n"
        ),
        "{asked}"
    );
    let sharing = Service {
        directories: systemd::Directories {
            runtime_preserved: false,
            ..shared.directories.clone()
        },
        user: User::Dynamic,
        ..shared
    };
    let refused = systemd::install(&mut Rootfs::new(), atomos_modules::systemd::ID, &sharing)
        .expect_err("refused")
        .to_string();
    assert!(
        refused.contains("a user of the moment shares its runtime directory with its group"),
        "{refused}"
    );
}

#[test]
fn descriptors_kept_across_a_restart_are_told_by_the_main_process() {
    // Partition by kind: whatever the kind, the store comes with its main
    // process alone telling systemd, written out.
    for kind in [Kind::Simple, Kind::Exec, Kind::Notify] {
        let rendered = directives(&unit_of(&Service {
            kind,
            restart: Restart::Always,
            kept_descriptors: std::num::NonZeroU8::new(2),
            ..plain()
        }));
        assert_eq!(
            (
                rendered.get("FileDescriptorStoreMax").map(String::as_str),
                rendered.get("NotifyAccess").map(String::as_str),
            ),
            (Some("2"), Some("main")),
            "{kind:?}: {rendered:?}"
        );
    }
}

#[test]
fn the_container_host_s_root_and_its_exception_come_together_or_not_at_all() {
    let host = || Service {
        kind: Kind::Notify,
        user: User::Root(Root::ContainerHost),
        ..plain().reaching(Network::Internet)
    };
    // Its root without its exception: refused.
    let refused =
        systemd::install(&mut Rootfs::new(), systemd::ID, &host()).expect_err("no exception");
    assert!(
        refused
            .to_string()
            .contains("it runs as k3s, the container host, without the container host's exception"),
        "{}",
        atomos_error::said(&refused)
    );
    // Its exception on a service of a user of its own: refused.
    let refused = systemd::install(
        &mut Rootfs::new(),
        systemd::ID,
        &plain().excepted(systemd::Exception::ContainerHost),
    )
    .expect_err("no root");
    assert!(
        refused.to_string().contains(
            "it is excepted as the container host and runs as anybody but the container host's root"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    // Both: its unit, root that keeps running and reaches the network,
    // every directive of the baseline lifted -- `NoNewPrivileges` too, which
    // what it starts would inherit (Q-550, granted).
    let unit = unit_of(&host().excepted(systemd::Exception::ContainerHost));
    let rendered = directives(&unit);
    assert_eq!(rendered.get("User").map(String::as_str), Some("root"));
    for lifted in ["NoNewPrivileges", "SystemCallFilter", "ProtectSystem"] {
        assert!(!rendered.contains_key(lifted), "{lifted}:\n{unit}");
    }
}
