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
use atomos_modules::systemd::{self, Service};
use atomos_program_manifest::{
    Backoff, Capability, Device, Exception, Kind, Mounting, Network, Patience, Preserved,
    ProgramManifest, Recovery, Restart, Root, Succeeding, SystemCalls, Tries, User,
};

use common::units::{directives, plain, unit_of};

#[test]
fn a_service_runs_as_a_user_of_its_own() {
    // The decision that makes every other hardening decision smaller: root is
    // a case of this module's, never the default and never a name.
    let rendered = directives(&unit_of(&Service::declared(plain())));
    assert_eq!(rendered.get("DynamicUser").map(String::as_str), Some("yes"));
    assert!(!rendered.contains_key("User"), "nothing names an account");
    // Its uid is nobody else's, so `kill(-1)` reaches nothing of anybody's:
    // the PID namespace of its own is root's alone.
    assert!(!rendered.contains_key("PrivatePIDs"), "{rendered:?}");
}

#[test]
fn root_is_one_of_the_cases_argued_here_said_in_the_unit_and_never_a_name() {
    let unit = unit_of(&Service::declared(ProgramManifest {
        user: User::Root(Root::Storage),
        capabilities: vec![Capability::Administer],
        kind: Kind::Oneshot,
        ..plain()
    }));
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
    let rooted = |program: ProgramManifest| {
        Service::declared(ProgramManifest {
            user: User::Root(Root::Storage),
            kind: Kind::Oneshot,
            ..program
        })
    };
    for (program, families) in [
        (plain().reaching(Network::Unix), "AF_UNIX"),
        (
            plain().reaching(Network::Internet),
            "AF_UNIX AF_INET AF_INET6",
        ),
        (
            ProgramManifest {
                families: vec![atomos_program_manifest::AddressFamily::Netlink],
                ..plain()
            },
            "AF_NETLINK",
        ),
    ] {
        let refused = systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &rooted(program),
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
            &Service::declared(ProgramManifest {
                user: User::Fixed(name.to_owned()),
                ..plain()
            }),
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
            &Service::declared(ProgramManifest {
                kind,
                user: User::Root(Root::Storage),
                ..plain()
            }),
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
        let unit = unit_of(&Service::declared(ProgramManifest {
            kind,
            user: User::Root(Root::Storage),
            restart: Restart::Never,
            ..plain()
        }));
        assert!(unit.contains("\nPrivatePIDs=yes\n"), "{kind:?}: {unit}");
    }
}

#[test]
fn a_user_of_the_moment_says_why_it_leaves_nothing_behind() {
    let refused = |program: &ProgramManifest, rootfs: &mut Rootfs| {
        systemd::install(
            rootfs,
            atomos_modules::systemd::ID,
            &Service::declared(program.clone()),
        )
        .expect_err("left behind")
        .to_string()
    };
    // A path it may write, or ZFS, without a word of why it leaves nothing
    // there.
    let writing = ProgramManifest {
        writable: vec!["/srv/data".to_owned()],
        ..plain()
    };
    assert!(refused(&writing, &mut Rootfs::new()).contains(
        "a user of the moment may write /srv/data, and says nothing of why it leaves nothing \
         there"
    ));
    let zfs = ProgramManifest {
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
    let preserved = ProgramManifest {
        directories: atomos_program_manifest::Directories {
            runtime: vec!["kept".to_owned()],
            runtime_preserved: atomos_program_manifest::Preserved::Yes,
            ..atomos_program_manifest::Directories::default()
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
    let owned = unit_of(&Service::declared(ProgramManifest {
        user: User::Fixed("keeper".to_owned()),
        leaves_nothing: None,
        ..preserved
    }));
    assert!(
        owned.contains("\nRuntimeDirectory=kept\nRuntimeDirectoryPreserve=yes\n"),
        "{owned}"
    );
    assert!(!owned.contains("RuntimeDirectoryMode="), "{owned}");
    // Said, it is let through, and the unit says it.
    for program in [writing, zfs] {
        let declared = ProgramManifest {
            leaves_nothing: Some("it takes snapshots, which own no directory".to_owned()),
            ..program
        };
        let unit = unit_of(&Service::declared(declared));
        assert_eq!(
            directives(&unit)
                .get("X-AtomosLeavesNothing")
                .map(String::as_str),
            Some("it takes snapshots, which own no directory"),
            "{unit}"
        );
    }
    // Making a dataset is refused whatever it says.
    let making = ProgramManifest {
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
        let program = ProgramManifest {
            user,
            leaves_nothing: Some(why.to_owned()),
            kind: Kind::Oneshot,
            ..plain()
        };
        assert!(
            refused(&program, &mut Rootfs::new()).contains(problem),
            "{why:?}"
        );
    }
}

#[test]
fn a_user_of_the_moment_leaves_nothing_behind_it() {
    // Its uid is the next service's once it stops: a path it may write
    // beside systemd's own directories for it, or a dataset it may make,
    // would be left to that one.
    let refused = |program: &ProgramManifest, rootfs: &mut Rootfs| {
        systemd::install(
            rootfs,
            atomos_modules::systemd::ID,
            &Service::declared(program.clone()),
        )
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
        let program = ProgramManifest {
            capabilities: vec![Capability::Administer],
            ..plain()
        }
        .running(&["/bin/sh", "-c", script]);
        assert!(
            refused(&program, &mut Rootfs::new()).contains("a user of the moment runs `z"),
            "{script}"
        );
    }
    // Before it, after it, and in a script of atomos's own the step wrote.
    let before = ProgramManifest {
        start_before: vec![vec!["/usr/sbin/zfs".to_owned(), "create".to_owned()]],
        ..plain()
    };
    assert!(refused(&before, &mut Rootfs::new()).contains("`zfs create`"));
    let once_up = ProgramManifest {
        start_after: vec![vec!["/usr/sbin/zfs".to_owned(), "clone".to_owned()]],
        ..plain()
    };
    assert!(refused(&once_up, &mut Rootfs::new()).contains("`zfs clone`"));
    let after = ProgramManifest {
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
}

#[test]
fn a_user_of_the_moment_that_makes_nothing_and_an_account_that_makes_its_own_are_let_through() {
    let scripted = plain().running(&["/usr/lib/atomos/make", "data"]);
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
        let service = Service::declared(plain().running(&["/bin/sh", "-c", script]));
        systemd::install(&mut Rootfs::new(), atomos_modules::systemd::ID, &service)
            .unwrap_or_else(|error| panic!("{script}: {}", atomos_error::said(&error)));
    }
    let mut binary = Rootfs::new();
    binary
        .write("/usr/lib/atomos/make", b"\x7fELF zfs create", 0o755)
        .expect("a writable tree");
    systemd::install(
        &mut binary,
        atomos_modules::systemd::ID,
        &Service::declared(scripted.clone()),
    )
    .expect("no script");
    let mut given = Rootfs::new();
    let given_record = given.recorded();
    given
        .write(
            "/usr/lib/atomos/make",
            b"#!/bin/sh\nzfs create \"$1/x\"\n",
            0o755,
        )
        .expect("a writable tree");
    let _ = given_record
        .take_changes(&mut given)
        .expect("in its record's custody");
    systemd::install(
        &mut given,
        atomos_modules::systemd::ID,
        &Service::declared(scripted),
    )
    .expect("a script the image was given");
    assert!(
        !given_record
            .take_looked_at(&mut given)
            .expect("in its record's custody")
            .paths
            .contains("usr/lib/atomos/make"),
        "a script the step did not write is not read"
    );

    // Root, and a named account, may write and make: what they leave is
    // theirs.
    for user in [User::Root(Root::Storage), User::Fixed("thing".to_owned())] {
        let service = Service::declared(
            ProgramManifest {
                user,
                writable: vec!["/srv/data".to_owned()],
                kind: Kind::Oneshot,
                ..plain()
            }
            .running(&["/usr/sbin/zfs", "create", "-u", "data/home"]),
        );
        systemd::install(&mut Rootfs::new(), atomos_modules::systemd::ID, &service)
            .expect("its own");
    }
}

#[test]
fn a_named_account_is_rendered_for_a_service_that_owns_files() {
    let service = Service::declared(ProgramManifest {
        user: User::Fixed("www-data".to_owned()),
        ..plain()
    });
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
    let rendered = directives(&unit_of(&Service::declared(ProgramManifest {
        restart: Restart::Backing(BACKOFF),
        ..plain()
    })));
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

/// Requirement: decision 0086 -- a unit whose start is its run backs off
/// only in the form a card's unit has: standing, bound to a device, its
/// refusal counted done. Technique: equivalence partitioning over the kind,
/// the binding and the refusal, each taken away alone. Oracle: the
/// measurement of 2026-12-27 on systemd 257 (a device's upholding starts a
/// failed oneshot again at once, at every turn).
#[test]
fn a_unit_whose_start_is_its_run_backs_off_only_bound_to_a_device_its_refusal_done() {
    let backing = |kind: Kind, refused: Option<u8>, bound: &str| {
        let mut service = Service::declared(ProgramManifest {
            kind,
            restart: Restart::Backing(BACKOFF),
            declared_status: refused,
            ..plain()
        });
        service.bound_to = vec![bound.to_owned()];
        service
    };
    let device = "sys-subsystem-net-devices-lan.device";
    let rendered = directives(&unit_of(&backing(Kind::Standing, Some(3), device)));
    for (directive, expected) in [
        ("Type", "oneshot"),
        ("RemainAfterExit", "yes"),
        ("Restart", "no"),
        ("RestartForceExitStatus", "75"),
        ("SuccessExitStatus", "3"),
    ] {
        assert_eq!(rendered[directive], expected, "{directive}");
    }
    for service in [
        backing(Kind::Oneshot, Some(3), device),
        backing(Kind::Held, Some(3), device),
        backing(Kind::Standing, None, device),
        backing(Kind::Standing, Some(3), "atomos-ingress.service"),
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::install(&mut rootfs, atomos_modules::systemd::ID, &service)
            .expect_err("it cannot be said")
            .to_string();
        assert!(
            said.contains("a unit that backs off is up once its program was executed"),
            "{said}"
        );
    }
}

#[test]
fn a_unit_that_mounts_or_backs_off_where_it_may_not_is_refused() {
    for (program, named) in [
        // Mounting, by an account that is not root, or by root refused every
        // call that mounts.
        (
            ProgramManifest {
                mounting: Mounting::OwnNamespace { beneath: "/tmp" },
                ..plain()
            },
            "it mounts, which only root does",
        ),
        (
            ProgramManifest {
                mounting: Mounting::OwnNamespace { beneath: "/tmp" },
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
            ProgramManifest {
                kind: Kind::Oneshot,
                restart: Restart::Backing(BACKOFF),
                ..plain()
            },
            "a unit that backs off is up once its program was executed",
        ),
        (
            ProgramManifest {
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
            ProgramManifest {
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
            ProgramManifest {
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
            ProgramManifest {
                kind: Kind::Oneshot,
                watchdog: Some("1min".to_owned()),
                ..plain()
            },
            "which a unit whose start is its run gives nobody",
        ),
        (
            ProgramManifest {
                kind: Kind::Notify,
                watchdog: Some("a while".to_owned()),
                ..plain()
            },
            "\"a while\" is not a span of time a unit waits",
        ),
        // Reloaded by systemd's SIGHUP, and by a command besides.
        (
            ProgramManifest {
                kind: Kind::NotifyReload,
                reload: vec!["/usr/bin/true".to_owned()],
                ..plain()
            },
            "it is reloaded by systemd's SIGHUP and says when the reload is done",
        ),
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::install(
            &mut rootfs,
            atomos_modules::systemd::ID,
            &Service::declared(program),
        )
        .expect_err("it cannot be said")
        .to_string();
        assert!(said.contains("thing") && said.contains(named), "{said}");
        assert!(!rootfs.exists("/etc/systemd/system/thing.service"));
    }
}

/// Requirement: D-20261224-1434-20 -- a unit watched for a sign of life
/// that may open no socket to give it is refused: the sign is a datagram to
/// systemd's (`sd_notify(3)`). Technique: error guessing. Oracle:
/// specification.
#[test]
fn a_watched_unit_that_may_open_no_socket_is_refused() {
    let program = ProgramManifest {
        kind: Kind::Notify,
        watchdog: Some("1min".to_owned()),
        ..plain().reaching(Network::Kernel)
    };
    let mut rootfs = Rootfs::new();
    let said = systemd::install(
        &mut rootfs,
        atomos_modules::systemd::ID,
        &Service::declared(program),
    )
    .expect_err("it cannot be said")
    .to_string();
    assert!(
        said.contains("thing")
            && said
                .contains("it may open no local socket, and the sign is a datagram to systemd's"),
        "{said}"
    );
    assert!(!rootfs.exists("/etc/systemd/system/thing.service"));
}

/// Requirement: decisions 0067 and 0098, Q-300 -- a unit starts the
/// machine again as it succeeds only with no command at all, as a oneshot,
/// on a condition of systemd's. Technique: equivalence partitioning over
/// each kind of command a unit has, the kind of unit, and no condition.
/// Oracle: systemd.unit(5) (`SuccessAction=`, `OnSuccess=` on entering
/// "inactive") and the measurement of 2026-12-23 on systemd 257 (a unit
/// skipped by its `ExecCondition=` triggers both).
#[test]
fn a_unit_that_starts_the_machine_again_with_a_command_or_on_nothing_is_refused() {
    for (service, named) in vec![
        // Starting the machine again after a command, one that decides
        // among them, where it is no oneshot, or on no condition of
        // systemd's.
        (
            restarting_with(restarting_program().running(&["/usr/bin/thing"])),
            "a oneshot does only with no command at all",
        ),
        // One of atomos's own, started with no argument: its path is its
        // command all the same.
        (
            restarting_with(restarting_program().program(&atomos_programs::SCAND, &[])),
            "a oneshot does only with no command at all",
        ),
        (
            Service {
                run_if: vec![atomos_program_manifest::Command::of(&["/usr/bin/thing"])],
                ..restarting()
            },
            "a oneshot does only with no command at all",
        ),
        (
            restarting_with(ProgramManifest {
                commands: vec![atomos_program_manifest::Command::of(&["/usr/bin/thing"])],
                ..restarting_program()
            }),
            "a oneshot does only with no command at all",
        ),
        (
            restarting_with(ProgramManifest {
                start_before: vec![vec!["/usr/bin/thing".to_owned()]],
                ..restarting_program()
            }),
            "a oneshot does only with no command at all",
        ),
        (
            restarting_with(ProgramManifest {
                stop_after: vec![vec!["/usr/bin/thing".to_owned()]],
                ..restarting_program()
            }),
            "a oneshot does only with no command at all",
        ),
        (
            restarting_with(ProgramManifest {
                reload: vec!["/usr/bin/thing".to_owned()],
                ..restarting_program()
            }),
            "a oneshot does only with no command at all",
        ),
        (
            restarting_with(ProgramManifest {
                kind: Kind::Standing,
                ..restarting_program()
            }),
            "a oneshot does only with no command at all",
        ),
        (
            Service {
                conditions: Vec::new(),
                ..restarting()
            },
            "with no condition, every start would",
        ),
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::install(&mut rootfs, atomos_modules::systemd::ID, &service)
            .expect_err("it cannot be said")
            .to_string();
        assert!(said.contains("thing") && said.contains(named), "{said}");
        assert!(!rootfs.exists("/etc/systemd/system/thing.service"));
    }
}

/// A oneshot that starts the machine again: no command at all.
fn restarting_program() -> ProgramManifest {
    ProgramManifest {
        kind: Kind::Oneshot,
        restart: Restart::Never,
        succeeding: Succeeding::Restarts,
        ..ProgramManifest::new(
            "thing",
            "Start the machine again where a thing left a reason",
        )
    }
}

/// The unit of that oneshot, started on a condition of systemd's alone,
/// which another unit left for it.
fn restarting() -> Service {
    restarting_with(restarting_program())
}

/// The unit of `program`, started on the condition [`restarting`] has.
fn restarting_with(program: ProgramManifest) -> Service {
    Service {
        conditions: vec![(
            "ConditionDirectoryNotEmpty".to_owned(),
            "/run/thing-reasons".to_owned(),
        )],
        ..Service::declared(program)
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
        .filter(|line| line.starts_with("Exec") && !line.starts_with("ExecPaths="))
        .collect();
    assert_eq!(commands, Vec::<&str>::new(), "{unit}");
}

#[test]
fn a_runtime_directory_shared_with_its_group_is_an_account_s_alone() {
    // One its group's members may leave and take requests in: an
    // account's, whose group other services are given, and never a user
    // of the moment's, whose group is its own.
    let shared = ProgramManifest {
        directories: atomos_program_manifest::Directories {
            runtime: vec!["asked".to_owned()],
            runtime_preserved: atomos_program_manifest::Preserved::Yes,
            group_access: atomos_program_manifest::GroupAccess::RuntimeRequests,
            ..atomos_program_manifest::Directories::default()
        },
        user: User::Fixed("asker".to_owned()),
        ..plain()
    };
    let asked = unit_of(&Service::declared(shared.clone()));
    assert!(
        asked.contains(
            "\nRuntimeDirectory=asked\nRuntimeDirectoryPreserve=yes\nRuntimeDirectoryMode=0770\n"
        ),
        "{asked}"
    );
    let sharing = ProgramManifest {
        directories: atomos_program_manifest::Directories {
            runtime_preserved: atomos_program_manifest::Preserved::No,
            ..shared.directories.clone()
        },
        user: User::Dynamic,
        ..shared
    };
    let refused = systemd::install(
        &mut Rootfs::new(),
        atomos_modules::systemd::ID,
        &Service::declared(sharing),
    )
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
        // The kind systemd waits for tried, as the desktop's session is.
        let start_patience = (kind == Kind::Notify).then_some(Patience::Tried(Tries {
            each: std::time::Duration::from_secs(30),
            count: 5,
        }));
        let rendered = directives(&unit_of(&Service::declared(ProgramManifest {
            kind,
            restart: Restart::Always,
            start_patience,
            kept_descriptors: std::num::NonZeroU8::new(2),
            ..plain()
        })));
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
    let host = || ProgramManifest {
        kind: Kind::Notify,
        // Started again for as long as it fails, as k3s's member is.
        restart: Restart::Recovering(Recovery {
            first: "5s",
            steps: 4,
            last: "1min",
        }),
        user: User::Root(Root::ContainerHost),
        ..plain().reaching(Network::Internet)
    };
    // Its root without its exception: refused.
    let refused = systemd::install(
        &mut Rootfs::new(),
        atomos_modules::systemd::ID,
        &Service::declared(host()),
    )
    .expect_err("no exception");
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
        atomos_modules::systemd::ID,
        &Service::declared(plain().excepted(Exception::ContainerHost)),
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
    let unit = unit_of(&Service::declared(
        host().excepted(Exception::ContainerHost),
    ));
    let rendered = directives(&unit);
    assert_eq!(rendered.get("User").map(String::as_str), Some("root"));
    for lifted in ["NoNewPrivileges", "SystemCallFilter", "ProtectSystem"] {
        assert!(!rendered.contains_key(lifted), "{lifted}:\n{unit}");
    }
}

/// Requirement M3.242 (the owner's F2): root a project grants is a
/// project's own service's alone -- one the operator declares, whose code
/// comes from the image alone (D-30) -- and, as root keeps running in a PID
/// namespace of its own, one stopped within seconds whether its program
/// handles `SIGTERM` or not; atomos's own units run as root only as a case
/// argued here. Technique: partition (an operator's service or not, held to
/// the image or not, stopped within seconds or as anything, a case of
/// atomos's own stopped within seconds); oracle: F2,
/// D-30, §12b and `pid_namespaces(7)`.
#[test]
fn root_a_project_grants_is_written_for_its_own_service_held_to_the_image_alone() {
    use atomos_program_manifest::{Directories, Executes, Stopped};
    let granted = |operator_service: bool, executes: Executes, stopped: Stopped| {
        let mut program = ProgramManifest {
            user: User::Root(Root::Granted),
            kind: Kind::Exec,
            network: Network::Internet,
            executes,
            stopped,
            ..plain()
        };
        program.directories = Directories {
            operator_service,
            ..program.directories
        };
        systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &Service::declared(program),
        )
        .map_err(|error| atomos_error::said(&error))
    };
    for (operator_service, executes) in [
        (false, Executes::TheImage),
        (true, Executes::AnyPathItMayRead),
        (false, Executes::AnyPathItMayRead),
    ] {
        let why = granted(
            operator_service,
            executes,
            Stopped::Within(std::time::Duration::from_secs(5)),
        )
        .expect_err("root granted outside a project's own service held to the image");
        assert!(
            why.contains("it runs as root a project granted, and is no service of a project's own"),
            "{operator_service} {executes:?}: {why}"
        );
    }
    let why = granted(true, Executes::TheImage, Stopped::AsAnything)
        .expect_err("root that keeps running, stopped as anything");
    assert!(why.contains("it runs as root and keeps running"), "{why}");
    granted(
        true,
        Executes::TheImage,
        Stopped::Within(std::time::Duration::from_secs(5)),
    )
    .expect("its own, held to the image");
    // A case of atomos's own is argued, never admitted by being stopped
    // within seconds: its handler of `SIGTERM` is its case's to say.
    let why = systemd::install(
        &mut Rootfs::new(),
        atomos_modules::systemd::ID,
        &Service::declared(ProgramManifest {
            user: User::Root(Root::Storage),
            kind: Kind::Exec,
            stopped: Stopped::Within(std::time::Duration::from_secs(5)),
            ..plain()
        }),
    )
    .map_err(|error| atomos_error::said(&error))
    .expect_err("a case of atomos's that keeps running, stopped within seconds");
    assert!(why.contains("it runs as root and keeps running"), "{why}");
}

/// Verifies: what a named account's service keeps withheld from the rest
/// of its account is in systemd's private places -- `DynamicUser=yes`
/// beside the account named, which systemd runs it as --, its own alone:
/// its runtime directory kept past its run (its state directory below);
/// and the unit module refuses it for a user of the moment's, for root's
/// and where the service keeps nothing its own alone past its run.
/// Technique: partition (the runtime directory kept as it must be; a user
/// of the moment, root, no directory, one not its own alone, a runtime
/// directory removed as each run ends). Oracle:
/// systemd.exec(5), `DynamicUser=`, `RuntimeDirectoryPreserve=` and
/// `StateDirectory=`, as measured on systemd 257 (measurement 0588: the
/// place below `/var/lib/private`, a person's login and a unit of her
/// manager refused it by both its paths); systemd's
/// `exec_directory_is_private`, which keeps a user of the moment's runtime
/// directory below `/run/private` only where it is kept past its run.
#[test]
fn what_an_account_keeps_withheld_is_systemd_s_private_place() {
    let withheld = ProgramManifest {
        directories: atomos_program_manifest::Directories {
            runtime: vec!["kept".to_owned()],
            runtime_preserved: Preserved::Yes,
            alone: atomos_program_manifest::Alone {
                runtime: true,
                withheld: true,
                ..atomos_program_manifest::Alone::default()
            },
            ..atomos_program_manifest::Directories::default()
        },
        user: User::Fixed("ada".to_owned()),
        // A program of atomos's own that runs until it is stopped is
        // watched for a sign of life (D-20261224-1434-20), a datagram to
        // systemd's local socket.
        watchdog: Some("1min".to_owned()),
        ..plain().reaching(Network::Unix)
    }
    .program(&atomos_programs::COMPOSITOR, &[]);
    let rendered = directives(&unit_of(&Service::declared(withheld.clone())));
    for (directive, value) in [
        ("User", "ada"),
        ("Group", "ada"),
        ("DynamicUser", "yes"),
        ("RuntimeDirectory", "kept"),
        ("RuntimeDirectoryMode", "0700"),
        ("RuntimeDirectoryPreserve", "yes"),
    ] {
        assert_eq!(
            rendered.get(directive).map(String::as_str),
            Some(value),
            "{directive}: {rendered:?}"
        );
    }
    let refused = |program: ProgramManifest| {
        systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &Service::declared(program),
        )
        .expect_err("refused")
        .to_string()
    };
    // A user of the moment's is withheld as it is, and root's from nobody:
    // each refused, rather than written as `DynamicUser=yes` beside them --
    // root's as one of its cases otherwise says it (a oneshot that
    // administers).
    for unnamed in [
        ProgramManifest {
            user: User::Dynamic,
            ..withheld.clone()
        },
        ProgramManifest {
            user: User::Root(Root::Storage),
            capabilities: vec![Capability::Administer],
            kind: Kind::Oneshot,
            // A oneshot is not watched, and root's reaches no socket.
            watchdog: None,
            network: Network::None,
            ..withheld.clone()
        },
    ] {
        let user = unnamed.user.clone();
        let said = refused(unnamed);
        assert!(
            said.contains("which only a named account's is"),
            "{user:?}: {said}"
        );
    }
    // Nothing of its own alone that systemd makes private: no directory,
    // one the account may enter, one removed as each run ends -- systemd
    // leaves that at `/run/<name>`, the account's.
    for directories in [
        atomos_program_manifest::Directories {
            runtime: Vec::new(),
            ..withheld.directories.clone()
        },
        atomos_program_manifest::Directories {
            alone: atomos_program_manifest::Alone {
                runtime: false,
                ..withheld.directories.alone
            },
            ..withheld.directories.clone()
        },
        atomos_program_manifest::Directories {
            runtime_preserved: Preserved::No,
            ..withheld.directories.clone()
        },
    ] {
        let unkept = refused(ProgramManifest {
            directories,
            ..withheld.clone()
        });
        assert!(
            unkept.contains("and it keeps nothing its own alone past its run"),
            "{unkept}"
        );
    }
}

/// Verifies: a named account's state directory, its own alone, is withheld
/// so as well: `DynamicUser=yes` beside the account, and the directory
/// `0700`. Technique: example. Oracle: systemd.exec(5), `DynamicUser=` and
/// `StateDirectory=` (measurement 0588: the place below
/// `/var/lib/private`).
#[test]
fn an_account_s_state_withheld_is_systemd_s_private_place_too() {
    let state = ProgramManifest {
        directories: atomos_program_manifest::Directories {
            state: vec!["kept".to_owned()],
            alone: atomos_program_manifest::Alone {
                state: true,
                withheld: true,
                ..atomos_program_manifest::Alone::default()
            },
            ..atomos_program_manifest::Directories::default()
        },
        user: User::Fixed("ada".to_owned()),
        // A program of atomos's own that runs until it is stopped is
        // watched for a sign of life (D-20261224-1434-20), a datagram to
        // systemd's local socket.
        watchdog: Some("1min".to_owned()),
        ..plain().reaching(Network::Unix)
    }
    .program(&atomos_programs::COMPOSITOR, &[]);
    let rendered = directives(&unit_of(&Service::declared(state)));
    for (directive, value) in [
        ("User", "ada"),
        ("DynamicUser", "yes"),
        ("StateDirectory", "kept"),
        ("StateDirectoryMode", "0700"),
    ] {
        assert_eq!(
            rendered.get(directive).map(String::as_str),
            Some(value),
            "{directive}: {rendered:?}"
        );
    }
}
