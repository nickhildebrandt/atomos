// SPDX-License-Identifier: Apache-2.0

//! Rendering a unit.
//!
//! Two things are being checked and they pull in opposite directions. The
//! **internal interface is rich** — a caller can describe very different
//! services — and the **baseline is not reachable from it**: whatever a caller
//! asks for, the §12 directives are there and say what they say.

mod common;
/// A unit the boot waits for, ordered after the network.
#[path = "systemd/network.rs"]
mod network;

use std::net::{IpAddr, Ipv4Addr};

use atomos_config::layers::Layer;
use atomos_config::schema::mounts::escaped_path;
use atomos_ip_address::Prefix;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modules::systemd::{self, Activation, AtBoot, Changed, Mount, Service, Stage};
use atomos_program_manifest::{
    Backoff, Capability, Device, Directories, Exception, Group, Kind, Limits, Network, Output,
    ProgramManifest, Recovery, Restart, Root, Stopped, SystemCalls, User,
};

use common::units::{
    BUILDER, PACKAGED_KEYGEN, directives, monthly, plain, plain_service, timed, unit_of,
};

/// A recovery as a network's Kea has one.
const RECOVERY: Recovery = Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// A backoff as the threat feeds' fetcher has one.
const BACKOFF: Backoff = Backoff {
    status: 75,
    first: "1min",
    steps: 3,
    last: "8min",
};

// --- the baseline no caller can reach ----------------------------------

#[test]
fn the_hardening_baseline_is_there_whatever_the_caller_asked_for() {
    // The reason the base module is worth having: a module that wrote its own
    // unit could forget one of these, and a module that calls this one cannot.
    for service in [
        plain_service(),
        Service::declared(plain().reaching(Network::Internet)),
        Service::declared(ProgramManifest {
            capabilities: vec![Capability::BindPrivilegedPort],
            writable: vec!["/srv/data".to_owned()],
            user: User::Fixed("www-data".to_owned()),
            ..plain()
        }),
    ] {
        let rendered = directives(&unit_of(&service));
        for (directive, value) in [
            ("NoNewPrivileges", "yes"),
            ("ProtectSystem", "strict"),
            ("ProtectHome", "yes"),
            ("PrivateTmp", "disconnected"),
            ("TemporaryFileSystem", "/dev/shm:mode=1777"),
            ("RestrictSUIDSGID", "yes"),
            ("SystemCallFilter", "@system-service"),
            ("LockPersonality", "yes"),
            ("UMask", "0077"),
        ] {
            assert_eq!(
                rendered.get(directive).map(String::as_str),
                Some(value),
                "{directive} for {}",
                service.program.name
            );
        }
    }
}

#[test]
fn nothing_a_caller_can_say_turns_a_baseline_directive_off() {
    // There is no argument for it, which is the claim. What a caller can do is
    // grant something positively -- a path to write, a capability -- and each
    // of those is visible in the unit rather than hidden in a switch.
    let permissive = Service::declared(ProgramManifest {
        writable: vec!["/var/lib/thing".to_owned()],
        capabilities: vec![Capability::ManageNetwork, Capability::RawSocket],
        network: Network::Internet,
        user: User::Fixed("thing".to_owned()),
        ..plain()
    });
    let rendered = unit_of(&permissive);
    assert!(rendered.contains("ProtectSystem=strict"));
    assert!(rendered.contains("ReadWritePaths=/var/lib/thing"));
    assert!(!rendered.contains("ProtectSystem=no"));
}

#[test]
fn a_service_that_reaches_nothing_gets_a_network_of_its_own() {
    let rendered = directives(&unit_of(&plain_service()));
    assert_eq!(
        rendered.get("PrivateNetwork").map(String::as_str),
        Some("yes")
    );
    assert_eq!(
        rendered.get("RestrictAddressFamilies").map(String::as_str),
        Some("none"),
        "empty rather than absent: an absent directive allows everything"
    );
}

/// A local network, `10.0.0.0/8`, and a group, multicast DNS's.
const PRIVATE: Prefix = Prefix::block(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8);
const MDNS: Group = Group::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)));

#[test]
fn what_a_service_may_reach_decides_the_families_it_may_open() {
    for (network, families, private) in [
        (Network::None, "none", true),
        (Network::Unix, "AF_UNIX", true),
        (Network::Internet, "AF_UNIX AF_INET AF_INET6", false),
        // The network over IPv4 alone, as atomos's networks are (Q-570):
        // local sockets and IPv4's, in the machine's network namespace.
        (Network::Ipv4, "AF_UNIX AF_INET", false),
        // The machine's own interfaces, and no socket to reach anything on
        // them with (decision 0086).
        (Network::Interfaces, "none", false),
        // The kernel's tables over netlink, and systemd and the journal
        // told over local sockets, in the machine's own namespace: the
        // observer of the networks kept apart (roadmap M5.74).
        (Network::KernelAndUnix, "AF_UNIX AF_NETLINK", false),
        // A resolver: IPv4 and the local sockets, and nothing of IPv6's,
        // which every machine has off as a stack.
        (Network::Ipv4, "AF_UNIX AF_INET", false),
        // The local networks, on the machine's own cards (decision 0224).
        (
            Network::Local {
                networks: &[PRIVATE],
                groups: &[],
            },
            "AF_UNIX AF_INET AF_INET6",
            false,
        ),
    ] {
        let rendered = directives(&unit_of(&Service::declared(plain().reaching(network))));
        assert_eq!(
            rendered.get("RestrictAddressFamilies").map(String::as_str),
            Some(families)
        );
        assert_eq!(
            rendered.contains_key("PrivateNetwork"),
            private,
            "{families}"
        );
    }
    // Netlink is the kernel's, beside whatever the network says: a service
    // that reaches nothing keeps its network of its own, and asks the kernel
    // of that one.
    for (network, families, private) in [
        (Network::None, "AF_NETLINK", true),
        (
            Network::Internet,
            "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
            false,
        ),
        (Network::Ipv4, "AF_UNIX AF_INET AF_NETLINK", false),
        // The scan service's, whose browse asks glibc the interfaces'
        // names, which glibc asks the kernel over netlink.
        (
            Network::Local {
                networks: &[PRIVATE],
                groups: &[MDNS],
            },
            "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
            false,
        ),
    ] {
        let service = Service::declared(ProgramManifest {
            netlink: true,
            ..plain().reaching(network)
        });
        let rendered = directives(&unit_of(&service));
        assert_eq!(
            rendered.get("RestrictAddressFamilies").map(String::as_str),
            Some(families)
        );
        assert_eq!(rendered.contains_key("PrivateNetwork"), private);
    }
}

#[test]
fn a_capability_is_granted_positively_and_never_by_default() {
    let none = directives(&unit_of(&plain_service()));
    assert_eq!(
        none.get("CapabilityBoundingSet").map(String::as_str),
        Some(""),
        "the empty set, written out: absent would mean all of them"
    );
    assert!(!none.contains_key("AmbientCapabilities"));

    let granted = Service::declared(ProgramManifest {
        capabilities: vec![Capability::BindPrivilegedPort],
        ..plain()
    });
    let rendered = directives(&unit_of(&granted));
    assert_eq!(
        rendered.get("CapabilityBoundingSet").map(String::as_str),
        Some("CAP_NET_BIND_SERVICE")
    );
    assert_eq!(
        rendered.get("AmbientCapabilities").map(String::as_str),
        Some("CAP_NET_BIND_SERVICE")
    );
}

#[test]
fn the_same_capabilities_written_two_ways_are_one_grant() {
    let one = unit_of(&Service::declared(ProgramManifest {
        capabilities: vec![Capability::RawSocket, Capability::ManageNetwork],
        ..plain()
    }));
    let other = unit_of(&Service::declared(ProgramManifest {
        capabilities: vec![
            Capability::ManageNetwork,
            Capability::RawSocket,
            Capability::ManageNetwork,
        ],
        ..plain()
    }));
    assert_eq!(one, other);
}

#[test]
fn systemd_is_asked_for_the_directories_rather_than_the_filesystem_opened() {
    // The right way to give a service somewhere to write: systemd makes them
    // with the right owner, and none of them needs ProtectSystem relaxed.
    let service = Service::declared(ProgramManifest {
        directories: Directories {
            state: vec!["thing".to_owned()],
            operator_service: true,
            runtime: vec!["thing".to_owned()],
            runtime_preserved: atomos_program_manifest::Preserved::No,
            alone: atomos_program_manifest::Alone::default(),
            configuration: vec!["thing".to_owned()],
            group_access: atomos_program_manifest::GroupAccess::None,
        },
        ..plain()
    });
    let rendered = directives(&unit_of(&service));
    for directive in [
        "StateDirectory",
        "RuntimeDirectory",
        "ConfigurationDirectory",
    ] {
        assert_eq!(rendered.get(directive).map(String::as_str), Some("thing"));
    }
    assert!(!rendered.contains_key("ReadWritePaths"));
    // A service the operator declares says so beside them, by its name
    // (decision 0094); another says nothing.
    let plain_name = plain().name;
    assert_eq!(
        rendered
            .get(atomos_config::state::OPERATOR_SERVICE)
            .map(String::as_str),
        Some(plain_name.as_str())
    );
    let unmarked = Service::declared(ProgramManifest {
        directories: Directories {
            operator_service: false,
            ..service.program.directories.clone()
        },
        ..plain()
    });
    assert!(!directives(&unit_of(&unmarked)).contains_key(atomos_config::state::OPERATOR_SERVICE));
}

#[test]
fn an_early_service_keeps_the_shutdown_s_default_dependencies_and_its_own_order() {
    // systemd.special(7): a unit without default dependencies that a
    // shutdown is to end says `Conflicts=` and `Before=shutdown.target`
    // itself. A shutdown then ends it where it runs and cancels it where it
    // is still to start -- a pool's import queued at the first start never
    // starts in a reboot, once the ESP it reads is unmounted. Technique:
    // specification-based, the early unit with an order of its own and
    // without.
    for (before, rendered) in [
        (Vec::new(), "shutdown.target"),
        (
            vec!["local-fs.target".to_owned()],
            "local-fs.target shutdown.target",
        ),
    ] {
        let unit = unit_of(&Service {
            early: true,
            before,
            ..Service::declared(plain())
        });
        let directives = directives(&unit);
        assert_eq!(directives["DefaultDependencies"], "no", "{unit}");
        assert_eq!(directives["Conflicts"], "shutdown.target", "{unit}");
        assert_eq!(directives["Before"], rendered, "{unit}");
    }
}

#[test]
fn everything_a_rich_caller_needs_reaches_the_unit() {
    // §5b: the internal face is the large one, because its callers are very
    // different from one another. This is the shape of the most demanding
    // caller we can foresee.
    let service = Service {
        after: vec!["nss-lookup.target".to_owned()],
        before: vec!["unbound.service".to_owned()],
        wants: vec!["nss-lookup.target".to_owned()],
        requires: vec!["nginx.service".to_owned()],
        part_of: vec!["nginx.service".to_owned()],
        conditions: vec![("ConditionVirtualization".to_owned(), "kvm".to_owned())],
        ..Service::declared(ProgramManifest {
            kind: Kind::Notify,
            restart: Restart::Always,
            working_directory: Some("/srv/app".to_owned()),
            environment: [("PORT".to_owned(), "8080".to_owned())].into(),
            start_before: vec![vec!["/usr/bin/app".to_owned(), "migrate".to_owned()]],
            start_after: vec![vec!["/usr/bin/app".to_owned(), "warm".to_owned()]],
            stop_after: vec![vec!["/usr/bin/app".to_owned(), "release".to_owned()]],
            limits: Limits {
                memory: Some("512M".to_owned()),
                tasks: Some(64),
                cpu: Some("50%".to_owned()),
                time: Some("90s".to_owned()),
                files: Some(65_536),
                unswapped: true,
                io_counted: false,
            },
            credentials: vec![("secret".to_owned(), "/run/atomos-keyring/give".to_owned())],
            ..plain()
        })
    }
    .at_boot(Stage::MultiUser, "a test's reason");

    let rendered = directives(&unit_of(&service));
    assert_eq!(rendered["Type"], "notify");
    assert_eq!(rendered["Restart"], "always");
    assert_eq!(rendered["WorkingDirectory"], "/srv/app");
    assert_eq!(rendered["Environment"], "PORT=8080");
    assert_eq!(rendered["ExecStartPre"], "/usr/bin/app migrate");
    assert_eq!(rendered["ExecStart"], "/usr/bin/thing");
    assert_eq!(rendered["ExecStartPost"], "/usr/bin/app warm");
    assert_eq!(rendered["ExecStopPost"], "/usr/bin/app release");
    assert_eq!(rendered["MemoryMax"], "512M");
    assert_eq!(rendered["TasksMax"], "64");
    assert_eq!(rendered["CPUQuota"], "50%");
    // A daemon's run is bounded from its start; a oneshot's start is its
    // run.
    assert_eq!(rendered["RuntimeMaxSec"], "90s");
    assert!(!rendered.contains_key("TimeoutStartSec"));
    for kind in [Kind::Oneshot, Kind::Standing, Kind::Held] {
        let once = directives(&unit_of(&Service {
            program: Service::declared(ProgramManifest {
                kind,
                restart: Restart::Never,
                ..(*service.program).clone()
            })
            .program,
            ..service.clone()
        }));
        assert_eq!(once["TimeoutStartSec"], "90s", "{kind:?}");
        assert!(!once.contains_key("RuntimeMaxSec"), "{kind:?}");
    }
    assert_eq!(rendered["LimitNOFILE"], "65536");
    assert_eq!(rendered["MemorySwapMax"], "0");
    assert_eq!(rendered["MemoryZSwapMax"], "0");
    assert_eq!(rendered["After"], "nss-lookup.target");
    assert_eq!(rendered["Before"], "unbound.service");
    assert_eq!(rendered["ConditionVirtualization"], "kvm");
    assert_eq!(rendered["Requires"], "nginx.service");
    assert_eq!(rendered["PartOf"], "nginx.service");
    assert_eq!(rendered["WantedBy"], "multi-user.target");
    assert_eq!(
        rendered["LoadCredential"],
        "secret:/run/atomos-keyring/give"
    );
}

#[test]
fn what_runs_once_it_is_up_runs_in_order_after_its_program() {
    // Each `ExecStartPost=` after `ExecStart=`, in the order given: the
    // host key agent's key is added before its public half is written.
    let unit = unit_of(&Service::declared(ProgramManifest {
        start_after: vec![
            vec!["/usr/bin/ssh-add".to_owned(), "-q".to_owned()],
            vec!["/usr/bin/true".to_owned(), "written".to_owned()],
        ],
        ..plain()
    }));
    let at = |line: &str| {
        unit.find(line)
            .unwrap_or_else(|| panic!("{line:?} is not in:\n{unit}"))
    };
    let (started, added, written) = (
        at("\nExecStart=/usr/bin/thing\n"),
        at("\nExecStartPost=/usr/bin/ssh-add -q\n"),
        at("\nExecStartPost=/usr/bin/true written\n"),
    );
    assert!(started < added && added < written, "{unit}");
    // And a word of one is held to what any command's word is: a NUL byte,
    // where a program's argument ends, is refused.
    let refused = systemd::install(
        &mut Rootfs::new(),
        BUILDER,
        &Service::declared(ProgramManifest {
            start_after: vec![vec!["/usr/bin/true".to_owned(), "\0".to_owned()]],
            ..plain()
        }),
    )
    .expect_err("a NUL byte")
    .to_string();
    assert!(refused.contains("holds a NUL byte"), "{refused}");
}

#[test]
fn each_way_of_stopping_says_what_its_program_needs_and_nothing_else() {
    for (stopped, lines) in [
        (Stopped::AsAnything, &[][..]),
        // ssh-agent ends a stop with status 2, which is no failure.
        (Stopped::AsAnSshAgent, &[("SuccessExitStatus", "2")][..]),
    ] {
        let rendered = directives(&unit_of(&Service::declared(ProgramManifest {
            stopped,
            ..plain()
        })));
        for directive in ["KillMode", "KillSignal", "TimeoutSec", "SuccessExitStatus"] {
            assert_eq!(
                rendered.get(directive).map(String::as_str),
                lines
                    .iter()
                    .find(|(said, _)| *said == directive)
                    .map(|(_, value)| *value),
                "{stopped:?}: {directive}"
            );
        }
    }
}

#[test]
fn the_same_description_renders_the_same_bytes() {
    // §13 reaches into the unit file: a build that differed only in the order
    // of its directives would still be a build that differed.
    let build = || {
        unit_of(&Service::declared(ProgramManifest {
            environment: [
                ("B".to_owned(), "2".to_owned()),
                ("A".to_owned(), "1".to_owned()),
            ]
            .into(),
            capabilities: vec![Capability::RawSocket, Capability::BindPrivilegedPort],
            ..plain()
        }))
    };
    assert_eq!(build(), build());
}

// --- installing it -----------------------------------------------------

#[test]
fn a_unit_lands_where_systemd_looks_and_is_enabled_by_a_link() {
    // Enabling is the link `systemctl enable` makes. Running systemctl would
    // be running a program on a build path, and there is no machine to run it
    // on anyway.
    let mut rootfs = Rootfs::new();
    systemd::install(
        &mut rootfs,
        BUILDER,
        &plain_service().at_boot(Stage::MultiUser, "a test's reason"),
    )
    .expect("a writable tree");

    let unit = rootfs
        .read("/etc/systemd/system/thing.service")
        .expect("the unit is there");
    assert!(
        String::from_utf8_lossy(unit).contains("# Written by atomos"),
        "a unit is a system file and says where it came from"
    );

    let link = rootfs
        .entry("/etc/systemd/system/multi-user.target.wants/thing.service")
        .expect("the enabling link");
    assert_eq!(
        link.content,
        Content::Symlink("../thing.service".to_owned()),
        "relative, so it still points at the unit while the tree is mounted elsewhere"
    );
}

#[test]
fn installing_twice_ends_in_the_same_state() {
    // A build that re-runs must not be refused by what the first run wrote --
    // and the enabling link is a symlink, which is exactly what a strict
    // resolve would refuse.
    let mut rootfs = Rootfs::new();
    let service = plain_service().at_boot(Stage::MultiUser, "a test's reason");
    systemd::install(&mut rootfs, BUILDER, &service).expect("first");
    systemd::install(&mut rootfs, BUILDER, &service).expect("second");

    assert!(matches!(
        rootfs
            .entry("/etc/systemd/system/multi-user.target.wants/thing.service")
            .map(|entry| &entry.content),
        Some(Content::Symlink(_))
    ));
}

#[test]
fn every_kind_restart_and_capability_has_a_name_systemd_knows() {
    // A closed list is only worth having if every entry in it is right; a
    // typo here is a unit systemd refuses at boot, on the machine.
    for (kind, expected) in [
        (Kind::Simple, "simple"),
        (Kind::Exec, "exec"),
        (Kind::Batch, "exec"),
        (Kind::Oneshot, "oneshot"),
        (Kind::Standing, "oneshot"),
        (Kind::Held, "oneshot"),
        (Kind::Notify, "notify"),
        (Kind::Forking, "forking"),
    ] {
        let rendered = directives(&unit_of(&Service::declared(ProgramManifest {
            kind,
            ..plain()
        })));
        assert_eq!(rendered["Type"], expected);
        // Active once it has exited, for the two kinds that stand.
        assert_eq!(
            rendered.get("RemainAfterExit").map(String::as_str),
            matches!(kind, Kind::Standing | Kind::Held).then_some("yes"),
            "{kind:?}"
        );
    }

    for (restart, expected) in [
        (Restart::Never, "no"),
        (Restart::Always, "always"),
        (Restart::OnFailure, "on-failure"),
    ] {
        let rendered = directives(&unit_of(&Service::declared(ProgramManifest {
            restart,
            ..plain()
        })));
        assert_eq!(rendered["Restart"], expected);
        assert!(!rendered.contains_key("RestartForceExitStatus"));
        assert!(!rendered.contains_key("RestartSec"), "{restart:?}");
    }

    for (capability, expected) in [
        (Capability::BindPrivilegedPort, "CAP_NET_BIND_SERVICE"),
        (Capability::ManageNetwork, "CAP_NET_ADMIN"),
        (Capability::RawSocket, "CAP_NET_RAW"),
        (Capability::ChangeOwner, "CAP_CHOWN"),
        (Capability::Administer, "CAP_SYS_ADMIN"),
        (Capability::ReachHardware, "CAP_SYS_RAWIO"),
        (Capability::ReadEverything, "CAP_DAC_READ_SEARCH"),
        (Capability::LoadPrograms, "CAP_BPF"),
        (Capability::WakeAlarm, "CAP_WAKE_ALARM"),
        (Capability::RaisePriority, "CAP_SYS_NICE"),
    ] {
        let rendered = directives(&unit_of(&Service::declared(ProgramManifest {
            capabilities: vec![capability],
            ..plain()
        })));
        assert_eq!(rendered["CapabilityBoundingSet"], expected);
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_unit_that_cannot_be_written_says_which_unit() {
    // A tree the unit cannot be written into: `/etc/systemd` as a symbolic
    // link, which is what a package would have to ship for a unit to be
    // written somewhere else -- and is refused rather than followed.
    let mut blocked = Rootfs::new();
    blocked
        .undergo(
            &[],
            vec![(
                "etc/systemd".to_owned(),
                atomos_modulekit::rootfs::Entry::symlink("../run/systemd"),
            )],
        )
        .expect("laid as a package lays it");

    let error = systemd::install(&mut blocked, BUILDER, &plain_service())
        .expect_err("nothing can be written");
    assert!(
        error.to_string().contains("thing.service"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_service_that_starts_nothing_is_given_no_start_line() {
    // `ProgramManifest::new` starts nothing, and says so by saying nothing:
    // an `ExecStart=` with no command would be one systemd reads as a reset.
    let unit = unit_of(&Service::declared(ProgramManifest::new(
        "thing",
        "A thing that runs",
    )));
    assert!(!unit.contains("ExecStart"), "{unit}");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn an_enabling_link_the_tree_refuses_says_which_unit_and_where() {
    // Each `.wants` directory a file, which a package would have to ship:
    // nothing is linked through it, and each refusal names what it enables.
    let blocked = || {
        let mut rootfs = Rootfs::new();
        for target in ["multi-user", "local-fs", "timers"] {
            rootfs
                .undergo(
                    &[],
                    vec![(
                        format!("/etc/systemd/system/{target}.target.wants")
                            .trim_start_matches('/')
                            .to_owned(),
                        atomos_modulekit::rootfs::Entry::file("a file", 0o644),
                    )],
                )
                .expect("laid as a package lays it");
        }
        rootfs
    };
    let said = |error: atomos_modulekit::module::Error| error.to_string();
    let error = systemd::install(
        &mut blocked(),
        BUILDER,
        &Service {
            activation: Activation {
                at_boot: Some(AtBoot {
                    stage: Stage::MultiUser,
                    because: "a test's reason",
                }),
                with: Vec::new(),
            },
            ..Service::declared(plain())
        },
    )
    .expect_err("not enabled");
    assert!(
        said(error).contains("enabling thing.service for multi-user.target"),
        "the service"
    );
    let error =
        systemd::mount(&mut blocked(), BUILDER, &mount_at("/srv")).expect_err("not enabled");
    assert!(said(error).contains("enabling srv.mount"), "the mount");
    let error =
        systemd::timer(&mut blocked(), BUILDER, &monthly(&timed())).expect_err("not enabled");
    assert!(said(error).contains("enabling thing.timer"), "the timer");
    // A package's unit, enabled by the image's preset as its own [Install]
    // section asks.
    let mut shipped = blocked();
    shipped
        .undergo(
            &[],
            vec![(
                "usr/lib/systemd/system/ssh.service".to_owned(),
                atomos_modulekit::rootfs::Entry::file(
                    "[Install]\nWantedBy=multi-user.target\n",
                    0o644,
                ),
            )],
        )
        .expect("the package's unit");
    let error = systemd::presets::enable(&mut shipped, atomos_modules::ssh::ID, "ssh.service", "x")
        .expect_err("not enabled");
    assert!(
        said(error).contains(
            "linking /etc/systemd/system/multi-user.target.wants/ssh.service to \
             /usr/lib/systemd/system/ssh.service, as the presets enable ssh.service"
        ),
        "a package's unit"
    );
}

#[test]
fn the_base_module_has_no_legacy_part() {
    // Nothing produces a step of its own: modules that describe services
    // reach it through `systemd::install`. It has no legacy part, so a step
    // naming it reaches no module: the build refuses it rather than do
    // nothing quietly, which would leave a plan and a module that disagree
    // undiscovered (§6a).
    use atomos_modulekit::module::Module as _;

    assert!(systemd::SystemdUnit.legacy().is_none());
}

// --- what §12 decided, and what it named an exception for --------------

#[test]
fn nothing_may_make_a_page_writable_and_then_executable() {
    // The directive that stops a service running what it was talked into
    // downloading. It is in the baseline, so every unit has it.
    let rendered = directives(&unit_of(&plain_service()));
    assert_eq!(rendered["MemoryDenyWriteExecute"], "yes");
}

#[test]
fn a_device_is_something_a_service_asks_for_and_nothing_else_reaches() {
    // The other half of Q-030's answer: not a blanket the caller fights, but a
    // positive grant that is visible in the unit.
    let plain = unit_of(&plain_service());
    assert!(
        !plain.contains("DeviceAllow"),
        "a service that asked for no device is granted none: {plain}"
    );
    // And reaches the pseudo devices alone, where systemd's own default
    // would let it reach every device there is.
    assert!(plain.contains("\nDevicePolicy=closed\n"), "{plain}");

    let vpn = unit_of(&Service::declared(ProgramManifest {
        devices: vec![Device::Tunnel],
        ..common::units::plain()
    }));
    assert!(vpn.contains("DeviceAllow=/dev/net/tun rw"), "{vpn}");
    assert!(vpn.contains("\nDevicePolicy=closed\n"), "{vpn}");
    assert!(
        !vpn.contains("/dev/kvm"),
        "and nothing it did not ask for: {vpn}"
    );
}

#[test]
fn every_device_in_the_list_names_a_path_the_kernel_has() {
    // A closed list is only worth having if every entry in it is right; a typo
    // here is a service that cannot reach the thing it was granted, and
    // nothing says why.
    for (device, expected) in [
        (Device::Tunnel, "/dev/net/tun rw"),
        (Device::Virtualisation, "/dev/kvm rw"),
        (Device::Tpm, "/dev/tpmrm0 rw"),
        (Device::GraphicsCompute, "/dev/dri/renderD128 rw"),
        (Device::Zfs, "/dev/zfs rw"),
        (
            Device::Disks,
            "block-sd rw\nDeviceAllow=block-virtblk rw\nDeviceAllow=block-blkext rw\n\
             DeviceAllow=block-mmc rw",
        ),
        (Device::PtpClocks, "char-ptp r"),
    ] {
        let unit = unit_of(&Service::declared(ProgramManifest {
            devices: vec![device],
            // What a user of the moment that reaches ZFS says.
            leaves_nothing: Some("it makes nothing".to_owned()),
            ..plain()
        }));
        assert!(
            unit.contains(&format!("DeviceAllow={expected}")),
            "{device:?} should be {expected}:\n{unit}"
        );
    }
}

#[test]
fn a_group_of_system_calls_is_refused_by_name_after_the_baseline_s_and_never_by_default() {
    // The baseline's set stays, and the group refused is a line of its own
    // after it -- which systemd takes away from what the set allows.
    let plain = unit_of(&plain_service());
    assert_eq!(plain.matches("SystemCallFilter=").count(), 1, "{plain}");
    let reading = unit_of(&Service::declared(ProgramManifest {
        refused_calls: vec![SystemCalls::Mount, SystemCalls::Mount],
        ..common::units::plain()
    }));
    assert!(
        reading.contains("\nSystemCallFilter=@system-service\nSystemCallFilter=~@mount\n"),
        "{reading}"
    );
    assert_eq!(reading.matches("SystemCallFilter=~@mount").count(), 1);
}

#[test]
fn a_service_held_for_another_is_stopped_once_nothing_needs_it_and_never_by_default() {
    let plain = unit_of(&plain_service());
    assert!(!plain.contains("StopWhenUnneeded"), "{plain}");
    let held = unit_of(&Service::declared(ProgramManifest {
        kind: Kind::Held,
        ..common::units::plain()
    }));
    let (unit_section, _) = held.split_once("[Service]").expect("two sections");
    assert!(unit_section.contains("\nStopWhenUnneeded=yes\n"), "{held}");
}

#[test]
fn the_same_devices_asked_for_twice_are_one_grant() {
    // A granted device is reviewed, and one set written two ways would read as
    // two different grants.
    let once = unit_of(&Service::declared(ProgramManifest {
        devices: vec![Device::Tunnel, Device::Tpm],
        ..plain()
    }));
    let twice = unit_of(&Service::declared(ProgramManifest {
        devices: vec![Device::Tpm, Device::Tunnel, Device::Tpm],
        ..plain()
    }));
    assert_eq!(once, twice);
}

/// Requirement Q-193: `audio` and `microphone` are two words of one kernel
/// class, ALSA's, which the policy admits by one line; granted together,
/// the line is written once. Technique: partition -- one word, both.
/// Oracle: systemd.resource-control(5), each `DeviceAllow=` line one rule,
/// so a second of the same reads as a second grant.
#[test]
fn two_words_of_one_class_are_one_line_of_the_policy() {
    use atomos_config::schema::devices::Device as Word;
    let word = |word: Word| word.grant().admits;
    let allowed = |devices: Vec<Device>| {
        let unit = unit_of(&Service::declared(ProgramManifest { devices, ..plain() }));
        unit.lines()
            .filter_map(|line| line.strip_prefix("DeviceAllow="))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(allowed(vec![word(Word::Audio)]), ["char-alsa rw"]);
    assert_eq!(
        allowed(vec![word(Word::Audio), word(Word::Microphone)]),
        ["char-alsa rw"]
    );
}

// --- what systemd reads back (§7) ----------------------------------------

/// Command lines whose words systemd would read as something else if they were
/// written as they are: a specifier, a variable, a space, a quote, a
/// backslash, a separator, a control character, nothing at all.
const AWKWARD: &[&[&str]] = &[
    &["/usr/bin/env", "SHARE=50%", "HOME=%h", "100%%"],
    &["/usr/bin/env", "PRICE=$5", "$HOME", "${HOME}", "$$"],
    &["/usr/bin/printf", "two words", "", " "],
    &[
        "/usr/bin/printf",
        "\"quoted\"",
        "it's",
        "back\\slash",
        "end\\",
    ],
    &["/usr/bin/printf", ";", "a;b", r"\;"],
    &[
        "/usr/bin/printf",
        "tab\there",
        "line\nbreak",
        "\u{1}",
        "\u{7f}",
        "\u{85}",
    ],
    &[
        "/usr/bin/printf",
        "plain",
        "--flag=value",
        "/a/path",
        "caf\u{e9}",
    ],
];

#[test]
fn every_awkward_word_is_written_so_that_systemd_cannot_misread_it() {
    // What the oracle below confirmed, written down where it runs on every
    // machine: the escaping is the one systemd undoes, and a word that needs
    // none is left alone.
    let unit = unit_of(&Service::declared(plain().running(AWKWARD[0])));
    assert!(unit.contains("ExecStart=/usr/bin/env SHARE=50%% HOME=%%h 100%%%%\n"));
    let unit = unit_of(&Service::declared(plain().running(AWKWARD[1])));
    assert!(unit.contains("ExecStart=/usr/bin/env PRICE=$$5 $$HOME $${HOME} $$$$\n"));
    let unit = unit_of(&Service::declared(plain().running(AWKWARD[2])));
    assert!(unit.contains(r#"ExecStart=/usr/bin/printf "two words" "" " ""#));
    let unit = unit_of(&Service::declared(plain().running(AWKWARD[3])));
    assert!(unit.contains(r#"ExecStart=/usr/bin/printf \"quoted\" it\'s back\\slash end\\"#));
    let unit = unit_of(&Service::declared(plain().running(AWKWARD[4])));
    assert!(unit.contains(r"ExecStart=/usr/bin/printf \; a;b \\;"));
    let unit = unit_of(&Service::declared(plain().running(AWKWARD[5])));
    assert!(unit.contains(r"ExecStart=/usr/bin/printf tab\x09here line\x0abreak \x01 \x7f \u0085"));
    let unit = unit_of(&Service::declared(plain().running(AWKWARD[6])));
    assert!(unit.contains("ExecStart=/usr/bin/printf plain --flag=value /a/path caf\u{e9}\n"));

    let unit = unit_of(&Service::declared(
        ProgramManifest::new("thing", "Done 100%").running(&["/usr/bin/thing"]),
    ));
    assert!(unit.contains("Description=Done 100%%\n"), "{unit}");
}

/// The other fields systemd reads as something else if they are written as
/// they are, one service each: a working directory, an environment variable,
/// two paths it may write and two directories of its own.
fn awkward_fields() -> Vec<Service> {
    let named =
        |n: usize| ProgramManifest::new(format!("field{n}"), "Awkward").running(&["/usr/bin/true"]);
    let state = |name: &str| Directories {
        state: vec![name.to_owned()],
        ..Directories::default()
    };
    vec![
        Service::declared(ProgramManifest {
            working_directory: Some(r#"/srv/100% sure/it's "q"\x"#.to_owned()),
            ..named(0)
        }),
        Service::declared(ProgramManifest {
            environment: [(
                "OPTS".to_owned(),
                "-Xmx512m -Dprice=$5 100% \"q\" it's \\ tab\there\nline".to_owned(),
            )]
            .into(),
            ..named(1)
        }),
        Service::declared(ProgramManifest {
            writable: vec!["/srv/a b".to_owned()],
            user: User::Fixed("field".to_owned()),
            ..named(2)
        }),
        Service::declared(ProgramManifest {
            writable: vec![r#"/srv/c:d"e'f\g%"#.to_owned()],
            user: User::Fixed("field".to_owned()),
            ..named(3)
        }),
        Service::declared(ProgramManifest {
            directories: state("a b"),
            ..named(4)
        }),
        Service::declared(ProgramManifest {
            directories: state(r"c:d'e\f%"),
            ..named(5)
        }),
    ]
}

#[test]
fn every_awkward_field_is_written_so_that_systemd_cannot_misread_it() {
    // What the oracle below confirmed. Each directive reads its value its own
    // way: the working directory takes the rest of the line and only `%`
    // means anything there; an assignment is a command's word in which `$`
    // means nothing; a path is unquoted with no C escapes, and a directory's
    // name is split again at a colon.
    let expected = [
        r#"WorkingDirectory=/srv/100%% sure/it's "q"\x"#,
        r#"Environment="OPTS=-Xmx512m -Dprice=$5 100%% \"q\" it\'s \\ tab\x09here\x0aline""#,
        r#"ReadWritePaths="/srv/a b""#,
        r#"ReadWritePaths="/srv/c\:d\"e\'f\\g%%""#,
        r#"StateDirectory="a b""#,
        r#"StateDirectory="c\:d\'e\\f%%""#,
    ];
    for (service, line) in awkward_fields().iter().zip(expected) {
        let unit = unit_of(service);
        assert!(
            unit.lines().any(|written| written == line),
            "{line}\n{unit}"
        );
    }

    // More than one, each its own word.
    let unit = unit_of(&Service::declared(ProgramManifest {
        writable: vec!["/srv/a".to_owned(), "/srv/b c".to_owned()],
        user: User::Fixed("thing".to_owned()),
        ..plain()
    }));
    assert!(
        unit.contains("\nReadWritePaths=/srv/a \"/srv/b c\"\n"),
        "{unit}"
    );
}

#[test]
fn what_a_unit_cannot_say_is_refused_rather_than_misread() {
    // Where the keyring gives a credential.
    const GIVE: &str = "/run/atomos-keyring/give";
    // Each of these would be a unit that loads and does something else: a
    // line systemd drops with a warning at boot, or a value cut short.
    let environment = |name: &str, value: &str| ProgramManifest {
        environment: [(name.to_owned(), value.to_owned())].into(),
        ..plain()
    };
    let credential = |name: &str, source: &str| ProgramManifest {
        credentials: vec![(name.to_owned(), source.to_owned())],
        ..plain()
    };
    let time = |time: &str| ProgramManifest {
        limits: Limits {
            time: Some(time.to_owned()),
            ..Limits::default()
        },
        ..plain()
    };
    for (program, named) in vec![
        (plain().running(&["/usr/bin/printf", "a\0b"]), "NUL"),
        (
            ProgramManifest {
                start_before: vec![vec!["/usr/bin/true".to_owned(), "\0".to_owned()]],
                ..plain()
            },
            "NUL",
        ),
        (environment("1ST", "x"), "\"1ST\""),
        (environment("A-B", "x"), "\"A-B\""),
        (environment("", "x"), "variable \"\""),
        (environment("A", "x\0"), "value of A"),
        (
            ProgramManifest {
                working_directory: Some("/srv/x ".to_owned()),
                ..plain()
            },
            "working directory",
        ),
        (
            ProgramManifest {
                working_directory: Some("/srv/x\ny".to_owned()),
                ..plain()
            },
            "working directory",
        ),
        (
            ProgramManifest {
                writable: vec!["/srv/x\ny".to_owned()],
                ..plain()
            },
            "the path",
        ),
        (
            ProgramManifest {
                readable: vec!["/srv/x\ny".to_owned()],
                ..plain()
            },
            "the path",
        ),
        (
            ProgramManifest {
                private_devices: true,
                devices: vec![Device::Tunnel],
                ..plain()
            },
            "a /dev of its own",
        ),
        (
            ProgramManifest {
                directories: Directories {
                    state: vec!["a\"b".to_owned()],
                    ..Directories::default()
                },
                ..plain()
            },
            "the directory",
        ),
        (credential("a/b", GIVE), "credential \"a/b\""),
        (credential("a:b", GIVE), "credential \"a:b\""),
        (credential("..", GIVE), "credential \"..\""),
        (credential("secret", "run/give"), "\"run/give\""),
        (credential("secret", "/run/a give"), "\"/run/a give\""),
        // A time limit systemd would read as another, or as none.
        (time("0s"), "\"0s\" is not a span"),
        (time("90"), "\"90\" is not a span"),
        (time("s"), "\"s\" is not a span"),
        (time("1w"), "\"1w\" is not a span"),
        (time("1 min"), "\"1 min\" is not a span"),
    ] {
        refused_as_unsayable(&Service::declared(program), named);
    }
}

/// That `service` is refused, saying its name and `named`, and nothing of it
/// is written.
fn refused_as_unsayable(service: &Service, named: &str) {
    let mut rootfs = Rootfs::new();
    let said = systemd::install(&mut rootfs, BUILDER, service)
        .expect_err("it cannot be said")
        .to_string();
    assert!(said.contains("thing") && said.contains(named), "{said}");
    assert!(!rootfs.exists("/etc/systemd/system/thing.service"));
}

#[test]
fn a_ceiling_on_open_files_below_a_program_s_fewest_is_refused() {
    // Below its three standard streams and one file more, no program runs.
    for files in [0, 3] {
        let service = Service::declared(ProgramManifest {
            limits: Limits {
                files: Some(files),
                ..Limits::default()
            },
            ..plain()
        });
        let mut rootfs = Rootfs::new();
        let said = systemd::install(&mut rootfs, BUILDER, &service)
            .expect_err("it leaves too few")
            .to_string();
        assert!(
            said.contains("thing")
                && said.contains(&format!(
                    "a ceiling of {files} open files leaves a service fewer than its standard \
                     streams"
                )),
            "{said}"
        );
        assert!(!rootfs.exists("/etc/systemd/system/thing.service"));
    }
    // At the fewest it lowers both ceilings, above systemd's own it raises
    // them: each is written.
    for files in [4, 32, 1025] {
        let service = Service::declared(ProgramManifest {
            limits: Limits {
                files: Some(files),
                ..Limits::default()
            },
            ..plain()
        });
        systemd::install(&mut Rootfs::new(), BUILDER, &service).expect("it is said");
        assert!(unit_of(&service).contains(&format!("\nLimitNOFILE={files}\n")));
    }
}

/// Ask the image's systemd what it makes of units, without starting
/// anything: `systemd --test` loads them, as any user, and prints every unit
/// as it understood it. Debian stable's (§12c), pinned and laid over the
/// machine's (decision 0077): the systemd the image runs, never the build
/// machine's.
///
/// Answers what it printed, and its complaints about the units' own files.
/// `test` names the directory, since the tests of one process run side by side.
fn systemd_reads(test: &str, services: &[Service]) -> (String, Vec<String>) {
    let temporary = tempfile::Builder::new()
        .prefix(&format!("atomos-{test}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let mut wanted = Vec::new();
    for service in services {
        std::fs::write(
            directory.join(format!("{}.service", service.program.name)),
            unit_of(service),
        )
        .expect("the unit is written");
        wanted.push(format!("{}.service", service.program.name));
    }
    // One target that wants them all, so that one run loads every unit.
    std::fs::write(
        directory.join("atomos-test.target"),
        format!(
            "[Unit]\nDescription=Every unit\nWants={}\n",
            wanted.join(" ")
        ),
    )
    .expect("the target is written");

    let out = atomos_testkit::run::pinned("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("unshare runs");
    let printed = String::from_utf8_lossy(&out.stdout).into_owned();
    let complaints = String::from_utf8_lossy(&out.stderr)
        .lines()
        .filter(|line| line.contains(&*directory.to_string_lossy()))
        .map(str::to_owned)
        .collect();
    (printed, complaints)
}

/// The words of a `Command Line:` as systemd prints it: quoted the way a shell
/// would read them, with C escapes inside the quotes.
fn printed_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut chars = line.chars().peekable();
    while chars.peek().is_some() {
        while chars.next_if_eq(&' ').is_some() {}
        if chars.peek().is_none() {
            break;
        }
        let mut word = Vec::new();
        let mut quoted = false;
        while let Some(c) = chars.next() {
            match c {
                '"' => quoted = !quoted,
                ' ' if !quoted => break,
                '\\' => {
                    let escaped = chars.next().expect("an escape has a character after it");
                    let byte = match escaped {
                        'a' => 0x07,
                        'b' => 0x08,
                        'f' => 0x0c,
                        'n' => b'\n',
                        'r' => b'\r',
                        't' => b'\t',
                        'v' => 0x0b,
                        '0'..='7' => {
                            let digits: String = [Some(escaped), chars.next(), chars.next()]
                                .into_iter()
                                .flatten()
                                .collect();
                            u8::from_str_radix(&digits, 8).expect("three octal digits")
                        }
                        other => {
                            word.extend_from_slice(other.to_string().as_bytes());
                            continue;
                        }
                    };
                    word.push(byte);
                }
                other => word.extend_from_slice(other.to_string().as_bytes()),
            }
        }
        words.push(String::from_utf8(word).expect("systemd printed UTF-8"));
    }
    words
}

#[test]
#[ignore = "an oracle: needs the pinned systemd, and the mechanism stage runs it"]
fn systemd_reads_every_word_the_way_it_was_written() {
    let services: Vec<Service> = AWKWARD
        .iter()
        .enumerate()
        .map(|(n, argv)| {
            Service::declared(
                ProgramManifest::new(format!("awkward{n}"), "Done 100% $HOME").running(argv),
            )
        })
        .collect();
    let (printed, complaints) = systemd_reads("words", &services);
    assert!(
        complaints.is_empty(),
        "systemd complained:\n{}",
        complaints.join("\n")
    );

    for (n, argv) in AWKWARD.iter().enumerate() {
        let unit = printed
            .split(&format!("→ Unit awkward{n}.service:"))
            .nth(1)
            .unwrap_or_else(|| panic!("systemd did not load awkward{n}:\n{printed}"));
        assert!(
            unit.lines()
                .any(|line| line.trim() == "Description: Done 100% $HOME"),
            "awkward{n}'s description"
        );
        let line = unit
            .lines()
            // Only the indentation goes: a word may end in a character Rust
            // counts as whitespace and systemd does not.
            .find_map(|line| line.trim_start_matches('\t').strip_prefix("Command Line: "))
            .unwrap_or_else(|| panic!("systemd kept no command for awkward{n}"));
        // `$` is the one thing systemd resolves when it starts the program
        // rather than when it reads the unit, and `$$` is what it resolves
        // into one `$`.
        let expected: Vec<String> = argv.iter().map(|w| w.replace('$', "$$")).collect();
        assert_eq!(printed_words(line), expected, "awkward{n}: {line}");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd, and the mechanism stage runs it"]
fn systemd_reads_every_field_the_way_it_was_written() {
    let services = awkward_fields();
    let (printed, complaints) = systemd_reads("fields", &services);
    assert!(
        complaints.is_empty(),
        "systemd complained:\n{}",
        complaints.join("\n")
    );

    for service in &services {
        let unit = printed
            .split(&format!("→ Unit {}.service:", service.program.name))
            .nth(1)
            .and_then(|rest| rest.split("\t→ Unit ").next())
            .unwrap_or_else(|| panic!("systemd did not load {}:\n{printed}", service.program.name));
        // systemd prints each value as it holds it, one per line.
        let mut read = Vec::new();
        if let Some(directory) = &service.program.working_directory {
            read.push(format!("WorkingDirectory: {directory}"));
        }
        for (name, value) in &service.program.environment {
            read.push(format!("Environment: {name}={value}"));
        }
        for path in &service.program.writable {
            read.push(format!("ReadWritePaths: {path}"));
        }
        for name in &service.program.directories.state {
            read.push(format!("StateDirectory: {name}"));
        }
        for line in read {
            assert!(
                unit.contains(&format!("\t\t{line}\n")),
                "{}: systemd did not read {line:?}:\n{unit}",
                service.program.name
            );
        }
        assert!(
            !unit.contains("StateDirectorySymlink"),
            "{}: a colon was read as a link",
            service.program.name
        );
    }
}

/// Root, in each of its cases: as the pools' units run, early, with the
/// disks and the right to administer alone, and the ESP's directory to
/// write.
fn root_shapes() -> Vec<Service> {
    [Root::Storage, Root::HostKey, Root::VaultPassphrase]
        .into_iter()
        .enumerate()
        .map(|(n, case)| Service {
            early: true,
            ..Service::declared(ProgramManifest {
                user: User::Root(case),
                capabilities: vec![Capability::Administer],
                devices: vec![Device::Zfs, Device::Disks],
                writable: vec!["-/efi/EFI/atomos".to_owned()],
                kind: Kind::Standing,
                ..ProgramManifest::new(format!("root{n}"), "One shape")
                    .running(&["/usr/bin/true", "-x"])
            })
        })
        .collect()
}

/// A service of each way it is started again but always's, which the first
/// shape has.
fn restart_shapes() -> Vec<Service> {
    [
        Restart::Never,
        Restart::OnFailure,
        Restart::Backing(BACKOFF),
        Restart::Recovering(RECOVERY),
        Restart::Persisting(RECOVERY),
    ]
    .into_iter()
    .enumerate()
    .map(|(n, restart)| {
        Service::declared(ProgramManifest {
            restart,
            ..ProgramManifest::new(format!("restart{n}"), "One shape")
                .running(&["/usr/bin/true", "-x"])
        })
    })
    .collect()
}

/// Each case the baseline names an exception for: a browser, and what loads
/// a packet filter, which reaches the machine's interfaces with no socket
/// and holds the two capabilities that load and attach it.
fn excepted_shapes() -> Vec<Service> {
    let program =
        |name: &str| ProgramManifest::new(name, "One shape").running(&["/usr/bin/true", "-x"]);
    vec![
        Service::declared(program("browser").excepted(Exception::Browser)),
        Service::declared(ProgramManifest {
            capabilities: vec![Capability::LoadPrograms, Capability::ManageNetwork],
            ..program("filter")
                .excepted(Exception::PacketFilter)
                .reaching(Network::Interfaces)
        }),
    ]
}

/// Every shape a unit can take: each kind, each restart, every capability and
/// device, each named exception, every kind of user and each case of root,
/// each network, and the
/// richest caller. A program that exists, because `systemd-analyze verify`
/// asks whether it does.
fn every_shape() -> Vec<Service> {
    let program =
        |name: &str| ProgramManifest::new(name, "One shape").running(&["/usr/bin/true", "-x"]);
    let mut shapes = vec![
        Service {
            after: vec!["nss-lookup.target".to_owned()],
            wants: vec!["nss-lookup.target".to_owned()],
            requires: vec!["dbus.socket".to_owned()],
            ..Service::declared(ProgramManifest {
                kind: Kind::Notify,
                restart: Restart::Always,
                user: User::Fixed("app".to_owned()),
                working_directory: Some("/srv/app".to_owned()),
                environment: [("PORT".to_owned(), "8080".to_owned())].into(),
                start_before: vec![vec!["/usr/bin/true".to_owned(), "migrate".to_owned()]],
                stop_after: vec![vec!["/usr/bin/true".to_owned(), "release".to_owned()]],
                refused_calls: vec![SystemCalls::Mount],
                directories: Directories {
                    state: vec!["app".to_owned()],
                    operator_service: false,
                    runtime: vec!["app".to_owned()],
                    runtime_preserved: atomos_program_manifest::Preserved::No,
                    alone: atomos_program_manifest::Alone::default(),
                    configuration: vec!["app".to_owned()],
                    group_access: atomos_program_manifest::GroupAccess::Read,
                },
                watchdog: Some("30s".to_owned()),
                hidden: vec!["/etc/kea".to_owned(), "/run/kea".to_owned()],
                writable: vec!["/srv/app".to_owned()],
                limits: Limits {
                    memory: Some("512M".to_owned()),
                    tasks: Some(64),
                    cpu: Some("50%".to_owned()),
                    time: Some("90s".to_owned()),
                    files: Some(65_536),
                    unswapped: true,
                    io_counted: false,
                },
                capabilities: vec![
                    Capability::BindPrivilegedPort,
                    Capability::ManageNetwork,
                    Capability::RawSocket,
                    Capability::ChangeOwner,
                ],
                devices: vec![
                    Device::Tunnel,
                    Device::Virtualisation,
                    Device::Tpm,
                    Device::GraphicsCompute,
                    Device::Zfs,
                    Device::Disks,
                ],
                network: Network::Internet,
                ..program("rich")
            })
        }
        .at_boot(Stage::MultiUser, "a test's reason"),
        Service::declared(program("unix").reaching(Network::Unix)),
        // A DHCP server: frames on the machine's interfaces, over IPv4.
        Service::declared(program("link").reaching(Network::Link)),
        // A resolver: IPv4 and the local sockets, nothing of IPv6's.
        Service::declared(program("ipv4").reaching(Network::Ipv4)),
        // A user of the moment that reaches ZFS, and says why it leaves
        // nothing behind, in a key systemd reads past.
        Service::declared(ProgramManifest {
            devices: vec![Device::Zfs],
            leaves_nothing: Some("it takes snapshots, which own no directory".to_owned()),
            ..program("leaves")
        }),
        // An operator's service (M3.22): a `/dev` of its own, as it is
        // granted no device, and a path it reads.
        Service::declared(ProgramManifest {
            private_devices: true,
            readable: vec!["/srv/pages".to_owned()],
            ..program("served").reaching(Network::Internet)
        }),
        // A credential the keyring gives, read from a socket; one with
        // a `%`, which systemd would otherwise read as a specifier; and the
        // kernel asked over netlink.
        Service::declared(ProgramManifest {
            credentials: vec![
                ("secret".to_owned(), "/run/atomos-keyring/give".to_owned()),
                ("other".to_owned(), "/etc/credstore/100%".to_owned()),
            ],
            netlink: true,
            ..program("given").reaching(Network::Internet)
        }),
    ];
    for (n, kind) in [
        Kind::Simple,
        Kind::Exec,
        Kind::Batch,
        Kind::Oneshot,
        Kind::Standing,
        Kind::Held,
    ]
    .into_iter()
    .enumerate()
    {
        shapes.push(Service::declared(ProgramManifest {
            kind,
            ..program(&format!("kind{n}"))
        }));
    }
    shapes.extend(restart_shapes());
    shapes.extend(excepted_shapes());
    shapes.extend(root_shapes());
    shapes.extend(conditioned_shapes());
    shapes
}

/// Units asked something before they start: a value as it is, started
/// before another; and a path, whose standard error goes to the console as
/// well.
fn conditioned_shapes() -> Vec<Service> {
    let program =
        |name: &str| ProgramManifest::new(name, "One shape").running(&["/usr/bin/true", "-x"]);
    vec![
        Service {
            conditions: vec![("ConditionVirtualization".to_owned(), "kvm".to_owned())],
            before: vec!["unbound.service".to_owned()],
            ..Service::declared(program("conditioned"))
        },
        Service {
            conditions: vec![(
                "ConditionPathExists".to_owned(),
                "!/var/lib/atomos-shape/x".to_owned(),
            )],
            ..Service::declared(ProgramManifest {
                standard_error: Output::JournalAndConsole,
                ..program("machined")
            })
        },
    ]
}

#[test]
#[ignore = "an oracle: needs the pinned systemd and systemd-analyze, and the mechanism stage runs it"]
fn systemd_reads_every_unit_shape_without_a_complaint() {
    // §7's oracle for a unit: a directive systemd does not know, or a value it
    // cannot parse, is a line it ignores with a warning -- and an ignored
    // hardening directive is a service running without it.
    let shapes = every_shape();
    let (printed, complaints) = systemd_reads("shapes", &shapes);
    assert!(
        complaints.is_empty(),
        "systemd complained:\n{}",
        complaints.join("\n")
    );
    for shape in &shapes {
        assert!(
            printed.contains(&format!("→ Unit {}.service:", shape.program.name)),
            "systemd did not load {}",
            shape.program.name
        );
    }

    // And `systemd-analyze verify`, which asks more of a unit than loading it:
    // that what it runs is there, and that what it depends on exists.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-verify-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let files: Vec<std::path::PathBuf> = shapes
        .iter()
        .map(|shape| {
            let file = directory.join(format!("{}.service", shape.program.name));
            std::fs::write(&file, unit_of(shape)).expect("the unit is written");
            file
        })
        .collect();
    let argv = atomos_testkit::systemd::verify(&files);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("unshare runs");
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

// --- what a drop-in changes of a packaged unit --------------------------------

/// A command whose every word systemd would read otherwise: a space, a quote,
/// a specifier, a variable, and an empty word.
const MAKE: &[&str] = &[
    "/usr/bin/ssh-keygen",
    "-q",
    "-N",
    "",
    "-C",
    "it's 100% $HOME",
    "-f",
    "/etc/ssh/a b",
];
const HAND_OVER: &[&str] = &[
    "/usr/lib/atomos/atomos-keyring",
    "keep",
    "k",
    "/etc/ssh/a b",
];

fn keygen_changed() -> Changed<'static> {
    Changed {
        unit: "sshd-keygen.service",
        name: "20-atomos-test",
        slice: Some(Layer::Agent),
        because: &["Made otherwise.", "", "And handed over."],
        description: Some("Make it, 100% sure"),
        requires: &["atomos-keyring.service"],
        after: &["atomos-keyring.service"],
        bound_to: &["atomos-keyring.service"],
        wants: &["atomos-keyring.service"],
        part_of: &["atomos-keyring.service"],
        start_before: &[&["/usr/lib/atomos/atomos-keyring", "ready", "k"]],
        start: MAKE,
        then: &[HAND_OVER],
        credentials: &[("k", "/run/atomos-keyring/give")],
        environment: &[("HOME", "/run/k")],
        groups: &["unbound", "_kea"],
        reloaded: &[&[
            "/usr/bin/systemctl",
            "--no-block",
            "restart",
            "sets.service",
        ]],
        logs: None,
    }
}

/// The drop-in `change` writes.
fn changed(changed: &Changed<'_>) -> String {
    let mut rootfs = Rootfs::new();
    systemd::change(&mut rootfs, changed)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    String::from_utf8(
        rootfs
            .read(&format!(
                "/etc/systemd/system/{}.d/{}.conf",
                changed.unit, changed.name
            ))
            .expect("the drop-in is written")
            .to_vec(),
    )
    .expect("a drop-in is text")
}

#[test]
fn a_change_replaces_the_command_rather_than_adding_one() {
    let written = changed(&keygen_changed());
    let lines: Vec<&str> = written
        .lines()
        .skip_while(|line| !line.starts_with("# Made"))
        .collect();
    assert_eq!(
        lines,
        [
            "# Made otherwise.",
            "#",
            "# And handed over.",
            "[Unit]",
            "Description=Make it, 100%% sure",
            "Requires=atomos-keyring.service",
            "BindsTo=atomos-keyring.service",
            "PartOf=atomos-keyring.service",
            "Wants=atomos-keyring.service",
            "After=atomos-keyring.service",
            "[Service]",
            // Where it stands (decision 0152), first.
            "Slice=base-agent.slice",
            // Each run before the command, which none resets.
            "ExecStartPre=/usr/lib/atomos/atomos-keyring ready k",
            // The package's command reset first: a drop-in's is otherwise
            // run after it.
            "ExecStart=",
            "ExecStart=/usr/bin/ssh-keygen -q -N \"\" -C \"it\\'s 100%% $$HOME\" -f \"/etc/ssh/a b\"",
            "ExecStartPost=/usr/lib/atomos/atomos-keyring keep k \"/etc/ssh/a b\"",
            "LoadCredential=k:/run/atomos-keyring/give",
            "Environment=HOME=/run/k",
            "SupplementaryGroups=unbound _kea",
            // After the package's own reload, never in place of it.
            "ExecReload=/usr/bin/systemctl --no-block restart sets.service",
            // Its commands end by themselves: the stream kept for every process
            // of the unit (decision 0256).
            "# By its stream (decision 0256): a command beside its program ends by itself, perhaps before journald has read its last lines.",
            "UnsetEnvironment=JOURNAL_STREAM",
        ],
        "{written}"
    );
}

#[test]
fn a_change_of_one_part_writes_that_part_alone() {
    let written = changed(&Changed {
        slice: None,
        description: None,
        requires: &[],
        after: &[],
        bound_to: &[],
        wants: &[],
        part_of: &[],
        start_before: &[],
        start: &[],
        then: &[],
        groups: &[],
        reloaded: &[],
        ..keygen_changed()
    });
    assert!(!written.contains("[Unit]"), "{written}");
    assert!(!written.contains("SupplementaryGroups"), "{written}");
    assert!(!written.contains("ExecStart"), "{written}");
    assert!(
        written.contains("[Service]\nLoadCredential=k:/run/atomos-keyring/give\n"),
        "{written}"
    );
    // And one of the description alone has no service part at all.
    let written = changed(&Changed {
        slice: None,
        requires: &[],
        after: &[],
        bound_to: &[],
        wants: &[],
        part_of: &[],
        start_before: &[],
        start: &[],
        then: &[],
        credentials: &[],
        environment: &[],
        groups: &[],
        reloaded: &[],
        ..keygen_changed()
    });
    assert!(written.contains("[Unit]\nDescription="), "{written}");
    assert!(!written.contains("[Service]"), "{written}");
    // And one that only requires has a unit part that says so.
    let written = changed(&Changed {
        slice: None,
        description: None,
        after: &[],
        bound_to: &[],
        wants: &[],
        part_of: &[],
        start_before: &[],
        start: &[],
        then: &[],
        credentials: &[],
        environment: &[],
        groups: &[],
        reloaded: &[],
        ..keygen_changed()
    });
    assert!(
        written.contains("[Unit]\nRequires=atomos-keyring.service\n"),
        "{written}"
    );
    assert!(!written.contains("After="), "{written}");
}

#[test]
fn a_change_of_its_groups_alone_writes_a_service_part_with_them() {
    // Kea speaks to Unbound's control socket, which Unbound gives its group:
    // the group is the whole of the change, and a service part says it.
    let written = changed(&Changed {
        slice: None,
        description: None,
        requires: &[],
        after: &[],
        bound_to: &[],
        wants: &[],
        part_of: &[],
        start_before: &[],
        start: &[],
        then: &[],
        credentials: &[],
        environment: &[],
        groups: &["unbound"],
        reloaded: &[],
        ..keygen_changed()
    });
    assert!(
        written.ends_with("[Service]\nSupplementaryGroups=unbound\n"),
        "{written}"
    );
}

#[test]
fn a_group_a_drop_in_cannot_name_is_refused() {
    // Upper case, a first digit, a space and nothing at all: none is a
    // group's name, and nothing is written.
    for group in ["Unbound", "1kea", "un bound", ""] {
        let mut rootfs = Rootfs::new();
        let said = systemd::change(
            &mut rootfs,
            &Changed {
                groups: &[group],
                reloaded: &[],
                ..keygen_changed()
            },
        )
        .expect_err("refused")
        .to_string();
        assert!(said.contains("is not a group's name"), "{group:?}: {said}");
        assert!(rootfs.entries().is_empty(), "{group:?}");
    }
}

/// Verifies: decision 0352 (the review's finding 2). Technique:
/// equivalence-partitioning: one name, a path, a name of upper case,
/// nothing. Oracle: systemd.exec(5)'s `LogsDirectory=`, whose empty
/// assignment empties the list.
///
/// A change of its directory of logs alone writes a service part that
/// empties the package's list and names the one directory with its mode,
/// which the emptied list would take back to systemd's; a directory
/// that is no one name under `/var/log` is refused, and nothing written.
#[test]
fn a_change_of_its_directory_of_logs_empties_the_package_s_and_names_one() {
    let written = changed(&Changed {
        slice: None,
        description: None,
        requires: &[],
        after: &[],
        bound_to: &[],
        wants: &[],
        part_of: &[],
        start_before: &[],
        start: &[],
        then: &[],
        credentials: &[],
        environment: &[],
        groups: &[],
        reloaded: &[],
        logs: Some(("atomos-record", 0o2755)),
        ..keygen_changed()
    });
    assert!(
        written.ends_with(
            "[Service]\nLogsDirectory=\nLogsDirectory=atomos-record\nLogsDirectoryMode=2755\n"
        ),
        "{written}"
    );
    for logs in ["journal/atomos-record", "Record", ""] {
        let mut rootfs = Rootfs::new();
        let said = systemd::change(
            &mut rootfs,
            &Changed {
                logs: Some((logs, 0o755)),
                reloaded: &[],
                ..keygen_changed()
            },
        )
        .expect_err("refused")
        .to_string();
        assert!(
            said.contains("is not one name under /var/log"),
            "{logs:?}: {said}"
        );
        assert!(rootfs.entries().is_empty(), "{logs:?}");
    }
}

#[test]
fn an_environment_a_drop_in_cannot_say_is_refused() {
    // A name that is none, a value of two words, one systemd would expand,
    // and none at all: each refused, and nothing written.
    for environment in [
        [("1HOME", "/run/k")],
        [("HOME", "/run/a b")],
        [("HOME", "$OTHER")],
        [("HOME", "")],
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::change(
            &mut rootfs,
            &Changed {
                environment: &environment,
                ..keygen_changed()
            },
        )
        .expect_err("refused")
        .to_string();
        assert!(
            said.contains("cannot be written"),
            "{environment:?}: {said}"
        );
        assert!(rootfs.entries().is_empty(), "{environment:?}");
    }
}

#[test]
fn a_binding_or_a_command_before_that_a_change_cannot_say_is_refused() {
    for (changed, named) in [
        (
            Changed {
                bound_to: &["agent"],
                ..keygen_changed()
            },
            "is not a unit's name",
        ),
        // A slice is a service's (`[Service]`), never a socket's here.
        (
            Changed {
                unit: "sshd-keygen.socket",
                ..keygen_changed()
            },
            "a layer said of no service",
        ),
        (
            Changed {
                wants: &["agent"],
                ..keygen_changed()
            },
            "is not a unit's name",
        ),
        (
            Changed {
                part_of: &["agent"],
                ..keygen_changed()
            },
            "is not a unit's name",
        ),
        (
            Changed {
                start_before: &[&["atomos-ingress", "attached", "lan"]],
                ..keygen_changed()
            },
            "does not name its program by its path",
        ),
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::change(&mut rootfs, &changed)
            .expect_err(named)
            .to_string();
        assert!(said.contains(named), "{named}: {said}");
        assert!(rootfs.entries().is_empty(), "{said}");
    }
}

#[test]
fn what_a_change_cannot_say_as_it_was_given_is_refused() {
    for (changed, named) in [
        (
            Changed {
                unit: "../ssh.service",
                ..keygen_changed()
            },
            "not a unit's name",
        ),
        (
            Changed {
                name: "20-Atomos",
                ..keygen_changed()
            },
            "not a drop-in's name",
        ),
        (
            Changed {
                name: "../x",
                ..keygen_changed()
            },
            "not a drop-in's name",
        ),
        (
            Changed {
                description: Some("one\nand another"),
                ..keygen_changed()
            },
            "is not one line",
        ),
        (
            Changed {
                because: &["ends in \\"],
                ..keygen_changed()
            },
            "is not one line",
        ),
        (
            Changed {
                after: &["agent service"],
                ..keygen_changed()
            },
            "is not a unit's name",
        ),
        (
            Changed {
                requires: &["agent"],
                ..keygen_changed()
            },
            "is not a unit's name",
        ),
        (
            Changed {
                start: &["ssh-keygen", "-A"],
                ..keygen_changed()
            },
            "does not name its program by its path",
        ),
        (
            Changed {
                then: &[&["/bin/true", "a\0b"]],
                ..keygen_changed()
            },
            "holds a NUL byte",
        ),
        (
            Changed {
                credentials: &[("a/b", "/run/x")],
                ..keygen_changed()
            },
            "cannot be written",
        ),
        (
            Changed {
                credentials: &[("k", "run/x")],
                ..keygen_changed()
            },
            "cannot be written",
        ),
        (
            Changed {
                credentials: &[("k", "/run/a b")],
                ..keygen_changed()
            },
            "cannot be written",
        ),
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::change(&mut rootfs, &changed)
            .expect_err(named)
            .to_string();
        assert!(
            said.contains(named) && said.contains(changed.unit),
            "{named}: {said}"
        );
        assert!(
            rootfs.entries().is_empty(),
            "nothing is written for a refusal: {said}"
        );
    }
}

/// Technique: equivalence partitioning over every command of a change and
/// the first word's forms, as for a unit of the builder's own (oracle:
/// systemd.service(5), "Command lines").
#[test]
fn every_command_of_a_change_names_its_program_by_its_path() {
    for argv in [
        &["systemctl", "x"][..],
        &["+/usr/bin/true", "x"],
        &["!/usr/bin/true", "x"],
        &["!!/usr/bin/true", "x"],
        &["-/usr/bin/true", "x"],
        &["@/usr/bin/true", "x"],
        &[":/usr/bin/true", "x"],
        &["|true", "x"],
        &["", "x"],
        &[],
    ] {
        let steps = [argv];
        let mut fields = vec![
            (
                "start_before",
                Changed {
                    start_before: &steps,
                    ..keygen_changed()
                },
            ),
            (
                "then",
                Changed {
                    then: &steps,
                    ..keygen_changed()
                },
            ),
            (
                "reloaded",
                Changed {
                    reloaded: &steps,
                    ..keygen_changed()
                },
            ),
        ];
        // An empty start keeps the package's own.
        if !argv.is_empty() {
            fields.push((
                "start",
                Changed {
                    start: argv,
                    ..keygen_changed()
                },
            ));
        }
        for (field, changed) in fields {
            let mut rootfs = Rootfs::new();
            let said = systemd::change(&mut rootfs, &changed)
                .expect_err(field)
                .to_string();
            assert!(
                said.contains("does not name its program by its path"),
                "{field} {argv:?}: {said}"
            );
            assert!(rootfs.entries().is_empty(), "{field}: {said}");
        }
    }
    let written = changed(&Changed {
        reloaded: &[&["/usr/lib/atomos/step", "--once"]],
        ..keygen_changed()
    });
    assert!(
        written
            .lines()
            .any(|line| line == "ExecReload=/usr/lib/atomos/step --once"),
        "{written}"
    );
}

#[test]
fn a_credential_a_unit_cannot_load_is_refused() {
    // Every name a credential cannot have -- none, `.`, `..`, one with a
    // slash or a colon -- and a source that is not an absolute path or holds
    // a space or a control character.
    for credential in [
        ("", "/run/x"),
        (".", "/run/x"),
        ("..", "/run/x"),
        ("a/b", "/run/x"),
        ("a:b", "/run/x"),
        ("k", "run/x"),
        ("k", "/run/a b"),
        ("k", "/run/x\u{7}"),
    ] {
        let changed = Changed {
            credentials: &[credential],
            ..keygen_changed()
        };
        let said = systemd::change(&mut Rootfs::new(), &changed)
            .expect_err("refused")
            .to_string();
        assert!(said.contains("cannot be written"), "{credential:?}: {said}");
    }
}

/// The unit `in_memory` writes for the kiosk's state.
fn kept_in_memory() -> String {
    let mut rootfs = Rootfs::new();
    systemd::in_memory(
        &mut rootfs,
        BUILDER,
        "/var/lib/atomos-kiosk",
        10,
        "What the kiosk keeps, in memory of its own",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        rootfs.exists("/etc/systemd/system/local-fs.target.wants/var-lib-atomos\\x2dkiosk.mount"),
        "enabled for the local file systems"
    );
    String::from_utf8(
        rootfs
            .read("/etc/systemd/system/var-lib-atomos\\x2dkiosk.mount")
            .expect("the unit is written")
            .to_vec(),
    )
    .expect("a unit is text")
}

#[test]
fn a_directory_in_memory_of_its_own_is_a_tmpfs_of_a_share_of_the_memory() {
    // The share as systemd reads it, its `%` doubled: a unit reads `%` as a
    // specifier. Root's, until systemd makes it the service's directory.
    let written = kept_in_memory();
    for line in [
        "What=tmpfs\n",
        "Where=/var/lib/atomos-kiosk\n",
        "Type=tmpfs\n",
        "Options=nodev,nosuid,size=10%%,mode=0700\n",
        "WantedBy=local-fs.target\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
}

#[test]
fn a_directory_in_memory_that_cannot_be_said_is_refused() {
    for (path, share, because, named) in [
        ("var/lib/kept", 10, "Kept", "not an absolute path"),
        ("/var/lib/../kept", 10, "Kept", "not an absolute path"),
        (
            "/var/lib/kept",
            10,
            "Kept, 100%",
            "cannot be one line of a unit",
        ),
        ("/var/lib/kept", 0, "Kept", "0% is not a share of memory"),
        (
            "/var/lib/kept",
            101,
            "Kept",
            "101% is not a share of memory",
        ),
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::in_memory(&mut rootfs, BUILDER, path, share, because)
            .expect_err(named)
            .to_string();
        assert!(
            said.contains(named) && said.contains(path),
            "{named}: {said}"
        );
        assert!(rootfs.entries().is_empty(), "nothing is written: {said}");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd, and the mechanism stage runs it"]
fn systemd_reads_a_directory_in_memory_as_a_tmpfs_of_its_share() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-in-memory-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    std::fs::write(
        directory.join("var-lib-atomos\\x2dkiosk.mount"),
        kept_in_memory(),
    )
    .expect("the unit");
    std::fs::write(
        directory.join("atomos-test.target"),
        "[Unit]\nWants=var-lib-atomos\\x2dkiosk.mount\n",
    )
    .expect("the target");
    let out = atomos_testkit::run::pinned("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("unshare runs");
    let complaints: Vec<String> = String::from_utf8_lossy(&out.stderr)
        .lines()
        .filter(|line| line.contains("atomos"))
        .map(str::to_owned)
        .collect();
    assert!(complaints.is_empty(), "{complaints:?}");
    let printed = String::from_utf8_lossy(&out.stdout);
    let unit = printed
        .split("→ Unit ")
        .find(|section| section.starts_with("var-lib-atomos\\x2dkiosk.mount:"))
        .unwrap_or_else(|| panic!("systemd did not load the mount:\n{printed}"));
    let lines: Vec<&str> = unit.lines().map(str::trim).collect();
    for line in [
        "Where: /var/lib/atomos-kiosk",
        "What: tmpfs",
        "File System Type: tmpfs",
        "Options: nodev,nosuid,size=10%,mode=0700",
    ] {
        assert!(lines.contains(&line), "{line} in:\n{unit}");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd, and the mechanism stage runs it"]
fn systemd_reads_a_mount_s_device_wait_as_counted_from_udev_s_coldplug() {
    // The device's wait is ordered after udev's coldplug, so that its ten
    // seconds count from there rather than from the boot's transaction --
    // which ran out on a machine that came up slowly, before udev had been
    // told of the disk (the effect stage, 2026-12-21) -- and the mount has
    // no job timeout of its own; nothing in it makes a cycle.

    let temporary = tempfile::Builder::new()
        .prefix("atomos-device-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let mut rootfs = Rootfs::new();
    systemd::mount(&mut rootfs, BUILDER, &mount_at("/srv"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let device = "dev-disk-by\\x2dlabel-system.device";
    let drop_ins = directory.join(format!("{device}.d"));
    std::fs::create_dir_all(&drop_ins).expect("a directory for the drop-in");
    for (from, to) in [
        ("srv.mount".to_owned(), directory.join("srv.mount")),
        (
            format!("{device}.d/10-atomos-patience.conf"),
            drop_ins.join("10-atomos-patience.conf"),
        ),
    ] {
        std::fs::write(
            &to,
            rootfs
                .read(&format!("/etc/systemd/system/{from}"))
                .unwrap_or_else(|| panic!("{from} is written")),
        )
        .expect("the unit");
    }
    std::fs::write(
        directory.join("systemd-udev-trigger.service"),
        "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/bin/true\n",
    )
    .expect("the coldplug");
    std::fs::write(
        directory.join("atomos-test.target"),
        "[Unit]\nWants=srv.mount systemd-udev-trigger.service\n",
    )
    .expect("the target");
    let out = atomos_testkit::run::pinned("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("unshare runs");
    let complaints = String::from_utf8_lossy(&out.stderr);
    assert!(
        !complaints.contains("cycle") && !complaints.contains("atomos"),
        "{complaints}"
    );
    let printed = String::from_utf8_lossy(&out.stdout);
    let section = |name: &str| -> Vec<String> {
        printed
            .split("\u{2192} Unit ")
            .find(|section| section.starts_with(&format!("{name}:")))
            .unwrap_or_else(|| panic!("systemd did not load {name}:\n{printed}"))
            .lines()
            .map(|line| line.trim().to_owned())
            .collect()
    };
    let waited = section(device);
    assert!(
        waited
            .iter()
            .any(|line| line.starts_with("After: systemd-udev-trigger.service")),
        "{waited:#?}"
    );
    assert!(
        waited
            .iter()
            .any(|line| line.starts_with("DropIn Path:") && line.contains("10-atomos-patience")),
        "{waited:#?}"
    );
    let mounted = section("srv.mount");
    assert!(
        mounted
            .iter()
            .any(|line| line.starts_with(&format!("After: {device}"))),
        "{mounted:#?}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned systemd, and the mechanism stage runs it"]
fn systemd_requires_a_kept_place_s_dataset_of_the_service_that_names_it() {
    // Decision 0094: a place kept on the pool is a dataset mounted where its
    // service knows it, and systemd gives every unit that names it in
    // `StateDirectory=` a requirement on, and an order after, the mount --
    // so that a pool that did not import keeps Kea down rather than
    // starting it over a place in memory that the dataset would hide.

    let temporary = tempfile::Builder::new()
        .prefix("atomos-kept-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let mut rootfs = Rootfs::new();
    let mount = "var-lib-kea.mount";
    systemd::dataset(
        &mut rootfs,
        BUILDER,
        &systemd::Dataset {
            name: "data/atomos-kea".to_owned(),
            path: "/var/lib/kea".to_owned(),
            options: vec!["noexec".to_owned()],
            needs: vec!["atomos-pool-import-data.service".to_owned()],
            keyed: false,
            because: "The state kea-dhcp4-server.service keeps".to_owned(),
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(
        directory.join(mount),
        rootfs
            .read(&format!("/etc/systemd/system/{mount}"))
            .expect("the unit is written"),
    )
    .expect("the unit");
    std::fs::write(
        directory.join("kea-dhcp4-server.service"),
        "[Service]\nExecStart=/bin/true\nUser=_kea\nStateDirectory=kea\nStateDirectoryMode=0750\n",
    )
    .expect("the service");
    std::fs::write(
        directory.join("atomos-test.target"),
        "[Unit]\nWants=kea-dhcp4-server.service\n",
    )
    .expect("the target");
    let out = atomos_testkit::run::pinned("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("unshare runs");
    let printed = String::from_utf8_lossy(&out.stdout);
    let unit = printed
        .split("→ Unit ")
        .find(|section| section.starts_with("kea-dhcp4-server.service:"))
        .unwrap_or_else(|| panic!("systemd did not load the service:\n{printed}"));
    let lines: Vec<&str> = unit.lines().map(str::trim).collect();
    for line in [
        "Requires: var-lib-kea.mount (origin-path)",
        "After: var-lib-kea.mount (origin-path)",
    ] {
        assert!(lines.contains(&line), "{line} in:\n{unit}");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd, and the mechanism stage runs it"]
fn systemd_starts_a_persistent_timer_only_after_the_mount_of_the_timers_records() {
    // Roadmap M24.61, decision 0094: the timers' records are a place kept on
    // the pool, and systemd gives every persistent timer a requirement on,
    // and an order after, the mount that holds them -- so that no timer reads
    // its record before the dataset is there, and a run missed while the
    // machine was off is made up from the record the pool kept. Technique:
    // the units as the modules write them, loaded by systemd in test mode;
    // oracle: systemd's own dependency table of the timer.
    use atomos_config::state::TIMERS;

    let temporary = tempfile::Builder::new()
        .prefix("atomos-records-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let mut rootfs = Rootfs::new();
    let mount = format!("{}.mount", escaped_path(TIMERS.path));
    assert_eq!(mount, "var-lib-systemd-timers.mount");
    systemd::dataset(
        &mut rootfs,
        BUILDER,
        &systemd::Dataset {
            name: format!("data/{}", TIMERS.dataset),
            path: TIMERS.path.to_owned(),
            options: vec!["noexec".to_owned()],
            needs: vec!["atomos-pool-import-data.service".to_owned()],
            keyed: false,
            because: TIMERS.holds.to_owned(),
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    systemd::timer(&mut rootfs, BUILDER, &monthly(&timed()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for unit in [mount.as_str(), "thing.timer"] {
        std::fs::write(
            directory.join(unit),
            rootfs
                .read(&format!("/etc/systemd/system/{unit}"))
                .expect("the unit is written"),
        )
        .expect("the unit");
    }
    std::fs::write(
        directory.join("thing.service"),
        "[Service]\nType=oneshot\nExecStart=/bin/true\n",
    )
    .expect("the service");
    std::fs::write(
        directory.join("atomos-test.target"),
        "[Unit]\nWants=thing.timer\n",
    )
    .expect("the target");
    let out = atomos_testkit::run::pinned("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("unshare runs");
    let printed = String::from_utf8_lossy(&out.stdout);
    let unit = printed
        .split("→ Unit ")
        .find(|section| section.starts_with("thing.timer:"))
        .unwrap_or_else(|| panic!("systemd did not load the timer:\n{printed}"));
    let lines: Vec<&str> = unit.lines().map(str::trim).collect();
    for kind in ["Requires", "After"] {
        let wanted = format!("{kind}: {mount} ");
        assert!(
            lines.iter().any(|line| line.starts_with(&wanted)),
            "{wanted} in:\n{unit}"
        );
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd, and the mechanism stage runs it"]
fn systemd_reads_a_change_as_it_was_written() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-changed-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let drop_ins = directory.join("sshd-keygen.service.d");
    std::fs::create_dir_all(&drop_ins).expect("a directory for the units");
    std::fs::write(directory.join("sshd-keygen.service"), PACKAGED_KEYGEN).expect("the unit");
    std::fs::write(
        drop_ins.join("20-atomos-test.conf"),
        changed(&keygen_changed()),
    )
    .expect("the drop-in");
    std::fs::write(
        directory.join("atomos-test.target"),
        "[Unit]\nWants=sshd-keygen.service\n",
    )
    .expect("the target");

    let out = atomos_testkit::run::pinned("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("unshare runs");
    let printed = String::from_utf8_lossy(&out.stdout);
    // A line it could not read -- the credential's among them, which it does
    // not print -- is a complaint naming the drop-in.
    let complaints: Vec<&str> = std::str::from_utf8(&out.stderr)
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains("20-atomos-test.conf"))
        .collect();
    assert!(complaints.is_empty(), "{complaints:?}");

    let unit = printed
        .split("→ Unit ")
        .find(|section| section.starts_with("sshd-keygen.service:"))
        .unwrap_or_else(|| panic!("systemd did not load the unit:\n{printed}"));
    let lines: Vec<&str> = unit.lines().map(str::trim).collect();
    assert!(lines.contains(&"Description: Make it, 100% sure"), "{unit}");
    assert!(
        lines.contains(&"After: atomos-keyring.service (origin-file)"),
        "{unit}"
    );
    assert!(
        lines.contains(&"Requires: atomos-keyring.service (origin-file)"),
        "{unit}"
    );
    // One command where the package had one, and then the hand-over: each
    // word the word it was. `$` is the one thing systemd resolves when it
    // starts the program rather than when it reads the unit, and `$$` is
    // what it resolves into one `$`.
    let expected = |argv: &[&str]| -> Vec<String> {
        argv.iter().map(|word| word.replace('$', "$$")).collect()
    };
    let commands = |kind: &str| -> Vec<Vec<String>> {
        unit.split(&format!("→ {kind}:"))
            .skip(1)
            .flat_map(|section| {
                section
                    .lines()
                    .map(str::trim)
                    .take_while(|line| !line.starts_with('→'))
                    .filter_map(|line| line.strip_prefix("Command Line: "))
                    .map(printed_words)
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    assert_eq!(commands("ExecStart"), [expected(MAKE)], "{unit}");
    assert_eq!(commands("ExecStartPost"), [expected(HAND_OVER)], "{unit}");
    assert_eq!(
        commands("ExecReload"),
        [expected(&[
            "/usr/bin/systemctl",
            "--no-block",
            "restart",
            "sets.service"
        ])],
        "{unit}"
    );
}

// --- mounts (Q-061) ----------------------------------------------------------

/// A mount of the pool `system`'s dataset `srv` at this path.
fn mount_at(path: &str) -> Mount {
    Mount {
        what: "/dev/disk/by-label/system".to_owned(),
        path: path.to_owned(),
        kind: "btrfs".to_owned(),
        options: vec!["subvol=/srv".to_owned()],
        because: "The dataset srv of the pool system".to_owned(),
    }
}

/// Paths whose unit names are not their paths with the slashes changed.
const AWKWARD_PATHS: &[&str] = &[
    "/srv",
    "/var/lib/private/metrics",
    "/srv/my-data",
    "/srv/.hidden/x",
    "/srv/a b",
    "/srv/caf\u{e9}",
    "/srv/x:y_z.1",
];

#[test]
fn a_mount_is_named_as_systemd_names_its_path_and_where_matches_it() {
    for (path, name, normal) in [
        ("/srv", "srv", "/srv"),
        ("/srv/my-data", "srv-my\\x2ddata", "/srv/my-data"),
        ("/.hidden", "\\x2ehidden", "/.hidden"),
        ("/srv/.hidden/x", "srv-.hidden-x", "/srv/.hidden/x"),
        ("/srv//data/./", "srv-data", "/srv/data"),
        ("/srv/caf\u{e9}", "srv-caf\\xc3\\xa9", "/srv/caf\u{e9}"),
    ] {
        assert_eq!(escaped_path(path), name, "{path}");
        let mut rootfs = Rootfs::new();
        systemd::mount(&mut rootfs, BUILDER, &mount_at(path))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let unit = String::from_utf8(
            rootfs
                .read(&format!("/etc/systemd/system/{name}.mount"))
                .unwrap_or_else(|| panic!("{path} is written as {name}.mount"))
                .to_vec(),
        )
        .expect("text");
        assert!(unit.contains(&format!("\nWhere={normal}\n")), "{unit}");
    }
    assert_eq!(escaped_path("/"), "-");
}

#[test]
fn a_filesystem_of_no_named_type_is_left_to_the_kernel_to_find_out() {
    let mut rootfs = Rootfs::new();
    systemd::mount(
        &mut rootfs,
        BUILDER,
        &Mount {
            what: "/dev/disk/by-uuid/0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b".to_owned(),
            path: "/srv/cache".to_owned(),
            kind: String::new(),
            options: Vec::new(),
            because: "The filesystem by its UUID".to_owned(),
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/srv-cache.mount")
            .expect("written")
            .to_vec(),
    )
    .expect("text");
    assert!(!unit.contains("Type="), "{unit}");
    assert!(
        unit.contains("Where=/srv/cache\nOptions=nodev,nosuid\n"),
        "{unit}"
    );
}

#[test]
fn a_mount_that_cannot_be_said_is_refused_and_nothing_is_written() {
    let with_options = |options: &[&str]| Mount {
        options: options.iter().map(|&option| option.to_owned()).collect(),
        ..mount_at("/srv")
    };
    for (mount, why) in [
        (mount_at("srv"), "not an absolute path"),
        (
            Mount {
                what: "tmpfs".to_owned(),
                ..mount_at("/srv")
            },
            "is not a device",
        ),
        (mount_at("/srv/../etc"), "not an absolute path"),
        (mount_at("/srv/100%"), "cannot be one line of a unit"),
        (mount_at("/srv/a\nb"), "cannot be one line of a unit"),
        // Trimmed, the first would name another path than its unit's; the
        // second would take the next line into `Where=`.
        (mount_at("/srv/data "), "cannot be one line of a unit"),
        (mount_at("/srv/data\\"), "cannot be one line of a unit"),
        (with_options(&["subvol=/a,ro"]), "is not one mount option"),
        (with_options(&["subvol=/a b"]), "is not one mount option"),
        (with_options(&[""]), "is not one mount option"),
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::mount(&mut rootfs, BUILDER, &mount)
            .expect_err(why)
            .to_string();
        assert!(said.contains(why), "{said}");
        assert!(rootfs.is_empty(), "nothing written for {:?}", mount.path);
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_mount_that_cannot_be_written_says_which() {
    // A tree where the unit, or the device's drop-in, would go is taken by
    // something else: the refusal names it rather than a mount half written.
    for taken in [
        "/etc/systemd/system/srv.mount/",
        "/etc/systemd/system/dev-disk-by\\x2dlabel-system.device.d",
    ] {
        let mut rootfs = Rootfs::new();
        if let Some(directory) = taken.strip_suffix('/') {
            rootfs
                .directory(directory, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
                .expect("a directory in the way");
        } else {
            rootfs
                .undergo(
                    &[],
                    vec![(
                        taken.trim_start_matches('/').to_owned(),
                        atomos_modulekit::rootfs::Entry::file("in the way", 0o644),
                    )],
                )
                .expect("laid as a package lays it");
        }
        let said = systemd::mount(&mut rootfs, BUILDER, &mount_at("/srv"))
            .expect_err(taken)
            .to_string();
        assert!(said.contains("writing"), "{taken}: {said}");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-escape and systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_every_mount_under_the_name_it_insists_on() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-mounts-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    for path in AWKWARD_PATHS {
        let escaped = atomos_testkit::run::pinned("systemd-escape")
            .args(["--path", "--suffix=mount", "--", path])
            .output()
            .expect("unshare runs");
        let name = String::from_utf8(escaped.stdout)
            .expect("text")
            .trim()
            .to_owned();
        assert_eq!(format!("{}.mount", escaped_path(path)), name, "{path}");

        // `systemd-analyze verify` cannot process a file whose name holds a
        // colon at all, which a unit's name may; the name is held to
        // systemd-escape's above either way.
        if name.contains(':') {
            continue;
        }
        let mut rootfs = Rootfs::new();
        systemd::mount(&mut rootfs, BUILDER, &mount_at(path))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let file = at.join(&name);
        std::fs::write(
            &file,
            rootfs
                .read(&format!("/etc/systemd/system/{name}"))
                .expect("the unit"),
        )
        .expect("written");
        let argv = atomos_testkit::systemd::verify(&[&file]);
        let verified = atomos_testkit::run::command(&argv[0])
            .args(&argv[1..])
            .output()
            .expect("unshare runs");
        assert!(
            verified.status.success(),
            "{path}: {}",
            String::from_utf8_lossy(&verified.stderr)
        );
    }
    // And one found by its UUID, of no named type.
    let mut rootfs = Rootfs::new();
    let mut found = mount_at("/srv/cache");
    found.what = "/dev/disk/by-uuid/0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b".to_owned();
    found.kind = String::new();
    found.options = Vec::new();
    systemd::mount(&mut rootfs, BUILDER, &found)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let file = at.join("srv-cache.mount");
    std::fs::write(
        &file,
        rootfs
            .read("/etc/systemd/system/srv-cache.mount")
            .expect("the unit"),
    )
    .expect("written");
    let argv = atomos_testkit::systemd::verify(&[&file]);
    let verified = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("unshare runs");
    assert!(
        verified.status.success(),
        "by UUID: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

#[test]
fn a_unit_whose_result_a_person_at_the_machine_reads_says_it_on_the_console() {
    // atomos Setup's summary (setupinstall review, finding 2): the journal
    // Setup keeps is in memory, and the result has to leave the machine as
    // it is said. Oracle: systemd.exec(5)'s `StandardOutput=journal+console`.
    let mut rootfs = Rootfs::new();
    let said = Service::declared(ProgramManifest {
        standard_output: Output::JournalAndConsole,
        ..ProgramManifest::new("atomos-result", "Say a result").running(&["/usr/bin/true"])
    });
    systemd::install(&mut rootfs, BUILDER, &said)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/atomos-result.service")
            .expect("the unit")
            .to_vec(),
    )
    .expect("text");
    assert_eq!(unit.matches("StandardOutput=").count(), 1, "{unit}");
    assert!(
        unit.contains("\nStandardOutput=journal+console\n"),
        "{unit}"
    );
}

#[test]
fn a_unit_that_halts_the_machine_says_so_where_systemd_reads_it_and_on_the_console() {
    // The early key's (Q-399): a key that does not load is never worked
    // around, as a vault that does not open is not.
    let mut rootfs = Rootfs::new();
    let halting = Service::declared(ProgramManifest {
        kind: atomos_program_manifest::Kind::Oneshot,
        failing: atomos_program_manifest::Failing::Halts,
        ..ProgramManifest::new("atomos-early-key", "Load the early key").running(&["/usr/bin/true"])
    });
    systemd::install(&mut rootfs, BUILDER, &halting)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/atomos-early-key.service")
            .expect("the unit")
            .to_vec(),
    )
    .expect("text");
    let (unit_section, service_section) = unit.split_once("[Service]").expect("two sections");
    assert!(unit_section.contains("FailureAction=halt\n"), "{unit}");
    assert!(
        service_section.contains("StandardError=journal+console\n"),
        "{unit}"
    );
    // And one that does not, neither.
    let mut plain = Rootfs::new();
    let quiet = Service::declared(
        ProgramManifest::new("atomos-quiet", "Do nothing").running(&["/usr/bin/true"]),
    );
    systemd::install(&mut plain, BUILDER, &quiet)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unit = String::from_utf8(
        plain
            .read("/etc/systemd/system/atomos-quiet.service")
            .expect("the unit")
            .to_vec(),
    )
    .expect("text");
    assert!(!unit.contains("FailureAction"), "{unit}");
    assert!(!unit.contains("journal+console"), "{unit}");
}

#[test]
fn the_pcr_barrier_is_laid_only_for_a_step_that_installs_the_tpm_stack() {
    // Decision 0065's barrier measures only where systemd reaches the TPM:
    // a step whose units open a sealed secret takes the stack and the
    // barrier as one, and the barrier is refused a step that installs no
    // stack -- one library short is as good as none.
    use atomos_modulekit::step::Step;
    use atomos_modules::systemd::{TPM_GROUP, TPM_STACK, hold_the_pcr_barrier};
    let step = || {
        Step::new(
            atomos_modules::ssh::ID,
            "install a unit that opens a sealed secret",
            atomos_modulekit::limit::Limit::minutes(1),
        )
    };
    let drop_in = "/etc/systemd/system/systemd-pcrphase-sysinit.service.d/10-atomos.conf";
    for short in [step(), step().installs(TPM_STACK.iter().skip(1).copied())] {
        let mut rootfs = common::image();
        let refused = hold_the_pcr_barrier(&mut rootfs, &short).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(said.contains("libtss2-esys-3.0.2-0t64"), "{said}");
        assert!(!rootfs.exists(drop_in));
    }
    let mut rootfs = common::image();
    hold_the_pcr_barrier(&mut rootfs, &step().installs(TPM_STACK.iter().copied())).expect("laid");
    let Some(Content::File(laid)) = rootfs.entry(drop_in).map(|entry| entry.content.clone()) else {
        panic!("the drop-in");
    };
    let laid = String::from_utf8(laid).expect("text");
    for line in ["\nFailureAction=halt\n", "\nBefore=network-pre.target\n"] {
        assert!(laid.contains(line), "{line:?}: {laid}");
    }
    assert_eq!(TPM_GROUP, "tss");
}

// --- what the machine takes from outside its image (decision 0337) ---------

/// The text of the file at `path` of `rootfs`, past the two lines of its
/// header that say who wrote it.
fn body_of(rootfs: &Rootfs, path: &str) -> String {
    let text = String::from_utf8(rootfs.read(path).expect("written").to_vec()).expect("text");
    assert!(text.starts_with("# Written by atomos: "), "{text}");
    text.splitn(3, '\n').nth(2).expect("a body").to_owned()
}

#[test]
fn a_masked_unit_is_the_link_systemctl_mask_makes_and_the_builder_s() {
    let mut rootfs = Rootfs::new();
    systemd::mask(&mut rootfs, "debug-shell.service").expect("masked");
    let path = "/etc/systemd/system/debug-shell.service";
    let entry = rootfs.entry(path).expect("a link");
    assert_eq!(entry.content, Content::Symlink("/dev/null".to_owned()));
    assert_eq!(rootfs.placed_units().get(&path[1..]), Some(entry));
    // Where a step that masks it says it writes, as the image keys a path.
    assert!(systemd::masking("debug-shell.service").holds(&path[1..]));
    let laid: Vec<&String> = rootfs
        .entries()
        .iter()
        .filter(|(_, entry)| !matches!(entry.content, Content::Directory))
        .map(|(path, _)| path)
        .collect();
    assert_eq!(
        laid,
        ["etc/systemd/system/debug-shell.service"],
        "the link alone"
    );
}

#[test]
fn a_unit_that_cannot_be_masked_is_refused_saying_which() {
    // A name that is no unit's: nothing written.
    let mut rootfs = Rootfs::new();
    let said = systemd::mask(&mut rootfs, "debug shell")
        .expect_err("refused")
        .to_string();
    assert!(said.contains("masking \"debug shell\""), "{said}");
    assert!(rootfs.entries().is_empty());
    // Where the link goes, a directory: the unit is named.
    rootfs
        .directory(
            "/etc/systemd/system/debug-shell.service",
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("a directory");
    let said = atomos_error::said(
        &systemd::mask(&mut rootfs, "debug-shell.service").expect_err("no link over a directory"),
    );
    assert!(said.contains("masking debug-shell.service"), "{said}");
}

#[test]
fn a_service_that_imports_none_has_its_imports_reset_after_the_package_s_file() {
    let mut rootfs = Rootfs::new();
    systemd::import_none(
        &mut rootfs,
        "systemd-journald.service",
        &[
            "Imports no credential the machine was handed:",
            "journal.forward_to_socket",
        ],
    )
    .expect("written");
    let path = format!(
        "/etc/systemd/system/systemd-journald.service.d/{}.conf",
        atomos_config::expectations::CREDENTIALS_DROP_IN
    );
    assert_eq!(
        body_of(&rootfs, &path),
        "# Imports no credential the machine was handed:\n# journal.forward_to_socket\n\
         [Service]\nImportCredential=\n"
    );
    assert_eq!(
        rootfs.placed_units().get(&path[1..]),
        Some(rootfs.entry(&path).expect("there"))
    );
    assert!(systemd::importing_none("systemd-journald.service").holds(&path[1..]));
}

#[test]
fn imports_closed_on_what_is_no_service_or_cannot_be_said_are_refused() {
    for (unit, because, problem) in [
        ("systemd-journald.socket", "why", "not a service"),
        ("systemd journald.service", "why", "not a unit's name"),
        ("systemd-journald.service", "two\nlines", "is not one line"),
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::import_none(&mut rootfs, unit, &[because])
            .expect_err("refused")
            .to_string();
        assert!(
            said.contains(&format!("the credentials of {unit}: ")) && said.contains(problem),
            "{unit:?}: {said}"
        );
        assert!(rootfs.entries().is_empty(), "{unit:?}");
    }
}

#[test]
fn a_socket_for_root_is_made_0600_by_a_drop_in_of_the_builder_s() {
    let mut rootfs = Rootfs::new();
    systemd::for_root(&mut rootfs, "systemd-creds.socket", &["Root's alone."]).expect("written");
    let path = format!(
        "/etc/systemd/system/systemd-creds.socket.d/{}.conf",
        atomos_config::expectations::VARLINK_DROP_IN
    );
    assert_eq!(
        body_of(&rootfs, &path),
        "# Root's alone.\n[Socket]\nSocketMode=0600\n"
    );
    assert_eq!(
        rootfs.placed_units().get(&path[1..]),
        Some(rootfs.entry(&path).expect("there"))
    );
    assert!(systemd::for_root_at("systemd-creds.socket").holds(&path[1..]));
}

#[test]
fn a_socket_for_root_that_is_no_socket_or_cannot_be_said_is_refused() {
    for (unit, because, problem) in [
        ("systemd-creds.service", "why", "not a socket"),
        ("", "why", "not a unit's name"),
        ("systemd-creds.socket", "a\\", "is not one line"),
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::for_root(&mut rootfs, unit, &[because])
            .expect_err("refused")
            .to_string();
        assert!(
            said.contains(&format!("the mode of {unit}: ")) && said.contains(problem),
            "{unit:?}: {said}"
        );
        assert!(rootfs.entries().is_empty(), "{unit:?}");
    }
}
