// SPDX-License-Identifier: Apache-2.0

//! Rendering a unit.
//!
//! Two things are being checked and they pull in opposite directions. The
//! **internal interface is rich** — a caller can describe very different
//! services — and the **baseline is not reachable from it**: whatever a caller
//! asks for, the §12 directives are there and say what they say.

mod common;

use std::net::{IpAddr, Ipv4Addr};

use atomos_config::layers::Layer;
use atomos_config::schema::mounts::escaped_path;
use atomos_modulekit::build::Build;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::sandbox::Refusing;
use atomos_modulekit::sources::Sources;
use atomos_modules::systemd::{
    self, Backoff, Capability, Changed, Device, Directories, Exception, First, Kind, Limits, Mount,
    Network, Output, Recovery, Restart, Root, Service, Stopped, SystemCalls, Timer, User, Watch,
};
use atomos_scand::found::{Group, Prefix};

use common::units::{PACKAGED_KEYGEN, directives, plain, unit_of};

/// The module the units here are enabled for, as the unit builder's own.
const BUILDER: atomos_modulekit::module::ModuleId = atomos_modules::systemd::ID;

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

fn plain_service() -> Service {
    plain()
}

// --- the baseline no caller can reach ----------------------------------

#[test]
fn the_hardening_baseline_is_there_whatever_the_caller_asked_for() {
    // The reason the base module is worth having: a module that wrote its own
    // unit could forget one of these, and a module that calls this one cannot.
    for service in [
        plain(),
        plain().reaching(Network::Internet),
        Service {
            capabilities: vec![Capability::BindPrivilegedPort],
            writable: vec!["/srv/data".to_owned()],
            user: User::Fixed("www-data".to_owned()),
            ..plain()
        },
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
                service.name
            );
        }
    }
}

#[test]
fn nothing_a_caller_can_say_turns_a_baseline_directive_off() {
    // There is no argument for it, which is the claim. What a caller can do is
    // grant something positively -- a path to write, a capability -- and each
    // of those is visible in the unit rather than hidden in a switch.
    let permissive = Service {
        writable: vec!["/var/lib/thing".to_owned()],
        capabilities: vec![Capability::ManageNetwork, Capability::RawSocket],
        network: Network::Internet,
        user: User::Fixed("thing".to_owned()),
        ..plain()
    };
    let rendered = unit_of(&permissive);
    assert!(rendered.contains("ProtectSystem=strict"));
    assert!(rendered.contains("ReadWritePaths=/var/lib/thing"));
    assert!(!rendered.contains("ProtectSystem=no"));
}

#[test]
fn a_service_that_reaches_nothing_gets_a_network_of_its_own() {
    let rendered = directives(&unit_of(&plain()));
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
const PRIVATE: Prefix = Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8);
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
        let rendered = directives(&unit_of(&plain().reaching(network)));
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
        let service = Service {
            netlink: true,
            ..plain().reaching(network)
        };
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
    let none = directives(&unit_of(&plain()));
    assert_eq!(
        none.get("CapabilityBoundingSet").map(String::as_str),
        Some(""),
        "the empty set, written out: absent would mean all of them"
    );
    assert!(!none.contains_key("AmbientCapabilities"));

    let granted = Service {
        capabilities: vec![Capability::BindPrivilegedPort],
        ..plain()
    };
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
    let one = unit_of(&Service {
        capabilities: vec![Capability::RawSocket, Capability::ManageNetwork],
        ..plain()
    });
    let other = unit_of(&Service {
        capabilities: vec![
            Capability::ManageNetwork,
            Capability::RawSocket,
            Capability::ManageNetwork,
        ],
        ..plain()
    });
    assert_eq!(one, other);
}

#[test]
fn systemd_is_asked_for_the_directories_rather_than_the_filesystem_opened() {
    // The right way to give a service somewhere to write: systemd makes them
    // with the right owner, and none of them needs ProtectSystem relaxed.
    let service = Service {
        directories: Directories {
            state: vec!["thing".to_owned()],
            operator_service: true,
            runtime: vec!["thing".to_owned()],
            runtime_preserved: false,
            private_runtime: false,
            configuration: vec!["thing".to_owned()],
            group_access: atomos_modules::systemd::GroupAccess::None,
        },
        ..plain()
    };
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
    let unmarked = Service {
        directories: Directories {
            operator_service: false,
            ..service.directories.clone()
        },
        ..plain()
    };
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
            ..plain()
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
        },
        after: vec!["network-online.target".to_owned()],
        before: vec!["unbound.service".to_owned()],
        wants: vec!["network-online.target".to_owned()],
        requires: vec!["nginx.service".to_owned()],
        part_of: vec!["nginx.service".to_owned()],
        conditions: vec![("ConditionVirtualization".to_owned(), "kvm".to_owned())],
        credentials: vec![("secret".to_owned(), "/run/atomos-keyring/give".to_owned())],
        ..plain()
    }
    .wanted_by("multi-user.target");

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
            kind,
            restart: Restart::Never,
            ..service.clone()
        }));
        assert_eq!(once["TimeoutStartSec"], "90s", "{kind:?}");
        assert!(!once.contains_key("RuntimeMaxSec"), "{kind:?}");
    }
    assert_eq!(rendered["LimitNOFILE"], "65536");
    assert_eq!(rendered["MemorySwapMax"], "0");
    assert_eq!(rendered["MemoryZSwapMax"], "0");
    assert_eq!(rendered["After"], "network-online.target");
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
    let unit = unit_of(&Service {
        start_after: vec![
            vec!["/usr/bin/ssh-add".to_owned(), "-q".to_owned()],
            vec!["/usr/bin/true".to_owned(), "written".to_owned()],
        ],
        ..plain()
    });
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
        &Service {
            start_after: vec![vec!["/usr/bin/true".to_owned(), "\0".to_owned()]],
            ..plain()
        },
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
        let rendered = directives(&unit_of(&Service { stopped, ..plain() }));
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
fn a_unit_nothing_pulls_in_has_no_install_section() {
    // Right for a service a timer or a socket activates: an [Install] section
    // would make it start on its own as well.
    assert!(!unit_of(&plain()).contains("[Install]"));
    assert!(unit_of(&plain().wanted_by("multi-user.target")).contains("[Install]"));
}

#[test]
fn the_same_description_renders_the_same_bytes() {
    // §13 reaches into the unit file: a build that differed only in the order
    // of its directives would still be a build that differed.
    let build = || {
        unit_of(&Service {
            environment: [
                ("B".to_owned(), "2".to_owned()),
                ("A".to_owned(), "1".to_owned()),
            ]
            .into(),
            capabilities: vec![Capability::RawSocket, Capability::BindPrivilegedPort],
            ..plain()
        })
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
        &plain().wanted_by("multi-user.target"),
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
    let service = plain().wanted_by("multi-user.target");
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
        (Kind::Oneshot, "oneshot"),
        (Kind::Standing, "oneshot"),
        (Kind::Held, "oneshot"),
        (Kind::Notify, "notify"),
        (Kind::Forking, "forking"),
    ] {
        let rendered = directives(&unit_of(&Service { kind, ..plain() }));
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
        let rendered = directives(&unit_of(&Service { restart, ..plain() }));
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
        let rendered = directives(&unit_of(&Service {
            capabilities: vec![capability],
            ..plain()
        }));
        assert_eq!(rendered["CapabilityBoundingSet"], expected);
    }
}

#[test]
fn a_unit_that_cannot_be_written_says_which_unit() {
    // A tree the unit cannot be written into: `/etc/systemd` as a symbolic
    // link, which is what a package would have to ship for a unit to be
    // written somewhere else -- and is refused rather than followed.
    let mut blocked = Rootfs::new();
    blocked
        .link("/etc/systemd", "../run/systemd")
        .expect("a link");

    let error =
        systemd::install(&mut blocked, BUILDER, &plain()).expect_err("nothing can be written");
    assert!(
        error.to_string().contains("thing.service"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_service_that_starts_nothing_is_given_no_start_line() {
    // `Service::new` starts nothing, and says so by saying nothing: an
    // `ExecStart=` with no command would be one systemd reads as a reset.
    let unit = unit_of(&Service::new("thing", "A thing that runs"));
    assert!(!unit.contains("ExecStart"), "{unit}");
}

#[test]
fn an_enabling_link_the_tree_refuses_says_which_unit_and_where() {
    // Each `.wants` directory a file, which a package would have to ship:
    // nothing is linked through it, and each refusal names what it enables.
    let blocked = || {
        let mut rootfs = Rootfs::new();
        for target in ["multi-user", "local-fs", "timers"] {
            rootfs
                .write(
                    &format!("/etc/systemd/system/{target}.target.wants"),
                    b"a file",
                    0o644,
                )
                .expect("a file");
        }
        rootfs
    };
    let said = |error: atomos_modulekit::module::Error| error.to_string();
    let error = systemd::install(
        &mut blocked(),
        BUILDER,
        &Service {
            wanted_by: vec!["multi-user.target".to_owned()],
            ..plain()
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
        .write(
            "/usr/lib/systemd/system/ssh.service",
            b"[Install]\nWantedBy=multi-user.target\n",
            0o644,
        )
        .expect("the package's unit");
    let error = systemd::presets::enable(&mut shipped, atomos_modules::ssh::ID, "ssh.service")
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
fn the_base_module_says_so_if_a_step_ever_reaches_it() {
    // Nothing produces one. A step arriving would mean the plan and the module
    // disagree about what the module does, and doing nothing quietly would
    // leave that undiscovered (§6a).
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let mut rootfs = Rootfs::new();
    let Err(error) = systemd::SystemdUnit.run(
        &Step::new(
            atomos_modules::systemd::ID,
            "write a unit",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        &mut Build {
            image: &mut rootfs,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Refusing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a step for a module with no steps should be refused");
    };
    assert!(
        error.to_string().contains("contributes none"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("systemd::install"),
        "{}",
        atomos_error::said(&error)
    );
}

// --- what §12 decided, and what it named an exception for --------------

#[test]
fn nothing_may_make_a_page_writable_and_then_executable() {
    // The directive that stops a service running what it was talked into
    // downloading. It is in the baseline, so every unit has it.
    let rendered = directives(&unit_of(&plain()));
    assert_eq!(rendered["MemoryDenyWriteExecute"], "yes");
}

#[test]
fn a_device_is_something_a_service_asks_for_and_nothing_else_reaches() {
    // The other half of Q-030's answer: not a blanket the caller fights, but a
    // positive grant that is visible in the unit.
    let plain = unit_of(&plain());
    assert!(
        !plain.contains("DeviceAllow"),
        "a service that asked for no device is granted none: {plain}"
    );
    // And reaches the pseudo devices alone, where systemd's own default
    // would let it reach every device there is.
    assert!(plain.contains("\nDevicePolicy=closed\n"), "{plain}");

    let vpn = unit_of(&Service {
        devices: vec![Device::Tunnel],
        ..plain_service()
    });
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
            "block-sd rw\nDeviceAllow=block-virtblk rw\nDeviceAllow=block-blkext rw",
        ),
        (Device::PtpClocks, "char-ptp r"),
    ] {
        let unit = unit_of(&Service {
            devices: vec![device],
            // What a user of the moment that reaches ZFS says.
            leaves_nothing: Some("it makes nothing".to_owned()),
            ..plain_service()
        });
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
    let plain = unit_of(&plain());
    assert_eq!(plain.matches("SystemCallFilter=").count(), 1, "{plain}");
    let reading = unit_of(&Service {
        refused_calls: vec![SystemCalls::Mount, SystemCalls::Mount],
        ..plain_service()
    });
    assert!(
        reading.contains("\nSystemCallFilter=@system-service\nSystemCallFilter=~@mount\n"),
        "{reading}"
    );
    assert_eq!(reading.matches("SystemCallFilter=~@mount").count(), 1);
}

#[test]
fn a_service_held_for_another_is_stopped_once_nothing_needs_it_and_never_by_default() {
    let plain = unit_of(&plain());
    assert!(!plain.contains("StopWhenUnneeded"), "{plain}");
    let held = unit_of(&Service {
        kind: Kind::Held,
        ..plain_service()
    });
    let (unit_section, _) = held.split_once("[Service]").expect("two sections");
    assert!(unit_section.contains("\nStopWhenUnneeded=yes\n"), "{held}");
}

#[test]
fn the_same_devices_asked_for_twice_are_one_grant() {
    // A granted device is reviewed, and one set written two ways would read as
    // two different grants.
    let once = unit_of(&Service {
        devices: vec![Device::Tunnel, Device::Tpm],
        ..plain_service()
    });
    let twice = unit_of(&Service {
        devices: vec![Device::Tpm, Device::Tunnel, Device::Tpm],
        ..plain_service()
    });
    assert_eq!(once, twice);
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
    let unit = unit_of(&plain().running(AWKWARD[0]));
    assert!(unit.contains("ExecStart=/usr/bin/env SHARE=50%% HOME=%%h 100%%%%\n"));
    let unit = unit_of(&plain().running(AWKWARD[1]));
    assert!(unit.contains("ExecStart=/usr/bin/env PRICE=$$5 $$HOME $${HOME} $$$$\n"));
    let unit = unit_of(&plain().running(AWKWARD[2]));
    assert!(unit.contains(r#"ExecStart=/usr/bin/printf "two words" "" " ""#));
    let unit = unit_of(&plain().running(AWKWARD[3]));
    assert!(unit.contains(r#"ExecStart=/usr/bin/printf \"quoted\" it\'s back\\slash end\\"#));
    let unit = unit_of(&plain().running(AWKWARD[4]));
    assert!(unit.contains(r"ExecStart=/usr/bin/printf \; a;b \\;"));
    let unit = unit_of(&plain().running(AWKWARD[5]));
    assert!(unit.contains(r"ExecStart=/usr/bin/printf tab\x09here line\x0abreak \x01 \x7f \u0085"));
    let unit = unit_of(&plain().running(AWKWARD[6]));
    assert!(unit.contains("ExecStart=/usr/bin/printf plain --flag=value /a/path caf\u{e9}\n"));

    let unit = unit_of(&Service::new("thing", "Done 100%").running(&["/usr/bin/thing"]));
    assert!(unit.contains("Description=Done 100%%\n"), "{unit}");
}

/// The other fields systemd reads as something else if they are written as
/// they are, one service each: a working directory, an environment variable,
/// two paths it may write and two directories of its own.
fn awkward_fields() -> Vec<Service> {
    let named = |n: usize| Service::new(format!("field{n}"), "Awkward").running(&["/usr/bin/true"]);
    let state = |name: &str| Directories {
        state: vec![name.to_owned()],
        ..Directories::default()
    };
    vec![
        Service {
            working_directory: Some(r#"/srv/100% sure/it's "q"\x"#.to_owned()),
            ..named(0)
        },
        Service {
            environment: [(
                "OPTS".to_owned(),
                "-Xmx512m -Dprice=$5 100% \"q\" it's \\ tab\there\nline".to_owned(),
            )]
            .into(),
            ..named(1)
        },
        Service {
            writable: vec!["/srv/a b".to_owned()],
            user: User::Fixed("field".to_owned()),
            ..named(2)
        },
        Service {
            writable: vec![r#"/srv/c:d"e'f\g%"#.to_owned()],
            user: User::Fixed("field".to_owned()),
            ..named(3)
        },
        Service {
            directories: state("a b"),
            ..named(4)
        },
        Service {
            directories: state(r"c:d'e\f%"),
            ..named(5)
        },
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
    let unit = unit_of(&Service {
        writable: vec!["/srv/a".to_owned(), "/srv/b c".to_owned()],
        user: User::Fixed("thing".to_owned()),
        ..plain()
    });
    assert!(
        unit.contains("\nReadWritePaths=/srv/a \"/srv/b c\"\n"),
        "{unit}"
    );
}

#[test]
fn what_a_unit_cannot_say_is_refused_rather_than_misread() {
    // Each of these would be a unit that loads and does something else: a
    // line systemd drops with a warning at boot, or a value cut short.
    let environment = |name: &str, value: &str| Service {
        environment: [(name.to_owned(), value.to_owned())].into(),
        ..plain()
    };
    let credential = |name: &str, source: &str| Service {
        credentials: vec![(name.to_owned(), source.to_owned())],
        ..plain()
    };
    let time = |time: &str| Service {
        limits: Limits {
            time: Some(time.to_owned()),
            ..Limits::default()
        },
        ..plain()
    };
    for (service, named) in vec![
        (plain().running(&["/usr/bin/printf", "a\0b"]), "NUL"),
        (
            Service {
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
            Service {
                working_directory: Some("/srv/x ".to_owned()),
                ..plain()
            },
            "working directory",
        ),
        (
            Service {
                working_directory: Some("/srv/x\ny".to_owned()),
                ..plain()
            },
            "working directory",
        ),
        (
            Service {
                writable: vec!["/srv/x\ny".to_owned()],
                ..plain()
            },
            "the path",
        ),
        (
            Service {
                readable: vec!["/srv/x\ny".to_owned()],
                ..plain()
            },
            "the path",
        ),
        (
            Service {
                private_devices: true,
                devices: vec![Device::Tunnel],
                ..plain()
            },
            "a /dev of its own",
        ),
        (
            Service {
                directories: Directories {
                    state: vec!["a\"b".to_owned()],
                    ..Directories::default()
                },
                ..plain()
            },
            "the directory",
        ),
        (
            credential("a/b", "/run/atomos-keyring/give"),
            "credential \"a/b\"",
        ),
        (
            credential("a:b", "/run/atomos-keyring/give"),
            "credential \"a:b\"",
        ),
        (
            credential("..", "/run/atomos-keyring/give"),
            "credential \"..\"",
        ),
        (credential("secret", "run/give"), "\"run/give\""),
        (credential("secret", "/run/a give"), "\"/run/a give\""),
        // A time limit systemd would read as another, or as none.
        (time("0s"), "\"0s\" is not a span"),
        (time("90"), "\"90\" is not a span"),
        (time("s"), "\"s\" is not a span"),
        (time("1w"), "\"1w\" is not a span"),
        (time("1 min"), "\"1 min\" is not a span"),
    ] {
        refused_as_unsayable(&service, named);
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
fn a_ceiling_on_open_files_that_raises_nothing_is_refused() {
    // At or below systemd's own, it would raise nothing -- or leave the
    // service none at all.
    for files in [0, 1024] {
        let service = Service {
            limits: Limits {
                files: Some(files),
                ..Limits::default()
            },
            ..plain()
        };
        let mut rootfs = Rootfs::new();
        let said = systemd::install(&mut rootfs, BUILDER, &service)
            .expect_err("it raises nothing")
            .to_string();
        assert!(
            said.contains("thing")
                && said.contains(&format!("a ceiling of {files} open files raises nothing")),
            "{said}"
        );
        assert!(!rootfs.exists("/etc/systemd/system/thing.service"));
    }
    // Just above it, it is written.
    let mut rootfs = Rootfs::new();
    let service = Service {
        limits: Limits {
            files: Some(1025),
            ..Limits::default()
        },
        ..plain()
    };
    systemd::install(&mut rootfs, BUILDER, &service).expect("it raises the ceiling");
    assert!(unit_of(&service).contains("\nLimitNOFILE=1025\n"));
}

/// Ask the build machine's systemd what it makes of units, without starting
/// anything: `systemd --test` loads them, as any user, and prints every unit
/// as it understood it. The same systemd as the one in the image, which is
/// Debian stable's (§12c).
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
            directory.join(format!("{}.service", service.name)),
            unit_of(service),
        )
        .expect("the unit is written");
        wanted.push(format!("{}.service", service.name));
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

    let out = atomos_testkit::run::command("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("systemd runs in test mode");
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
#[ignore = "an oracle: needs systemd, and the mechanism stage runs it"]
fn systemd_reads_every_word_the_way_it_was_written() {
    let services: Vec<Service> = AWKWARD
        .iter()
        .enumerate()
        .map(|(n, argv)| Service::new(format!("awkward{n}"), "Done 100% $HOME").running(argv))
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
#[ignore = "an oracle: needs systemd, and the mechanism stage runs it"]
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
            .split(&format!("→ Unit {}.service:", service.name))
            .nth(1)
            .and_then(|rest| rest.split("\t→ Unit ").next())
            .unwrap_or_else(|| panic!("systemd did not load {}:\n{printed}", service.name));
        // systemd prints each value as it holds it, one per line.
        let mut read = Vec::new();
        if let Some(directory) = &service.working_directory {
            read.push(format!("WorkingDirectory: {directory}"));
        }
        for (name, value) in &service.environment {
            read.push(format!("Environment: {name}={value}"));
        }
        for path in &service.writable {
            read.push(format!("ReadWritePaths: {path}"));
        }
        for name in &service.directories.state {
            read.push(format!("StateDirectory: {name}"));
        }
        for line in read {
            assert!(
                unit.contains(&format!("\t\t{line}\n")),
                "{}: systemd did not read {line:?}:\n{unit}",
                service.name
            );
        }
        assert!(
            !unit.contains("StateDirectorySymlink"),
            "{}: a colon was read as a link",
            service.name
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
            user: User::Root(case),
            capabilities: vec![Capability::Administer],
            devices: vec![Device::Zfs, Device::Disks],
            writable: vec!["-/efi/EFI/atomos".to_owned()],
            early: true,
            kind: Kind::Standing,
            ..Service::new(format!("root{n}"), "One shape").running(&["/usr/bin/true", "-x"])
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
    .map(|(n, restart)| Service {
        restart,
        ..Service::new(format!("restart{n}"), "One shape").running(&["/usr/bin/true", "-x"])
    })
    .collect()
}

/// Each case the baseline names an exception for: a browser, and what loads
/// a packet filter, which reaches the machine's interfaces with no socket
/// and holds the two capabilities that load and attach it.
fn excepted_shapes() -> Vec<Service> {
    let program = |name: &str| Service::new(name, "One shape").running(&["/usr/bin/true", "-x"]);
    vec![
        program("browser").excepted(Exception::Browser),
        Service {
            capabilities: vec![Capability::LoadPrograms, Capability::ManageNetwork],
            ..program("filter")
                .excepted(Exception::PacketFilter)
                .reaching(Network::Interfaces)
        },
    ]
}

/// Every shape a unit can take: each kind, each restart, every capability and
/// device, each named exception, every kind of user and each case of root,
/// each network, and the
/// richest caller. A program that exists, because `systemd-analyze verify`
/// asks whether it does.
fn every_shape() -> Vec<Service> {
    let program = |name: &str| Service::new(name, "One shape").running(&["/usr/bin/true", "-x"]);
    let mut shapes = vec![
        Service {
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
                runtime_preserved: false,
                private_runtime: false,
                configuration: vec!["app".to_owned()],
                group_access: systemd::GroupAccess::Read,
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
            },
            after: vec!["network-online.target".to_owned()],
            wants: vec!["network-online.target".to_owned()],
            requires: vec!["dbus.socket".to_owned()],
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
        }
        .wanted_by("multi-user.target"),
        program("unix").reaching(Network::Unix),
        // A DHCP server: frames on the machine's interfaces, over IPv4.
        program("link").reaching(Network::Link),
        // A resolver: IPv4 and the local sockets, nothing of IPv6's.
        program("ipv4").reaching(Network::Ipv4),
        // A user of the moment that reaches ZFS, and says why it leaves
        // nothing behind, in a key systemd reads past.
        Service {
            devices: vec![Device::Zfs],
            leaves_nothing: Some("it takes snapshots, which own no directory".to_owned()),
            ..program("leaves")
        },
        // An operator's service (M3.22): a `/dev` of its own, as it is
        // granted no device, and a path it reads.
        Service {
            private_devices: true,
            readable: vec!["/srv/pages".to_owned()],
            ..program("served")
        }
        .reaching(Network::Internet),
        // A credential the keyring gives, read from a socket; one with
        // a `%`, which systemd would otherwise read as a specifier; and the
        // kernel asked over netlink.
        Service {
            credentials: vec![
                ("secret".to_owned(), "/run/atomos-keyring/give".to_owned()),
                ("other".to_owned(), "/etc/credstore/100%".to_owned()),
            ],
            netlink: true,
            ..program("given")
        }
        .reaching(Network::Internet),
    ];
    for (n, kind) in [
        Kind::Simple,
        Kind::Exec,
        Kind::Oneshot,
        Kind::Standing,
        Kind::Held,
    ]
    .into_iter()
    .enumerate()
    {
        shapes.push(Service {
            kind,
            ..program(&format!("kind{n}"))
        });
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
    let program = |name: &str| Service::new(name, "One shape").running(&["/usr/bin/true", "-x"]);
    vec![
        Service {
            conditions: vec![("ConditionVirtualization".to_owned(), "kvm".to_owned())],
            before: vec!["unbound.service".to_owned()],
            ..program("conditioned")
        },
        Service {
            conditions: vec![(
                "ConditionPathExists".to_owned(),
                "!/var/lib/atomos-shape/x".to_owned(),
            )],
            standard_error: Output::JournalAndConsole,
            ..program("machined")
        },
    ]
}

#[test]
#[ignore = "an oracle: needs systemd, and the mechanism stage runs it"]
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
            printed.contains(&format!("→ Unit {}.service:", shape.name)),
            "systemd did not load {}",
            shape.name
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
            let file = directory.join(format!("{}.service", shape.name));
            std::fs::write(&file, unit_of(shape)).expect("the unit is written");
            file
        })
        .collect();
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

#[test]
fn a_change_that_runs_an_interpreter_over_a_package_s_unit_is_refused() {
    // No member of the closed list of makeshifts is a drop-in's: a shell
    // in any of a change's commands is refused (the owner, 2026-12-23).
    for changed in [
        Changed {
            start: &["/bin/sh", "-c", "true"],
            ..keygen_changed()
        },
        Changed {
            reloaded: &[&["/usr/bin/busybox", "true"]],
            ..keygen_changed()
        },
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::change(&mut rootfs, &changed)
            .expect_err("refused")
            .to_string();
        assert!(
            said.contains("an interpreter, over a package's unit"),
            "{said}"
        );
        assert!(rootfs.entries().is_empty(), "{said}");
    }
    // A command its wrapper's grammar does not read is refused unread.
    let mut rootfs = Rootfs::new();
    let said = systemd::change(
        &mut rootfs,
        &Changed {
            start: &["/usr/bin/env", "--frobnicate", "true"],
            ..keygen_changed()
        },
    )
    .expect_err("refused")
    .to_string();
    assert!(said.contains("cannot be read"), "{said}");
    assert!(rootfs.entries().is_empty(), "{said}");
}

#[test]
fn a_reload_that_names_no_program_by_its_path_is_refused() {
    let mut rootfs = Rootfs::new();
    let said = systemd::change(
        &mut rootfs,
        &Changed {
            reloaded: &[&["systemctl", "restart", "sets.service"]],
            ..keygen_changed()
        },
    )
    .expect_err("refused")
    .to_string();
    assert!(
        said.contains("does not name its program by its path"),
        "{said}"
    );
    assert!(rootfs.entries().is_empty(), "{said}");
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
#[ignore = "an oracle: needs systemd, and the mechanism stage runs it"]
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
    let out = atomos_testkit::run::command("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("systemd runs in test mode");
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
#[ignore = "an oracle: needs systemd, and the mechanism stage runs it"]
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
    let out = atomos_testkit::run::command("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("systemd runs in test mode");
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
#[ignore = "an oracle: needs systemd, and the mechanism stage runs it"]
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
    let out = atomos_testkit::run::command("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("systemd runs in test mode");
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
#[ignore = "an oracle: needs systemd, and the mechanism stage runs it"]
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
    systemd::timer(&mut rootfs, BUILDER, &monthly())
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
    let out = atomos_testkit::run::command("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("systemd runs in test mode");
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
#[ignore = "an oracle: needs systemd, and the mechanism stage runs it"]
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

    let out = atomos_testkit::run::command("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("systemd runs in test mode");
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
                .write(taken, b"in the way", 0o644)
                .expect("a file in the way");
        }
        let said = systemd::mount(&mut rootfs, BUILDER, &mount_at("/srv"))
            .expect_err(taken)
            .to_string();
        assert!(said.contains("writing"), "{taken}: {said}");
    }
}

#[test]
#[ignore = "an oracle: needs systemd's tools, and the mechanism stage runs it"]
fn systemd_verifies_every_mount_under_the_name_it_insists_on() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-mounts-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    for path in AWKWARD_PATHS {
        let escaped = atomos_testkit::run::command("systemd-escape")
            .args(["--path", "--suffix=mount", "--", path])
            .output()
            .expect("systemd-escape runs");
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
            .expect("systemd-analyze runs");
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
        .expect("systemd-analyze runs");
    assert!(
        verified.status.success(),
        "by UUID: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

// --- a timer -------------------------------------------------------------

/// The oneshot `thing`, which a timer starts.
fn timed() -> Service {
    let mut service = Service::new("thing", "Do the thing").running(&["/usr/bin/true"]);
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    service
}

/// A timer for `service`, monthly, at its date alone.
fn monthly(service: &Service) -> Timer<'_> {
    Timer {
        service,
        description: "Do the thing every month",
        calendar: "monthly",
        spread: "1d",
        first: First::AtItsDate,
    }
}

/// Verifies: REQ-BOOT-166, M5.189. Technique: scenario. Oracle:
/// specification (systemd.timer(5)).
#[test]
fn a_timer_starts_its_service_on_the_calendar_spread_and_persistent() {
    let mut rootfs = Rootfs::new();
    let service = timed();
    systemd::timer(&mut rootfs, BUILDER, &monthly(&service)).expect("a writable tree");
    let timer = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/thing.timer")
            .expect("the timer is written")
            .to_vec(),
    )
    .expect("text");
    let said = directives(&timer);
    for (directive, value) in [
        ("Description", "Do the thing every month"),
        ("OnCalendar", "monthly"),
        ("RandomizedDelaySec", "1d"),
        // A start missed while the machine was off is made up once as it
        // boots, from systemd's record of the last one, which a machine with
        // a pool keeps there (`state::TIMERS`, roadmap M24.61).
        ("Persistent", "yes"),
        ("Unit", "thing.service"),
        ("WantedBy", "timers.target"),
    ] {
        assert_eq!(
            said.get(directive).map(String::as_str),
            Some(value),
            "{timer}"
        );
    }
    assert_eq!(
        rootfs
            .entry("/etc/systemd/system/timers.target.wants/thing.timer")
            .map(|entry| &entry.content),
        Some(&Content::Symlink("../thing.timer".to_owned())),
        "enabled, by a link relative to it"
    );
    // And the service written with it, as the service's own unit says it,
    // wanted by no target: started at its date alone.
    assert_eq!(
        rootfs
            .read("/etc/systemd/system/thing.service")
            .expect("the service is written"),
        unit_of(&service).as_bytes(),
    );
    assert_eq!(
        rootfs
            .entries()
            .keys()
            .filter(|path| path.contains(".wants/"))
            .collect::<Vec<_>>(),
        ["etc/systemd/system/timers.target.wants/thing.timer"],
        "the timer alone is enabled"
    );
}

/// Verifies: REQ-BOOT-166, M5.189. Technique: partition. Oracle:
/// specification (systemd.timer(5), systemd.special(7)).
#[test]
fn a_timed_service_that_starts_with_the_timers_is_wanted_by_timers_target() {
    // Decision 0207: a calendar timer is ordered after `time-sync.target`
    // and before its service (systemd.timer(5)); `timers.target`, which is
    // reached after them, is what no target of the boot waits for.
    let mut rootfs = Rootfs::new();
    let service = timed();
    systemd::timer(
        &mut rootfs,
        BUILDER,
        &Timer {
            first: First::WithTheTimers,
            ..monthly(&service)
        },
    )
    .expect("a writable tree");
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/thing.service")
            .expect("the service is written")
            .to_vec(),
    )
    .expect("text");
    assert_eq!(
        unit,
        unit_of(&Service {
            wanted_by: vec!["timers.target".to_owned()],
            ..timed()
        }),
    );
    assert_eq!(
        directives(&unit).get("WantedBy").map(String::as_str),
        Some("timers.target")
    );
    for (link, unit) in [
        ("timers.target.wants/thing.timer", "../thing.timer"),
        ("timers.target.wants/thing.service", "../thing.service"),
    ] {
        assert_eq!(
            rootfs
                .entry(&format!("/etc/systemd/system/{link}"))
                .map(|entry| &entry.content),
            Some(&Content::Symlink(unit.to_owned())),
            "{link}"
        );
    }
}

/// Verifies: REQ-BOOT-166, M5.189. Technique: partition. Oracle:
/// specification (systemd.timer(5): a timer before its service, a calendar
/// timer after `time-sync.target`).
#[test]
fn a_timed_service_a_target_waits_for_is_refused_with_nothing_written() {
    // A target that wanted it, or that it is ordered before, would wait for
    // its calendar timer, and so for `time-sync.target`: three minutes held
    // at every start of a machine whose clock nothing sets (decision 0207).
    // A unit that is no target, ordered after it, waits for it as it should.
    for (service, held) in [
        (
            Service {
                wanted_by: vec!["multi-user.target".to_owned()],
                ..timed()
            },
            "multi-user.target",
        ),
        (
            Service {
                before: vec![
                    "other.service".to_owned(),
                    "boot-complete.target".to_owned(),
                ],
                ..timed()
            },
            "boot-complete.target",
        ),
    ] {
        for first in [First::AtItsDate, First::WithTheTimers] {
            let mut rootfs = Rootfs::new();
            let error = systemd::timer(
                &mut rootfs,
                BUILDER,
                &Timer {
                    first,
                    ..monthly(&service)
                },
            )
            .expect_err("refused");
            assert_eq!(
                error.to_string(),
                format!(
                    "systemd-unit: the thing service, which its timer starts, is wanted by or \
                     ordered before {held}: systemd orders the service after its calendar \
                     timer, and that after time-sync.target, so the target would wait for the \
                     clock to be set (decision 0207); a timed service starts with the timers \
                     instead (First::WithTheTimers)"
                )
            );
            assert!(rootfs.entries().is_empty(), "nothing written for {first:?}");
        }
    }
    let mut rootfs = Rootfs::new();
    systemd::timer(
        &mut rootfs,
        BUILDER,
        &monthly(&Service {
            before: vec!["other.service".to_owned()],
            ..timed()
        }),
    )
    .expect("a unit that is no target may wait for it");
}

#[test]
fn a_timer_that_cannot_be_said_as_it_is_is_refused_with_nothing_written() {
    let service = timed();
    let unnamed = Service {
        name: String::new(),
        ..timed()
    };
    for timer in [
        Timer {
            calendar: "",
            ..monthly(&service)
        },
        Timer {
            calendar: "monthly\nOnBootSec=1",
            ..monthly(&service)
        },
        Timer {
            description: "Do 100% of the thing",
            ..monthly(&service)
        },
        Timer {
            spread: " ",
            ..monthly(&service)
        },
        monthly(&unnamed),
    ] {
        let mut rootfs = Rootfs::new();
        let Err(error) = systemd::timer(&mut rootfs, BUILDER, &timer) else {
            panic!("{timer:?} should be refused");
        };
        assert!(
            error.to_string().contains("timer"),
            "{}",
            atomos_error::said(&error)
        );
        assert!(rootfs.entries().is_empty(), "nothing written for {timer:?}");
    }
}

#[test]
fn a_timer_that_cannot_be_written_says_which_one() {
    // The same tree a unit cannot be written into: `/etc/systemd` a link,
    // refused rather than followed -- the service, written first, named.
    let mut blocked = Rootfs::new();
    blocked
        .link("/etc/systemd", "../run/systemd")
        .expect("a link");
    let error = systemd::timer(&mut blocked, BUILDER, &monthly(&timed()))
        .expect_err("nothing can be written");
    assert!(
        error.to_string().contains("thing.service"),
        "{}",
        atomos_error::said(&error)
    );
    // The service written, and a link where its timer goes: the timer named.
    let mut blocked = Rootfs::new();
    blocked
        .link(
            "/etc/systemd/system/thing.timer",
            "../../../run/thing.timer",
        )
        .expect("a link");
    let error = systemd::timer(&mut blocked, BUILDER, &monthly(&timed()))
        .expect_err("the timer cannot be written");
    assert!(
        error.to_string().contains("thing.timer"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(blocked.read("/etc/systemd/system/thing.service").is_some());
}

/// A path unit that starts a service while another's request is there.
fn on_settings() -> Watch<'static> {
    Watch {
        service: "thing",
        description: "Do the thing again when its settings change",
        file: "/run/asker/thing",
    }
}

#[test]
fn a_path_unit_starts_its_service_while_its_request_is_there() {
    let mut rootfs = Rootfs::new();
    systemd::watch(&mut rootfs, BUILDER, &on_settings()).expect("a writable tree");
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/thing.path")
            .expect("the path unit is written")
            .to_vec(),
    )
    .expect("text");
    let said = directives(&unit);
    for (directive, value) in [
        ("Description", "Do the thing again when its settings change"),
        // Level-triggered: checked again as the service ends, so that a
        // request made while it ran starts it again; a file written while
        // it ran would be missed by `PathChanged=`, which watches nothing
        // then.
        ("PathExists", "/run/asker/thing"),
        ("Unit", "thing.service"),
        ("WantedBy", "paths.target"),
    ] {
        assert_eq!(
            said.get(directive).map(String::as_str),
            Some(value),
            "{unit}"
        );
    }
    assert!(!said.contains_key("PathChanged"), "{unit}");
    assert_eq!(
        rootfs
            .entry("/etc/systemd/system/paths.target.wants/thing.path")
            .map(|entry| &entry.content),
        Some(&Content::Symlink("../thing.path".to_owned())),
        "enabled, by a link relative to it"
    );
}

#[test]
fn a_path_unit_that_cannot_be_said_as_it_is_is_refused_with_nothing_written() {
    for watch in [
        Watch {
            service: "",
            ..on_settings()
        },
        Watch {
            description: "Do 100% of the thing",
            ..on_settings()
        },
        Watch {
            file: "/run/asker/thing\nPathExists=/",
            ..on_settings()
        },
        Watch {
            file: "run/asker/thing",
            ..on_settings()
        },
        Watch {
            file: "/run/asker/its thing",
            ..on_settings()
        },
    ] {
        let mut rootfs = Rootfs::new();
        let Err(error) = systemd::watch(&mut rootfs, BUILDER, &watch) else {
            panic!("{watch:?} should be refused");
        };
        assert!(
            error
                .to_string()
                .contains("is not one line a unit says as it is"),
            "{}",
            atomos_error::said(&error)
        );
        assert!(rootfs.entries().is_empty(), "nothing written for {watch:?}");
    }
}

#[test]
fn a_path_unit_that_cannot_be_written_says_which_one() {
    let mut blocked = Rootfs::new();
    blocked
        .link("/etc/systemd", "../run/systemd")
        .expect("a link");
    let error =
        systemd::watch(&mut blocked, BUILDER, &on_settings()).expect_err("nothing can be written");
    assert!(
        error.to_string().contains("thing.path"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
#[ignore = "an oracle: needs systemd, and the mechanism stage runs it"]
fn systemd_verifies_a_timer_and_the_oneshot_it_starts() {
    // The timer, and the service it names beside it: `systemd-analyze
    // verify` reads the calendar and the time span, and asks that the unit
    // it starts is there and what that runs exists.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-timer-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let mut rootfs = Rootfs::new();
    systemd::timer(&mut rootfs, BUILDER, &monthly(&timed())).expect("a writable tree");
    for name in ["thing.service", "thing.timer"] {
        let unit = rootfs
            .read(&format!("/etc/systemd/system/{name}"))
            .expect("written");
        std::fs::write(directory.join(name), unit).expect("the unit is written");
    }
    let argv = atomos_testkit::systemd::verify(&[
        directory.join("thing.timer"),
        directory.join("thing.service"),
    ]);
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

#[test]
fn a_unit_that_halts_the_machine_says_so_where_systemd_reads_it_and_on_the_console() {
    // The early key's (Q-399): a key that does not load is never worked
    // around, as a vault that does not open is not.
    let mut rootfs = Rootfs::new();
    let mut halting =
        Service::new("atomos-early-key", "Load the early key").running(&["/usr/bin/true"]);
    halting.kind = systemd::Kind::Oneshot;
    halting.failing = systemd::Failing::Halts;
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
    let quiet = Service::new("atomos-quiet", "Do nothing").running(&["/usr/bin/true"]);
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
