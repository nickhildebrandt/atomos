// SPDX-License-Identifier: Apache-2.0

//! Rendering a unit.
//!
//! Two things are being checked and they pull in opposite directions. The
//! **internal interface is rich** — a caller can describe very different
//! services — and the **baseline is not reachable from it**: whatever a caller
//! asks for, the §12 directives are there and say what they say.

use atomos_modulekit::Build;
use atomos_modulekit::rootfs::Content;
use atomos_modulekit::sandbox::Refusing;
use atomos_modulekit::{Rootfs, Sources};
use atomos_modules::systemd::{
    self, Capability, Device, Directories, Exception, Kind, Limits, Network, Restart, Runtime,
    Service, User,
};

/// The directives of a rendered unit, by name, with the last value winning —
/// which is how systemd reads a file where one appears twice.
fn directives(unit: &str) -> std::collections::BTreeMap<String, String> {
    unit.lines()
        .filter(|line| !line.starts_with('[') && !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
        .collect()
}

fn plain_service() -> Service {
    plain()
}

fn plain() -> Service {
    Service::new("thing", "A thing that runs").running(&["/usr/bin/thing"])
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
            user: User::Fixed("caddy".to_owned()),
            ..plain()
        },
    ] {
        let rendered = directives(&systemd::render(&service));
        for (directive, value) in [
            ("NoNewPrivileges", "yes"),
            ("ProtectSystem", "strict"),
            ("ProtectHome", "yes"),
            ("PrivateTmp", "yes"),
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
        ..plain()
    };
    let rendered = systemd::render(&permissive);
    assert!(rendered.contains("ProtectSystem=strict"));
    assert!(rendered.contains("ReadWritePaths=/var/lib/thing"));
    assert!(!rendered.contains("ProtectSystem=no"));
}

#[test]
fn a_service_runs_as_a_user_of_its_own() {
    // The decision that makes every other hardening decision smaller. There is
    // no `root` variant to choose.
    let rendered = directives(&systemd::render(&plain()));
    assert_eq!(rendered.get("DynamicUser").map(String::as_str), Some("yes"));
    assert!(!rendered.contains_key("User"), "nothing names an account");
}

#[test]
fn a_named_account_is_rendered_for_a_service_that_owns_files() {
    let service = Service {
        user: User::Fixed("caddy".to_owned()),
        ..plain()
    };
    let rendered = directives(&systemd::render(&service));
    assert_eq!(rendered.get("User").map(String::as_str), Some("caddy"));
    assert_eq!(rendered.get("Group").map(String::as_str), Some("caddy"));
    assert!(!rendered.contains_key("DynamicUser"));
}

// --- what the caller can say -------------------------------------------

#[test]
fn a_service_that_reaches_nothing_gets_a_network_of_its_own() {
    let rendered = directives(&systemd::render(&plain()));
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

#[test]
fn what_a_service_may_reach_decides_the_families_it_may_open() {
    for (network, families, private) in [
        (Network::None, "none", true),
        (Network::Unix, "AF_UNIX", false),
        (Network::Internet, "AF_UNIX AF_INET AF_INET6", false),
    ] {
        let rendered = directives(&systemd::render(&plain().reaching(network)));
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
}

#[test]
fn a_capability_is_granted_positively_and_never_by_default() {
    let none = directives(&systemd::render(&plain()));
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
    let rendered = directives(&systemd::render(&granted));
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
    let one = systemd::render(&Service {
        capabilities: vec![Capability::RawSocket, Capability::ManageNetwork],
        ..plain()
    });
    let other = systemd::render(&Service {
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
            cache: vec!["thing".to_owned()],
            logs: vec!["thing".to_owned()],
            runtime: vec!["thing".to_owned()],
            configuration: vec!["thing".to_owned()],
        },
        ..plain()
    };
    let rendered = directives(&systemd::render(&service));
    for directive in [
        "StateDirectory",
        "CacheDirectory",
        "LogsDirectory",
        "RuntimeDirectory",
        "ConfigurationDirectory",
    ] {
        assert_eq!(rendered.get(directive).map(String::as_str), Some("thing"));
    }
    assert!(!rendered.contains_key("ReadWritePaths"));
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
        limits: Limits {
            memory: Some("512M".to_owned()),
            tasks: Some(64),
            cpu: Some("50%".to_owned()),
        },
        after: vec!["network-online.target".to_owned()],
        wants: vec!["network-online.target".to_owned()],
        requires: vec!["postgresql.service".to_owned()],
        ..plain()
    }
    .wanted_by("multi-user.target");

    let rendered = directives(&systemd::render(&service));
    assert_eq!(rendered["Type"], "notify");
    assert_eq!(rendered["Restart"], "always");
    assert_eq!(rendered["WorkingDirectory"], "/srv/app");
    assert_eq!(rendered["Environment"], "PORT=8080");
    assert_eq!(rendered["ExecStartPre"], "/usr/bin/app migrate");
    assert_eq!(rendered["ExecStart"], "/usr/bin/thing");
    assert_eq!(rendered["MemoryMax"], "512M");
    assert_eq!(rendered["TasksMax"], "64");
    assert_eq!(rendered["CPUQuota"], "50%");
    assert_eq!(rendered["After"], "network-online.target");
    assert_eq!(rendered["Requires"], "postgresql.service");
    assert_eq!(rendered["WantedBy"], "multi-user.target");
}

#[test]
fn a_unit_nothing_pulls_in_has_no_install_section() {
    // Right for a service a timer or a socket activates: an [Install] section
    // would make it start on its own as well.
    assert!(!systemd::render(&plain()).contains("[Install]"));
    assert!(systemd::render(&plain().wanted_by("multi-user.target")).contains("[Install]"));
}

#[test]
fn the_same_description_renders_the_same_bytes() {
    // §13 reaches into the unit file: a build that differed only in the order
    // of its directives would still be a build that differed.
    let build = || {
        systemd::render(&Service {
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
    systemd::install(&mut rootfs, &plain().wanted_by("multi-user.target"))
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
    systemd::install(&mut rootfs, &service).expect("first");
    systemd::install(&mut rootfs, &service).expect("second");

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
        (Kind::Notify, "notify"),
    ] {
        let rendered = directives(&systemd::render(&Service { kind, ..plain() }));
        assert_eq!(rendered["Type"], expected);
    }

    for (restart, expected) in [
        (Restart::Never, "no"),
        (Restart::Always, "always"),
        (Restart::OnFailure, "on-failure"),
    ] {
        let rendered = directives(&systemd::render(&Service { restart, ..plain() }));
        assert_eq!(rendered["Restart"], expected);
    }

    for (capability, expected) in [
        (Capability::BindPrivilegedPort, "CAP_NET_BIND_SERVICE"),
        (Capability::ManageNetwork, "CAP_NET_ADMIN"),
        (Capability::RawSocket, "CAP_NET_RAW"),
        (Capability::ChangeOwner, "CAP_CHOWN"),
    ] {
        let rendered = directives(&systemd::render(&Service {
            capabilities: vec![capability],
            ..plain()
        }));
        assert_eq!(rendered["CapabilityBoundingSet"], expected);
    }
}

#[test]
fn a_unit_that_cannot_be_written_says_which_unit() {
    // A tree the unit cannot be written into: `/etc/systemd` as a symbolic
    // link, which is what a base image would have to ship for a unit to be
    // written somewhere else -- and is refused rather than followed.
    let mut blocked = Rootfs::new();
    blocked
        .link("/etc/systemd", "../run/systemd")
        .expect("a link");

    let error = systemd::install(&mut blocked, &plain()).expect_err("nothing can be written");
    assert!(error.to_string().contains("thing.service"), "{error}");
}

#[test]
fn the_base_module_says_so_if_a_step_ever_reaches_it() {
    // Nothing produces one. A step arriving would mean the plan and the module
    // disagree about what the module does, and doing nothing quietly would
    // leave that undiscovered (§6a).
    use atomos_modulekit::{Module as _, Step};

    let mut rootfs = Rootfs::new();
    let Err(error) = systemd::SystemdUnit.run(
        &Step::new("systemd-unit", "write a unit"),
        &mut Build {
            image: &mut rootfs,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Refusing,
            written: &atomos_modulekit::Written::default(),
        },
    ) else {
        panic!("a step for a module with no steps should be refused");
    };
    assert!(error.to_string().contains("contributes none"), "{error}");
    assert!(error.to_string().contains("systemd::install"), "{error}");
}

// --- what §12 decided, and what it named an exception for --------------

#[test]
fn nothing_may_make_a_page_writable_and_then_executable() {
    // The directive that stops a service running what it was talked into
    // downloading. It is in the baseline, so every unit has it.
    let rendered = directives(&systemd::render(&plain()));
    assert_eq!(rendered["MemoryDenyWriteExecute"], "yes");
}

#[test]
fn a_runtime_that_compiles_while_it_runs_is_a_named_case_rather_than_a_field() {
    // §15.6: the caller says what it is running, never which directive to
    // drop, and what that costs is decided here.
    for runtime in [Runtime::Java, Runtime::Node, Runtime::Dotnet] {
        let unit = systemd::render(&plain().excepted(Exception::JustInTime(runtime)));
        assert!(
            !unit.contains("MemoryDenyWriteExecute=yes"),
            "the one directive it cannot live under is gone: {unit}"
        );
        assert!(
            unit.contains("Excepted from the baseline"),
            "and the unit says so: {unit}"
        );

        // And nothing else moved. A runtime that compiles is still a service
        // with its own user, no privileges it did not ask for, and every other
        // line of the baseline.
        let rendered = directives(&unit);
        assert_eq!(rendered["DynamicUser"], "yes");
        assert_eq!(rendered["NoNewPrivileges"], "yes");
        assert_eq!(rendered["ProtectKernelTunables"], "yes");
        assert_eq!(rendered["SystemCallFilter"], "@system-service");
    }
}

#[test]
fn a_device_is_something_a_service_asks_for_and_nothing_else_reaches() {
    // The other half of Q-030's answer: not a blanket the caller fights, but a
    // positive grant that is visible in the unit.
    let plain = systemd::render(&plain());
    assert!(
        !plain.contains("DeviceAllow"),
        "a service that asked for no device says nothing about devices: {plain}"
    );

    let vpn = systemd::render(&Service {
        devices: vec![Device::Tunnel],
        ..plain_service()
    });
    assert!(vpn.contains("DeviceAllow=/dev/net/tun rw"), "{vpn}");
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
    ] {
        let unit = systemd::render(&Service {
            devices: vec![device],
            ..plain_service()
        });
        assert!(
            unit.contains(&format!("DeviceAllow={expected}")),
            "{device:?} should be {expected}:\n{unit}"
        );
    }
}

#[test]
fn the_same_devices_asked_for_twice_are_one_grant() {
    // A granted device is reviewed, and one set written two ways would read as
    // two different grants.
    let once = systemd::render(&Service {
        devices: vec![Device::Tunnel, Device::Tpm],
        ..plain_service()
    });
    let twice = systemd::render(&Service {
        devices: vec![Device::Tpm, Device::Tunnel, Device::Tpm],
        ..plain_service()
    });
    assert_eq!(once, twice);
}

#[test]
fn a_unit_can_be_stopped_from_starting_and_saying_it_was_not_enabled_is_not_an_error() {
    // The other half of enabling, and it exists because Debian's presets enable
    // a great deal that a machine built rather than administered has no use for
    // — a daily `apt` upgrade above all.
    let mut image = Rootfs::seeded(std::collections::BTreeMap::new());

    assert!(
        !systemd::disable(&mut image, "apt-daily.timer", "timers.target").expect("nothing to do"),
        "a unit nothing enabled is not an error to disable"
    );

    systemd::enable(&mut image, "apt-daily.timer", "timers.target").expect("enabled");
    assert!(image.exists("/etc/systemd/system/timers.target.wants/apt-daily.timer"));

    assert!(
        systemd::disable(&mut image, "apt-daily.timer", "timers.target").expect("disabled"),
        "it says it undid something, which is worth a word in a build log"
    );
    assert!(
        !image.exists("/etc/systemd/system/timers.target.wants/apt-daily.timer"),
        "what `systemctl disable` does is remove the link, and so does this"
    );
}
