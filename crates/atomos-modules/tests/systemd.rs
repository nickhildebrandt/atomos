// SPDX-License-Identifier: Apache-2.0

//! Rendering a unit.
//!
//! Two things are being checked and they pull in opposite directions. The
//! **internal interface is rich** — a caller can describe very different
//! services — and the **baseline is not reachable from it**: whatever a caller
//! asks for, the §12 directives are there and say what they say.

use std::fs;
use std::path::PathBuf;

use atomos_modulekit::Rootfs;
use atomos_modules::systemd::{
    self, Capability, Directories, Kind, Limits, Network, Restart, Service, User,
};

/// A tree of its own per test.
struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("atomos-systemd-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create workspace");
        Self(dir)
    }

    fn rootfs(&self) -> Rootfs {
        Rootfs::new(&self.0)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The directives of a rendered unit, by name, with the last value winning —
/// which is how systemd reads a file where one appears twice.
fn directives(unit: &str) -> std::collections::BTreeMap<String, String> {
    unit.lines()
        .filter(|line| !line.starts_with('[') && !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
        .collect()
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
    let ws = Workspace::new("install");
    systemd::install(&ws.rootfs(), &plain().wanted_by("multi-user.target"))
        .expect("a writable tree");

    let unit = ws.0.join("etc/systemd/system/thing.service");
    assert!(unit.is_file());
    assert!(
        fs::read_to_string(&unit)
            .expect("read")
            .contains("# Written by atomos"),
        "a unit is a system file and says where it came from"
    );

    let link =
        ws.0.join("etc/systemd/system/multi-user.target.wants/thing.service");
    assert_eq!(
        fs::read_link(&link).expect("the link"),
        std::path::Path::new("../thing.service"),
        "relative, so it still points at the unit while the tree is mounted elsewhere"
    );
}

#[test]
fn installing_twice_ends_in_the_same_state() {
    // A build that re-runs must not be refused by what the first run wrote --
    // and the enabling link is a symlink, which is exactly what a strict
    // resolve would refuse.
    let ws = Workspace::new("twice");
    let service = plain().wanted_by("multi-user.target");
    systemd::install(&ws.rootfs(), &service).expect("first");
    systemd::install(&ws.rootfs(), &service).expect("second");

    assert!(
        ws.0.join("etc/systemd/system/multi-user.target.wants/thing.service")
            .is_symlink()
    );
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
    // A tree that cannot be written into: a root underneath an ordinary file,
    // where making a directory is ENOTDIR.
    let ws = Workspace::new("unwritable");
    fs::write(ws.0.join("not-a-directory"), b"x").expect("the blocker");
    let blocked = Rootfs::new(ws.0.join("not-a-directory/root"));

    let error = systemd::install(&blocked, &plain()).expect_err("nothing can be written");
    assert!(error.to_string().contains("thing.service"), "{error}");
}

#[test]
fn the_base_module_says_so_if_a_step_ever_reaches_it() {
    // Nothing produces one. A step arriving would mean the plan and the module
    // disagree about what the module does, and doing nothing quietly would
    // leave that undiscovered (§6a).
    use atomos_modulekit::{Module as _, Step};

    let ws = Workspace::new("step");
    let Err(error) =
        systemd::SystemdUnit.run(&Step::new("systemd-unit", "write a unit"), &ws.rootfs())
    else {
        panic!("a step for a module with no steps should be refused");
    };
    assert!(error.to_string().contains("contributes none"), "{error}");
    assert!(error.to_string().contains("systemd::install"), "{error}");
}
