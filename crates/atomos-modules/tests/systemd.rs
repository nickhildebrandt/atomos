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
    let mut image =
        Rootfs::seeded(std::collections::BTreeMap::new()).expect("a tree the image can hold");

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
    let unit = systemd::render(&plain().running(AWKWARD[0]));
    assert!(unit.contains("ExecStart=/usr/bin/env SHARE=50%% HOME=%%h 100%%%%\n"));
    let unit = systemd::render(&plain().running(AWKWARD[1]));
    assert!(unit.contains("ExecStart=/usr/bin/env PRICE=$$5 $$HOME $${HOME} $$$$\n"));
    let unit = systemd::render(&plain().running(AWKWARD[2]));
    assert!(unit.contains(r#"ExecStart=/usr/bin/printf "two words" "" " ""#));
    let unit = systemd::render(&plain().running(AWKWARD[3]));
    assert!(unit.contains(r#"ExecStart=/usr/bin/printf \"quoted\" it\'s back\\slash end\\"#));
    let unit = systemd::render(&plain().running(AWKWARD[4]));
    assert!(unit.contains(r"ExecStart=/usr/bin/printf \; a;b \\;"));
    let unit = systemd::render(&plain().running(AWKWARD[5]));
    assert!(unit.contains(r"ExecStart=/usr/bin/printf tab\x09here line\x0abreak \x01 \x7f \u0085"));
    let unit = systemd::render(&plain().running(AWKWARD[6]));
    assert!(unit.contains("ExecStart=/usr/bin/printf plain --flag=value /a/path caf\u{e9}\n"));

    let unit = systemd::render(&Service::new("thing", "Done 100%").running(&["/usr/bin/thing"]));
    assert!(unit.contains("Description=Done 100%%\n"), "{unit}");
}

/// Ask the build machine's systemd what it makes of units, without starting
/// anything: `systemd --test` loads them, as any user, and prints every unit
/// as it understood it. The same systemd as the one in the image, which is
/// Debian stable's (§12c).
///
/// Answers what it printed, and its complaints about the units' own files.
/// `test` names the directory, since the tests of one process run side by side.
fn systemd_reads(test: &str, services: &[Service]) -> (String, Vec<String>) {
    use std::process::Command;

    let directory = std::env::temp_dir().join(format!("atomos-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a directory for the units");
    let mut wanted = Vec::new();
    for service in services {
        std::fs::write(
            directory.join(format!("{}.service", service.name)),
            systemd::render(service),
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

    let out = Command::new("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", &directory)
        .output()
        .expect("systemd runs in test mode");
    let _ = std::fs::remove_dir_all(&directory);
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

/// Every shape a unit can take: each kind, each restart, every capability and
/// device, each named exception, both kinds of user and network, and the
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
            directories: Directories {
                state: vec!["app".to_owned()],
                cache: vec!["app".to_owned()],
                logs: vec!["app".to_owned()],
                runtime: vec!["app".to_owned()],
                configuration: vec!["app".to_owned()],
            },
            writable: vec!["/srv/app".to_owned()],
            limits: Limits {
                memory: Some("512M".to_owned()),
                tasks: Some(64),
                cpu: Some("50%".to_owned()),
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
            ],
            network: Network::Internet,
            ..program("rich")
        }
        .wanted_by("multi-user.target"),
        program("unix").reaching(Network::Unix),
    ];
    for (n, kind) in [Kind::Simple, Kind::Exec, Kind::Oneshot]
        .into_iter()
        .enumerate()
    {
        shapes.push(Service {
            kind,
            ..program(&format!("kind{n}"))
        });
    }
    for (n, restart) in [Restart::Never, Restart::OnFailure].into_iter().enumerate() {
        shapes.push(Service {
            restart,
            ..program(&format!("restart{n}"))
        });
    }
    for (n, runtime) in [Runtime::Java, Runtime::Node, Runtime::Dotnet]
        .into_iter()
        .enumerate()
    {
        shapes.push(program(&format!("runtime{n}")).excepted(Exception::JustInTime(runtime)));
    }
    shapes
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
    let directory = std::env::temp_dir().join(format!("atomos-verify-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a directory for the units");
    let files: Vec<std::path::PathBuf> = shapes
        .iter()
        .map(|shape| {
            let file = directory.join(format!("{}.service", shape.name));
            std::fs::write(&file, systemd::render(shape)).expect("the unit is written");
            file
        })
        .collect();
    let out = std::process::Command::new("systemd-analyze")
        .args(["verify", "--man=no"])
        .args(&files)
        .output()
        .expect("systemd-analyze runs");
    let _ = std::fs::remove_dir_all(&directory);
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
