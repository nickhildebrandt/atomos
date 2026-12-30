// SPDX-License-Identifier: Apache-2.0

//! `services` (M3.22): a program run as a native service of the operator's
//! own, its unit written by the unit module under the baseline -- built
//! against the stand-in image, the unit read back, and held by systemd itself:
//! `systemd-analyze verify` reads it without a complaint, and `systemd-analyze
//! security` scores it under the ceiling the running machine is held to.
//! Whether it answers on its ports from where it should, and from nowhere
//! else, is the prober's question, on a booted machine.

mod common;

use std::collections::BTreeMap;

use atomos_config::schema::services::{GrantedCapability, GrantedFamily};
use atomos_modulekit::build::Build;
use atomos_modulekit::limit::Limit;
use atomos_modulekit::module::Legacy as _;
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_modulekit::step::Step;
use atomos_modulekit::written::Written;
use atomos_modules::services::Services;

use common::files::text;

/// Where the release page's unit is written.
const RELEASES: &str = "/etc/systemd/system/releases.service";

/// A service of a program the image has already, on a port above 1024,
/// reading nothing.
const UNPRIVILEGED: common::Case<'static> = (
    common::RELEASE_PAGE.0,
    "networks:\n  - network: home\nservices:\n  - name: echo\n    command: [/usr/bin/socat, \
     \"TCP-LISTEN:7000,fork\", \"EXEC:/usr/bin/cat\"]\n    speaks: [tcp/7000]\n    \
     reachable_from: [home]\n",
);

/// A sensor's service granted the devices the image has groups for, and
/// those whose groups atomos makes, using a store beside it.
const SENSORS: common::Case<'static> = (
    common::RELEASE_PAGE.0,
    "networks:\n  - network: home\nservices:\n  - name: sensors\n    command: \
     [/usr/bin/socat, \"TCP-LISTEN:7000,fork\", \"EXEC:/usr/bin/cat\"]\n    devices: [gpio, \
     microphone, camera, kvm]\n    requires: [store]\n  - name: store\n    command: \
     [/usr/bin/socat, \"TCP-LISTEN:7001,fork\", \"EXEC:/usr/bin/cat\"]\n",
);

/// Where the device groups' rules are written.
const DEVICE_RULES: &str = "/etc/udev/rules.d/70-atomos-devices.rules";

#[test]
fn a_service_runs_its_program_as_an_account_of_its_own_with_no_device_and_nothing_to_write() {
    let unit = common::built_case(common::RELEASE_PAGE).text(RELEASES);
    for line in [
        "ExecStart=/usr/sbin/nginx -e stderr -c /etc/releases/nginx.conf -g \"daemon off;\"\n",
        "Type=exec\n",
        "Restart=on-failure\n",
        "User=releases\n",
        "Group=releases\n",
        "PrivateDevices=yes\n",
        "StateDirectory=releases\n",
        "RuntimeDirectory=releases\n",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n",
        "ProtectSystem=strict\n",
        "SystemCallFilter=@system-service memfd_secret\n",
        "WantedBy=multi-user.target\n",
    ] {
        assert!(unit.contains(line), "{line}in\n{unit}");
    }
    // Nothing to write a log file into: what it says is the journal's.
    assert!(!unit.contains("LogsDirectory"), "{unit}");
    // It answers the networks, so it is not shut into a namespace of its own.
    assert!(!unit.contains("PrivateNetwork"), "{unit}");
    // Its account, which owns what it keeps: a service's, with no shell
    // and no home, its own group named as it.
    let built = common::built_case(common::RELEASE_PAGE);
    let account = built.text("/etc/passwd");
    let entry = account
        .lines()
        .find(|line| line.starts_with("releases:"))
        .unwrap_or_else(|| panic!("an account of its own in:\n{account}"));
    let fields: Vec<&str> = entry.split(':').collect();
    assert_eq!(fields[6], "/usr/sbin/nologin", "{entry}");
    assert!(
        built
            .text("/etc/group")
            .lines()
            .any(|line| line.starts_with(&format!("releases:x:{}:", fields[3]))),
        "{entry}"
    );
}

#[test]
fn a_port_below_1024_is_the_one_capability_granted_and_none_is_above_it() {
    let unit = common::built_case(common::RELEASE_PAGE).text(RELEASES);
    assert!(
        unit.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"),
        "{unit}"
    );
    assert!(
        unit.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE\n"),
        "{unit}"
    );
    let unit = common::built_case(UNPRIVILEGED).text("/etc/systemd/system/echo.service");
    assert!(unit.contains("CapabilityBoundingSet=\n"), "{unit}");
    assert!(!unit.contains("AmbientCapabilities"), "{unit}");
}

#[test]
fn what_it_reads_it_cannot_start_without_and_waits_for() {
    let unit = common::built_case(common::RELEASE_PAGE).text(RELEASES);
    assert!(
        unit.contains("ReadOnlyPaths=/srv/work/releases\n"),
        "{unit}"
    );
    // Waited for, beside its own state directory's dataset.
    assert!(
        unit.contains("RequiresMountsFor=/var/lib/releases /srv/work/releases\n"),
        "{unit}"
    );
    let unit = common::built_case(UNPRIVILEGED).text("/etc/systemd/system/echo.service");
    assert!(!unit.contains("ReadOnlyPaths"), "{unit}");
    assert!(unit.contains("RequiresMountsFor=/var/lib/echo\n"), "{unit}");
}

#[test]
fn its_package_is_installed_once_however_many_services_run_it() {
    let two = format!(
        "{}  - name: mirror\n    package: nginx\n    command: [/usr/sbin/nginx, -c, \
         /etc/mirror/nginx.conf, -g, \"daemon off;\"]\n    speaks: [http/8080]\n    \
         reachable_from: [home]\n",
        common::RELEASE_PAGE.1
    );
    let built = common::built_on(common::RELEASE_PAGE.0, &two);
    let installing: Vec<&str> = built
        .plan
        .steps
        .iter()
        .filter(|planned| {
            planned.module == atomos_modules::services::ID && !planned.step.installs.is_empty()
        })
        .map(|planned| planned.step.summary.as_str())
        .collect();
    assert_eq!(installing, ["Install nginx, which releases, mirror runs"]);
    assert!(built.installs("nginx"));
    // And a service of a program the image has installs nothing.
    let built = common::built_case(UNPRIVILEGED);
    assert!(
        built
            .plan
            .steps
            .iter()
            .filter(|planned| planned.module == atomos_modules::services::ID)
            .all(|planned| planned.step.installs.is_empty())
    );
}

/// A sandbox that ships `nginx.service` and enables it when it is asked to
/// install nginx, as Debian's package and its maintainer script do, and
/// does nothing else.
struct Enabling;

/// The link Debian's script makes.
const ENABLED: &str = "/etc/systemd/system/multi-user.target.wants/nginx.service";

impl Sandbox for Enabling {
    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        Some(&common::sandboxes::Chooses)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        let commands = grant.commands();
        if common::sandboxes::handed(commands)
            .iter()
            .any(|name| name == "nginx")
        {
            image
                .undergo(
                    &[],
                    vec![
                        (
                            "usr/lib/systemd/system/nginx.service".to_owned(),
                            Entry::file(
                                "[Service]\nExecStart=/usr/sbin/nginx\n\n[Install]\nWantedBy=multi-user.target\n",
                                0o644,
                            ),
                        ),
                        (
                            ENABLED.trim_start_matches('/').to_owned(),
                            Entry::symlink("/usr/lib/systemd/system/nginx.service"),
                        ),
                    ],
                )
                .expect("laid as a package lays it");
        }
        Ok(())
    }
}

/// Run one step of the module's against `image`, with `sandbox`.
fn run_step(step: &Step, image: &mut Rootfs, sandbox: &dyn Sandbox) -> Result<(), String> {
    Services
        .run(
            step,
            &mut Build {
                image,
                sources: &common::nothing_to_read(),
                sandbox,
                written: &Written::default(),
            },
        )
        .map_err(|error| atomos_error::said(&error))
}

/// `image` with the preset its root's step writes before any package is
/// installed: the root's own line, and `disable *` for everything else.
fn preset_written(mut image: Rootfs) -> Rootfs {
    atomos_modules::systemd::presets::decide_shipped(
        &mut image,
        atomos_modules::apt::ID,
        &atomos_modules::apt::ROOT_UNITS[0],
    )
    .expect("the root's line");
    image
}

/// The module's install step for `package`, as the planner writes it.
fn installing(package: &str) -> Step {
    Step::new(atomos_modules::services::ID, "Install", Limit::minutes(2)).with("installs", package)
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn the_units_its_package_enables_do_not_start_and_nothing_else_is_taken_back() {
    // The firewall's, enabled before: not the package's to take back with.
    let kept = "/etc/systemd/system/multi-user.target.wants/nftables.service";
    let mut image = preset_written(common::image());
    image
        .undergo(
            &[],
            vec![(
                kept.trim_start_matches('/').to_owned(),
                Entry::symlink("/usr/lib/systemd/system/nftables.service"),
            )],
        )
        .expect("laid as a package lays it");
    run_step(&installing("nginx"), &mut image, &Enabling).expect("installed");
    assert!(!image.exists(ENABLED), "the package's unit would start");
    assert!(image.exists(kept));
    // A package that enables nothing leaves the links as they were.
    run_step(&installing("socat"), &mut image, &Enabling).expect("installed");
    assert!(image.exists(kept));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_disabled_unit_loses_every_link_to_it_and_nothing_else() {
    // A unit of the operator's own and a drop-in's directory are not links
    // to the unit; a link that names it by another name is, and goes, as
    // `systemctl preset` takes it.
    let mut image = common::image();
    let mut entries = image.entries().clone();
    for (path, entry) in [
        (
            "etc/systemd/system/web.service",
            Entry::file("[Unit]\n", 0o644),
        ),
        (
            "etc/systemd/system/nginx.service.d/override.conf",
            Entry::file("[Service]\n", 0o644),
        ),
        (
            "etc/systemd/system/httpd.service",
            Entry {
                content: Content::Symlink("/usr/lib/systemd/system/nginx.service".to_owned()),
                mode: 0o777,
                owner: Owner::ROOT,
                xattrs: BTreeMap::new(),
            },
        ),
    ] {
        entries.insert(path.to_owned(), entry);
    }
    image = preset_written(Rootfs::seeded(entries).expect("a tree"));
    run_step(&installing("nginx"), &mut image, &Enabling).expect("installed");
    // The links to the unit are gone, and nothing else.
    assert!(!image.exists(ENABLED));
    assert!(!image.exists("/etc/systemd/system/httpd.service"));
    for path in [
        "/etc/systemd/system/web.service",
        "/etc/systemd/system/nginx.service.d/override.conf",
    ] {
        assert!(image.exists(path), "{path}");
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_unit_or_a_directory_a_package_has_of_the_service_s_name_is_refused() {
    for (taken, says) in [
        (
            "usr/lib/systemd/system/releases.service",
            "a unit a package ships",
        ),
        ("var/lib/releases", "a directory a package keeps"),
    ] {
        let mut entries = common::image().entries().clone();
        entries.insert(
            taken.to_owned(),
            if taken.ends_with(".service") {
                Entry::file("[Unit]\n", 0o644)
            } else {
                Entry::directory(0o755)
            },
        );
        let mut image = Rootfs::seeded(entries).expect("a tree");
        let step = Step::new(
            atomos_modules::services::ID,
            "Run the service releases",
            Limit::seconds(30),
        )
        .with("name", "releases")
        .with("command", "/usr/sbin/nginx")
        .with("privileged", "no")
        .with("reads", "")
        .with("devices", "")
        .with("requires", "")
        .with("credentials", "")
        .with("kept", "")
        .with("capabilities", "")
        .with("families", "")
        .with("root", "no");
        let why = run_step(&step, &mut image, &common::sandboxes::Nothing).expect_err("refused");
        assert!(why.contains(says), "{why}");
        assert!(why.contains(&format!("/{taken}")), "{why}");
        assert!(why.contains("name the service otherwise"), "{why}");
    }
}

#[test]
fn a_step_with_nothing_in_it_says_so() {
    let mut image = common::image();
    let why = run_step(
        &Step::new(
            atomos_modules::services::ID,
            "Run the service",
            Limit::seconds(30),
        ),
        &mut image,
        &common::sandboxes::Nothing,
    )
    .expect_err("refused");
    assert!(
        why.contains("a step with no name in it, which the planner does not produce"),
        "{why}"
    );
}

#[test]
fn each_port_of_a_service_is_opened_from_its_network_alone_with_a_ceiling_per_client() {
    let both = UNPRIVILEGED
        .1
        .replace("speaks: [tcp/7000]", "speaks: [tcp/7000, udp/7001]");
    let rules = common::built_on(UNPRIVILEGED.0, &both).text("/etc/nftables.conf");
    for line in [
        "\t# On home: connections from one client, counted per connection, once its \
         handshake completed: 300/second burst 50 packets.\n\tset service.echo.tcp7000.home {\n",
        "\t# On home: packets from one client, counted per packet: 300/second burst 50 \
         packets.\n\tset service.echo.udp7001.home {\n",
        "service echo (unlisted), which this file asked for",
    ] {
        assert!(rules.contains(line), "{line}\nin\n{rules}");
    }
}

/// `built`'s unit for `name`, in a directory of its own for systemd to
/// read, its program `program` -- the build machine's own, where systemd
/// asks that the program is there: the directory, and the unit's file.
fn unit_file(
    built: &common::Built,
    name: &str,
    program: Option<(&str, &str)>,
) -> (tempfile::TempDir, std::path::PathBuf) {
    let temporary = tempfile::Builder::new()
        .prefix(&format!("atomos-services-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let mut unit = built.text(&format!("/etc/systemd/system/{name}.service"));
    if let Some((written, own)) = program {
        unit = unit.replace(
            &format!("ExecStart={written} "),
            &format!("ExecStart={own} "),
        );
    }
    let file = directory.join(format!("{name}.service"));
    std::fs::write(&file, unit).expect("the unit");
    (temporary, file)
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_the_unit_a_service_is_written_as() {
    // §7's oracle for a unit: every directive the image's systemd knows,
    // every value it reads, and what it depends on there -- the program
    // `env`, which the namespace holds, as nginx is not there and verify
    // asks that the program is there.
    for (source, name, program) in [
        (
            common::RELEASE_PAGE,
            "releases",
            ("/usr/sbin/nginx", "/usr/bin/env"),
        ),
        (UNPRIVILEGED, "echo", ("/usr/bin/socat", "/usr/bin/env")),
    ] {
        let (_directory, file) = unit_file(&common::built_case(source), name, Some(program));
        let argv = atomos_testkit::systemd::verify(&[&file]);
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
            "{name}: systemd-analyze verify:\n{said}"
        );
    }
    // A service granted devices that requires another: both units side by side,
    // which verify reads the requirement between.
    let built = common::built_case(SENSORS);
    let (directory, sensors) =
        unit_file(&built, "sensors", Some(("/usr/bin/socat", "/usr/bin/env")));
    let store = directory.path().join("store.service");
    std::fs::write(
        &store,
        built
            .text("/etc/systemd/system/store.service")
            .replace("ExecStart=/usr/bin/socat ", "ExecStart=/usr/bin/env "),
    )
    .expect("the unit");
    let argv = atomos_testkit::systemd::verify(&[&sensors, &store]);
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
        "sensors: systemd-analyze verify:\n{said}"
    );
}

/// Requirement Q-193: a service is granted its words' rows of the one
/// vocabulary -- the classes and files its device policy admits, the
/// groups it joins -- and the machine's `/dev` under the closed policy.
/// Technique: combinatorial over four words; oracle: the vocabulary's rows.
#[test]
fn a_service_s_devices_are_its_words_rows_under_the_closed_policy() {
    let built = common::built_case(SENSORS);
    let unit = built.text("/etc/systemd/system/sensors.service");
    for line in [
        "DeviceAllow=char-gpiochip rw\n",
        "DeviceAllow=char-alsa rw\n",
        "DeviceAllow=char-video4linux rw\n",
        "DeviceAllow=char-media rw\n",
        "DeviceAllow=/dev/kvm rw\n",
        "DevicePolicy=closed\n",
        "SupplementaryGroups=atomos-gpio atomos-microphone audio kvm video\n",
        "User=sensors\n",
    ] {
        assert!(unit.contains(line), "{line}in\n{unit}");
    }
    // Granted devices, the machine's /dev: a /dev of its own would hide them.
    assert!(!unit.contains("PrivateDevices"), "{unit}");
    // The other, granted nothing, keeps a /dev of its own.
    let store = built.text("/etc/systemd/system/store.service");
    assert!(store.contains("PrivateDevices=yes\n"), "{store}");
}

/// Requirement Q-193 with the gpio extension: the groups atomos makes for
/// devices exist, and udev's rule gives them their files -- the capture
/// devices' wherever the sound cards are granted, so that `audio` plays
/// and does not listen. Technique: partition -- `audio` alone, the
/// sensors' words; oracle: the vocabulary's own rules.
#[test]
fn the_groups_atomos_makes_for_devices_are_made_and_given_their_files() {
    use atomos_config::schema::devices::OWN_GROUPS;
    let built = common::built_case(SENSORS);
    let rules = built.text(DEVICE_RULES);
    for (group, rule) in OWN_GROUPS {
        assert!(rules.contains(&format!("{rule}\n")), "{group}:\n{rules}");
    }
    // Byte for byte the text `services:device_rules` holds the machine to,
    // its header in it: a header the claim did not know would fail it on
    // every machine.
    {
        use atomos_config::schema::devices::{Device, rules as text};
        let granted = [
            Device::Gpio,
            Device::Microphone,
            Device::Camera,
            Device::Kvm,
        ];
        assert_eq!(Some(rules.clone()), text(granted));
    }
    let groups = built.text("/etc/group");
    for group in ["atomos-gpio:x:", "atomos-microphone:x:"] {
        assert!(groups.contains(group), "{group} in:\n{groups}");
    }
    let playing = SENSORS.1.replace(
        "devices: [gpio, microphone, camera, kvm]",
        "devices: [audio]",
    );
    let built = common::built_on(SENSORS.0, &playing);
    let rules = built.text(DEVICE_RULES);
    assert!(
        rules.contains("KERNEL==\"pcmC[0-9]*D[0-9]*c|comprC[0-9]*D[0-9]*|hwC[0-9]*D[0-9]*\""),
        "{rules}"
    );
    assert_eq!(rules.matches("GROUP=").count(), 1, "{rules}");
    let unit = built.text("/etc/systemd/system/sensors.service");
    assert!(unit.contains("SupplementaryGroups=audio\n"), "{unit}");
}

/// Roadmap M3.207, requirement Q-193: each service's account is declared,
/// and the groups atomos gives devices exactly where a service is granted
/// a word that needs one -- the condition the step that writes their rules
/// is planned on. Technique: partition -- the sensors' words, and none;
/// oracle: the vocabulary's own groups.
#[test]
fn each_service_s_account_and_the_groups_its_words_need_are_declared() {
    use atomos_config::schema::devices::{Device, own_groups};
    let declared = |case: common::Case<'static>| {
        let config = common::assembled_case(case);
        let resources = common::accounts::declared(
            &atomos_composition::identifiers::Kept::default(),
            move |out| atomos_modulekit::module::Legacy::declare(&Services, &config, out),
        )
        .unwrap_or_else(|why| panic!("{why}"));
        let (mut accounts, mut groups) = (Vec::new(), Vec::new());
        for resource in resources {
            match resource {
                atomos_composition::Resource::Account(account) => {
                    accounts.push(account.name.text().to_owned());
                }
                atomos_composition::Resource::Group(group) => {
                    groups.push(group.name.text().to_owned());
                }
                _ => {}
            }
        }
        (accounts, groups)
    };
    let mut own: Vec<String> = own_groups([
        Device::Gpio,
        Device::Microphone,
        Device::Camera,
        Device::Kvm,
    ])
    .into_iter()
    .map(|(group, _)| group.to_owned())
    .collect();
    own.sort();
    assert_eq!(
        declared(SENSORS),
        (vec!["sensors".to_owned(), "store".to_owned()], own)
    );
    assert_eq!(
        declared(UNPRIVILEGED),
        (vec!["echo".to_owned()], Vec::<String>::new())
    );
}

/// Debian's own rule for every sound card's file, systemd's
/// `rules.d/50-udev-default.rules`: the group `audio`, before atomos's
/// rules file (`70-`) gives some of them another.
const DEBIAN_SOUND: &str = "SUBSYSTEM==\"sound\", GROUP=\"audio\"";

/// Whether udev's pattern `pattern` matches `name`, as udev(7) reads a
/// match: alternatives a `|` apart, `*` for any run of characters, `[..]`
/// for one of a set or a range.
fn udev_matches(pattern: &str, name: &str) -> bool {
    /// Whether `byte` is in `set`, a set's characters and ranges.
    fn within(set: &[u8], byte: u8) -> bool {
        match set {
            [] => false,
            [low, b'-', high, rest @ ..] => (*low..=*high).contains(&byte) || within(rest, byte),
            [one, rest @ ..] => *one == byte || within(rest, byte),
        }
    }
    /// One alternative, `pattern`, against `name`.
    fn one(pattern: &[u8], name: &[u8]) -> bool {
        match (pattern, name) {
            ([], []) => true,
            ([b'*', rest @ ..], _) => (0..=name.len())
                .filter_map(|skip| name.get(skip..))
                .any(|tail| one(rest, tail)),
            ([b'[', rest @ ..], [first, tail @ ..]) => {
                let Some(close) = rest.iter().position(|byte| *byte == b']') else {
                    return false;
                };
                let (set, after) = rest.split_at(close);
                within(set, *first) && one(after.get(1..).unwrap_or_default(), tail)
            }
            ([literal, rest @ ..], [first, tail @ ..]) => literal == first && one(rest, tail),
            _ => false,
        }
    }
    pattern
        .split('|')
        .any(|alternative| one(alternative.as_bytes(), name.as_bytes()))
}

/// The value a rule of udev's gives `key` (`KERNEL==`, `GROUP=`), unquoted.
fn udev_value<'a>(rule: &'a str, key: &str) -> Option<&'a str> {
    rule.split(", ")
        .find_map(|part| part.strip_prefix(key))
        .map(|value| value.trim_matches('"'))
}

/// The group of the sound card's file `/dev/snd/<name>`, as udev gives it
/// by [`DEBIAN_SOUND`] and then by the sound rules of `rules`, the last
/// that matches standing -- each `0660`, as udev makes a file whose rule
/// names a group and no mode, or as atomos's rule says.
fn sound_group(name: &str, rules: &str) -> String {
    let mut group = String::new();
    for rule in std::iter::once(DEBIAN_SOUND).chain(
        rules
            .lines()
            .filter(|line| !line.starts_with('#') && line.contains("SUBSYSTEM==\"sound\"")),
    ) {
        if udev_value(rule, "KERNEL==").is_none_or(|pattern| udev_matches(pattern, name)) {
            if let Some(given) = udev_value(rule, "GROUP=") {
                given.clone_into(&mut group);
            }
            assert!(
                udev_value(rule, "MODE=").is_none_or(|mode| mode == "0660"),
                "{rule}"
            );
        }
    }
    group
}

/// Whether the service of `unit` opens the sound card's file
/// `/dev/snd/<name>`, read and written, by both locks: its closed device
/// policy admits the file -- by ALSA's class, `alsa`, or by its path --
/// and the file's group ([`sound_group`]) is one its process runs in.
fn opens_sound(unit: &str, rules: &str, name: &str) -> bool {
    let said = |key: &str| {
        unit.lines()
            .filter_map(move |line| line.strip_prefix(key))
            .collect::<Vec<_>>()
    };
    assert_eq!(said("DevicePolicy="), ["closed"], "{unit}");
    let admitted = said("DeviceAllow=")
        .iter()
        .any(|line| *line == "char-alsa rw" || *line == format!("/dev/snd/{name} rw"));
    let group = sound_group(name, rules);
    let joined = said("SupplementaryGroups=")
        .into_iter()
        .flat_map(str::split_whitespace)
        .chain(said("Group="))
        .any(|joined| joined == group);
    admitted && joined
}

/// Requirement Q-193, the coordinator's security ruling on the services'
/// fold: a service granted `audio` alone cannot open a sound card's
/// capture device, `pcmC0D0c`, nor the compressed or hardware-dependent
/// devices, which may capture -- and one granted `microphone` opens each;
/// both play. Technique: partition over the words -- `audio`,
/// `microphone`, and `gpio`, granted no sound -- each against the files
/// of a card's playback, capture, compressed, hardware-dependent and
/// control devices. Oracle: the built unit's device policy and groups,
/// and the group udev gives each file by Debian's rule and atomos's rules
/// file as built, both locks as the kernel holds them
/// (`devcgroup_inode_permission`, `generic_permission`); on a booted
/// machine `a_service_opens_the_devices_its_words_grant_and_writes_its_own_places_alone`.
#[test]
fn audio_alone_opens_no_capture_device_and_the_microphone_s_word_opens_each() {
    let files = ["pcmC0D0p", "pcmC0D0c", "comprC0D0", "hwC0D0", "controlC0"];
    for (words, opened) in [
        ("audio", [true, false, false, false, true]),
        ("microphone", [true; 5]),
        ("gpio", [false; 5]),
    ] {
        let source = SENSORS.1.replace(
            "devices: [gpio, microphone, camera, kvm]",
            &format!("devices: [{words}]"),
        );
        let built = common::built_on(SENSORS.0, &source);
        let rules = built.text(DEVICE_RULES);
        let unit = built.text("/etc/systemd/system/sensors.service");
        for (file, opens) in files.into_iter().zip(opened) {
            assert_eq!(
                opens_sound(&unit, &rules, file),
                opens,
                "{words}: /dev/snd/{file}, its group {}\n{unit}\n{rules}",
                sound_group(file, &rules)
            );
        }
    }
}

/// Requirement M3.22: a service is started after the services it
/// requires, and not while one does not run. Technique: partition -- a
/// service that requires one, and the one it requires; oracle:
/// systemd.unit(5)'s `Requires=` and `After=`.
#[test]
fn a_service_is_started_after_what_it_requires_and_requires_it() {
    let built = common::built_case(SENSORS);
    let unit = built.text("/etc/systemd/system/sensors.service");
    assert!(unit.contains("Requires=store.service\n"), "{unit}");
    assert!(unit.contains("After=store.service\n"), "{unit}");
    let store = built.text("/etc/systemd/system/store.service");
    assert!(!store.contains("Requires="), "{store}");
}

/// Requirement Q-193: a word whose files' group the image does not have
/// is refused at the build, naming the word and the group -- the unit
/// could not join it, nor udev give the files to it. Technique: boundary
/// -- the stand-in image has `audio` and no `render`; oracle: the
/// vocabulary's row.
#[test]
fn a_word_whose_group_the_image_lacks_is_refused_naming_both() {
    let step = |devices: &str| {
        let step = Step::new(
            atomos_modules::services::ID,
            "Run the service sensors",
            Limit::seconds(30),
        )
        .with("name", "sensors")
        .with("command", "/usr/bin/socat")
        .with("privileged", "no")
        .with("reads", "")
        .with("devices", devices)
        .with("requires", "")
        .with("credentials", "")
        .with("kept", "")
        .with("capabilities", "")
        .with("families", "")
        .with("root", "no");
        atomos_modules::systemd::Keyed::default().carry(step)
    };
    let mut image = common::image();
    let why =
        run_step(&step("audio gpu"), &mut image, &common::sandboxes::Nothing).expect_err("refused");
    assert!(
        why.contains("the service sensors is granted gpu, whose files are the group render's")
            && why.contains("the image has no group render"),
        "{why}"
    );
    run_step(&step("audio"), &mut image, &common::sandboxes::Nothing).expect("accepted");
    let why = run_step(&step("usb"), &mut image, &common::sandboxes::Nothing).expect_err("refused");
    assert!(
        why.contains("a step that grants the device \"usb\", which the planner does not produce"),
        "{why}"
    );
}

/// Requirement Q-193: the step that gives devices atomos's groups, told
/// words that need none of them, makes nothing and writes no rules -- the
/// image's groups are as they were. Technique: boundary of the step's
/// input; oracle: the image before the step.
#[test]
fn the_groups_step_told_words_that_need_none_of_atomos_s_leaves_the_image_as_it_was() {
    let mut image = common::image();
    let before = image.entries().clone();
    let step = Step::new(
        atomos_modules::services::ID,
        "Give the devices the services are granted the groups atomos makes for them",
        Limit::seconds(30),
    )
    .with("granted", "serial kvm");
    run_step(&step, &mut image, &common::sandboxes::Nothing).expect("accepted");
    assert_eq!(image.entries(), &before);
}

/// Requirement M3.193, M3.242: a step the planner does not produce -- a
/// kept path of no kind, a capability or a family outside the closed lists
/// -- is refused naming what it says; and a link or a part of the keyring's
/// table the image cannot hold is refused naming what it is. Technique:
/// partition over the step's inputs and the image's places; oracle: the
/// planner's own inputs (`Services::steps`) and the image's tree.
#[test]
fn a_step_the_planner_does_not_produce_or_the_image_cannot_hold_is_refused() {
    let step = |kept: &str, capabilities: &str, families: &str| {
        Step::new(
            atomos_modules::services::ID,
            "Run the service tunnel",
            Limit::seconds(30),
        )
        .with("name", "tunnel")
        .with("command", "/usr/local/bin/tunnel")
        .with("privileged", "no")
        .with("reads", "")
        .with("devices", "")
        .with("requires", "")
        .with("credentials", "")
        .with("kept", kept)
        .with("capabilities", capabilities)
        .with("families", families)
        .with("root", "no")
    };
    for (step, said) in [
        (
            step("elsewhere\t/etc/tunnel/x", "", ""),
            "a step that keeps \"elsewhere\\t/etc/tunnel/x\"",
        ),
        (
            step("", "CAP_ALL", ""),
            "a step that grants the capability \"CAP_ALL\"",
        ),
        (
            step("", "", "AF_ALL"),
            "a step that grants the family \"AF_ALL\"",
        ),
    ] {
        let why = run_step(&step, &mut common::image(), &common::sandboxes::Nothing)
            .expect_err("refused");
        assert!(
            why.contains(said) && why.contains("which the planner does not produce"),
            "{why}"
        );
    }
    // A link below a file of the image's, which no directory holds.
    let mut image = common::image();
    image
        .write("/opt/tunnel", b"a file\n", 0o644)
        .expect("a file where its directory would be");
    let why = run_step(
        &step("directory\t/opt/tunnel/peers", "", ""),
        &mut image,
        &common::sandboxes::Nothing,
    )
    .expect_err("refused");
    assert!(why.contains("the link to what tunnel keeps"), "{why}");
    // Its part of the keyring's table, where a file of the image's is the
    // table's directory.
    let mut image = common::image();
    image
        .write(atomos_vault::CREDENTIAL_TABLES, b"a file\n", 0o644)
        .expect("a file where the table's directory is");
    let table = Step::new(
        atomos_modules::services::ID,
        "Give the services their credentials",
        Limit::seconds(30),
    )
    .with("table", "give\ttunnel.service\tauth-key\ttunnel-auth\n");
    let why = run_step(&table, &mut image, &common::sandboxes::Nothing).expect_err("refused");
    assert!(why.contains("its part of the keyring's table"), "{why}");
}

// --- a project's own service: its grants, credentials and state ----------
// (M3.193, M3.242: the owner's F2 of 2026-12-22 22:23, Q-128, decision
// 0033, the foreign-software report's D-26 and D-30)

/// The tunnel of the owner's F2, `fields` after its command, on a machine
/// whose vault opens at boot where `fields` refer to it.
fn tunnel(fields: &str) -> String {
    // A vault where a field refers to a secret in it, and none otherwise.
    let vault = if fields.contains("vault:") {
        "vault:\n  unlock: passphrase\n"
    } else {
        ""
    };
    format!(
        "networks:\n  - network: home\n{vault}services:\n  - name: tunnel\n    command: \
         [/usr/local/bin/tunnel, --interface, tun0]\n{fields}"
    )
}

/// Where the tunnel's unit is written.
const TUNNEL: &str = "/etc/systemd/system/tunnel.service";

/// The module's own steps for the machine `source`, run in order against
/// the stand-in image: its units, its links and its part of the keyring's
/// table, apart from every other module's.
fn module_built(source: &str) -> Result<Rootfs, String> {
    module_built_on(source, common::image())
}

/// [`module_built`], on `image`: a stand-in a test made ready first.
fn module_built_on(source: &str, mut image: Rootfs) -> Result<Rootfs, String> {
    let config = common::assembled_case((common::RELEASE_PAGE.0, source));
    let steps = Services
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .map_err(|error| atomos_error::said(&error))?;
    for step in &steps {
        run_step(step, &mut image, &common::sandboxes::Nothing)?;
    }
    Ok(image)
}

/// Requirement M3.242 (the owner's F2): the tunnel gets exactly what it is
/// granted -- `CAP_NET_ADMIN` and `/dev/net/tun`, netlink beside its
/// network's families -- and runs code from the image alone (D-30), the
/// rest of the baseline kept. Technique: partition over the grants, each
/// read in the unit; oracle: F2, D-30 and systemd.exec(5).
#[test]
fn a_tunnel_gets_its_capability_its_device_and_its_family_and_nothing_else() {
    let image = module_built(&tunnel(
        "    capabilities: [CAP_NET_ADMIN]\n    families: [AF_NETLINK]\n    devices: [tun]\n",
    ))
    .expect("built");
    let unit = text(&image, TUNNEL);
    for line in [
        "User=tunnel\n",
        "CapabilityBoundingSet=CAP_NET_ADMIN\n",
        "AmbientCapabilities=CAP_NET_ADMIN\n",
        "DeviceAllow=/dev/net/tun rw\n",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n",
        "ExecPaths=/usr -/opt\n",
        "NoExecPaths=/\n",
        "NoNewPrivileges=yes\n",
        "ProtectSystem=strict\n",
        "DevicePolicy=closed\n",
    ] {
        assert!(unit.contains(line), "{line}in\n{unit}");
    }
    // Granted a device, so the machine's /dev with the policy, and no
    // pseudo /dev of its own.
    assert!(!unit.contains("PrivateDevices=yes"), "{unit}");
    // A service granted nothing is held to the image's code all the same,
    // and holds no capability.
    let plain = text(&module_built(&tunnel("")).expect("built"), TUNNEL);
    assert!(
        plain.contains("ExecPaths=/usr -/opt\nNoExecPaths=/\n"),
        "{plain}"
    );
    assert!(plain.contains("CapabilityBoundingSet=\n"), "{plain}");
    assert!(
        plain.contains("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n"),
        "{plain}"
    );
}

/// Requirement M3.193 (credentials): each credential is loaded by the unit
/// from the keyring's socket, after the keyring, and the services' part of
/// the keyring's table gives the unit the vault's entry under its name --
/// names alone, root's alone to read, and named nowhere else in the image;
/// no value in the unit or its environment. A secret's bytes are never the
/// build's at all: the configuration holds a reference, and a value
/// written in its place is refused (atomos-config's
/// `a_service_is_handed_its_credentials_by_name_from_the_vault`).
/// Technique: partition (credentials, none) and a breaker per place a value
/// could reach (the unit, its environment, any file of the image); oracle:
/// Q-128, decision 0033 and the keyring's table's format
/// (`atomos-keyring/src/credentials.rs`).
#[test]
fn a_service_s_credentials_are_given_by_the_keyring_and_never_in_the_image() {
    let source = tunnel(
        "    credentials:\n      - name: auth-key\n        secret: vault:tunnel-auth\n      - \
         name: peer.pem\n        secret: vault:tunnel-peer\n",
    );
    let image = module_built(&source).expect("built");
    // What the running machine is asked of the table holds of the table
    // the module wrote: one path, written and read.
    let config = common::assembled_case((common::RELEASE_PAGE.0, &source));
    for claim in atomos_config::expectations::derive(&config)
        .into_iter()
        .filter(|claim| claim.id.starts_with("services:given/"))
    {
        let atomos_config::expectations::Check::FileContains { path, needle } = &claim.check else {
            panic!("{}: {:?}", claim.id, claim.check)
        };
        assert!(text(&image, path).contains(needle.as_str()), "{}", claim.id);
    }
    let unit = text(&image, TUNNEL);
    for line in [
        "LoadCredential=auth-key:/run/atomos-keyring/give\n",
        "LoadCredential=peer.pem:/run/atomos-keyring/give\n",
    ] {
        assert!(unit.contains(line), "{line}in\n{unit}");
    }
    assert!(
        unit.lines()
            .any(|line| line.starts_with("After=") && line.contains("atomos-keyring.service")),
        "{unit}"
    );
    // Never a value in the unit, its environment or its command: neither
    // systemd's way of writing one into the unit nor an environment the
    // build gives it.
    for said in ["SetCredential", "Environment="] {
        assert!(!unit.contains(said), "{said} in\n{unit}");
    }
    let table = "/etc/atomos/credentials.d/services";
    // The vault's entries are named in the keyring's table alone, of every
    // file the build lays: the only place of the image that knows them is
    // the one that gives each to its unit.
    let naming: Vec<&String> = image
        .entries()
        .iter()
        .filter(|(_, entry)| match &entry.content {
            Content::File(bytes) => bytes
                .windows(b"tunnel-auth".len())
                .any(|at| at == b"tunnel-auth"),
            _ => false,
        })
        .map(|(path, _)| path)
        .collect();
    assert_eq!(naming.len(), 1, "{naming:?}");
    assert!(
        naming[0].ends_with("etc/atomos/credentials.d/services"),
        "{naming:?}"
    );
    assert_eq!(
        text(&image, table)
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>(),
        [
            "give\ttunnel.service\tauth-key\ttunnel-auth",
            "give\ttunnel.service\tpeer.pem\ttunnel-peer"
        ]
    );
    match image.entry(table).map(|entry| &entry.content) {
        Some(Content::File(_)) => {
            assert_eq!(image.entry(table).map(|entry| entry.mode), Some(0o600));
        }
        other => panic!("{other:?}"),
    }
    // A machine whose services are handed nothing has no part of the table.
    let plain = module_built(&tunnel("")).expect("built");
    assert!(!plain.exists(table));
    assert!(!text(&plain, TUNNEL).contains("LoadCredential"));
}

/// Requirement M3.193 (state, D-26): what the program makes at its first
/// start is a link in the image to the same path in its state directory,
/// whose directory systemd makes the service's own, in the dataset of its
/// own as the image's audit classifies it; a path the image has a file at
/// already, and the directory of its name in `/etc` where the image lays
/// it, are refused, never replaced. Technique: partition (a file, a
/// directory, two files in one directory, a path taken, its directory in
/// `/etc` taken, its directory in `/opt` the program's, `/etc`'s taken
/// with nothing kept there); oracle: D-26, decision 0094 and the image's
/// audit (`every_state_is_classified`).
#[test]
fn what_its_program_makes_is_a_link_to_its_state_directory() {
    let image = module_built(&tunnel(
        "    state:\n      - file: /etc/tunnel/node.key\n      - file: /etc/tunnel/seed\n      - \
         directory: /opt/tunnel/peers\n",
    ))
    .expect("built");
    for (path, target) in [
        (
            "/etc/tunnel/node.key",
            "/var/lib/tunnel/etc/tunnel/node.key",
        ),
        ("/etc/tunnel/seed", "/var/lib/tunnel/etc/tunnel/seed"),
        ("/opt/tunnel/peers", "/var/lib/tunnel/opt/tunnel/peers"),
    ] {
        match image.entry(path).map(|entry| &entry.content) {
            Some(Content::Symlink(found)) => assert_eq!(found, target, "{path}"),
            other => panic!("{path}: {other:?}"),
        }
    }
    let unit = text(&image, TUNNEL);
    assert!(
        unit.contains("StateDirectory=tunnel tunnel/etc/tunnel tunnel/opt/tunnel/peers\n"),
        "{unit}"
    );
    // Each directory below its own in the dataset of its own, as the
    // image's audit has every state directory a unit names classified.
    atomos_engine::audit::every_state_is_classified(&image)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The image's own is never the service's: a file at a kept path, and
    // the directory of its name in /etc, which the image's programs read;
    // its directory in /opt, its program's, may be the image's.
    let built_over = |laid: &str, state: &str| {
        let mut image = common::image();
        image
            .write(laid, b"shipped\n", 0o644)
            .expect("a file of the image's");
        let config = common::assembled_case((
            common::RELEASE_PAGE.0,
            &tunnel(&format!("    state:\n      - {state}\n")),
        ));
        let steps = Services
            .steps(&config, &atomos_modulekit::material::Generated::default())
            .expect("steps");
        // What the first step refused said, where one did.
        let mut said = None;
        for step in &steps {
            if let Err(why) = run_step(step, &mut image, &common::sandboxes::Nothing) {
                said = Some(why);
                break;
            }
        }
        assert_eq!(image.read(laid), Some(&b"shipped\n"[..]), "{laid}");
        said
    };
    let said = built_over("/opt/tunnel/seed", "file: /opt/tunnel/seed").expect("refused");
    assert!(
        said.contains("/opt/tunnel/seed: a path the image lays already"),
        "{said}"
    );
    let said =
        built_over("/etc/tunnel/shipped.conf", "file: /etc/tunnel/node.key").expect("refused");
    assert!(
        said.contains("/etc/tunnel: a directory the image lays"),
        "{said}"
    );
    assert_eq!(
        built_over("/opt/tunnel/bin/tunnel", "directory: /opt/tunnel/peers"),
        None
    );
    assert_eq!(
        built_over("/etc/tunnel/shipped.conf", "directory: /opt/tunnel/peers"),
        None
    );
}

/// Requirement M3.242 (the owner's F2): root granted by the project is
/// root with no capability beyond those granted, the rest of the baseline
/// kept, the first process of a PID namespace of its own, and no account of
/// its own. Technique: partition (root, no root); oracle: F2 and §12b.
#[test]
fn root_a_project_grants_is_full_root_with_the_rest_of_the_baseline() {
    let image = module_built(&tunnel(
        "    capabilities: [CAP_NET_ADMIN]\n    root: true\n",
    ))
    .expect("built");
    let unit = text(&image, TUNNEL);
    for line in [
        "User=root\n",
        "Group=root\n",
        "PrivatePIDs=yes\n",
        "CapabilityBoundingSet=CAP_NET_ADMIN\n",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n",
        "NoNewPrivileges=yes\n",
        "ExecPaths=/usr -/opt\n",
        // A program atomos did not write may handle `SIGTERM` or not:
        // `SIGKILL` five seconds after it, never a minute and a half.
        "TimeoutStopSec=5s\n",
    ] {
        assert!(unit.contains(line), "{line}in\n{unit}");
    }
    assert!(
        unit.contains("# As root (§12b): this unit is a service of the project's own"),
        "{unit}"
    );
    assert!(!unit.contains("KillSignal=SIGKILL"), "{unit}");
    assert!(
        !text(&image, "/etc/passwd")
            .lines()
            .any(|line| line.starts_with("tunnel:")),
        "an account for a service that runs as root"
    );
}

/// Requirement M3.242 (the owner's F2, "the rest of the baseline kept"):
/// every directive of the baseline that no grant loosens is in the unit of
/// every service of the project's, whatever it is granted -- and the one a
/// grant loosens, `ProtectClock=` for the capabilities that set the clock
/// or wake the machine, is left out with why. Technique: property, over
/// subsets drawn of up to four capabilities and three families, with root
/// or not (each grant alone is the partition test's); oracle: the baseline
/// (`atomos_program_manifest::BASELINE`).
mod grants {
    use atomos_config::schema::services::{GrantedCapability, GrantedFamily};
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_directive_no_grant_loosens_stays(
            capabilities in proptest::sample::subsequence(GrantedCapability::ALL.to_vec(), 0..=4),
            families in proptest::sample::subsequence(GrantedFamily::ALL.to_vec(), 0..=3),
            root in any::<bool>(),
        ) {
            let words = |words: Vec<&str>| format!("[{}]", words.join(", "));
            // Each field a line of its own, where it grants anything.
            let mut fields: Vec<String> = Vec::new();
            if !capabilities.is_empty() {
                fields.push(format!(
                    "    capabilities: {}\n",
                    words(capabilities.iter().map(|capability| capability.word()).collect())
                ));
            }
            if !families.is_empty() {
                fields.push(format!(
                    "    families: {}\n",
                    words(families.iter().map(|family| family.word()).collect())
                ));
            }
            // Raw I/O stands only beside the device it reaches (`validate`
            // refuses it alone); the stand-in has the group of kvm's file.
            if capabilities.contains(&GrantedCapability::SysRawio) {
                fields.push("    devices: [kvm]\n".to_owned());
            }
            if root {
                fields.push("    root: true\n".to_owned());
            }
            let image = super::module_built(&super::tunnel(&fields.concat())).expect("built");
            let unit = super::text(&image, super::TUNNEL);
            let clock = capabilities.iter().any(|capability| {
                matches!(capability, GrantedCapability::SysTime | GrantedCapability::WakeAlarm)
            });
            for (directive, value) in atomos_program_manifest::BASELINE {
                if *directive == "ProtectClock" && clock {
                    prop_assert!(unit.contains("# ProtectClock= left out: "), "{unit}");
                    continue;
                }
                prop_assert!(
                    unit.contains(&format!("\n{directive}={value}\n")),
                    "{directive}={value} not in\n{unit}"
                );
            }
            // Exactly the capabilities granted, in the bounding set.
            let mut granted: Vec<&str> = capabilities
                .iter()
                .map(|capability| capability.granted().directive())
                .collect();
            granted.sort_unstable();
            let line = unit
                .lines()
                .find_map(|line| line.strip_prefix("CapabilityBoundingSet="))
                .expect("a bounding set");
            let mut said: Vec<&str> = line.split_whitespace().collect();
            said.sort_unstable();
            prop_assert_eq!(said, granted);
        }
    }
}

// --- a project's own service: the ceiling its grants make ----------------
// (M3.242 and M4.116: foreignceiling; the owner's F2, its exposure measured
// and shown)

/// The check of systemd's -- its `json_field` in `security_assessor_table`,
/// analyze-security.c at v257 -- whose list of capabilities names the
/// capability `granted`: what a grant of it opens beyond the bounding set
/// of a service granted nothing.
fn check_of_capability(granted: GrantedCapability) -> &'static str {
    match granted {
        GrantedCapability::NetAdmin => "CapabilityBoundingSet_CAP_NET_ADMIN",
        GrantedCapability::NetRaw => "CapabilityBoundingSet_CAP_NET_BIND_SERVICE_BROADCAST_RAW)",
        GrantedCapability::Chown => "CapabilityBoundingSet_CAP_CHOWN_FSETID_SETFCAP",
        GrantedCapability::SysTime => "CapabilityBoundingSet_CAP_SYS_TIME",
        GrantedCapability::DacOverride | GrantedCapability::DacReadSearch => {
            "CapabilityBoundingSet_CAP_DAC_FOWNER_IPC_OWNER"
        }
        GrantedCapability::Kill => "CapabilityBoundingSet_CAP_KILL",
        GrantedCapability::AuditWrite => "CapabilityBoundingSet_CAP_AUDIT",
        GrantedCapability::SysAdmin => "CapabilityBoundingSet_CAP_SYS_ADMIN",
        GrantedCapability::SysRawio => "CapabilityBoundingSet_CAP_SYS_RAWIO",
        GrantedCapability::Bpf => "CapabilityBoundingSet_CAP_BPF",
        GrantedCapability::SysNice => "CapabilityBoundingSet_CAP_SYS_NICE_RESOURCE",
        GrantedCapability::WakeAlarm => "CapabilityBoundingSet_CAP_WAKE_ALARM",
    }
}

/// The check of systemd's that an address family `granted` opens: netlink's
/// and the packet socket's their own, any other the one of every family
/// beyond the five it names.
fn check_of_family(granted: GrantedFamily) -> &'static str {
    match granted {
        GrantedFamily::Netlink => "RestrictAddressFamilies_AF_NETLINK",
        GrantedFamily::Packet => "RestrictAddressFamilies_AF_PACKET",
        GrantedFamily::Pppox | GrantedFamily::Alg => "RestrictAddressFamilies_OTHER",
    }
}

/// Every grant a project may give its own service, each alone, as the
/// tunnel's field that gives it, with the checks of systemd's it opens
/// beyond the tunnel granted nothing -- and every grant at once, with all
/// of them: each capability its bounding set's check and the ambient
/// capabilities', each family its own, each device the private `/dev`'s
/// (the device policy's check stays where it was: the clock's protection
/// already adds the real-time clock to the policy's list), root the
/// account's.
fn every_grant() -> Vec<(String, Vec<&'static str>)> {
    use atomos_config::schema::devices::Device;
    let mut grants: Vec<(String, Vec<&'static str>)> = Vec::new();
    for granted in GrantedCapability::ALL {
        grants.push(if granted == GrantedCapability::SysRawio {
            // Raw I/O stands only beside the device it reaches.
            (
                format!(
                    "    capabilities: [{}]\n    devices: [kvm]\n",
                    granted.word()
                ),
                vec![
                    check_of_capability(granted),
                    "AmbientCapabilities",
                    "PrivateDevices",
                ],
            )
        } else {
            (
                format!("    capabilities: [{}]\n", granted.word()),
                vec![check_of_capability(granted), "AmbientCapabilities"],
            )
        });
    }
    for granted in GrantedFamily::ALL {
        grants.push((
            format!("    families: [{}]\n", granted.word()),
            vec![check_of_family(granted)],
        ));
    }
    for granted in Device::ALL {
        grants.push((
            format!("    devices: [{}]\n", granted.word()),
            vec!["PrivateDevices"],
        ));
    }
    grants.push(("    root: true\n".to_owned(), vec!["UserOrDynamicUser"]));
    let all = |words: Vec<&str>| format!("[{}]", words.join(", "));
    let opened: Vec<&'static str> = grants
        .iter()
        .flat_map(|(_, opened)| opened.iter().copied())
        .collect();
    grants.push((
        format!(
            "    capabilities: {}\n    families: {}\n    devices: {}\n    root: true\n",
            all(GrantedCapability::ALL.map(GrantedCapability::word).to_vec()),
            all(GrantedFamily::ALL.map(GrantedFamily::word).to_vec()),
            all(Device::ALL.map(Device::word).to_vec()),
        ),
        opened,
    ));
    grants
}

/// The tunnel built with `fields`, by the module alone, on the stand-in
/// with the groups the distribution's packages make and those the module
/// declares for its devices, as the accounts' composer makes them (roadmap
/// M3.207) -- every device word's files' group among them.
fn granted_tunnel(fields: &str) -> Rootfs {
    let source = tunnel(fields);
    let config = common::assembled_case((common::RELEASE_PAGE.0, source.as_str()));
    let declared = common::accounts::declared(
        &atomos_composition::identifiers::Kept::default(),
        move |out| atomos_modulekit::module::Legacy::declare(&Services, &config, out),
    )
    .unwrap_or_else(|why| panic!("{why}\n{fields}"));
    let mut image = common::with_the_packages_groups();
    common::accounts::composed(&mut image, &declared)
        .unwrap_or_else(|why| panic!("{why}\n{fields}"));
    module_built_on(&source, image).unwrap_or_else(|why| panic!("{why}\n{fields}"))
}

/// The checks of systemd's the tunnel's unit `granted` leaves more open
/// than `ungranted`, by their fields, as the running machine reads both.
fn checks_opened(granted: &str, ungranted: &str) -> Vec<&'static str> {
    use atomos_modules::systemd::exposure::{Reading, badnesses};
    let before: BTreeMap<&str, u64> = badnesses(&[ungranted], Reading::Running)
        .into_iter()
        .map(|(field, badness)| (field, badness.unwrap_or(0)))
        .collect();
    badnesses(&[granted], Reading::Running)
        .into_iter()
        .filter(|(field, badness)| badness.unwrap_or(0) > before[field])
        .map(|(field, _)| field)
        .collect()
}

/// Verifies: M3.242, M4.116, REQ-SEC-152. Technique: partition. Oracle: specification.
/// A service granted a right is held to the ceiling its grant makes (the
/// owner's F2; foreignservices' review, finding 1): for every grant a
/// project may give -- each capability, each family, each device, root,
/// and all at once -- the check of systemd's assessment table the grant
/// names is open in the unit the services module writes, beyond the same
/// service granted nothing, and the ceiling the unit says is never below
/// the ungranted one; the risk analysis is shown exactly these two
/// ceilings ([`atomos_modules::services::exposures`]). The specification
/// is systemd's table (analyze-security.c at v257: which check each
/// capability and family falls in); the badness of each check is the
/// derivation's, held to systemd's own check by check by the oracle
/// `systemd_scores_a_granted_service_at_its_ceiling_and_one_step_below_is_red`.
#[test]
fn a_service_s_ceiling_is_derived_from_every_grant_its_project_gives() {
    use atomos_modules::systemd::exposure::said;
    let ungranted = text(&granted_tunnel(""), TUNNEL);
    let floor = said(&ungranted).expect("a ceiling");
    for (fields, checks) in every_grant() {
        let unit = text(&granted_tunnel(&fields), TUNNEL);
        let ceiling = said(&unit).unwrap_or_else(|| panic!("no ceiling:\n{unit}"));
        let open = checks_opened(&unit, &ungranted);
        for check in &checks {
            assert!(
                open.contains(check),
                "{fields}{check} is not open: {open:?}\n{unit}"
            );
        }
        assert!(ceiling >= floor, "{fields}{ceiling} below {floor}");
        let shown = atomos_modules::services::exposures(&common::assembled_case((
            common::RELEASE_PAGE.0,
            &tunnel(&fields),
        )))
        .expect("scored");
        assert_eq!(
            shown,
            [atomos_modules::services::Exposed {
                service: "tunnel".to_owned(),
                ceiling,
                ungranted: floor,
            }],
            "{fields}"
        );
    }
}

/// Verifies: M3.242. Technique: boundary. Oracle: specification.
/// `CAP_SYS_RAWIO`, the one capability a project may grant that
/// `PrivateDevices=` takes out of the bounding set again (systemd.exec(5)),
/// stands only beside a device word (the coordinator's ruling of
/// 2026-12-30 05:10, which `validate` holds): granted beside one, the unit
/// gives up the private `/dev` the device word gives up anyway, so that the
/// capability stays in the bounding set systemd gives the service and its
/// ambient raise is not refused as the service starts -- and the device
/// policy stays closed, with the one device named. No system call of port input and output is opened: the filter
/// stays the baseline's. The derivation's reading of the bounding set is
/// held to systemd's by the oracle of the grants.
#[test]
fn raw_hardware_access_beside_its_device_stays_in_the_bounding_set() {
    use atomos_modules::systemd::exposure::{Reading, badnesses};
    let unit = text(
        &granted_tunnel("    capabilities: [CAP_SYS_RAWIO]\n    devices: [kvm]\n"),
        TUNNEL,
    );
    assert!(!unit.contains("PrivateDevices="), "{unit}");
    assert!(unit.contains("DevicePolicy=closed\n"), "{unit}");
    assert!(unit.contains("DeviceAllow=/dev/kvm rw\n"), "{unit}");
    assert!(
        unit.contains("SystemCallFilter=@system-service memfd_secret\n"),
        "{unit}"
    );
    assert!(!unit.contains("@raw-io"), "{unit}");
    let held = badnesses(&[&unit], Reading::Running)
        .into_iter()
        .find(|(field, _)| *field == "CapabilityBoundingSet_CAP_SYS_RAWIO")
        .and_then(|(_, badness)| badness);
    assert_eq!(held, Some(1), "{unit}");
}

/// Verifies: M3.242, M4.116, REQ-SEC-152. Technique: boundary. Oracle: reference.
/// A service granted a right is scored by systemd at exactly the ceiling
/// its unit says, check by check, and so held at it: `--threshold=` at the
/// ceiling passes, and one step below it, a tenth, is red -- a unit one
/// step above its ceiling fails `services:confined/<name>`, which reads the
/// ceiling the unit says and asks `systemd-analyze security --threshold=`
/// of it on the running machine. Its reading there is the offline one for
/// every such unit (neither `PrivateMounts=no` nor an address allowed but
/// the loopback's), which the test holds too, so that the boundary is the
/// claim's. Over every grant alone, all at once, and none. The reference:
/// `systemd-analyze security --offline`, Debian's systemd 257, pinned
/// (decision 0077).
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_scores_a_granted_service_at_its_ceiling_and_one_step_below_is_red() {
    use atomos_modules::systemd::exposure::{Reading, exposure_read, said};
    const UNIT: &str = "tunnel.service";
    const PROGRAM: [&str; 1] = ["/usr/local/bin/tunnel"];
    let mut differ = Vec::new();
    let mut grants = every_grant();
    grants.push((String::new(), Vec::new()));
    for (fields, _) in grants {
        let image = granted_tunnel(&fields);
        let unit = text(&image, TUNNEL);
        let ceiling = said(&unit).expect("a ceiling");
        assert_eq!(
            exposure_read(&[&unit], Reading::Offline),
            exposure_read(&[&unit], Reading::Running),
            "{fields}the two readings differ:\n{unit}"
        );
        let scores = common::oracle::scored(&image, &[UNIT.to_owned()]);
        let (systemd, checks) = &scores[UNIT];
        let checks_differing = common::oracle::differing(&[&unit], checks);
        if *systemd != ceiling || !checks_differing.is_empty() {
            differ.push(format!(
                "{fields}says {ceiling}, systemd scores {systemd}:{checks_differing}"
            ));
        }
        let (held, _, said_at) = common::oracle::exposure(&image, UNIT, &PROGRAM, ceiling.0);
        let below = ceiling.0.checked_sub(1).expect("a ceiling above 0.0");
        let (above, score, _) = common::oracle::exposure(&image, UNIT, &PROGRAM, below);
        if !held || above {
            differ.push(format!(
                "{fields}at {ceiling} held {held}, a tenth below held {above}: {score}\n{said_at}"
            ));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}
