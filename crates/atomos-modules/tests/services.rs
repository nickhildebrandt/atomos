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

use atomos_modulekit::build::Build;
use atomos_modulekit::limit::Limit;
use atomos_modulekit::module::Legacy as _;
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_modulekit::step::Step;
use atomos_modulekit::written::Written;
use atomos_modules::services::Services;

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

/// Verifies: REQ-PERM-52. Technique: partition. Oracle: specification.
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
        .with("requires", "");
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

/// Verifies: REQ-FIREWALL-26. Technique: partition. Oracle: specification.
#[test]
fn each_port_of_a_service_is_opened_from_its_network_alone_with_a_ceiling_per_client() {
    let both = UNPRIVILEGED
        .1
        .replace("speaks: [tcp/7000]", "speaks: [tcp/7000, udp/7001]");
    let rules = common::built_on(UNPRIVILEGED.0, &both).text("/etc/nftables.conf");
    for line in [
        "\t# On home: connections from one client, counted per new connection at 300/second \
         burst 50 packets.\n\tset service.echo.tcp7000.home {\n",
        "\t# On home: packets from one client, counted per packet at 300/second burst 50 \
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

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_every_service_under_its_ceiling() {
    // The ceiling the booted machine is held to (`services:confined/<name>`),
    // asked of the unit the build writes, offline, with a stand-in for its
    // program: granted the capability that binds port 80, and not.
    use atomos_config::expectations::SERVICE_EXPOSURE;
    for (source, name, program) in [
        (common::RELEASE_PAGE, "releases", "usr/sbin/nginx"),
        (UNPRIVILEGED, "echo", "usr/bin/socat"),
        // Granted four devices: the machine's /dev under the closed policy.
        (SENSORS, "sensors", "usr/bin/socat"),
    ] {
        let built = common::built_case(source);
        let temporary = tempfile::Builder::new()
            .prefix(&format!("atomos-services-root-{name}-"))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let root = temporary.path();
        let at = root.join(program);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, b"").expect("the program");
        let units = root.join("etc/systemd/system");
        std::fs::create_dir_all(&units).expect("made");
        let unit = format!("{name}.service");
        std::fs::write(
            units.join(&unit),
            built.text(&format!("/etc/systemd/system/{unit}")),
        )
        .expect("the unit");
        let out = atomos_testkit::run::pinned("systemd-analyze")
            .arg("security")
            .arg("--offline=true")
            .arg(format!("--root={}", root.display()))
            .arg(format!("--threshold={SERVICE_EXPOSURE}"))
            .arg(&unit)
            .env("LANG", "C")
            .output()
            .expect("unshare runs");
        let said = String::from_utf8_lossy(&out.stdout);
        let score = said
            .lines()
            .find(|line| line.contains("Overall exposure level"))
            .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
        assert!(
            out.status.success(),
            "{name} over {SERVICE_EXPOSURE}: {score}\n{said}"
        );
    }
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
        Step::new(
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
