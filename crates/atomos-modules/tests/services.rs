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

#[test]
fn a_service_runs_its_program_as_a_user_of_its_own_with_no_device_and_nothing_to_write() {
    let unit = common::built_case(common::RELEASE_PAGE).text(RELEASES);
    for line in [
        "ExecStart=/usr/sbin/nginx -e stderr -c /etc/releases/nginx.conf -g \"daemon off;\"\n",
        "Type=exec\n",
        "Restart=on-failure\n",
        "DynamicUser=yes\n",
        "PrivateDevices=yes\n",
        "StateDirectory=releases\n",
        "RuntimeDirectory=releases\n",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n",
        "ProtectSystem=strict\n",
        "SystemCallFilter=@system-service\n",
        "WantedBy=multi-user.target\n",
    ] {
        assert!(unit.contains(line), "{line}in\n{unit}");
    }
    // Nothing to write a log file into: what it says is the journal's.
    assert!(!unit.contains("LogsDirectory"), "{unit}");
    // It answers the networks, so it is not shut into a namespace of its own.
    assert!(!unit.contains("PrivateNetwork"), "{unit}");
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
    assert!(
        unit.contains("RequiresMountsFor=/srv/work/releases\n"),
        "{unit}"
    );
    let unit = common::built_case(UNPRIVILEGED).text("/etc/systemd/system/echo.service");
    assert!(!unit.contains("ReadOnlyPaths"), "{unit}");
    assert!(!unit.contains("RequiresMountsFor"), "{unit}");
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
    atomos_modules::systemd::presets::decide(&mut image, atomos_modules::apt::ID, "fstrim.timer")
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
        .with("reads", "");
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
