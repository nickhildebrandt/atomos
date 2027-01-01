// SPDX-License-Identifier: Apache-2.0

//! The printing module (roadmap M12.72, M12.103, decision 0249): the print
//! service laid -- its account, its unit and its socket -- where a
//! person's programs print and where the machine provides the print
//! service, and nowhere else; its devices rendered as the configuration
//! names them, and its reach derived to exactly them; the program, its
//! socket and its unit where the configuration claims them; and its unit
//! scored under the ceiling the booted machine is held to.

mod common;

use std::net::{IpAddr, Ipv4Addr};

use atomos_config::printing::{
    PRINTD_ACCOUNT, PRINTD_CONNECTIONS, PRINTD_DIRECTORY, PRINTD_SOCKET, PRINTD_UNIT, PRINTERS,
    threads,
};
use atomos_ip_address::Prefix;
use atomos_modulekit::module::Module as _;

use common::build;
use common::files::text;
use common::sandboxes::Recording;

/// A desktop session for Ada.
const DESKTOP: &str =
    "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n";

/// A fingerprint of a key, as a person copies it from a device's panel.
const FINGERPRINT: &str = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";

/// Two devices' prefixes, as a unit of the module's is handed them.
fn devices() -> Vec<Prefix> {
    vec![
        Prefix::host(IpAddr::V4(Ipv4Addr::new(10, 231, 0, 20))),
        Prefix::host(IpAddr::V4(Ipv4Addr::new(10, 231, 0, 21))),
    ]
}

/// That `image` holds nothing of the print service: no program, no
/// account, no unit or socket, no devices' file and no wall in the
/// firewall's ruleset -- what a machine the service does not run on
/// holds.
fn nothing_of_the_print_service_in(image: &atomos_modulekit::rootfs::Rootfs) {
    assert!(atomos_modules::account::uid(image, PRINTD_ACCOUNT).is_none());
    for path in [
        atomos_programs::PRINTD.path.to_owned(),
        format!("/etc/systemd/system/{PRINTD_UNIT}"),
        "/etc/systemd/system/atomos-printd.socket".to_owned(),
        PRINTERS.to_owned(),
    ] {
        assert!(!image.exists(&path), "{path}");
    }
    if image.exists("/etc/nftables.conf") {
        let ruleset = text(image, "/etc/nftables.conf");
        assert!(!ruleset.contains(PRINTD_ACCOUNT), "{ruleset}");
    }
}

/// The values of the lines of `text` that set `directive`.
fn set_by<'a>(text: &'a str, directive: &str) -> Vec<&'a str> {
    let prefix = format!("{directive}=");
    text.lines()
        .filter_map(|line| line.strip_prefix(prefix.as_str()))
        .collect()
}

/// The elements of the nftables set `set` in `ruleset`, as written.
fn elements(ruleset: &str, set: &str) -> Vec<String> {
    let start = ruleset
        .find(&format!("set {set} {{"))
        .unwrap_or_else(|| panic!("no set {set} in:\n{ruleset}"));
    let line = ruleset[start..]
        .lines()
        .find_map(|line| line.trim().strip_prefix("elements = { "))
        .unwrap_or_else(|| panic!("no elements of {set}"));
    line.trim_end_matches(" }")
        .split(", ")
        .map(str::to_owned)
        .collect()
}

/// Requirement: a desktop session's image lays the print service -- its
/// account, its unit and its socket, and its package, OpenSSL -- and the
/// module names the program it runs there; a machine without a desktop
/// session or devices has none of it (decision 0249, roadmap M12.72,
/// M12.103). Technique: equivalence partitioning, a desktop machine and
/// one without a desktop (the machine that provides it, below). Oracle:
/// the configuration's one fact, `atomos_config::printing::prints`.
#[test]
fn a_desktop_session_lays_the_print_service_and_a_machine_without_one_does_not() {
    for (source, prints) in [(DESKTOP, true), ("", false)] {
        let config = common::alone(source);
        assert_eq!(
            atomos_config::printing::prints(&config).is_some(),
            prints,
            "{source:?}"
        );
        assert_eq!(
            atomos_modules::printing::Printing.runs(&config, &atomos_programs::PRINTD),
            prints
        );
        let sandbox = Recording::default();
        let image = build(source, &sandbox);
        assert_eq!(
            atomos_modules::account::uid(&image, PRINTD_ACCOUNT).is_some(),
            prints
        );
        for unit in [PRINTD_UNIT, "atomos-printd.socket"] {
            assert_eq!(
                image.exists(&format!("/etc/systemd/system/{unit}")),
                prints,
                "{unit}"
            );
        }
        if prints {
            assert!(
                sandbox
                    .installed()
                    .iter()
                    .any(|package| package == "libssl3t64"),
                "OpenSSL, which it links"
            );
        } else {
            nothing_of_the_print_service_in(&image);
        }
    }
}

/// Requirement: a desktop session's print service, which provides no
/// print service of its site, reaches no network at all: its own
/// namespace, local sockets alone, its threads bounded by the program's
/// own count; no capability, no device; its socket a stream everyone may
/// connect to (decision 0249; D-20261224-1340-2: no device is searched
/// for, so none is reached that the configuration does not name).
/// Technique: one case, the unit as the module writes it. Oracle:
/// systemd.service(5), systemd.socket(5) and systemd.resource-control(5).
#[test]
fn a_desktop_s_print_service_runs_as_its_account_on_its_socket_and_reaches_no_network() {
    let sandbox = Recording::default();
    let image = build(DESKTOP, &sandbox);
    let uid = atomos_modules::account::uid(&image, PRINTD_ACCOUNT).expect("its account");
    let passwd = text(&image, "/etc/passwd");
    let account = passwd
        .lines()
        .find(|line| line.starts_with(&format!("{PRINTD_ACCOUNT}:x:{uid}:")))
        .unwrap_or_else(|| panic!("{passwd}"));
    assert!(
        account.ends_with(":/nonexistent:/usr/sbin/nologin"),
        "{account}"
    );
    let unit = text(&image, "/etc/systemd/system/atomos-printd.service");
    for line in [
        "Requires=atomos-printd.socket\n".to_owned(),
        "After=atomos-printd.socket\n".to_owned(),
        format!("ExecStart={}\n", atomos_programs::PRINTD.path),
        "Type=notify\n".to_owned(),
        "StandardInput=socket\n".to_owned(),
        format!("User={PRINTD_ACCOUNT}\n"),
        format!("StateDirectory={PRINTD_ACCOUNT}\n"),
        "StateDirectoryMode=0700\n".to_owned(),
        format!("ConfigurationDirectory={PRINTD_ACCOUNT}\n"),
        // Its own thread, and one for each connection: no device, no
        // worker (decision 0152 §4).
        format!("TasksMax={}\n", 1 + PRINTD_CONNECTIONS),
        "PrivateNetwork=yes\n".to_owned(),
        "IPAddressDeny=any\n".to_owned(),
        "RestrictAddressFamilies=AF_UNIX\n".to_owned(),
        "CapabilityBoundingSet=\n".to_owned(),
        "PrivateDevices=yes\n".to_owned(),
    ] {
        assert!(unit.contains(&line), "{line:?} in:\n{unit}");
    }
    assert_eq!(set_by(&unit, "IPAddressAllow"), Vec::<&str>::new());
    assert!(!unit.contains("DynamicUser="), "{unit}");
    // Nothing of the service's own state is where root hands it files.
    assert!(!unit.contains("ReadOnlyPaths="), "{unit}");
    // No device file: none is named.
    assert!(!image.exists(PRINTERS));
    let socket = text(&image, "/etc/systemd/system/atomos-printd.socket");
    for line in [
        format!("ListenStream={PRINTD_SOCKET}\n"),
        "SocketMode=0666\n".to_owned(),
    ] {
        assert!(socket.contains(&line), "{line:?} in:\n{socket}");
    }
}

/// Requirement: the machine that provides the print service is handed
/// its devices as the configuration names them -- the rendered file, in
/// their order, each with its key where one is written -- and its unit
/// reaches exactly them over IPv4, and the machine's own resolver on the
/// loopback where a device is written by its name; the firewall's set of its devices is the
/// same derivation, and what else its account sends is counted and
/// dropped (D-20261224-1340-2; brief printdevices item 3). Technique: one
/// case of each kind of place, with a key and without. Oracle: the
/// configuration's devices as written.
#[test]
fn the_providing_machine_s_service_is_handed_its_devices_and_reaches_them_alone() {
    let config = common::projects::print_service(&format!(
        "  - name: second-floor\n    address: 10.231.0.20\n    fingerprint: {FINGERPRINT}\n  \
         - name: colour\n    hostname: colour.scanners.office.example.com\n"
    ));
    assert!(config.desktop.is_none());
    assert!(atomos_modules::printing::Printing.runs(&config, &atomos_programs::PRINTD));
    let built = common::built_assembled(config);
    assert_eq!(
        text(&built.image, PRINTERS),
        format!(
            "second-floor ipps://10.231.0.20/ipp/print {FINGERPRINT}\n\
             colour ipps://colour.scanners.office.example.com/ipp/print\n"
        )
    );
    let unit = text(&built.image, "/etc/systemd/system/atomos-printd.service");
    // A worker for each of the two devices beside its own thread and the
    // connections', and no more (decision 0152 §4).
    assert_eq!(set_by(&unit, "TasksMax"), [threads(2).to_string()]);
    assert_eq!(threads(2), 1 + PRINTD_CONNECTIONS + 2);
    assert_eq!(set_by(&unit, "IPAddressDeny"), ["any"]);
    assert_eq!(
        set_by(&unit, "IPAddressAllow"),
        ["10.231.0.20/32 10.232.0.0/24 127.0.0.1/32"]
    );
    assert_eq!(
        set_by(&unit, "RestrictAddressFamilies"),
        ["AF_UNIX AF_INET"]
    );
    assert!(!unit.contains("PrivateNetwork=yes"), "{unit}");
    let ruleset = text(&built.image, "/etc/nftables.conf");
    assert_eq!(
        elements(&ruleset, "printing.devices"),
        ["10.231.0.20/32", "10.232.0.0/24"]
    );
    for rule in [
        "meta skuid \"atomos-printd\" ip daddr @printing.devices tcp dport 631 accept",
        "meta skuid \"atomos-printd\" ip daddr 127.0.0.1/32 meta l4proto { tcp, udp } th dport 53 \
         accept",
        "meta skuid \"atomos-printd\" counter name \"printing.refused\" drop",
    ] {
        assert!(ruleset.contains(rule), "{rule:?} in:\n{ruleset}");
    }
}

/// Requirement: the derivation property of brief printdevices item 3: the
/// unit's allowed addresses, the devices' places and the firewall's set
/// are one list, whatever devices are written, none of it held by another
/// (an interval set refuses two that overlap). Technique: property over
/// devices at addresses of the devices' network, with a name of it or
/// not. Oracle: the schema -- each address as written, or a name's
/// network's range, which holds them.
mod derivation {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{elements, set_by, text};

    proptest! {
        // Eight cases: each builds a machine's image whole, in process.
        #![proptest_config(atomos_testkit::properties::with_cases(8))]
        #[test]
        fn the_unit_s_reach_the_devices_and_the_firewall_s_set_are_one_list(
            hosts in proptest::collection::btree_set(1_u8..=254, 1..5),
            named in proptest::bool::ANY,
        ) {
            let mut written = String::new();
            for host in &hosts {
                writeln!(written, "  - name: device-{host}\n    address: 10.231.0.{host}")
                    .expect("a string takes every write");
            }
            if named {
                written.push_str(
                    "  - name: named\n    hostname: named.printers.office.example.com\n",
                );
            }
            // A name opens its network's range, which holds every address
            // of it: the range alone, then.
            let expected: Vec<String> = if named {
                vec!["10.231.0.0/24".to_owned()]
            } else {
                hosts.iter().map(|host| format!("10.231.0.{host}/32")).collect()
            };
            let built =
                crate::common::built_assembled(crate::common::projects::print_service(&written));
            let ruleset = text(&built.image, "/etc/nftables.conf");
            prop_assert_eq!(elements(&ruleset, "printing.devices"), expected.clone());
            let unit = text(&built.image, "/etc/systemd/system/atomos-printd.service");
            let mut allowed = expected;
            if named {
                allowed.push("127.0.0.1/32".to_owned());
            }
            let allowed = allowed.join(" ");
            prop_assert_eq!(set_by(&unit, "IPAddressAllow"), vec![allowed.as_str()]);
        }
    }
}

/// Requirement: the program, its socket and its unit are where the
/// configuration claims them and the build lays the program (decision
/// 0249). Technique: the one value each, from each side. Oracle: the
/// configuration's names and the table of programs.
#[test]
fn the_print_service_is_where_the_configuration_claims_it() {
    assert_eq!(PRINTD_UNIT, format!("{PRINTD_ACCOUNT}.service"));
    assert_eq!(PRINTD_ACCOUNT, atomos_modules::printing::ACCOUNT);
    let service = atomos_modules::printing::service(Vec::new(), 0);
    assert_eq!(service.program.argv(), [atomos_programs::PRINTD.path]);
    assert_eq!(service.program.directories.state, [PRINTD_ACCOUNT]);
    // Root's directory of the two files, as the program reads them.
    assert_eq!(service.program.directories.configuration, [PRINTD_ACCOUNT]);
    assert_eq!(
        std::path::Path::new("/etc").join(PRINTD_ACCOUNT),
        std::path::Path::new(PRINTD_DIRECTORY)
    );
    assert!(PRINTERS.starts_with(&format!("{PRINTD_DIRECTORY}/")));
    assert_eq!(
        service.listening.map(|listening| listening.path),
        Some(PRINTD_SOCKET.to_owned())
    );
    assert_eq!(
        atomos_modules::printing::Printing
            .programs()
            .iter()
            .map(|runs| (runs.program.name, runs.mode))
            .collect::<Vec<_>>(),
        [("atomos-printd", 0o755)]
    );
}

/// Requirement: the print service's unit scores under the ceiling the
/// booted machine is held to (`hardening:confined/atomos-printd.service`).
/// Technique: the unit as the module writes it, scored offline in a tree of
/// its own. Oracle: `systemd-analyze security`'s own `--threshold`, which
/// fails a unit over it.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_print_service_under_its_ceiling() {
    let mut image = atomos_modulekit::rootfs::Rootfs::new();
    atomos_modules::systemd::install(
        &mut image,
        atomos_modules::printing::ID,
        &atomos_modules::printing::service(devices(), 2),
    )
    .expect("its unit and its socket");
    let ceiling = atomos_modules::systemd::exposure::said(&text(
        &image,
        &format!("/etc/systemd/system/{PRINTD_UNIT}"),
    ))
    .expect("a ceiling");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-printd-unit-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    let units = root.join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    for unit in [PRINTD_UNIT, "atomos-printd.socket"] {
        std::fs::write(
            units.join(unit),
            text(&image, &format!("/etc/systemd/system/{unit}")),
        )
        .expect("the unit");
    }
    let program = root.join(&atomos_programs::PRINTD.path[1..]);
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
    std::fs::write(&program, b"").expect("the program");
    let out = atomos_testkit::run::command("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={}", ceiling.0))
        .arg(PRINTD_UNIT)
        .env("LANG", "C")
        .output()
        .expect("systemd-analyze runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
    assert!(out.status.success(), "over {ceiling}: {score}");
}

/// Requirement: every word of the print service's unit and of its socket
/// is one systemd reads (decision 0249: the units from the unit builder,
/// in place of the crate's hand-written ones). Technique: the two units as
/// the module writes them, verified together, the program stood in for by
/// the build machine's `env`, as verify asks that it is there. Oracle:
/// `systemd-analyze verify`, and none of its complaints.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_the_print_service_s_unit_and_its_socket() {
    let mut image = atomos_modulekit::rootfs::Rootfs::new();
    atomos_modules::systemd::install(
        &mut image,
        atomos_modules::printing::ID,
        &atomos_modules::printing::service(devices(), 2),
    )
    .expect("its unit and its socket");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-printd-verify-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let mut paths = Vec::new();
    for unit in [PRINTD_UNIT, "atomos-printd.socket"] {
        let path = directory.join(unit);
        std::fs::write(
            &path,
            text(&image, &format!("/etc/systemd/system/{unit}")).replace(
                &format!("ExecStart={}\n", atomos_programs::PRINTD.path),
                "ExecStart=/usr/bin/env\n",
            ),
        )
        .expect("the unit");
        paths.push(path);
    }
    let argv = atomos_testkit::systemd::verify(&paths);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("systemd-analyze runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let complaints: Vec<&str> = said
        .lines()
        .filter(|line| {
            [
                "ignoring",
                "bad unit file setting",
                "fatal error",
                "unknown",
            ]
            .iter()
            .any(|complaint| line.to_ascii_lowercase().contains(complaint))
        })
        .collect();
    assert!(
        out.status.success() && complaints.is_empty(),
        "systemd-analyze verify:\n{said}"
    );
}

/// Requirement: a step the planner never writes -- one without the reach
/// it is handed -- is refused saying what it lacks, and lays nothing.
/// Technique: the one error partition of the step's inputs. Oracle: the
/// planner's step, which always hands the reach.
#[test]
fn a_step_the_planner_does_not_write_is_refused_with_its_reason() {
    use atomos_modulekit::module::Legacy as _;
    let sandbox = Recording::default();
    let mut image = common::image();
    let written = atomos_modulekit::written::Written::default();
    let mut build = atomos_modulekit::build::Build {
        image: &mut image,
        sources: &atomos_modulekit::sources::Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &written,
    };
    let step = atomos_modulekit::step::Step::new(
        atomos_modules::printing::ID,
        "Install the print service, its socket and its account",
        atomos_modulekit::limit::Limit::minutes(1),
    );
    let refused = atomos_modules::printing::Printing
        .run(&step, &mut build)
        .expect_err("refused");
    assert!(
        refused
            .to_string()
            .contains("a step with no reach in it, which the planner does not produce"),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(sandbox.commands(), Vec::<Vec<String>>::new());
}
