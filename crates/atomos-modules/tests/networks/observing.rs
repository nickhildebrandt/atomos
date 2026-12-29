// SPDX-License-Identifier: Apache-2.0

//! The observer of the networks kept apart (research network-isolation
//! §6.1, roadmap M5.74): what the build writes for `atomos-node
//! observe-isolation` on a client of a network a machine of its project
//! provides and keeps apart -- read back by the program's own reader, so
//! that what the build writes is what the program reads -- and its unit,
//! which reads the kernel's neighbour table and nothing else.

use atomos_config::schema::networks::OBSERVER_UNIT;
use atomos_config::schema::telemetry::PROGRAM;
use atomos_modulekit::module::Legacy as _;
use atomos_node::isolation::settings::{FILE, Kept, Settings};

use crate::common;
use crate::common::files::text;
use crate::common::units::directives;

/// Where the unit is written.
fn observer_unit() -> String {
    format!("/etc/systemd/system/{OBSERVER_UNIT}")
}

/// Verifies: the settings the build writes for a client of `lan` are what
/// the program reads -- the network by its interface's name, the
/// provider's address the project tells the client -- and the program is
/// laid where its unit runs it. Technique: scenario, read back by the
/// program's own reader. Oracle: research §6.1 (the provider's address the
/// rule judges by) and the one format both sides read.
#[test]
fn what_the_build_writes_for_a_client_kept_apart_is_what_the_observer_reads() {
    let built = common::built_assembled(common::the_router_s_neighbour());
    let settings = Settings::read(&text(&built.image, FILE)).expect("the observer reads them");
    assert_eq!(
        settings,
        Settings {
            networks: vec![Kept {
                network: "lan".to_owned(),
                providers: vec!["192.168.10.1".parse().expect("an address")],
                answers: Vec::new(),
            }],
        }
    );
    let registry = atomos_modules::registry().expect("it registers");
    assert!(
        registry
            .runs(&built.config)
            .iter()
            .any(|runs| runs.program.path == PROGRAM),
        "atomos-node is laid where it observes"
    );
    assert!(text(&built.image, FILE).starts_with("# Written by atomos"));
}

/// Verifies: the observer runs as a user of the moment, with netlink and
/// local sockets its only address families -- the kernel's table, and
/// systemd and the journal told -- no address of IP's, no capability, watched by
/// systemd and started again when it fails, its memory bounded. Technique:
/// scenario over the rendered unit. Oracle: the unit's contract (one job
/// and least privilege, CONTRIBUTING §12b): what reads the neighbour table,
/// which any process may, needs nothing more.
#[test]
fn the_observer_reads_the_kernel_s_table_and_reaches_nothing_else() {
    let built = common::built_assembled(common::the_router_s_neighbour());
    let unit = text(&built.image, &observer_unit());
    let said = directives(&unit);
    for (key, value) in [
        ("ExecStart", format!("{PROGRAM} observe-isolation")),
        ("Type", "notify".to_owned()),
        ("WatchdogSec", "3min".to_owned()),
        ("DynamicUser", "yes".to_owned()),
        ("RestrictAddressFamilies", "AF_UNIX AF_NETLINK".to_owned()),
        ("IPAddressDeny", "any".to_owned()),
        ("MemoryMax", "32M".to_owned()),
        ("WantedBy", "multi-user.target".to_owned()),
    ] {
        assert_eq!(said.get(key), Some(&value), "{key} in:\n{unit}");
    }
    assert!(
        unit.lines()
            .filter_map(|line| line.strip_prefix("CapabilityBoundingSet="))
            .all(str::is_empty),
        "{unit}"
    );
    assert!(
        !unit.contains("PrivateNetwork=yes"),
        "the machine's own table: {unit}"
    );
}

/// Verifies: nothing of the observer is written where no network is kept
/// apart by its provider -- the provider itself, a machine on its own --
/// and a router laying no observer lays no agent for it. Technique:
/// partition over the machine's place on the network. Oracle: research
/// §6.1 (the observer is on every atomos machine on a network kept apart,
/// a client of it).
#[test]
fn neither_the_provider_nor_a_machine_alone_observes() {
    for config in [common::neighbouring_router(), common::alone("")] {
        assert!(config.observed_apart().is_empty());
        let steps = atomos_modules::networks::Networks
            .steps(&config, &atomos_modulekit::material::Generated::default())
            .expect("planned");
        assert!(
            steps
                .iter()
                .all(|step| !step.inputs.contains_key("observed")),
            "{steps:#?}"
        );
    }
}

/// Verifies: a step the planner does not write -- settings the program
/// would refuse -- is refused by the build before an image carries it.
/// Technique: error guessing. Oracle: the program's own reader.
#[test]
fn settings_the_observer_would_refuse_are_refused_by_the_build() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::step::Step;
    let sandbox = common::sandboxes::Recording::default();
    let mut image = common::image();
    let written = atomos_modulekit::written::Written::default();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &written,
    };
    let step = Step::new(
        atomos_modules::networks::ID,
        "Observe lan",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("observed", "network lan\n");
    let refused = atomos_modules::networks::Networks
        .run(&step, &mut build)
        .expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(said.contains("are ones it refuses"), "{said}");
    assert!(
        said.contains("a network without its provider's address"),
        "{said}"
    );
    assert!(!build.image.exists(FILE));
}

/// Verifies: the observer's unit scores under the ceiling its claim holds
/// the booted machine to. Technique: measurement by the oracle. Oracle:
/// `systemd-analyze security --offline`.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_observer_under_its_ceiling() {
    use atomos_config::expectations::ISOLATION_EXPOSURE;
    let built = common::built_assembled(common::the_router_s_neighbour());
    let temporary = tempfile::Builder::new()
        .prefix("atomos-node-isolation-unit-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    let units = root.join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    std::fs::write(
        units.join(OBSERVER_UNIT),
        text(&built.image, &observer_unit()),
    )
    .expect("the unit");
    let program = root.join(&PROGRAM[1..]);
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
    std::fs::write(&program, b"").expect("the program");
    let out = atomos_testkit::run::command("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={ISOLATION_EXPOSURE}"))
        .arg(OBSERVER_UNIT)
        .env("LANG", "C")
        .output()
        .expect("systemd-analyze runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
    assert!(out.status.success(), "over {ISOLATION_EXPOSURE}: {score}");
    eprintln!("{score}");
}

/// Verifies: a provider's address the project names that is no IP address
/// is refused by name, never written for the observer to read. Technique:
/// error guessing on the address the project hands the client. Oracle: the
/// settings' format, an address of either family for each provider.
#[test]
fn a_provider_s_address_that_is_no_address_is_refused_by_name() {
    let mut config = common::the_router_s_neighbour();
    let network = config
        .networks
        .iter_mut()
        .find(|network| network.kept_apart_by_its_provider && network.named_by.is_some())
        .expect("a network kept apart, named by its provider");
    if let Some(named_by) = network.named_by.as_mut() {
        named_by.resolver = "gateway".to_owned();
    }
    let refused = atomos_modules::networks::observed(&config).expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("\"gateway\", the provider's address on lan, is no IP address"),
        "{said}"
    );
}

/// Verifies: a provider's hardware address the project hands the client
/// that is no hardware address is refused by name, never written for the
/// observer to judge by. Technique: error guessing on the address the
/// project hands the client. Oracle: the settings' format, six hexadecimal
/// pairs after `answers`.
#[test]
fn a_provider_s_hardware_address_that_is_none_is_refused_by_name() {
    let mut config = common::the_router_s_neighbour();
    let network = config
        .networks
        .iter_mut()
        .find(|network| network.kept_apart_by_its_provider && network.named_by.is_some())
        .expect("a network kept apart, named by its provider");
    if let Some(named_by) = network.named_by.as_mut() {
        named_by.hardware = Some("52:54:00:00:10".to_owned());
    }
    let refused = atomos_modules::networks::observed(&config).expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains(
            "\"52:54:00:00:10\", the provider's hardware address on lan, is no hardware address"
        ),
        "{said}"
    );
}

/// Verifies: where the project names the provider's socket by its hardware
/// address, the observer is told it after `answers`, and judges by it alone.
/// Technique: scenario, read back by the program's own reader. Oracle: the
/// brief's provider set -- any address the build knows it answers with.
#[test]
fn a_provider_s_named_hardware_address_is_told_to_the_observer() {
    let mut config = common::the_router_s_neighbour();
    if let Some(named_by) = config
        .networks
        .iter_mut()
        .find(|network| network.kept_apart_by_its_provider)
        .and_then(|network| network.named_by.as_mut())
    {
        named_by.hardware = Some("52:54:00:00:10:01".to_owned());
    }
    let settings = atomos_modules::networks::observed(&config)
        .expect("observed")
        .expect("a network kept apart");
    assert_eq!(
        settings.written(),
        "network lan 192.168.10.1 answers 52:54:00:00:10:01\n"
    );
}
