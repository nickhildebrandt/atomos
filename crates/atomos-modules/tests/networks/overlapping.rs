// SPDX-License-Identifier: Apache-2.0

//! The observer of overlaps (attack-r7-1, the routeleak review's finding
//! 7): what the build writes for `atomos-node observe-overlap` on a machine
//! whose way out a lease numbers and whose tunnel carries the other site's
//! network -- read back by the program's own reader, so that what the build
//! writes is what the program reads -- and its unit, which reads the
//! kernel's addresses and nothing else.

use atomos_config::schema::networks::OVERLAP_UNIT;
use atomos_config::schema::telemetry::PROGRAM;
use atomos_interface_name::InterfaceName;
use atomos_modulekit::module::Legacy as _;
use atomos_node::overlap::settings::{FILE, Settings};

use crate::common;
use crate::common::files::text;
use crate::common::units::directives;

/// Verifies: REQ-NET-848 -- the settings the build writes for Berlin's router -- its way
/// out leased from its provider, its link to Hamburg carrying `lan-ham` --
/// are what the program reads: the way out by its interface's name, the
/// link's tunnel with the network it carries; and the agent is laid where
/// its unit runs it. Technique: scenario, read back by the program's own
/// reader. Oracle: the configuration's one list of what tunnels carry
/// (`Config::carried`) and the one format both sides read.
#[test]
fn what_the_build_writes_for_a_leased_way_out_beside_a_tunnel_is_what_the_observer_reads() {
    let built = common::built_assembled(common::linked_router());
    let settings = Settings::read(&text(&built.image, FILE)).expect("the observer reads them");
    assert_eq!(
        settings,
        Settings {
            ways: vec![InterfaceName::new("uplink-ber")],
            carried: vec![(
                InterfaceName::new("ber-ham"),
                "192.168.20.0/24".parse().expect("a prefix")
            )],
        }
    );
    assert!(text(&built.image, FILE).starts_with("# Written by atomos"));
    let registry = atomos_modules::registry().expect("it registers");
    assert!(
        registry
            .runs(&built.config)
            .iter()
            .any(|runs| runs.program.path == PROGRAM),
        "atomos-node is laid where it observes"
    );
}

/// Verifies: the observer of overlaps runs as a user of the moment, with
/// netlink and local sockets its only address families -- the kernel's
/// addresses, and systemd and the journal told -- no address of IP's, no
/// capability, watched by systemd and started again when it fails, its
/// memory bounded. Technique: scenario over the rendered unit. Oracle: the
/// unit's contract (one job and least privilege, CONTRIBUTING §12b): what
/// reads the addresses, which any process may, needs nothing more.
#[test]
fn the_observer_of_overlaps_reads_the_kernel_s_addresses_and_reaches_nothing_else() {
    let built = common::built_assembled(common::linked_router());
    let unit = text(&built.image, &format!("/etc/systemd/system/{OVERLAP_UNIT}"));
    let said = directives(&unit);
    for (key, value) in [
        ("ExecStart", format!("{PROGRAM} observe-overlap")),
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
        "the machine's own addresses: {unit}"
    );
}

/// Verifies: nothing of the observer of overlaps is written where no way
/// out is leased beside a tunnel -- Hamburg's router, its way out at the
/// address its file fixes; a router with no tunnel. Technique: partition
/// over the way out's addressing and the tunnels. Oracle: the ruling (a
/// network learnt at run time is the one only a run can judge).
#[test]
fn neither_a_fixed_way_out_nor_a_machine_without_a_tunnel_observes() {
    let mut hamburg = common::linked_router();
    for network in &mut hamburg.networks {
        if network.name.value == "uplink-ber" {
            network.address.value = atomos_config::schema::networks::Addressing::Fixed(
                "198.51.100.20/24".parse().expect("an address"),
            );
        }
    }
    for config in [hamburg, common::neighbouring_router()] {
        assert!(config.observed_for_overlap().is_none());
        assert!(
            atomos_modules::networks::overlapping(&config)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .is_none()
        );
        let steps = atomos_modules::networks::Networks
            .steps(&config, &atomos_modulekit::material::Generated::default())
            .expect("planned");
        assert!(
            steps
                .iter()
                .all(|step| !step.inputs.contains_key("overlapped")),
            "{steps:#?}"
        );
    }
}

/// Verifies: a way out whose name is no interface's -- `all`, which the
/// kernel reserves for every interface's settings -- is refused by name,
/// never written for the observer to read. Technique: error guessing on
/// the way out's name. Oracle: the one reader of a network card's name, as
/// the observer reads its settings.
#[test]
fn a_way_out_whose_name_is_no_interface_s_is_refused_by_name() {
    let mut config = common::linked_router();
    for network in &mut config.networks {
        if network.name.value == "uplink-ber" {
            network.name.value = "all".to_owned();
        }
    }
    let refused = atomos_modules::networks::overlapping(&config).expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("\"all\", a way out a lease numbers, is no interface's name: `all`"),
        "{said}"
    );
}

/// Verifies: a step the planner does not write -- settings the program
/// would refuse -- is refused by the build before an image carries it.
/// Technique: error guessing. Oracle: the program's own reader.
#[test]
fn settings_the_observer_of_overlaps_would_refuse_are_refused_by_the_build() {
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
        "Observe uplink",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("overlapped", "way uplink\n");
    let refused = atomos_modules::networks::Networks
        .run(&step, &mut build)
        .expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(said.contains("are ones it refuses"), "{said}");
    assert!(said.contains("no way out and no prefix carried"), "{said}");
    assert!(!build.image.exists(FILE));
}

/// Verifies: D-20261230-0038-3 (a new unit brings its own confinement
/// profile), M4.9 -- the observer of overlaps runs under its own `AppArmor`
/// profile, enforced: its unit names the profile and starts after the one
/// loader of every enforced profile (oneprofileloader), its settings are a path it cannot start without, and the
/// profile, compiled from its manifest, lets it read them and speak
/// netlink and local sockets, with no capability; the claims ask the
/// profile enforced and hold no debt row for the unit. Technique: scenario
/// over the rendered unit, its profile and the machine's claims. Oracle:
/// the claims' own list (`atomos_config::expectations::ENFORCED`) and
/// `systemd.exec(5)` (`AppArmorProfile=` without `-`).
#[test]
fn the_observer_of_overlaps_runs_under_its_own_profile_enforced() {
    use atomos_config::expectations::{Check, ENFORCED, UNPROFILED, derive, profiles_loader_unit};
    let built = common::built_assembled(common::linked_router());
    let unit = text(&built.image, &format!("/etc/systemd/system/{OVERLAP_UNIT}"));
    let profile = OVERLAP_UNIT.trim_end_matches(".service");
    let loader = profiles_loader_unit();
    for line in [
        format!("AppArmorProfile={profile}"),
        format!("Wants={loader}"),
        format!("After={loader}"),
        format!("ReadOnlyPaths={FILE}"),
    ] {
        assert!(unit.lines().any(|said| said == line), "{line}: {unit}");
    }
    let rules = text(&built.image, &format!("/etc/apparmor.d/{profile}"));
    for rule in [
        format!("profile \"{profile}\" {{"),
        format!("  {FILE} r,"),
        "  network netlink raw,".to_owned(),
        "  network unix dgram,".to_owned(),
    ] {
        assert!(rules.lines().any(|said| said == rule), "{rule}: {rules}");
    }
    assert!(
        !rules
            .lines()
            .any(|said| said.trim_start().starts_with("capability")),
        "{rules}"
    );
    assert!(ENFORCED.contains(&OVERLAP_UNIT));
    assert!(UNPROFILED.iter().all(|debt| debt.unit != OVERLAP_UNIT));
    let claims = derive(&built.config);
    let enforced = claims
        .iter()
        .find(|claim| claim.id == format!("hardening:apparmor/enforced/{profile}"))
        .expect("its profile is claimed enforced");
    assert_eq!(
        enforced.check,
        Check::ProfileEnforced {
            profile: profile.to_owned()
        }
    );
}

/// Verifies: M4.9, REQ-NET-848 -- the observer of overlaps is an enforced
/// unit where it runs: `enforced_on`, which reads the parts of the
/// confined daemons an enforced unit comes from, names it as the whole
/// list of what the machine claims does. Technique: scenario, Berlin's
/// router beside its neighbour, which observes nothing. Oracle: the enforced units
/// among every unit the machine claims (`claimed`).
#[test]
fn the_observer_of_overlaps_is_enforced_as_every_claimed_unit_says() {
    use atomos_config::expectations::{ENFORCED, claimed, enforced_on};

    let among_claimed = |config: &atomos_config::schema::Config| -> Vec<String> {
        claimed(config)
            .into_iter()
            .filter(|unit| ENFORCED.contains(&unit.as_str()))
            .collect()
    };
    let berlin = common::linked_router();
    assert!(enforced_on(&berlin).iter().any(|unit| unit == OVERLAP_UNIT));
    assert_eq!(enforced_on(&berlin), among_claimed(&berlin));
    let neighbour = common::neighbouring_router();
    assert!(
        !enforced_on(&neighbour)
            .iter()
            .any(|unit| unit == OVERLAP_UNIT)
    );
    assert_eq!(enforced_on(&neighbour), among_claimed(&neighbour));
}
