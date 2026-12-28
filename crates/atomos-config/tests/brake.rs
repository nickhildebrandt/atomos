// SPDX-License-Identifier: Apache-2.0

//! The velocity brake as a project writes it (decision 0097): its limits,
//! carried to every machine that takes updates and said as a decision; a
//! limit raised above atomos's default, and a large project of one owner
//! (decision 0097 as amended 2026-12-23), each a
//! setting that weakens the machine until the project acknowledges it.

mod common;

use std::fmt::Write as _;

use atomos_brake::class::Class;
use atomos_brake::limits::{Limit, Limits, Scope};
use atomos_config::error::Error;
use atomos_config::schema::Config;
use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope as Where};
use atomos_vault::administrator::{Administrator, Appointment, PrivateKey};

use common::projects::on;

/// The project's administrators, `names`, each with a key of their own,
/// holding `full` and admitted by the first.
fn administrators(names: &[&str]) -> String {
    appointed(
        &names
            .iter()
            .map(|name| (*name, Right::Full))
            .collect::<Vec<_>>(),
    )
}

/// The project's administrators, `appointed`, each with a key of their own,
/// holding the right named project-wide and admitted by the first.
fn appointed(appointed: &[(&str, Right)]) -> String {
    let names: Vec<&str> = appointed.iter().map(|(name, _)| *name).collect();
    let keys: Vec<PrivateKey> = names
        .iter()
        .map(|_| PrivateKey::generate().expect("a key"))
        .collect();
    let mut listed = String::from("administrators:\n");
    for ((name, right), key) in appointed.iter().zip(&keys) {
        let record = Administrator {
            name: (*name).to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-12".parse().expect("a day"),
            expires: "2027-12-12".parse().expect("a day"),
        };
        let appointment = Appointment {
            mail: format!("{name}@example.org"),
            external: false,
            rights: Grants::new(vec![Grant {
                right: *right,
                scope: Where::Project,
            }])
            .expect("grants"),
        };
        let signature = record
            .admitted_by(&keys[0], &appointment)
            .expect("signed")
            .to_string();
        let _ = write!(
            listed,
            "  - name: {name}\n    mail: {name}@example.org\n    key: {}\n    created: \
             2026-12-12\n    expires: 2027-12-12\n    rights:\n      - right: {right}\n    \
             admitted:\n      by: {}\n      signature: |\n",
            record.key, names[0]
        );
        for line in signature.lines() {
            listed += "        ";
            listed += line;
            listed += "\n";
        }
    }
    listed
}

/// The machine `gw`, which serves `lan` where `serving`, of a project of
/// `blocks`.
fn gw(blocks: &str, serving: bool) -> Result<Config, Error> {
    let (networks, file) = if serving {
        (
            "domain: office.example.com\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
        )
    } else {
        ("", "")
    };
    on(&format!("{networks}{blocks}"), file)
}

/// `gw` read and assembled, or why not, said.
fn gw_read(blocks: &str, serving: bool) -> Config {
    gw(blocks, serving).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What of the brake and its administrators holds `config` until it is
/// acknowledged, as `validate` says it.
fn holding(config: &Config) -> Option<atomos_config::warnings::Stopped> {
    match atomos_config::warnings::acknowledged("gw.atomos.yaml", config) {
        Ok(()) => None,
        Err(Error::Unacknowledged(unacknowledged)) => {
            unacknowledged.findings.into_iter().find(|stopped| {
                ["brake-raised", "sole-owner-at-organisation-scale"].contains(&stopped.warning.id())
            })
        }
        Err(other) => panic!("{other:?}"),
    }
}

/// The field a finding that holds a configuration was raised at.
fn field(stopped: &atomos_config::warnings::Stopped) -> &str {
    stopped
        .warning
        .at
        .as_ref()
        .map_or("", |(field, _)| field.as_str())
}

#[test]
fn a_machine_that_takes_updates_carries_the_project_s_limits_and_says_them() {
    let two = administrators(&["ada", "bert"]);
    let config = gw_read(
        &format!(
            "{two}brake:\n  administrator_grants: [2/h, 4/d]\n  project:\n    \
             deletions: [3/h]\n"
        ),
        false,
    );
    let published = config.published.as_ref().expect("it takes updates");
    assert_eq!(
        published.brake.of(Class::AdministratorGrants, Scope::Actor),
        Limit { hour: 2, day: 4 }
    );
    assert_eq!(
        published
            .brake
            .of(Class::AdministratorGrants, Scope::Project),
        Class::AdministratorGrants.default_limit(Scope::Project)
    );
    assert_eq!(
        published.brake.of(Class::Deletions, Scope::Actor),
        Class::Deletions.default_limit(Scope::Actor)
    );
    assert_eq!(published.brake.of(Class::Deletions, Scope::Project).hour, 3);
    let decided = atomos_config::decisions::derive(&config)
        .into_iter()
        .find(|decision| decision.about == "velocity brake")
        .expect("said");
    assert!(
        decided.decided.contains(
            "administrator grants at most 2/h and 4/d by one administrator, 6/h and 10/d by all, \
             administrator removals at most 5/h and 10/d by one administrator, 10/h and 20/d by \
             all"
        ),
        "{}",
        decided.decided
    );
    assert!(
        decided.because.ends_with(
            "under the project's brake block over atomos's standard limits (decision 0097)"
        ),
        "{}",
        decided.because
    );
    // No block: atomos's standard limits, said as such (rules.md, S-CLASS-9).
    let config = gw_read(&two, false);
    assert_eq!(
        config.published.as_ref().expect("it takes updates").brake,
        Limits::default()
    );
    let decided = atomos_config::decisions::derive(&config)
        .into_iter()
        .find(|decision| decision.about == "velocity brake")
        .expect("said");
    assert!(
        decided
            .because
            .ends_with("writes no brake limits: atomos's standard limits (decision 0097)"),
        "{}",
        decided.because
    );
    // A machine that takes no updates -- of a project that admits no
    // administrator -- has nothing that counts them.
    let config = gw_read("", false);
    assert!(
        atomos_config::decisions::derive(&config)
            .iter()
            .all(|decision| decision.about != "velocity brake")
    );
    assert!(holding(&config).is_none());
}

#[test]
fn a_brake_block_that_does_not_read_refuses_the_project_at_its_line() {
    let Err(Error::Invalid(refused)) = gw("brake:\n  deletions: [3/s]\n", false) else {
        panic!("refused");
    };
    assert_eq!(refused.field, "brake.deletions");
    assert_eq!(refused.location.line, 2);
    // The project's own limits, refused at theirs.
    let Err(Error::Invalid(refused)) = gw("brake:\n  project:\n    deletions: [3/s]\n", false)
    else {
        panic!("refused");
    };
    assert_eq!(refused.field, "brake.project.deletions");
    assert_eq!(refused.location.line, 3);
}

#[test]
fn a_limit_raised_above_its_default_weakens_every_machine_until_acknowledged() {
    let two = administrators(&["ada", "bert"]);
    let raised = format!("{two}brake:\n  device_admissions: [500/h, 1000/d]\n");
    let refused = holding(&gw_read(&raised, false)).expect("refused");
    assert_eq!(field(&refused), "brake.device_admissions");
    assert_eq!(refused.warning.id(), "brake-raised");
    assert_eq!(
        refused.warning.subject.as_deref(),
        Some("brake.device_admissions per hour")
    );
    // The hour's limit acknowledged alone: the day's, a limit of its own,
    // still holds.
    let unacknowledged = gw_read(&raised, false);
    let because = "the yearly rollout admits every pupil's tablet in a morning";
    let hour = common::acknowledging(
        &unacknowledged,
        "brake-raised",
        Some("brake.device_admissions per hour"),
        because,
    );
    let config = gw_read(&format!("{raised}acknowledge:\n{hour}"), false);
    let day = holding(&config).expect("the day's limit holds");
    assert_eq!(
        day.warning.subject.as_deref(),
        Some("brake.device_admissions per day")
    );
    // Acknowledged by the project, for each limit it raises: said with its
    // reason at every build.
    let acknowledged = format!(
        "{raised}acknowledge:\n{hour}{}",
        common::acknowledging(
            &unacknowledged,
            "brake-raised",
            Some("brake.device_admissions per day"),
            because,
        )
    );
    let config = gw_read(&acknowledged, false);
    assert!(holding(&config).is_none());
    let said = atomos_config::warnings::said(
        &config,
        atomos_config::caveats::derive(&config),
        Some(atomos_catalogue::Known::Configuration),
    );
    let raised: Vec<_> = said
        .iter()
        .filter(|said| said.warning.id() == "brake-raised")
        .collect();
    assert_eq!(raised.len(), 2, "{said:?}");
    assert!(raised.iter().all(|said| {
        said.because
            .as_deref()
            .is_some_and(|because| because.contains("tablet"))
    }));
    // Lowered, nothing is said.
    let lowered = format!("{two}brake:\n  device_admissions: [5/h, 10/d]\n");
    let config = gw_read(&lowered, false);
    assert!(
        atomos_config::caveats::derive(&config)
            .iter()
            .all(|warning| warning.id() != "brake-raised")
    );
}

/// The site of `people`, as a project's blocks declare it.
fn site_of(people: u32) -> String {
    format!("sites:\n  - name: hq\n    timezone: Europe/Berlin\n    people: {people}\n")
}

/// The finding of a sole owner `config` raises, if it raises one.
fn sole_owner(config: &Config) -> Option<atomos_config::warnings::Warning> {
    atomos_config::warnings::of_the_configuration(config)
        .into_iter()
        .find(|warning| warning.id() == "sole-owner-at-organisation-scale")
}

/// Partition by scale (the owner, 2026-12-23 02:48; decision 0097 as
/// amended): one owner of a household's router that keeps a pool, or of a
/// handful of people, is appropriate and raises nothing -- the router's own
/// data and the networks it serves never raise it.
#[test]
fn one_owner_of_a_household_or_a_handful_is_appropriate_and_said_nowhere() {
    let one = administrators(&["ada"]);
    let household = gw_read(&format!("{}{one}", site_of(4)), true);
    assert_eq!(household.scale.tier(), atomos_config::risk::Tier::Micro);
    assert_eq!(sole_owner(&household), None);
    assert!(holding(&household).is_none());
    let pooled = on(
        &format!(
            "domain: office.example.com\nnetworks:\n  - name: lan\n    range: \
             192.168.10.0/24\n    vlan: 10\n{}{one}",
            site_of(4)
        ),
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\npools:\n  \
         - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        path: /srv\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(sole_owner(&pooled), None);
    // A handful of people, a small office, an enterprise short of large:
    // still appropriate (the coordinator's ruling of 2026-12-23 on the
    // review's finding 5 -- the owner's "only where the infrastructure is
    // large").
    for people in [9, 49, 50, 249] {
        assert_eq!(
            sole_owner(&gw_read(&format!("{}{one}", site_of(people)), true)),
            None,
            "{people}"
        );
    }
}

/// Boundary and state transition: from 250 people -- large, as the European
/// Recommendation draws the line -- one owner is one finding of the
/// project, raised at its `administrators` line, critical, held until the
/// project acknowledges it; two owners raise nothing.
#[test]
fn one_owner_of_a_large_project_is_one_finding_of_the_project_until_acknowledged() {
    let one = administrators(&["ada"]);
    let large = format!("{}{one}", site_of(250));
    let refused = holding(&gw_read(&large, true)).expect("refused");
    assert_eq!(field(&refused), "administrators");
    assert!(refused.in_the_project, "acknowledged in the project's file");
    let warning = sole_owner(&gw_read(&large, true)).expect("raised");
    assert_eq!(warning.severity, Some(atomos_catalogue::Severity::Critical));
    assert!(
        warning.text.starts_with(
            "ada is the one administrator who holds `full` of a project of 250 people at its \
             sites and 1 machine -- large by the European Commission's measure"
        ),
        "{}",
        warning.text
    );
    let acknowledged = gw_read(
        &format!(
            "{large}acknowledge:\n{}",
            common::acknowledging(
                &gw_read(&large, true),
                "sole-owner-at-organisation-scale",
                None,
                "the second owner starts in January",
            )
        ),
        true,
    );
    assert!(holding(&acknowledged).is_none());
    // Its facts are the owner and the tier, never the counts: grown by a
    // hundred people, the acknowledgement still answers it (the review's
    // finding 3, scenario ii).
    let grown = format!("{}{one}", site_of(350));
    assert_eq!(
        sole_owner(&gw_read(&grown, true)).and_then(|raised| raised.digest()),
        warning.digest()
    );
    // Two owners: four eyes, and nothing to say.
    assert_eq!(
        sole_owner(&gw_read(
            &format!("{}{}", site_of(300), administrators(&["ada", "bert"])),
            true
        )),
        None
    );
    // A second administrator who holds no `full` is no second pair of eyes
    // a machine verifies (decision 0096): still one owner, still said.
    let scoped = appointed(&[("ada", Right::Full), ("bert", Right::Diagnostics)]);
    assert!(sole_owner(&gw_read(&format!("{}{scoped}", site_of(300)), true)).is_some());
    // No administrator at all: nothing of this.
    assert_eq!(sole_owner(&gw_read(&site_of(300), true)), None);
}

/// Metamorphic (Q-617, the owner's 02:48 words): what one machine serves or
/// keeps never changes the project's finding -- the same text and severity
/// on a machine that serves a network and on one that serves nothing.
#[test]
fn one_machine_s_exposure_neither_raises_nor_changes_the_project_s_finding() {
    let one = administrators(&["ada"]);
    let blocks = format!("{}{one}", site_of(300));
    let serving = sole_owner(&gw_read(&blocks, true)).expect("raised");
    let quiet = sole_owner(&gw_read(&blocks, false)).expect("raised");
    assert_eq!(serving.text, quiet.text);
    assert_eq!(serving.severity, quiet.severity);
}

/// A class's machines are its people's, counted as people (Q-617): a school
/// of a gateway and a class of tablets is judged by its headcount, never as
/// more machines than any number.
#[test]
fn a_class_of_devices_counts_by_its_people() {
    let one = administrators(&["ada"]);
    let school = |people: u32| {
        let project = format!(
            "{}{one}name: school\nmachines:\n  - name: gw\n    instances: one\n  - name: \
             tablet\n    instances: many\n",
            site_of(people)
        );
        common::projects::machine(&project, "gw", "")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    assert_eq!(school(6).scale.machines, 1);
    assert_eq!(sole_owner(&school(6)), None);
    assert!(sole_owner(&school(400)).is_some());
}

/// One finding per project, not per machine (the owner's 02:48 words): each
/// machine of a large project raises the same finding -- the same facts, by
/// their digest, at the project's line -- so that the project's one
/// acknowledgement answers it for all.
#[test]
fn a_large_project_s_machines_raise_its_one_finding_alike() {
    let one = administrators(&["ada"]);
    let project = format!(
        "{}{one}name: office\nmachines:\n  - name: gw\n    instances: one\n  - name: files\n    \
         instances: one\n",
        site_of(300)
    );
    let machine = |name: &str| {
        common::projects::machine(&project, name, "")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let (gw, files) = (machine("gw"), machine("files"));
    assert_eq!(gw.scale, files.scale);
    assert_eq!(gw.scale.machines, 2);
    let (raised_gw, raised_files) = (
        sole_owner(&gw).expect("raised"),
        sole_owner(&files).expect("raised"),
    );
    assert_eq!(raised_gw.digest(), raised_files.digest());
    assert_eq!(raised_gw.at, raised_files.at);
    assert!(atomos_config::warnings::of_the_project(&gw, &raised_gw));
}
