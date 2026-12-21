// SPDX-License-Identifier: Apache-2.0

//! The velocity brake as a project writes it (decision 0097): its limits,
//! carried to every machine that takes updates and said as a decision; a
//! limit raised above atomos's default, and a project of one administrator
//! that is no small one, each a setting that weakens the machine until the
//! project acknowledges it.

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
    gw(blocks, serving).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

/// What of the brake and its administrators holds `config` until it is
/// acknowledged, as `validate` says it.
fn holding(config: &Config) -> Option<atomos_config::warnings::Stopped> {
    match atomos_config::warnings::acknowledged("gw.atomos.yaml", config) {
        Ok(()) => None,
        Err(Error::Unacknowledged(unacknowledged)) => {
            unacknowledged.findings.into_iter().find(|stopped| {
                ["brake-raised", "single-administrator"].contains(&stopped.warning.id())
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
    assert!(decided.because.contains("the project's brake block"));
    // No block: atomos's defaults, said as such.
    let config = gw_read(&two, false);
    assert_eq!(
        config.published.as_ref().expect("it takes updates").brake,
        Limits::default()
    );
    let decided = atomos_config::decisions::derive(&config)
        .into_iter()
        .find(|decision| decision.about == "velocity brake")
        .expect("said");
    assert!(decided.because.contains("atomos's defaults"));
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
    let hour = "  - warning: brake-raised\n    subject: brake.device_admissions per hour\n    \
                because: the yearly rollout admits every pupil's tablet in a morning\n";
    let config = gw_read(&format!("{raised}acknowledge:\n{hour}"), false);
    let day = holding(&config).expect("the day's limit holds");
    assert_eq!(
        day.warning.subject.as_deref(),
        Some("brake.device_admissions per day")
    );
    // Acknowledged by the project, for each limit it raises: said with its
    // reason at every build.
    let acknowledged = format!(
        "{raised}acknowledge:\n{hour}  - warning: brake-raised\n    subject: \
         brake.device_admissions per day\n    because: the yearly rollout admits every pupil's \
         tablet in a morning\n"
    );
    let config = gw_read(&acknowledged, false);
    assert!(holding(&config).is_none());
    let said = atomos_config::warnings::said(
        &config,
        atomos_config::caveats::derive(&config),
        Some(atomos_config::warnings::Known::Configuration),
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

#[test]
fn one_administrator_of_a_machine_that_serves_a_network_is_warned_of_until_acknowledged() {
    let one = administrators(&["ada"]);
    let refused = holding(&gw_read(&one, true)).expect("refused");
    assert_eq!(field(&refused), "administrators");
    assert_eq!(refused.warning.id(), "single-administrator");
    let config = gw_read(
        &format!(
            "{one}acknowledge:\n  - warning: single-administrator\n    because: a one-person \
             shop\n"
        ),
        true,
    );
    assert!(holding(&config).is_none());
    let warning = atomos_config::caveats::derive(&config)
        .into_iter()
        .find(|warning| warning.id() == "single-administrator")
        .expect("said");
    assert!(
        warning.text.starts_with(
            "ada is the project's one administrator who holds `full`, and this machine weighs: it \
             serves lan"
        ),
        "{}",
        warning.text
    );
    // Hosting services weighs alike.
    let hosting = on(
        &format!(
            "networks:\n  - name: home\n    internet: outbound\n    range: 192.168.1.0/24\n{one}"
        ),
        "networks:\n  - network: home\nservices:\n  - name: wiki\n    command: [/usr/sbin/nginx]\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let warning = atomos_config::caveats::derive(&hosting)
        .into_iter()
        .find(|warning| warning.id() == "single-administrator")
        .expect("said");
    assert!(
        warning.text.contains("it hosts services"),
        "{}",
        warning.text
    );
    // A service the internet reaches weighs as the risk analysis weighs it.
    let reached = on(
        &format!("networks:\n  - name: uplink\n    internet: exposed\n{one}"),
        "networks:\n  - network: uplink\nservices:\n  - name: web\n    command: \
         [/usr/sbin/nginx]\n    ports: [tcp/443]\n    reachable_from: [uplink]\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let warning = atomos_config::caveats::derive(&reached)
        .into_iter()
        .find(|warning| warning.id() == "single-administrator")
        .expect("said");
    assert!(
        warning
            .text
            .contains("the internet reaches service web, which this file asked for on tcp/443"),
        "{}",
        warning.text
    );
    // Two owners: four eyes, and nothing to say.
    assert!(holding(&gw_read(&administrators(&["ada", "bert"]), true)).is_none());
    // A second administrator who holds no `full` is no second pair of eyes
    // a machine verifies (decision 0096): still one owner, still said.
    let scoped = appointed(&[("ada", Right::Full), ("bert", Right::Diagnostics)]);
    let refused = holding(&gw_read(&scoped, true)).expect("refused");
    assert_eq!(field(&refused), "administrators");
    // One administrator of a small machine that serves nobody: nothing.
    assert!(holding(&gw_read(&one, false)).is_none());
    // No administrator at all: nothing of this.
    assert!(holding(&gw_read("", true)).is_none_or(|refused| field(&refused) != "administrators"));
}

#[test]
fn one_administrator_of_a_class_of_devices_is_warned_of() {
    let one = administrators(&["ada"]);
    let project = format!(
        "{one}name: school\nmachines:\n  - name: gw\n    instances: one\n  - name: tablet\n    \
         instances: many\n"
    );
    let config = common::projects::machine(&project, "gw", "")
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let warning = atomos_config::caveats::derive(&config)
        .into_iter()
        .find(|warning| warning.id() == "single-administrator")
        .expect("said");
    assert!(
        warning
            .text
            .contains("the project has more than 10 machines"),
        "{}",
        warning.text
    );
}
