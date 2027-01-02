// SPDX-License-Identifier: Apache-2.0

//! The velocity brake as a project writes it (decision 0097): its limits,
//! carried to every machine that takes updates and said as a decision, and
//! a limit raised above atomos's default, a setting that weakens the
//! machine until the project acknowledges it. The findings on the project's
//! owners are `owners.rs`'s.

mod common;

use atomos_brake::class::Class;
use atomos_brake::limits::{Limit, Limits, Scope};
use atomos_config::error::Error;
use atomos_config::schema::Config;

use common::administrators::administrators;
use common::projects::on;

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

/// What of the brake holds `config` until it is acknowledged, as
/// `validate` says it.
fn holding(config: &Config) -> Option<atomos_config::warnings::Stop> {
    match atomos_config::warnings::acknowledged("gw.atomos.yaml", &config.clone().into()) {
        Ok(()) => None,
        Err(Error::Unacknowledged(unacknowledged)) => unacknowledged
            .stops()
            .map(|(_, stop)| stop)
            .find(|stop| stop.warning.id() == "brake-raised")
            .cloned(),
        Err(other) => panic!("{other:?}"),
    }
}

/// The field a finding that holds a configuration was raised at.
fn field(stopped: &atomos_config::warnings::Stop) -> &str {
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
