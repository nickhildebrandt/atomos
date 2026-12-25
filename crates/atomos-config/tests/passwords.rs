// SPDX-License-Identifier: Apache-2.0

//! The password policy as a project writes it (decision 0270): its one
//! field read and refused at the project file's line, the standard written
//! turned away, a minimum below the standard a finding of the project's
//! file, which the project acknowledges for every machine -- and, until the
//! login's wiring holds it, every written policy said as not built yet.

mod common;

use atomos_config::error::Error;
use atomos_config::schema::Config;

use common::projects::on;

/// The machine `gw` of a project of `blocks`.
fn of_a_project(blocks: &str) -> Result<Config, Error> {
    on(blocks, "")
}

/// The finding `id` that holds `config` until it is acknowledged.
fn held_by_the_policy(config: &Config, id: &str) -> Option<atomos_config::warnings::Stopped> {
    match atomos_config::warnings::acknowledged("gw.atomos.yaml", config) {
        Ok(()) => None,
        Err(Error::Unacknowledged(unacknowledged)) => unacknowledged
            .findings
            .into_iter()
            .find(|stopped| stopped.warning.id() == id),
        Err(other) => panic!("{other:?}"),
    }
}

/// Verifies: REQ-LOGIN-6. Technique: boundary, partition. Oracle: specification.
#[test]
fn a_minimum_out_of_range_or_the_standard_itself_is_refused_at_the_project_s_line() {
    for (written, says) in [
        ("7", "8 to 64"),
        ("65", "8 to 64"),
        ("15", "the standard written"),
    ] {
        let Err(Error::Invalid(refused)) =
            of_a_project(&format!("passwords:\n  minimum_length: {written}\n"))
        else {
            panic!("{written} refused");
        };
        assert_eq!(refused.field, "passwords.minimum_length");
        assert_eq!(refused.location.line, 2);
        assert!(
            refused.expected.contains(says) || refused.problem.contains(says),
            "{written}: {refused:?}"
        );
    }
}

/// Verifies: REQ-LOGIN-29, REQ-LOGIN-7. Technique: partition, state-transition.
/// Oracle: specification.
#[test]
fn a_stricter_minimum_is_taken_and_said_unbuilt_until_the_login_holds_it() {
    let written = "passwords:\n  minimum_length: 20\n";
    let config = of_a_project(written).expect("taken");
    assert_eq!(
        config
            .passwords
            .as_ref()
            .map(|passwords| passwords.policy().minimum()),
        Some(20)
    );
    assert!(held_by_the_policy(&config, "passwords-below-standard").is_none());
    // Nothing on the machine holds it yet (M6.29): said at the project's
    // line, held, and acknowledged there once.
    let unbuilt = held_by_the_policy(&config, "unbuilt-password-policy").expect("held");
    assert!(unbuilt.in_the_project, "{unbuilt:?}");
    assert_eq!(
        unbuilt
            .warning
            .at
            .as_ref()
            .map(|(field, location)| (field.as_str(), location.line)),
        Some(("passwords.minimum_length", 2))
    );
    assert!(
        unbuilt
            .warning
            .text
            .starts_with("passwords is not built yet: "),
        "{unbuilt:?}"
    );
    let acknowledged = format!(
        "{written}acknowledge:\n  - warning: unbuilt-password-policy\n    digest: {}\n    because: \
         the minimum is held once the login daemon is in the images\n",
        unbuilt.warning.digest().expect("a held finding's")
    );
    let config = of_a_project(&acknowledged).expect("read");
    assert!(held_by_the_policy(&config, "unbuilt-password-policy").is_none());
    // No block: no policy written, the standard's, and nothing said.
    let config = of_a_project("").expect("taken");
    assert!(config.passwords.is_none());
    assert!(
        atomos_config::unbuilt::derive(&config)
            .iter()
            .all(|part| part.about != "passwords")
    );
}

/// Verifies: REQ-LOGIN-7. Technique: partition, state-transition. Oracle: specification.
#[test]
fn a_minimum_below_the_standard_holds_every_machine_until_the_project_acknowledges_it() {
    let lowered = "passwords:\n  minimum_length: 8\n";
    let refused = held_by_the_policy(
        &of_a_project(lowered).expect("read"),
        "passwords-below-standard",
    )
    .expect("held");
    // Said of the project's file, at its line, and acknowledged there.
    assert!(refused.in_the_project, "{refused:?}");
    assert_eq!(
        refused
            .warning
            .at
            .as_ref()
            .map(|(field, location)| (field.as_str(), location.line)),
        Some(("passwords.minimum_length", 2))
    );
    let acknowledged = format!(
        "{lowered}acknowledge:\n  - warning: passwords-below-standard\n    digest: {}\n    \
         because: every login asks a security key as well\n",
        refused.warning.digest().expect("a held finding's")
    );
    let config = of_a_project(&acknowledged).expect("read");
    assert!(held_by_the_policy(&config, "passwords-below-standard").is_none());
    let said = atomos_config::warnings::said(
        &config,
        atomos_config::caveats::derive(&config),
        Some(atomos_catalogue::Known::Configuration),
    );
    assert!(
        said.iter().any(|said| {
            said.warning.id() == "passwords-below-standard"
                && said
                    .because
                    .as_deref()
                    .is_some_and(|because| because.contains("security key"))
        }),
        "{said:?}"
    );
}
