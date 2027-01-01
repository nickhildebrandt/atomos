// SPDX-License-Identifier: Apache-2.0

//! A machine refused for the parts nothing builds yet that a file of its
//! project asks for, every finding of it said before them
//! (D-20261226-1701; the review of unbuiltfields, finding 1).

use std::collections::BTreeSet;

use anyhow::Error;
use atomos_config::warnings::{Said, Warning};

use super::{Assembled, Machine, Resolution};

/// A machine refused for the parts nothing builds yet that a file of its
/// project asks for, with every finding of the machine before them
/// (D-20261226-1701; the review of unbuiltfields, finding 1): what a
/// person mends in one pass. The findings that do not stop the command
/// are handed back, for the command to say them as it says a machine's
/// findings -- `validate` once each of the project's lines in a run, and
/// in its SARIF report ([`crate::validate`]); any other command as it
/// fails ([`super::failed`]) -- and those that do stop it are refused before the
/// parts (decision 0154).
#[derive(Debug, thiserror::Error)]
#[error("refused for parts nothing builds yet, after its findings")]
pub(crate) struct NotBuilt {
    /// The machine, assembled, where one is refused; none where every
    /// machine of the project is, each one's findings in `told`.
    pub(crate) config: Option<Box<atomos_config::schema::Config>>,
    /// Each finding of it that does not stop the command, acknowledged or
    /// not -- of each machine, a finding of the project's lines once.
    pub(crate) told: Vec<Said>,
    /// The findings that stop it, and after them the parts not built.
    #[source]
    pub(crate) refusal: atomos_config::error::Error,
}

/// The refusal of every part not built a file of the project asks for,
/// `unbuilt`, after every finding of the machine `config` its file
/// `display` describes ([`NotBuilt`]).
pub(super) fn findings_before(
    display: &str,
    config: atomos_config::expectations::Claimed,
    unbuilt: atomos_config::error::Error,
) -> Error {
    let (told, refusal) = heard([(display, &config)], unbuilt);
    NotBuilt {
        config: Some(Box::new(config.into_config())),
        told,
        refusal,
    }
    .into()
}

/// The refusal of every part not built a file of the project asks for,
/// `unbuilt`, after every finding of each of its machines, `machines`: each
/// one's file as it is said beside its configuration ([`NotBuilt`]; the
/// review of unbuiltfields' fix round 3, finding 1).
pub(super) fn every_finding_before<'c>(
    machines: impl IntoIterator<Item = (&'c str, &'c atomos_config::expectations::Claimed)>,
    unbuilt: atomos_config::error::Error,
) -> Error {
    let (told, refusal) = heard(machines, unbuilt);
    NotBuilt {
        config: None,
        told,
        refusal,
    }
    .into()
}

/// What `machines` -- each one's file as it is said beside its
/// configuration -- raise, before `unbuilt`: each finding that does not
/// stop a command, and the refusal, the findings that do stop one and after
/// them `unbuilt`. A finding of the project's lines, which each machine
/// raises, is in either once, as `validate` says it once in a run.
fn heard<'c>(
    machines: impl IntoIterator<Item = (&'c str, &'c atomos_config::expectations::Claimed)>,
    unbuilt: atomos_config::error::Error,
) -> (Vec<Said>, atomos_config::error::Error) {
    use atomos_config::error::Error as Refused;
    type Key = (&'static str, Option<String>, Option<String>);
    let key =
        |warning: &Warning| -> Key { (warning.id(), warning.subject.clone(), warning.digest()) };
    let (mut told_once, mut stopped_once) = (BTreeSet::<Key>::new(), BTreeSet::<Key>::new());
    let mut told: Vec<Said> = Vec::new();
    let mut held: Vec<Refused> = Vec::new();
    for (display, config) in machines {
        told.extend(
            atomos_config::warnings::said(
                config,
                atomos_config::warnings::of_the_configuration(config),
                None,
            )
            .into_iter()
            .filter(|said| !atomos_config::warnings::stops(said))
            .filter(|said| {
                !atomos_config::warnings::of_the_project(config, &said.warning)
                    || told_once.insert(key(&said.warning))
            }),
        );
        if let Err(mut stopped) = atomos_config::warnings::unanswered(display, config) {
            stopped
                .findings
                .retain(|stop| !stop.in_the_project || stopped_once.insert(key(&stop.warning)));
            if !stopped.findings.is_empty() {
                held.push(Refused::Unacknowledged(stopped));
            }
        }
    }
    let refusal = if held.is_empty() {
        unbuilt
    } else {
        Refused::several(Refused::Refusals(held), vec![unbuilt])
    };
    (told, refusal)
}

impl Resolution {
    /// Every machine of the project, assembled ([`Resolution::assembled`]),
    /// in its order.
    ///
    /// # Errors
    ///
    /// As [`Resolution::assembled`], and a part not built that a file of
    /// the project asks for, after every finding of every machine
    /// ([`NotBuilt`]).
    pub(crate) fn machines(&self) -> Result<&[Machine], Error> {
        let assembled = self.assembled()?;
        let Some(unbuilt) = assembled.not_built() else {
            return Ok(&assembled.machines);
        };
        // Refused for parts not built, after every finding of every machine
        // (the review of unbuiltfields' fix round 3, finding 1).
        let written = self.written()?;
        Err(every_finding_before(
            assembled
                .machines
                .iter()
                .zip(&written.of_entry)
                .map(|(machine, &file)| (written.files[file].display.as_str(), &machine.config)),
            unbuilt,
        ))
    }
}

impl Assembled {
    /// The refusal of every part not built the project's files ask for:
    /// none where they ask for none.
    pub(super) fn not_built(&self) -> Option<atomos_config::error::Error> {
        atomos_config::error::Error::every(
            self.unbuilt
                .iter()
                .cloned()
                .map(atomos_config::error::Error::from)
                .collect(),
        )
    }
}
