// SPDX-License-Identifier: Apache-2.0

//! `acknowledge`: the held findings the configuration knows it raises, each
//! by its identifier -- and its subject, where its entry raises once per
//! subject -- with the reason it builds anyway (Q-225,
//! [decision 0154](../../../../docs/decisions/0154-one-taxonomy-of-findings.md)).

use atomos_yaml::Spanned;
use serde::Deserialize;

use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// One finding acknowledged.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acknowledgement {
    /// The warning's identifier, as its page is named.
    pub warning: Spanned<String>,
    /// Which of the entry's findings it answers -- the pool, the network,
    /// the account its entry names as its subject: required where the
    /// entry has one, refused where it has none.
    #[serde(default)]
    pub subject: Option<Spanned<String>>,
    /// Why the configuration is right anyway: a sentence, required.
    pub because: Spanned<String>,
}

impl Described for Acknowledgement {
    const BLOCK: &'static Block = {
        let (warning, subject, because) = match None::<&Self> {
            Some(Self {
                warning,
                subject,
                because,
            }) => (Some(warning), Some(subject), Some(because)),
            None => (None, None, None),
        };
        &Block {
            name: "Acknowledgement",
            help: "One finding acknowledged.",
            closed: true,
            fields: &[
                Field::of(
                    warning,
                    "warning",
                    Kind::Identity,
                    Absence::Refused(
                        "the warning acknowledged; an acknowledgement of nothing says nothing",
                    ),
                    "The warning's identifier, as its page is named.",
                ),
                Field::of(
                    subject,
                    "subject",
                    Kind::Fact,
                    Absence::Nothing(
                        "none, where its warning is raised once at most, and refused there; \
                            refused where its warning is raised once for each pool, network, \
                            account, administrator, limit or thing the internet reaches: which of \
                            its findings the acknowledgement answers, as the warning's page names \
                            it (decision 0154)",
                    ),
                    "Which of the entry's findings it answers -- the pool, the network, the \
                        account its entry names as its subject: required where the entry has one, \
                        refused where it has none.",
                ),
                Field::of(
                    because,
                    "because",
                    Kind::Fact,
                    Absence::Refused(
                        "why the machine is right anyway; an acknowledgement without a reason is a \
                            dismissal",
                    ),
                    "Why the configuration is right anyway: a sentence, required.",
                ),
            ],
        }
    };
}
