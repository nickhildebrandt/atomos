// SPDX-License-Identifier: Apache-2.0

//! `acknowledge`: the held findings the configuration knows it raises, each
//! by its identifier -- and its subject, where its entry raises once per
//! subject -- with the reason it builds anyway (Q-225,
//! [decision 0154](../../../../docs/decisions/0154-one-taxonomy-of-findings.md)).

use atomos_yaml::Spanned;
use serde::Deserialize;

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
