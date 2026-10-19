// SPDX-License-Identifier: Apache-2.0

//! `acknowledge`: the warnings the configuration knows it raises, each by its
//! identifier and with the reason it builds anyway (Q-225,
//! [decision 0042](../../../../docs/decisions/0042-the-warnings-catalogue.md)).

use serde::Deserialize;

use serde_saphyr::Spanned;

/// One warning acknowledged.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acknowledgement {
    /// The warning's identifier, as its page is named.
    pub warning: Spanned<String>,
    /// Why the configuration is right anyway: a sentence, required.
    pub because: Spanned<String>,
}
