// SPDX-License-Identifier: Apache-2.0

//! Who may reach whom, as a relation between two named networks.
//!
//! The user writes relations, never chains. Everything not written is denied,
//! and that is not a default that can be changed — there is no field for it,
//! because a firewall whose default is open is a firewall nobody can reason
//! about.
//!
//! This block governs **routing between networks**. Making a service on this
//! host reachable is a different thing and has exactly one expression:
//! `reachable_from` on the service. Two ways to open a port is one way too
//! many.

use serde::Deserialize;
use serde_saphyr::Spanned;

/// One directed relation between two networks.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// The source network.
    pub from: Spanned<String>,

    /// The destination network.
    pub to: Spanned<String>,

    /// What may pass.
    pub allow: Spanned<Allow>,
}

/// What a rule permits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Allow {
    /// Traffic is routed from the source network to the destination.
    ///
    /// This is the router case and it is directional: a network we run, out to
    /// a network we merely join. The reverse — letting a network we do not
    /// control reach one we do — is not expressible, by design.
    All,

    /// Nothing passes. Writing it changes nothing, and says so out loud where
    /// a reader would otherwise wonder whether the pair was forgotten.
    None,
}

// There is no level-one validation here on purpose. Both endpoints are names
// and `allow` is an enum the parser already constrains, so everything that can
// be wrong about a rule is a question about the file as a whole -- and that
// lives in `crate::coherence`.
