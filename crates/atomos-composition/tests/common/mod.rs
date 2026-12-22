// SPDX-License-Identifier: Apache-2.0

//! What the composition's integration tests share: a node from its text,
//! and a reason from its derivation and evidence.

use atomos_composition::{Derivation, Node, Reason};

/// The node a text names; a text that names none fails the test.
pub(crate) fn node(text: &str) -> Node {
    Node::read(text).unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

/// A reason: its derivation, and its evidence, empty for none.
pub(crate) fn reason(derivation: Derivation, evidence: &str) -> Reason {
    Reason {
        derivation,
        evidence: evidence.to_owned(),
    }
}
