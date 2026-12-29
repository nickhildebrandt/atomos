// SPDX-License-Identifier: Apache-2.0

//! What the composition's integration tests share: a node from its text,
//! a reason from its derivation and evidence, the names, lines and paths
//! of the vocabulary read from their texts, and a structured value from
//! its form.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use atomos_composition::resource::{Form, Structured};
use atomos_composition::{Derivation, Node, Reason};
use atomos_objects::{Line, Name, NormalPath, UnitName};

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

/// The name `text` is; a text that is none fails the test.
pub(crate) fn valid_name(text: &str) -> Name {
    Name::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The unit `text` names; a text that names none fails the test.
pub(crate) fn unit(text: &str) -> UnitName {
    UnitName::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The path `text` is; a text that is none fails the test.
pub(crate) fn path(text: &str) -> NormalPath {
    NormalPath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The line `text` is; a text that is none fails the test.
pub(crate) fn line(text: &str) -> Line {
    Line::read(text).unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

/// The structured value `form` is.
pub(crate) fn structured_of(form: Form) -> Structured {
    Structured::new(form).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}
