// SPDX-License-Identifier: Apache-2.0

//! What the build generated, as much of it as a module may see.
//!
//! Some of what a machine needs cannot be written in a configuration, because
//! writing it down would make it not a secret: the key pair behind
//! `keys: generate`, a self-signed certificate and the CA that signed it, a
//! `WireGuard` server key. The build makes those, hands the operator the halves
//! they have to keep, and puts the other halves into the image
//! ([§13](../../../CONTRIBUTING.md)).
//!
//! **A module only ever sees the public halves**, and that is structural
//! rather than a matter of care: there is no private half in this type, so
//! there is nothing a module could write into the image by mistake.
//!
//! The material reaches a module through [`crate::Module::steps`], which means
//! it reaches the *step*, which means it reaches the cache key. That is the
//! point of the route. A module that read a generated key at run time would
//! produce steps that look identical for two different keys, and a build whose
//! key changed would be served the previous `authorized_keys` from the cache —
//! the defect §13 is written against.

use std::collections::BTreeMap;

/// The public halves of everything this build generated, by name.
///
/// The name is the one the material is stored under beside the configuration —
/// `ssh-ada` for an account's key pair — so that what a module asks for and
/// what the operator sees on disk are one word.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Generated {
    halves: BTreeMap<String, String>,
    /// Whether anything produced this, which is not the same question as
    /// whether there is anything in it.
    produced: bool,
}

impl Generated {
    /// Nothing produced this, so there is nothing to ask it for.
    ///
    /// What `atomos validate` derives a plan against: validating makes no key,
    /// because making one is a build's business and a command that only reads a
    /// configuration should not leave a private key behind. A module that finds
    /// its material missing here is looking at a plan nobody will build from,
    /// and says so differently from one that finds it missing in a build —
    /// which is a defect.
    #[must_use]
    pub fn unknown() -> Self {
        Self::default()
    }

    /// The public halves a build produced, by name.
    #[must_use]
    pub fn of(halves: impl IntoIterator<Item = (String, String)>) -> Self {
        Self {
            halves: halves.into_iter().collect(),
            produced: true,
        }
    }

    /// Whether a build produced this.
    #[must_use]
    pub fn produced(&self) -> bool {
        self.produced
    }

    /// One public half, by the name it is stored under.
    #[must_use]
    pub fn public(&self, name: &str) -> Option<&str> {
        self.halves.get(name).map(String::as_str)
    }

    /// Whether anything was generated at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.halves.is_empty()
    }

    /// Every name there is one for, in order.
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.halves.keys().map(String::as_str).collect()
    }
}
