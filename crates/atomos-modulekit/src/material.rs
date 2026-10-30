// SPDX-License-Identifier: Apache-2.0

//! What the build generated, as much of it as a module may see.
//!
//! Some of what a machine needs cannot be written in a configuration, because
//! writing it down would make it not a secret: the key pair behind
//! `keys: [generate]`, a self-signed certificate and the CA that signed it, a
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

/// A runtime's release, as the project's lock file pins it (Q-168): its
/// version, and the SHA-256 of the archive it is fetched as, in hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// The version, as its project numbers it: `1.4.4`.
    pub version: String,
    /// The SHA-256 of its archive, in lower-case hex.
    pub digest: String,
}

/// The public halves of everything this build generated, by name.
///
/// The name is the one the material is stored under beside the configuration —
/// `ssh-ada` for an account's key pair — so that what a module asks for and
/// what the operator sees on disk are one word.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Generated {
    halves: BTreeMap<String, String>,
    /// The releases of the runtimes the build is pinned to (Q-168), by the
    /// runtime's name.
    pins: BTreeMap<String, Pinned>,
    /// Whether anything produced this, which is not the same question as
    /// whether there is anything in it.
    produced: bool,
    /// Whether the build is tested -- `build --test`, `atomos test` -- where
    /// an app's own test runs too (Q-253).
    tested: bool,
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
            pins: BTreeMap::new(),
            produced: true,
            tested: false,
        }
    }

    /// This, with the runtimes' releases the build is pinned to: what a
    /// step built on one carries, so that another release is another step.
    #[must_use]
    pub fn pinning(mut self, pins: impl IntoIterator<Item = (String, Pinned)>) -> Self {
        self.pins.extend(pins);
        self
    }

    /// The release of `runtime` the build is pinned to, where it is pinned.
    #[must_use]
    pub fn pinned(&self, runtime: &str) -> Option<&Pinned> {
        self.pins.get(runtime)
    }

    /// Whether a build produced this.
    #[must_use]
    pub fn produced(&self) -> bool {
        self.produced
    }

    /// This, for a build that is tested.
    #[must_use]
    pub fn testing(mut self) -> Self {
        self.tested = true;
        self
    }

    /// Whether the build is tested: an app's own test runs where it is.
    #[must_use]
    pub fn tested(&self) -> bool {
        self.tested
    }

    /// One public half, by the name it is stored under.
    #[must_use]
    pub fn public(&self, name: &str) -> Option<&str> {
        self.halves.get(name).map(String::as_str)
    }
}
