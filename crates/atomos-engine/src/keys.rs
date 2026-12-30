// SPDX-License-Identifier: Apache-2.0

//! Cache keys: the name a step's result is stored under.
//!
//! `SHA256(parent || cache_epoch || module_id || canonical inputs || aux)`,
//! as §13 fixes it, each part a field of one
//! [`Framed`](atomos_cryptography::digest::Framed) digest under its
//! domain, `atomos step`. Two properties follow from the shape and both are the
//! point:
//!
//! **A key depends on everything before it.** `parent` is the key of the step
//! that ran previously, so a chain of steps produces a chain of keys. Changing
//! the first step changes every key after it, which is correct: a layer built
//! on a different base is a different layer, whatever the step itself did.
//!
//! **A key depends on nothing else.** Not on the clock, not on the machine,
//! not on the order a map iterated. The same configuration on two machines
//! produces the same keys, which is what makes a cache shareable and a plan
//! comparable (§13).
//!
//! ## Why the epoch is per module
//!
//! A global version number invalidates every cached layer in the world on
//! every release, which makes the cache nearly worthless — and a worthless
//! cache is one people work around. A per-module epoch invalidates what
//! actually changed. It is computed rather than raised by hand — from the
//! module's own source, what it calls, the crates underneath and the package
//! version (`atomos-modules/build.rs`) — and the `contract` stage refuses a
//! module that answers with anything else.

use atomos_cryptography::digest::framed;
use atomos_modulekit::step::Step;

/// The name a step's result is stored under.
///
/// Rendered as lowercase hexadecimal, because it becomes a directory name and
/// appears in build output that people read and paste.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key([u8; 32]);

impl Key {
    /// The key a chain starts from.
    ///
    /// Not zero: a key of zero is what an uninitialised buffer looks like, and
    /// a root that could be produced by accident is a root that eventually is.
    #[must_use]
    pub fn root() -> Self {
        Self(atomos_cryptography::digest::content(b"atomos layer 0"))
    }

    /// The same key, for a step whose result also depends on the state of
    /// something outside the build (Q-079).
    ///
    /// Not part of the plan: the plan is derived before anything outside is
    /// asked, so that `atomos validate --plan` needs no network. This is the
    /// name the result is *kept* under, and a different state is a different
    /// name.
    #[must_use]
    pub fn beyond(&self, state: &[u8; 32]) -> Self {
        Self(framed("atomos step beyond the build", &[&self.0, state]))
    }

    /// The bytes, for a caller that needs them rather than the rendering.
    #[must_use]
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Display for Key {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&hex::encode(self.0))
    }
}

/// Something a step reads that the configuration does not contain.
///
/// A file on the build machine, most often. Without this a step that copies a
/// file would cache on the file's *name*, and editing the file would leave the
/// build serving the old contents — which is the defect this exists to
/// prevent, and the reason it is a parameter rather than an afterthought.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuxInput {
    /// What it is, in a form that is stable across machines: a path as the
    /// configuration wrote it, not as it resolved.
    pub name: String,
    /// A digest of the contents.
    pub digest: [u8; 32],
}

/// The key for one step, given what came before it.
#[must_use]
pub fn derive(parent: Key, epoch: &[u8; 32], step: &Step, aux: &[AuxInput]) -> Key {
    // Every part a field of its own, for the same reason the step's own
    // rendering is length-prefixed: two different sets of parts must never
    // produce the same stream of bytes.
    let canonical = step.canonical();
    // Sorted by name, so that the order a module happened to collect them in
    // does not reach the key.
    let mut aux: Vec<&AuxInput> = aux.iter().collect();
    aux.sort_by(|a, b| a.name.cmp(&b.name));
    let mut fields: Vec<&[u8]> = Vec::with_capacity(4 + 2 * aux.len());
    fields.extend([
        parent.0.as_slice(),
        epoch.as_slice(),
        step.module.word().as_bytes(),
        canonical.as_slice(),
    ]);
    for input in aux {
        fields.extend([input.name.as_bytes(), input.digest.as_slice()]);
    }
    // At once, on the thread's kept digest context: a key is derived for
    // every step of every machine.
    Key(framed("atomos step", &fields))
}
