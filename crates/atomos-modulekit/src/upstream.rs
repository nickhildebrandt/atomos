// SPDX-License-Identifier: Apache-2.0

//! What a build depends on that is outside it, and can change under it.
//!
//! A step's key covers everything the configuration says. It cannot cover a
//! Debian archive that published a security update this morning: a step that
//! installs packages and was kept yesterday would be served today, apt would
//! never be asked, and the update would never arrive — a pin nobody wrote down
//! (Q-079, §13).
//!
//! So a module that installs from somewhere outside says what that somewhere
//! looks like now, as a digest, and the engine keeps the results of every step
//! from the first one that installs packages under that digest as well. When
//! the archive changes, those steps run again and the ones before them do not.
//!
//! What goes into the digest is the module's business — what it installs
//! from, as precisely as it can tell. That it is asked, and what is done with
//! the answer, is the engine's.

/// What a module says about the outside it installs from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// What was asked, in words a person reads in the build report: which
    /// archive, which suites, which architecture. Also what a remembered state
    /// is kept under, so it has to name the same outside the same way every
    /// time.
    pub source: String,
    /// What the answer was.
    pub state: State,
}

/// The state of an outside, or why it is not known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// A digest of what it holds now, made from an answer that was checked.
    Known([u8; 32]),
    /// It could not be asked, or its answer was refused — a signature that
    /// does not verify is an answer that did not come (§13). Why, in words.
    Unknown(String),
}
