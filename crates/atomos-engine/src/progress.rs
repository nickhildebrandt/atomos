// SPDX-License-Identifier: Apache-2.0

//! What a build says while it happens, for whoever is watching it.
//!
//! A build takes a minute, and a minute of nothing on a terminal is a minute of
//! wondering whether it hangs. So a build says where it is -- which part, and
//! in the steps, which of how many -- to the [`Progress`] its caller hands it.
//! The command line draws that as the plan going by; a test records it; a
//! caller that wants nothing passes [`Silent`].
//!
//! Not the log. What this says is a fixed set of moments, for a person
//! watching; what a build says for a person working out what it did goes
//! through `tracing`, at the level they ask for.

/// A part of a build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Working out the plan: what each step reads, and the order.
    Planning,
    /// Fetching the base image, or finding it kept.
    Fetching,
    /// Asking the archive what state it is in (Q-079).
    Asking,
    /// Running the steps, or taking them from the cache.
    Running,
    /// Packing the root filesystem and making the image around it.
    Packing,
}

impl Phase {
    /// The part, as a person reads it.
    #[must_use]
    pub fn says(self) -> &'static str {
        match self {
            Self::Planning => "working out the plan",
            Self::Fetching => "fetching the base image",
            Self::Asking => "asking the archive what it holds",
            Self::Running => "running the steps",
            Self::Packing => "packing the image",
        }
    }
}

/// How a step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// Its result was in the cache.
    FromTheCache,
    /// It ran.
    Ran,
}

/// Whoever is watching a build.
///
/// Every method has a body that does nothing, so a watcher says only what it
/// wants to hear about.
pub trait Progress: Sync {
    /// A part of the build began.
    fn phase(&self, phase: Phase) {
        let _ = phase;
    }

    /// The steps, in the order they will run, before the first of them does.
    fn planned(&self, steps: &[&str]) {
        let _ = steps;
    }

    /// A step began: its place, counting from one.
    fn began(&self, position: usize) {
        let _ = position;
    }

    /// A step ended.
    fn ended(&self, position: usize, how: Ended) {
        let _ = (position, how);
    }

    /// The image is written, and the build has nothing more to say: what is
    /// said about it next is its caller's.
    fn finished(&self) {}
}

/// Nobody watching.
#[derive(Debug, Default, Clone, Copy)]
pub struct Silent;

impl Progress for Silent {}
