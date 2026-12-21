// SPDX-License-Identifier: Apache-2.0

//! What a build depends on that is outside it, and can change under it.
//!
//! A step's key covers everything the configuration says. It cannot cover a
//! Debian archive that published a security update this morning: a step that
//! installs packages and was kept yesterday would be served today, apt would
//! never be asked, and the update would never arrive — a pin nobody wrote down
//! (Q-079, §13).
//!
//! So a module that installs from somewhere outside says what to ask about it:
//! the signed files that say what it holds, which of their lines count, and
//! the keys it carries to check that they signed them (§13). The engine asks,
//! checks each signature against those keys, and keeps the results of every
//! step from the first one that installs packages under what it heard. When
//! the archive changes, those steps run again and the ones before them do not.

/// What a module installs from, as it would be asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// What is asked, in words a person reads in the build report: which
    /// archive, which suites, which architecture. Also what a remembered state
    /// is kept under, so it has to name the same outside the same way every
    /// time.
    pub source: String,
    /// What to ask, or why there is nothing that can be.
    pub asking: Result<Archive, String>,
}

/// A Debian archive, as it says what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    /// The keys its release files are checked against: a key file atomos
    /// carries, never one that arrived with the files (§13).
    pub keyring: Vec<u8>,
    /// Each signed release file, by its path, and the indexes in it whose
    /// state counts.
    pub releases: Vec<Release>,
}

/// One suite's signed release file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// Where its `InRelease` is, by its path below the root of Debian's
    /// archives, the archive's name first: `debian/dists/trixie/InRelease`.
    /// Never an address: which host serves the archive is the build
    /// machine's to say, not a module's (decision 0155).
    pub path: String,
    /// The indexes it names whose hashes make the state, as it names them:
    /// `main/binary-amd64/Packages`.
    pub indexes: Vec<String>,
}
