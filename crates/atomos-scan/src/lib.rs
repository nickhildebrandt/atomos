// SPDX-License-Identifier: Apache-2.0

//! The vulnerability scan (round 16, roadmap M4.3): what an image's bill of
//! materials names, held to the feeds that say what is known to be
//! vulnerable -- Debian's security tracker, OSV, NVD, CISA's catalogue of
//! known exploited vulnerabilities and FIRST's scores of exploitation.
//!
//! - [`bill`] reads the image's CycloneDX bill of materials, and [`purl`] the
//!   package URLs it names its packages by.
//! - [`feeds`] names the feeds and reads each; [`fetch`] fetches, keeps and
//!   takes them again, each held to its digest.
//! - [`matching`] finds what affects the image's source packages and what
//!   each finding means, the packages atomos built held to their upstream
//!   by [`upstream`], the crates in [`semver`]'s order, and a CVSS vector
//!   scored by [`cvss`]; [`finding`] is what a scan finds, one model for
//!   every kind; [`report`] is what it says.
//! - [`scanning`] is a scan from the bills to the report, in the steps
//!   `atomos scan` shows; [`verdict`] is what it holds of them, and what
//!   it says beside.
//!
//! `atomos scan` runs it where images are built, never on a device. It is
//! its own crate because what it holds is a responsibility of its own --
//! the feeds, their formats and the matching -- that the scans of M4.4 to
//! M4.7 extend.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bill;
pub mod cvss;
pub mod feeds;
pub mod fetch;
pub mod finding;
pub mod matching;
pub mod purl;
pub mod report;
pub mod scanning;
pub mod semver;
pub mod upstream;
pub mod verdict;
