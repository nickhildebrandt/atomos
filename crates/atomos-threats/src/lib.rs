// SPDX-License-Identifier: Apache-2.0

//! The DNS threat feeds of a machine that serves a network (decision 0089),
//! as a library its program runs, the build writes the program's settings
//! and the resolver's static zones with, and `atomos dns why` explains a
//! block by.
//!
//! - [`feed`]: the closed catalogue of feeds -- who publishes each, what it
//!   lists, under which terms, which use of a project's those allow, and how
//!   far each is trusted.
//! - [`name`], [`rpz`] and [`addresses`]: the readers of what a feed
//!   publishes -- a name, a provider's own response policy zone, a list of
//!   addresses -- each pure and fuzzed (§7).
//! - [`zone`]: a response policy zone (RPZ) as Unbound reads one.
//! - [`settings`]: what the build tells the program.
//! - [`kept`]: each feed's last good version, and the checks a new one is
//!   held to before it replaces it.
//! - [`fetch`] and [`program`]: one run of the fetcher.
//! - [`asked`]: a question put to a resolver, and its answer read -- what
//!   `atomos dns why` asks the machine and the resolvers it asks upstream
//!   with; the reader pure and fuzzed.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod addresses;
pub mod asked;
pub mod feed;
pub mod fetch;
pub mod kept;
pub mod name;
pub mod program;
pub mod rpz;
pub mod settings;
pub mod zone;
