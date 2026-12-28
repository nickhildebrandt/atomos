// SPDX-License-Identifier: Apache-2.0

//! The lists a machine that serves or forwards for a network fetches from
//! the internet (decisions 0089 and 0092) -- the threat feeds, and DB-IP's
//! database of countries -- as a library its program runs, the build
//! writes the program's settings, the resolver's static zones and the
//! firewall's sets with, and `atomos dns why` explains a block by.
//!
//! - [`feed`]: the closed catalogue of feeds -- who publishes each, what it
//!   lists, under which terms, which use of a project's those allow, and how
//!   far each is trusted.
//! - [`name`], [`rpz`], [`addresses`], [`networks`] and [`countries`]: the
//!   readers of what a feed publishes -- a name, a provider's own response
//!   policy zone, a list of addresses, a list of networks, a database of
//!   countries -- each pure and fuzzed (§7).
//! - [`collection`] and [`stix`]: the project's own TAXII 2.1 collection
//!   (roadmap M5.175) -- where it is and how it is asked, and the reader of
//!   its pages, pure and fuzzed, which takes the indicators a resolver and a
//!   firewall can refuse and names every other.
//! - [`remote_settings`]: Mozilla's Remote Settings changesets, where it
//!   publishes the revocations of its root program (roadmap M4.270) -- the
//!   reader, pure and fuzzed, and a changeset taken only where Mozilla's
//!   content signature verifies, never older than the one held, and its
//!   attachments by their signed SHA-256 and size.
//! - [`zone`]: a response policy zone (RPZ) as Unbound reads one.
//! - [`sets`]: the firewall's sets, and the transaction that fills them.
//! - [`settings`]: what the build tells the program.
//! - [`kept`]: each feed's last good version, and the checks a new one is
//!   held to before it replaces it; [`floor`]: the month of DB-IP's the
//!   image carries, and the credits it carries beside.
//! - [`fetch`] and [`program`]: one run of the fetcher; [`loading`]: one
//!   run of the firewall's loader; [`settling`]: what follows its
//!   transaction, the connections to what the sets hold forgotten through
//!   [`conntrack`], which asks the kernel's tracker and reads its answer by
//!   `atomos_netlink::conntrack`;
//!   [`reloading`]: one run of the resolver's loader.
//! - [`asked`]: a question put to a resolver, and its answer read -- what
//!   `atomos dns why` asks the machine and the resolvers it asks upstream
//!   with; the reader pure and fuzzed.
//! - [`data`]: a program's data between its versions (decision 0428) --
//!   the browser's filter lists and lists of dangerous sites, each a row of
//!   the catalogue with its licence, fetched by a project's router and
//!   served to its machines, or by a machine without one, then compiled,
//!   gated and swapped whole on the machine that reads them.
//! - [`command_line`]: the program's command line, its tree, by which it
//!   reads its words and answers `--help` and `--version`.

#![forbid(unsafe_code)]

pub mod addresses;
pub mod asked;
pub mod collection;
pub mod command_line;
pub mod conntrack;
pub mod countries;
pub mod data;
pub mod feed;
pub mod fetch;
pub mod floor;
pub mod kept;
pub mod loading;
pub mod name;
pub mod networks;
pub mod program;
pub mod reloading;
pub mod remote_settings;
pub mod rpz;
pub mod sets;
pub mod settings;
pub mod settling;
pub mod stix;
pub mod zone;
