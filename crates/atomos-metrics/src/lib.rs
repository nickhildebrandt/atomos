// SPDX-License-Identifier: Apache-2.0

//! The metrics of a machine's programs as systemd carries them:
//! `io.systemd.Metrics`, the Varlink interface systemd's own providers
//! answer at their sockets in `/run/systemd/report/` (systemd 260 and
//! after; experimental in 263), and atomos's programs answer alike, one
//! instance of a provider's service a connection. `atomos-node` reads
//! every provider its configuration names by this one interface and
//! ships what it reads (roadmap M7.2, Q-366, decision 0122).
//!
//! - [`name::MetricName`], [`name::LabelName`]: names checked as they are made -- a
//!   constant as the program is compiled ([`metric_name!`],
//!   [`label_name!`]) -- each family under its provider's interface, and
//!   no field the receiver sets itself.
//! - [`Family`], [`Points`], [`Number`], [`Total`], [`LabelSet`],
//!   [`Subject`]: a family of one of the interface's types a shipper
//!   carries -- counter, gauge, string -- or a histogram, whose values
//!   cannot be what the type refuses, and what its numbers measure
//!   (`atomos_catalogue::runtime::Measure`).
//! - [`histogram`]: a histogram declared with its bounds, and a subject's
//!   reading of the program's own counts of its buckets.
//! - [`wire`]: the interface's replies, written and read by one reader,
//!   bounded, and its description as systemd 263 gives it; a histogram as
//!   three counter families.
//! - [`serving`]: a provider's connection answered; [`collecting`]: a
//!   provider read by its socket within its time; [`record`]: a provider's
//!   families kept between its runs, as their replies.
//! - [`text`]: the families of a program in a pod, which has no socket of
//!   systemd's to answer at, as Prometheus's text for the plane's scraper
//!   (decision 0324 as amended on 2026-12-27).

#![forbid(unsafe_code)]

pub mod collecting;
mod family;
pub mod histogram;
pub mod name;
pub mod record;
pub mod serving;
pub mod text;
pub mod wire;

pub use family::{Family, LabelSet, Number, Points, Subject, Total};

/// The directory systemd's metrics providers listen in, each at a socket
/// named after its interface, as atomos's do.
pub const REPORTS: &str = "/run/systemd/report";

/// The socket of the provider of `interface`.
#[must_use]
pub fn socket(interface: &str) -> std::path::PathBuf {
    std::path::Path::new(REPORTS).join(interface)
}
