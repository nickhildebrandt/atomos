// SPDX-License-Identifier: Apache-2.0

//! The agent every machine runs (Q-366), as a library its program runs and
//! its fuzz targets and integration tests link: today its first two parts,
//! the journal shipped (roadmap M7.5) and the isolation of the networks it
//! is a client of observed (roadmap M5.74).
//!
//! - [`isolation`]: `atomos-node observe-isolation`, a device that reaches
//!   this machine directly on a network its provider keeps apart, found in
//!   the kernel's neighbour table without privilege, and said as the
//!   journal catalogue's `isolation-leak` and `isolation-leak-cleared`.
//! - [`journal`]: the machine's journal read from journald's own files by
//!   the journal's one reader of the format, an entry at a time from a
//!   cursor kept per file, so that the journal is the buffer.
//! - [`otlp`]: OpenTelemetry's logs as OTLP/HTTP carries them, in protocol
//!   buffers -- a request written, and a request and an answer read, each
//!   reader pure and fuzzed (§7).
//! - [`records`]: an entry as a log record, and the machine as the
//!   resource they come from.
//! - [`selection`]: which entries leave the machine -- a person's session's
//!   only from a warning up.
//! - [`shipping`]: a request sent, and what the receiver's answer means for
//!   the cursor.
//! - [`settings`]: what the shipper is told, as the build writes it.
//! - [`watching`]: the journal's directory watched for what journald
//!   writes.
//! - [`program`]: `atomos-node ship-journal`, the rounds that ship it.
//! - [`cluster`]: what a member of a site's cluster does before k3s
//!   starts on it -- the cluster's authorities laid down, and how it joins
//!   (decision 0148).

#![forbid(unsafe_code)]

pub mod cluster;
pub mod isolation;
pub mod journal;
pub mod kubelet;
pub mod otlp;
pub mod pods;
pub mod program;
pub mod records;
pub mod selection;
pub mod settings;
pub mod shipping;
pub mod watching;
