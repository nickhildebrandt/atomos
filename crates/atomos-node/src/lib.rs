// SPDX-License-Identifier: Apache-2.0

//! The agent every machine runs (Q-366), as a library its program runs and
//! its fuzz targets and integration tests link: its first two parts, the
//! journal shipped (roadmap M7.5) and the isolation of the networks it is
//! a client of observed (roadmap M5.74).
//!
//! - [`isolation`]: `atomos-node observe-isolation`, a device that reaches
//!   this machine directly on a network its provider keeps apart, found in
//!   the kernel's neighbour table without privilege, and said as the
//!   journal catalogue's `isolation-leak` and `isolation-leak-cleared`.
//! - [`overlap`]: `atomos-node observe-overlap`, a way out whose network,
//!   as its lease numbers it, overlaps what a tunnel of the project
//!   carries, found in the kernel's addresses without privilege, and said
//!   as the journal catalogue's `tunnel-overlap` and
//!   `tunnel-overlap-cleared` (attack-r7-1).
//! - [`otlp`]: OpenTelemetry's logs and metrics as OTLP/HTTP carries them,
//!   in protocol buffers -- a request written, and a request and an answer
//!   read, each reader pure and fuzzed (§7).
//! - [`records`]: an entry as a log record, and the machine as the
//!   resource they come from.
//! - [`security`]: the security events among the entries, as OCSF classes
//!   them, by one table keyed by `MESSAGE_ID`.
//! - [`selection`]: which entries leave the machine -- a person's session's
//!   only from a warning up -- and which reach each receiver.
//! - [`shipping`]: a request sent, and what the receiver's answer means for
//!   the cursor.
//! - [`settings`]: what the shipper is told, as the build writes it.
//! - [`watching`]: the journal's directory watched for what journald
//!   writes.
//! - [`command_line`]: its command line's tree, by which it reads its
//!   words, and the role they name.
//! - [`program`]: `atomos-node ship-journal`, the rounds that ship it:
//!   the machine's journal read from journald's own files by the journal's
//!   one reader of a directory (`atomos_journal::directory`), an entry at
//!   a time from a cursor kept per file, so that the journal is the buffer.
//! - [`cluster`]: what a member of a site's cluster does before k3s
//!   starts on it -- the cluster's authorities laid down, and how it joins
//!   (decision 0148).
//! - [`kubelet`]: what the kubelet keeps of a member for its base and for
//!   k3s, and the most tasks a pod holds (decision 0152).
//! - [`pod_tasks`]: `atomos-node cluster-tasks`, each pod that reaches its
//!   bound of tasks said by name.
//!
//! And its second part, the machine's metrics shipped (roadmap M7.2):
//!
//! - [`sources`]: every provider's families, read by `io.systemd.Metrics`
//!   at its socket ([`atomos_metrics`]), turned into OpenTelemetry's
//!   metrics.
//! - [`buffer`]: the readings the receiver has not taken, kept on disk,
//!   bounded.
//! - [`sampling`]: `atomos-node ship-metrics`, a reading every minute --
//!   two on the battery -- sent, or kept until the receiver takes it.
//!
//! And its third, the machine's status (decision 0302, roadmap M17.45):
//!
//! - [`status`]: `atomos-node serve-status`, the one evaluator of what the
//!   machine says of itself -- each reading judged by the runtime
//!   catalogue's checks, the open findings kept -- served read-only as the
//!   Varlink interface `de.ts13.atomos.Status`, each caller told what its
//!   tier sees.

#![forbid(unsafe_code)]

pub mod buffer;
pub mod cluster;
pub mod command_line;
pub mod isolation;
pub mod kubelet;
pub mod otlp;
pub mod overlap;
pub mod pod_tasks;
pub mod pods;
pub mod program;
pub mod records;
pub mod sampling;
pub mod security;
pub mod selection;
pub mod settings;
pub mod shipping;
pub mod sites;
pub mod sources;
pub mod status;
pub mod supervised;
pub mod watching;
