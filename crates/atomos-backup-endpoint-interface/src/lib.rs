// SPDX-License-Identifier: Apache-2.0

//! What crosses the network between a machine and its backup hub ([Q-454],
//! roadmap M10.46): the lines of one grammar, each with one reader and one
//! writer here, over atomos's own mutual TLS (decision 0098's path, the
//! coordinator's ruling P21 of 2026-12-27).
//!
//! A client -- a hub pulling a machine, or a machine fetching its own
//! backups back from its hub -- reaches the other's backup endpoint on
//! [`PORT`], makes the handshake for [`principal`] of the machine it asks,
//! and writes one line, the request ([`Request`]). The endpoint answers one
//! line ([`Answer`]) and, where it is given, what was asked: the list
//! ([`List`], a line each, [`Listed`]) or a snapshot's raw stream, in
//! frames ([`frame`]), whole at the frame of none alone
//! (D-20270101-1455-7); then the connection ends as TLS ends one.
//!
//! What a key may ask is its scope ([`Scope`]), which the endpoint's
//! settings admit it for: on a machine, its hub's key reaches the machine's
//! own datasets; on a hub, each machine's own key reaches what the hub
//! received of it. The list carries the machine's signed deposits of its
//! keys besides ([`deposits`]). The same grammar holds a replicated
//! volume's copies and the hub's backup of it (decision 0127;
//! replication-review §3.2, §4: one code path, no second
//! replication beside the backup's): in the scope `copy <volume>` the list
//! names the volume, each snapshot with the generation it was taken in
//! ([`atomos_replication::generation`]) under the signature of the machine
//! that took it ([`Listed::signed`]).
//!
//! A dataset is named one way ([`Dataset`]), a moment one way
//! ([`atomos_backup_moment::Moment`]), and what one reader takes the
//! writer writes again as the very text it read.
//!
//! ## Why it is a crate of its own
//!
//! Both sides read and write these lines: the endpoint and the programs
//! that reach it run on the machines and link nothing of the configuration
//! (§5); the configuration's restore orders name their pools by the same
//! rules, and its checks find what the endpoint answers. No crate both may
//! reach holds it (§5d rule 28), and a reader of its own on either side
//! would let the two disagree about what a line is. It holds no input or
//! output: every reader here is a function of its text, fuzzed
//! (`read_backup_request`, `read_backup_scope`, `read_backup_list`,
//! `read_backup_answer` with the frames' lengths and the frames,
//! `read_backup_settings`).
//!
//! It is the endpoint's interface crate, `atomos-<service>-interface` named
//! for the program that serves it (CONTRIBUTING §5d rule 4): what the
//! endpoint's program and every program that reaches it share, so that
//! none links another program's library. The endpoint's client, `ask`,
//! lives in the endpoint's program as its tests' client and the starting
//! point of the client half; no program calls it yet. Where the client half
//! is built in Rust (roadmap M10.44), the client moves here, as
//! `atomos-search-feed-interface` holds the search feed's, and its callers
//! call it in process -- never `atomos-backup-endpoint`'s library.
//!
//! ```
//! use atomos_backup_endpoint_interface::{Answer, Request};
//!
//! let request = Request::read("send data/files atomos-20261215T020000Z")?;
//! assert_eq!(request.line(), "send data/files atomos-20261215T020000Z");
//! assert!(Request::read("send data/files").is_err());
//! assert_eq!(Answer::read("given")?, Answer::Given);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [Q-454]: ../../../docs/QUESTIONS.md

#![forbid(unsafe_code)]

mod answer;
pub mod deposits;
pub mod frame;
mod list;
mod names;
mod request;
mod scope;
pub mod settings;
mod words;

pub use answer::{Answer, Reason, Unanswered};
pub use list::{List, Listed, Mislisted, REPLICATED, Sender, Unlisted};
pub use names::{Dataset, Guid, LONGEST_PROPERTY, Machine, Malformed, Signature, Volume, is_pool};
pub use request::{Request, Unrequested};
pub use scope::{Scope, Unscoped};
pub use words::printable;

/// The TCP port every machine's backup endpoint answers on: atomos's own
/// TLS, beside the receiver of pushed versions' 7443 (decision 0098).
pub const PORT: u16 = 7444;

/// The dataset of a hub's pool its backups are received below:
/// `<pool>/atomos-backups/<machine>/<its pool>/<dataset>/<generation>`, a
/// generation named for the snapshot it began with. Never mounted, and
/// read-only: what lies below it is ciphertext the hub cannot open -- and
/// what the endpoint of the hub sends a machine back from.
pub const RECEIVED: &str = "atomos-backups";

/// Where the image keeps the endpoint's settings ([`settings::Served`]).
pub const SERVED: &str = "/etc/atomos/backup/endpoint";

/// Where the image keeps a client's settings ([`settings::Reaching`]).
pub const REACHING: &str = "/etc/atomos/backup/reached";

/// Where the endpoint holds each admitted machine's share of its
/// connections, a lock on a file of the machine's each: the directory
/// systemd makes for the endpoint's instances and keeps between them.
pub const HELD: &str = "/run/atomos-backup-endpoint";

/// How many connections one admitted machine is served at once: its own
/// share, which no other machine's takes (attack-r57-2). A hub pulls one
/// dataset's step at a time and a machine fetches one dataset at a time,
/// a list beside it; a few more leave a pull and a fetch room beside one
/// another.
pub const SHARE: u32 = 4;

/// The longest line either side reads of the other, in bytes, the line
/// feed that ends it among them: a request is a few dozen bytes -- `send`,
/// a dataset of 96 characters at most, a snapshot's name and a GUID -- and
/// a refusal says a client's words back, escaped. A line that is longer is
/// refused unread past this.
pub const LONGEST_LINE: usize = 4096;

/// The one principal the certificate a client makes the handshake under is
/// issued for: `backup:<machine>`, the machine whose endpoint it asks -- so
/// that a certificate taken on the way is of no use at another machine's.
#[must_use]
pub fn principal(machine: &str) -> String {
    format!("backup:{machine}")
}

#[cfg(test)]
mod tests;
