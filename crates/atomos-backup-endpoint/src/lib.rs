// SPDX-License-Identifier: Apache-2.0

//! The backup's endpoint ([Q-454]): what a hub pulls a machine's backups
//! through, and a machine fetches its own back through -- over atomos's
//! own mutual TLS, the path decision 0098 set for what crosses between
//! atomos's machines (Q-462; the coordinator's ruling P21 of 2026-12-27),
//! with no SSH server, no login and no interpreter -- and the one client
//! of it.
//!
//! - `serve` ([`serve`]): a connection systemd accepted on
//!   [`atomos_backup_endpoint_interface::PORT`], served by an instance of its own.
//!   The handshake admits a certificate the key of a machine the image
//!   names issued for this machine, from that machine's address alone;
//!   then, within the machine's own share of the connections ([`share`]),
//!   one request, read by the backup's one reader, is answered in the
//!   scope the key is admitted for ([`scope`]): on a machine, its hub's key
//!   reaches the machine's own datasets; on a hub, each machine's own key
//!   reaches what the hub received of that machine. ZFS is reached through
//!   OpenZFS's own libraries alone ([`store`]), never `zfs`: snapshots and
//!   bookmarks listed, a snapshot sent raw, whole or from a bookmark, held
//!   while it is sent and let go however the send ends -- by a descriptor
//!   the kernel closes with the process.
//! - `ask <machine> <request>` ([`ask`]): the request asked of `machine`'s
//!   endpoint, by the key the image names for it alone, under a certificate
//!   this machine's own key issues for the one connection; what it gives
//!   written to the standard output as it arrives.
//!
//! No image lays it yet: the machines' pull and fetch move onto it with
//! their port to Rust (M10.46), and the backup's SSH form stands until
//! then.
//!
//! Its command line is read by its tree ([`command_line`]). The process
//! ends 0 where it served, or was given what it asked for, whole; 1 where
//! it failed; 2 where its command line was refused; 3 where the request
//! was refused.
//!
//! [Q-454]: ../../../docs/QUESTIONS.md

#![forbid(unsafe_code)]

pub mod ask;
pub mod command_line;
mod journal;
pub mod program;
pub mod scope;
pub mod serve;
pub mod share;
pub mod store;

use std::path::Path;

use atomos_journal::entry::FieldName;
use atomos_journal::field::{Field, Personal};

/// The field of a refusal's entry that holds what the other side asked, as
/// it asked it: a peer's words, which the entry's text leaves out, carried
/// by the journal's native protocol whatever their bytes. A dataset's or a
/// snapshot's name among them may name a person.
pub const ASKED: FieldName = FieldName::new("ATOMOS_BACKUP_ASKED");

/// The field of a refusal's entry that holds the words it was refused in.
pub const REFUSAL: FieldName = FieldName::new("ATOMOS_BACKUP_REFUSAL");

/// The fields of a refusal's entry: what was `asked`, and `why` it was
/// refused -- the words of a peer's request and of its answer, kept out of
/// the entry's text (coretech-r87 E-7), each personal detail (decision
/// 0352): a request names a dataset, whose name may carry its person's.
#[must_use]
pub fn refusal_fields(asked: &str, why: &str) -> [Field; 2] {
    [
        Field::new(ASKED, &Personal(asked)),
        Field::new(REFUSAL, &Personal(why)),
    ]
}

/// The field of an answered or a cut entry: what was `asked`, a peer's
/// words kept out of the entry's text as a refusal's are
/// ([`refusal_fields`]).
#[must_use]
pub fn asked_field(asked: &str) -> [Field; 1] {
    [Field::new(ASKED, &Personal(asked))]
}

/// The credential each side is given its key under by the keyring: the
/// endpoint the P-384 key it answers with, a client the Ed25519 key that
/// issues its certificates.
pub const KEY: &str = "key";

/// A fault of the machine's own: what the journal says of it.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Failed(String);

impl Failed {
    /// A fault, said as `said`.
    #[must_use]
    pub fn new(said: String) -> Self {
        Self(said)
    }
}

/// The settings at `path` below `root`, read by `read`.
///
/// # Errors
///
/// [`Failed`] where they cannot be read or do not read.
pub fn settings<T, E: std::error::Error>(
    root: &Path,
    path: &str,
    read: impl FnOnce(&str) -> Result<T, E>,
) -> Result<T, Failed> {
    let at = root.join(path.trim_start_matches('/'));
    let text = std::fs::read_to_string(&at).map_err(|error| {
        Failed::new(format!("{}: {}", at.display(), atomos_error::said(&error)))
    })?;
    read(&text)
        .map_err(|error| Failed::new(format!("{}: {}", at.display(), atomos_error::said(&error))))
}

/// The seconds since 1970 now, by the machine's clock.
#[must_use]
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

#[cfg(test)]
mod tests;
