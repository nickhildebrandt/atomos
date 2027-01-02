// SPDX-License-Identifier: Apache-2.0

//! The admission register's standing (decisions 0379 and 0415 item 6): a
//! table of the subjects the register holds admitted and unlocked, read
//! from the file the register's answers compile, and followed from table
//! to table.
//!
//! The file, `atomos-revocation-project`, names its format in its first
//! line and holds, every integer little-endian:
//!
//! 1. `atomos-revocation-project` and a line feed;
//! 2. the table's moment, a `u64` of milliseconds since the Unix epoch:
//!    the moment of the last register state that reached the machine --
//!    the writer's heartbeat (0379 item 7) --, never the moment the table
//!    was compiled;
//! 3. the subjects, a `u32` count, never nought, and as many SHA-256
//!    digests of each subject's DER `SubjectPublicKeyInfo`, in increasing
//!    order, each once.
//!
//! **Carried and connected tables** (0379 items 6 and 7; the coordinator's
//! ruling of 2026-12-28, D-20261228-0255). An entry carried in by hand
//! acts at once where it restricts; a grant in it waits until the site is
//! connected again. The table carries no sign of where its entries came
//! from: a carried checkpoint brings news, never freshness, so a table
//! compiled from carried entries keeps the moment of the last register
//! state received. [`Standing::follow`] tells the two apart by the moment
//! alone: a table whose moment is later than the one held is connected and
//! is taken whole; any other is carried, and only what it takes away is
//! applied -- the subjects held become those both tables hold -- while
//! what it adds waits for a connected table that holds it too. A table
//! taken whole -- a program's first, or one after a connected table the
//! program never saw -- is trusted to hold no grant carried in by hand:
//! the writer (47-registeranswer) keeps every such grant out of the
//! tables it writes until the site is connected again (the coordinator's
//! ruling of 2026-12-28 13:05; decision 0415 item 6).

use atomos_clubcard::Digest;
use atomos_cryptography::tls::revocation::{Moment, Source, Verdict};

use crate::Unread;
use crate::bytes::Cursor;

/// The format's name, its first line.
const NAME: &[u8] = b"atomos-revocation-project\n";

/// Where the machine keeps the register's table of standing: a directory
/// of its own, which the register's writer alone writes -- the list's
/// fetcher cannot -- and whose events tell a program of a new table (the
/// coordinator's ruling of 2026-12-29 23:52 on decision 0415 item 4).
pub const DIRECTORY: &str = "/var/lib/atomos/standing";

/// The table of standing as the register's answers write it (47-registeranswer):
/// written, synced and renamed into place in [`DIRECTORY`].
pub const PATH: &str = "/var/lib/atomos/standing/project";

/// How long after the last register state that reached the machine a
/// standing is stale: said after fifteen minutes without a fresh
/// checkpoint, never enforced (decision 0379 item 8).
pub const STALE: u64 = 15 * 60 * 1_000;

/// The longest table read: a project of a million subjects.
pub const LONGEST: usize = NAME.len() + 8 + 4 + 32 * 1_000_000;

/// A table of standing as the register's answers compiled it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    /// The moment of the last register state that reached the machine.
    moment: Moment,
    /// The subjects' digests, in increasing order, each once.
    subjects: Vec<Digest>,
}

impl Table {
    /// The table of `subjects` at `moment`, sorted, each once.
    ///
    /// # Errors
    ///
    /// [`Unread::Nothing`] where `subjects` is empty: a table is never
    /// shortened to nothing (0379 item 9).
    pub fn new(moment: Moment, subjects: &[Digest]) -> Result<Self, Unread> {
        let mut subjects = subjects.to_vec();
        subjects.sort_unstable();
        subjects.dedup();
        if subjects.is_empty() {
            return Err(Unread::Nothing { at: NAME.len() + 8 });
        }
        Ok(Self { moment, subjects })
    }

    /// Reads `bytes` as a table.
    ///
    /// # Errors
    ///
    /// [`Unread`], naming the byte where the table departs from its form.
    pub fn read(bytes: &[u8]) -> Result<Self, Unread> {
        if bytes.len() > LONGEST {
            return Err(Unread::Long {
                at: LONGEST,
                length: bytes.len(),
                bound: LONGEST,
                format: "atomos-revocation-project",
            });
        }
        let mut cursor = Cursor::on(&bytes, 0, bytes.len());
        if cursor.take(NAME.len(), "the name").ok() != Some(NAME) {
            return Err(Unread::Name {
                format: "atomos-revocation-project",
            });
        }
        let moment = Moment(cursor.u64("the table's moment")?);
        let at = cursor.at();
        let count = cursor.count(Cursor::u32_wide, 32, "the subjects")?;
        if count == 0 {
            return Err(Unread::Nothing { at });
        }
        let start = cursor.at();
        let subjects = cursor
            .take(count * 32, "the subjects")?
            .as_chunks::<32>()
            .0
            .to_vec();
        if let Some(place) = subjects.windows(2).position(|pair| pair[0] >= pair[1]) {
            return Err(Unread::Order {
                at: start + (place + 1) * 32,
                field: "a subject",
            });
        }
        cursor.end()?;
        Ok(Self { moment, subjects })
    }

    /// The table's bytes, in its file's form.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        let mut bytes = NAME.to_vec();
        bytes.extend_from_slice(&self.moment.0.to_le_bytes());
        bytes.extend_from_slice(
            &u32::try_from(self.subjects.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for subject in &self.subjects {
            bytes.extend_from_slice(subject);
        }
        bytes
    }

    /// The moment of the last register state that reached the machine.
    #[must_use]
    pub fn moment(&self) -> Moment {
        self.moment
    }
}

/// The subjects a program holds standing, followed from table to table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    /// The moment of the last connected table.
    moment: Moment,
    /// The subjects standing, in increasing order.
    subjects: Vec<Digest>,
}

/// What a table changed of the standing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Whether the table was connected, and taken whole.
    pub connected: bool,
    /// The subjects that stand no longer: connections open to any of them
    /// are judged again.
    pub withdrawn: Vec<Digest>,
    /// The subjects the table grants that wait for a connected table.
    pub waiting: Vec<Digest>,
}

impl Standing {
    /// The standing of the first table a program reads: it has none to
    /// compare it with, and takes it whole, as the writer keeps grants
    /// carried in by hand out of every table it writes.
    #[must_use]
    pub fn new(table: Table) -> Self {
        Self {
            moment: table.moment,
            subjects: table.subjects,
        }
    }

    /// The standing after `table`: taken whole where it is connected --
    /// its moment later than the last connected table's --; otherwise only
    /// what it takes away applied at once, and what it adds waiting.
    pub fn follow(&mut self, table: Table) -> Change {
        let Table { moment, subjects } = table;
        let connected = moment > self.moment;
        let (standing, waiting): (Vec<Digest>, Vec<Digest>) = if connected {
            (subjects, Vec::new())
        } else {
            subjects
                .into_iter()
                .partition(|subject| self.holds(subject))
        };
        let withdrawn = self
            .subjects
            .iter()
            .filter(|subject| standing.binary_search(subject).is_err())
            .copied()
            .collect();
        if connected {
            self.moment = moment;
        }
        self.subjects = standing;
        Change {
            connected,
            withdrawn,
            waiting,
        }
    }

    /// Whether `subject` stands.
    #[must_use]
    pub fn holds(&self, subject: &Digest) -> bool {
        self.subjects.binary_search(subject).is_ok()
    }

    /// The moment of the last connected table.
    #[must_use]
    pub fn moment(&self) -> Moment {
        self.moment
    }

    /// Whether the standing is stale at `now`: the last connected table's
    /// moment more than [`STALE`] before it. Said by whoever keeps the
    /// standing, never enforced: a stale standing keeps its last answer
    /// (decision 0379 item 8).
    #[must_use]
    pub fn stale(&self, now: Moment) -> bool {
        now.0.saturating_sub(self.moment.0) > STALE
    }

    /// The subjects whose keys are `keys` -- a chain to the project's root,
    /// each of its certificates by its key, or one subject asked by its key
    /// outside a handshake (an issuer before it issues, a port without
    /// TLS): not revoked where the standing holds every key, else revoked
    /// -- no key at all holds none --, as of the last connected table. The
    /// one answer of the register's standing (decision 0415 item 6).
    #[must_use]
    pub fn judge<'a>(&self, keys: impl IntoIterator<Item = &'a Digest>) -> Verdict {
        let as_of = self.moment;
        let mut keys = keys.into_iter().peekable();
        let standing = keys.peek().is_some() && keys.all(|key| self.holds(key));
        if standing {
            Verdict::NotRevoked {
                source: Source::Register,
                as_of,
            }
        } else {
            Verdict::Revoked {
                source: Source::Register,
                as_of,
            }
        }
    }
}
