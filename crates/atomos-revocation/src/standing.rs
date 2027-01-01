// SPDX-License-Identifier: Apache-2.0

//! The admission register's standing (decisions 0379 and 0415 item 6, as
//! amended on 2026-12-31): the one table of standing a machine holds, read
//! from the file the register's answers compile (`atomos-register`'s
//! `answer`), and followed from table to table.
//!
//! The file, `atomos-revocation-project`, names its format in its first
//! line and holds, every integer little-endian:
//!
//! 1. `atomos-revocation-project` and a line feed;
//! 2. the table's moment, a `u64` of milliseconds since the Unix epoch:
//!    the moment of the last register state that reached the machine -- the
//!    newest checkpoint it compiled from (0379 item 7) --, never the moment
//!    the table was compiled;
//! 3. the rows, a `u32` count and as many rows in increasing order of
//!    their digests, each digest once. A row is a subject the register
//!    holds admitted and unlocked that lives long and issues or is asked
//!    for (the coldstart study's K21): a device, a guest, a foreign device,
//!    a plane instance, an issuing authority, a service. Each holds the
//!    SHA-256 of one of the subject's keys -- its DER
//!    `SubjectPublicKeyInfo`, as the admission binds it --, the subject's
//!    kind (a byte, [`Kind`]), its role (a byte, [`Role`]) and the public
//!    key the register names beside it, where it names one ([`Public`]: a
//!    form byte, then the key). A short-lived leaf -- a service's or a
//!    person's certificate, an administrator's SSH certificate -- is never
//!    a row: it stands by its issuer's standing and its own validity;
//! 4. the locked keys, a `u32` count and as many entries of 64 bytes in
//!    increasing order of their digests, each digest once: the SHA-256 of a
//!    leaf key under a lock, suspended or removed -- a person's SSH key, an
//!    administrator's key, a backup's client key, each in its own form's
//!    public encoding --, and the id of the act that put it there. The
//!    section grants nothing: a key in it is refused wherever it is asked,
//!    a row of it too (the coordinator's r29 L4 (b), 2026-12-30: "one list
//!    of locked keys, which grants nothing").
//!
//! A table holds at least one row or one locked key: it is never
//! shortened to nothing (0379 item 9). No administrator's key is ever a
//! row (D-20261230-0023): a signer is judged by its credential's chain to
//! the project's one root, and refused where its key is locked here.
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
//! applied -- the rows held become those both tables hold, and the locked
//! keys those either holds -- while what it adds waits for a connected
//! table that holds it too. A table taken whole -- a program's first, or
//! one after a connected table the program never saw -- is trusted to hold
//! no grant carried in by hand: the register's answers keep every such
//! grant out of the tables they write until the site is connected again
//! (the coordinator's ruling of 2026-12-28 13:05; decision 0415 item 6).

use atomos_clubcard::Digest;
use atomos_cryptography::tls::revocation::{Moment, Source, Verdict};

use crate::Unread;
use crate::bytes::Cursor;

/// The directory of its own every machine holds its table of standing in
/// (the coordinator's ruling of 2026-12-29 23:52): its writer's alone, and
/// no fetcher's of a list.
pub const DIRECTORY: &str = "/var/lib/atomos/standing";

/// Where every machine holds its table of standing (decision 0415 item 6),
/// in [`DIRECTORY`]: the one place every reader of standing reads it.
pub const PATH: &str = "/var/lib/atomos/standing/project";

/// The format's name, its first line.
const NAME: &[u8] = b"atomos-revocation-project\n";

/// How long after the last register state that reached the machine a
/// standing is stale: said after fifteen minutes without a fresh
/// checkpoint, never enforced (decision 0379 item 8).
pub const STALE: u64 = 15 * 60 * 1_000;

/// The most rows, and the most locked keys, a table holds: a project of a
/// million subjects.
pub const MOST: usize = 1_000_000;

/// The fewest bytes of a row: its digest, its kind, its role and a form
/// byte naming no key.
const ROW: usize = 32 + 3;

/// The most bytes of a row: one with a `WireGuard` key.
const WIDEST: usize = ROW + 32;

/// The bytes of a locked key's entry: its digest and its act's id.
const LOCKED: usize = 64;

/// The longest table read.
pub const LONGEST: usize = NAME.len() + 8 + 4 + WIDEST * MOST + 4 + LOCKED * MOST;

/// What a row's subject is: the register's kinds that are rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// An atomos device, known by its TPM.
    Device,
    /// A guest: an atomos virtual machine.
    Guest,
    /// A device atomos does not build, known by its `WireGuard` key.
    Foreign,
    /// An instance of the management plane: the trust store's plane
    /// instances (0379 item 9), dropped from it by its suspension or its
    /// revoke.
    Plane,
    /// An issuing certificate authority.
    Authority,
    /// A service's long-lived key.
    Service,
}

impl Kind {
    /// Every kind, by the byte the file writes it with, from one.
    pub const ALL: [Self; 6] = [
        Self::Device,
        Self::Guest,
        Self::Foreign,
        Self::Plane,
        Self::Authority,
        Self::Service,
    ];

    /// The byte the file writes it with.
    #[must_use]
    pub fn byte(self) -> u8 {
        byte_of(&Self::ALL, self)
    }
}

/// Where a row's subject stands in the project's estate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// It serves others: a router, a server, a plane's host.
    Infrastructure,
    /// It serves a person.
    Endpoint,
}

impl Role {
    /// Every role, by the byte the file writes it with, from one.
    pub const ALL: [Self; 2] = [Self::Infrastructure, Self::Endpoint];

    /// The byte the file writes it with.
    #[must_use]
    pub fn byte(self) -> u8 {
        byte_of(&Self::ALL, self)
    }
}

/// The public key the register names beside a row's digest, where it
/// names one: a foreign device's `WireGuard` key, its identity in the
/// register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Public {
    /// None: the register binds the key by its digest alone.
    Unnamed,
    /// A `WireGuard` key, its 32 bytes (form byte 1).
    WireGuard([u8; 32]),
}

/// A subject that stands, by one of its keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Row {
    /// The SHA-256 of the key's DER `SubjectPublicKeyInfo`.
    pub subject: Digest,
    /// What the subject is.
    pub kind: Kind,
    /// What it serves.
    pub role: Role,
    /// The public key beside it, where the register names one.
    pub public: Public,
}

/// A leaf key the register holds locked, suspended or removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Locked {
    /// The SHA-256 of the key's public encoding in its own form.
    pub digest: Digest,
    /// The id of the act that put it there.
    pub act: [u8; 32],
}

/// The byte `kind` is written with among `all`, from one.
fn byte_of<T: PartialEq + Copy>(all: &[T], kind: T) -> u8 {
    all.iter()
        .position(|each| *each == kind)
        .and_then(|place| u8::try_from(place + 1).ok())
        .unwrap_or_default()
}

/// What `byte` names among `all`, read at `at` as `field`.
fn read_byte<T: Copy>(all: &[T], byte: u8, at: usize, field: &'static str) -> Result<T, Unread> {
    usize::from(byte)
        .checked_sub(1)
        .and_then(|place| all.get(place))
        .copied()
        .ok_or(Unread::Unnamed {
            at,
            field,
            found: byte,
        })
}

/// A table of standing as the register's answers compiled it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    /// The moment of the last register state that reached the machine.
    moment: Moment,
    /// The rows, in increasing order of their digests, each digest once.
    rows: Vec<Row>,
    /// The locked keys, in increasing order of their digests, each once.
    locked: Vec<Locked>,
}

impl Table {
    /// The table of `rows` and `locked` keys at `moment`, each sorted and
    /// each digest once: where two rows or two locked keys share a digest,
    /// the least of them stays.
    ///
    /// # Errors
    ///
    /// [`Unread::Nothing`] where both are empty: a table is never shortened
    /// to nothing (0379 item 9); [`Unread::Long`] where either holds more
    /// than its reader reads.
    pub fn new(moment: Moment, rows: &[Row], locked: &[Locked]) -> Result<Self, Unread> {
        if rows.len() > MOST || locked.len() > MOST {
            return Err(Unread::Long {
                at: LONGEST,
                length: (NAME.len() + 16)
                    .saturating_add(rows.len().saturating_mul(WIDEST))
                    .saturating_add(locked.len().saturating_mul(LOCKED)),
                bound: LONGEST,
                format: "atomos-revocation-project",
            });
        }
        let mut rows = rows.to_vec();
        rows.sort_unstable();
        rows.dedup_by_key(|row| row.subject);
        let mut locked = locked.to_vec();
        locked.sort_unstable();
        locked.dedup_by_key(|locked| locked.digest);
        if rows.is_empty() && locked.is_empty() {
            return Err(Unread::Nothing { at: NAME.len() + 8 });
        }
        Ok(Self {
            moment,
            rows,
            locked,
        })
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
        let count = cursor.count(Cursor::u32_wide, ROW, "the rows")?;
        let mut rows: Vec<Row> = Vec::with_capacity(count);
        for _ in 0..count {
            let start = cursor.at();
            let row = Self::row(&mut cursor)?;
            if rows.last().is_some_and(|last| last.subject >= row.subject) {
                return Err(Unread::Order {
                    at: start,
                    field: "a row",
                });
            }
            rows.push(row);
        }
        let count = cursor.count(Cursor::u32_wide, LOCKED, "the locked keys")?;
        if rows.is_empty() && count == 0 {
            return Err(Unread::Nothing { at });
        }
        let mut locked: Vec<Locked> = Vec::with_capacity(count);
        for _ in 0..count {
            let start = cursor.at();
            let entry = Locked {
                digest: cursor.array::<32>("a locked key's digest")?,
                act: cursor.array::<32>("a locked key's act")?,
            };
            if locked
                .last()
                .is_some_and(|last| last.digest >= entry.digest)
            {
                return Err(Unread::Order {
                    at: start,
                    field: "a locked key",
                });
            }
            locked.push(entry);
        }
        cursor.end()?;
        Ok(Self {
            moment,
            rows,
            locked,
        })
    }

    /// The row at `cursor`.
    fn row(cursor: &mut Cursor<'_>) -> Result<Row, Unread> {
        let subject = cursor.array::<32>("a row's digest")?;
        let at = cursor.at();
        let kind = read_byte(&Kind::ALL, cursor.byte("a row's kind")?, at, "a row's kind")?;
        let role = read_byte(
            &Role::ALL,
            cursor.byte("a row's role")?,
            at + 1,
            "a row's role",
        )?;
        let public = match cursor.byte("a row's key's form")? {
            0 => Public::Unnamed,
            1 => Public::WireGuard(cursor.array::<32>("a row's WireGuard key")?),
            found => {
                return Err(Unread::Unnamed {
                    at: at + 2,
                    field: "a row's key's form",
                    found,
                });
            }
        };
        Ok(Row {
            subject,
            kind,
            role,
            public,
        })
    }

    /// The table's bytes, in its file's form.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        let mut bytes = NAME.to_vec();
        bytes.extend_from_slice(&self.moment.0.to_le_bytes());
        bytes.extend_from_slice(&count(self.rows.len()));
        for row in &self.rows {
            bytes.extend_from_slice(&row.subject);
            bytes.extend_from_slice(&[row.kind.byte(), row.role.byte()]);
            match &row.public {
                Public::Unnamed => bytes.push(0),
                Public::WireGuard(key) => {
                    bytes.push(1);
                    bytes.extend_from_slice(key);
                }
            }
        }
        bytes.extend_from_slice(&count(self.locked.len()));
        for locked in &self.locked {
            bytes.extend_from_slice(&locked.digest);
            bytes.extend_from_slice(&locked.act);
        }
        bytes
    }

    /// The moment of the last register state that reached the machine.
    #[must_use]
    pub fn moment(&self) -> Moment {
        self.moment
    }

    /// The rows, in increasing order of their digests.
    #[must_use]
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The locked keys, in increasing order of their digests.
    #[must_use]
    pub fn locked(&self) -> &[Locked] {
        &self.locked
    }
}

/// A count as the file writes it: at most [`MOST`], so a `u32`.
fn count(length: usize) -> [u8; 4] {
    u32::try_from(length).unwrap_or(u32::MAX).to_le_bytes()
}

/// The subjects a program holds standing, followed from table to table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    /// The moment of the last connected table.
    moment: Moment,
    /// The rows standing, in increasing order of their digests.
    rows: Vec<Row>,
    /// The keys locked, in increasing order of their digests.
    locked: Vec<Locked>,
}

/// What a table changed of the standing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Whether the table was connected, and taken whole.
    pub connected: bool,
    /// The rows that stand no longer and the keys locked anew: connections
    /// open to any of them are judged again.
    pub withdrawn: Vec<Digest>,
    /// The rows the table grants and the locks it lifts that wait for a
    /// connected table.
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
            rows: table.rows,
            locked: table.locked,
        }
    }

    /// The standing after `table`: taken whole where it is connected --
    /// its moment later than the last connected table's --; otherwise only
    /// what it takes away applied at once -- a row it lacks withdrawn, a
    /// key it locks locked -- and what it adds -- a row, a lock lifted --
    /// waiting.
    pub fn follow(&mut self, table: Table) -> Change {
        let Table {
            moment,
            rows,
            locked,
        } = table;
        let connected = moment > self.moment;
        let mut waiting = Vec::new();
        let (rows, locked) = if connected {
            (rows, locked)
        } else {
            // A row both hold stays as the standing holds it: a carried
            // table changes no key nor role beside a row, which would grant.
            let mut kept = Vec::new();
            for row in rows {
                match self.row(&row.subject) {
                    Some(held) => kept.push(*held),
                    None => waiting.push(row.subject),
                }
            }
            waiting.extend(
                self.locked
                    .iter()
                    .filter(|held| !found(&locked, &held.digest))
                    .map(|held| held.digest),
            );
            let mut union = self.locked.clone();
            union.extend(
                locked
                    .iter()
                    .filter(|new| !found(&self.locked, &new.digest)),
            );
            union.sort_unstable();
            (kept, union)
        };
        // A row that stood -- held, and not locked -- and stands no longer.
        let mut withdrawn: Vec<Digest> = self
            .rows
            .iter()
            .filter(|held| !found(&self.locked, &held.subject))
            .filter(|held| {
                rows.binary_search_by(|row| row.subject.cmp(&held.subject))
                    .is_err()
            })
            .map(|held| held.subject)
            .collect();
        withdrawn.extend(
            locked
                .iter()
                .filter(|new| !found(&self.locked, &new.digest))
                .map(|new| new.digest),
        );
        withdrawn.sort_unstable();
        withdrawn.dedup();
        waiting.sort_unstable();
        if connected {
            self.moment = moment;
        }
        self.rows = rows;
        self.locked = locked;
        Change {
            connected,
            withdrawn,
            waiting,
        }
    }

    /// The row of `subject`, where one stands.
    #[must_use]
    pub fn row(&self, subject: &Digest) -> Option<&Row> {
        self.rows
            .binary_search_by(|row| row.subject.cmp(subject))
            .ok()
            .and_then(|place| self.rows.get(place))
    }

    /// The lock on `key`, where the register holds it locked.
    #[must_use]
    pub fn locked(&self, key: &Digest) -> Option<&Locked> {
        self.locked
            .binary_search_by(|locked| locked.digest.cmp(key))
            .ok()
            .and_then(|place| self.locked.get(place))
    }

    /// Whether `subject` stands: a row, and its key not locked.
    #[must_use]
    pub fn holds(&self, subject: &Digest) -> bool {
        self.row(subject).is_some() && self.locked(subject).is_none()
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
    /// each of its certificates by its key, its leaf first, or one subject
    /// asked by its key outside a handshake (an issuer before it issues, a
    /// port without TLS): revoked where any key is locked, or any issuer
    /// above the leaf does not stand; else not revoked where the leaf
    /// stands -- as a row of its own, or by its issuer's standing, its
    /// validity being the chain's verification's (the coldstart study's
    /// K21) --; no key at all is revoked; as of the last connected table.
    /// The one answer of the register's standing (decision 0415 item 6).
    #[must_use]
    pub fn judge<'a>(&self, keys: impl IntoIterator<Item = &'a Digest>) -> Verdict {
        let as_of = self.moment;
        let mut keys = keys.into_iter();
        let standing = keys.next().is_some_and(|leaf| {
            let mut issued = false;
            let issuers = keys.all(|issuer| {
                issued = true;
                self.holds(issuer)
            });
            issuers && self.locked(leaf).is_none() && (issued || self.holds(leaf))
        });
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

/// Whether `locked`, sorted, holds `digest`.
fn found(locked: &[Locked], digest: &Digest) -> bool {
    locked
        .binary_search_by(|each| each.digest.cmp(digest))
        .is_ok()
}
