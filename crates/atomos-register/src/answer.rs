// SPDX-License-Identifier: Apache-2.0

//! The register's answers: the one table of standing, compiled from the
//! register's logged entries and never from a list (decision 0379 items 6,
//! 9 and 15, decision 0415 item 6, as both are amended on 2026-12-31),
//! written once on the machine, and the last good one kept where a new one
//! cannot be installed.
//!
//! **What a table holds** ([`compile`]). A row for each key a subject binds
//! -- its admission's `key` lines, the SHA-256 of each key's DER
//! `SubjectPublicKeyInfo` -- where the subject is admitted and unlocked and
//! is of a kind that lives long and issues or is asked for: a device, a
//! guest, a foreign device, a plane instance, an issuing authority, a
//! service (the coldstart study's K21). A plane instance suspended or
//! revoked is no row: that is the trust store's plane instances (0379 item
//! 9). Beside each row, the subject's kind and role, and a foreign device's
//! `WireGuard` key, its identity in the register. No administrator's key is
//! ever a row, and nothing compiles a person (D-20261230-0023; the
//! coordinator's L2 on simpler-r30). The one list of locked keys holds
//! every key the register withdrew -- each key of a subject of those kinds
//! locked, revoked, wiped, suspended or superseded, which a chain's issuer
//! would otherwise still vouch for, but a key another subject that stands
//! binds --, the digest of every administrator's key suspended or removed
//! -- the SHA-256 of its SSH wire encoding, its fingerprint's --, and every
//! key the register locked by its digest, each with the act that last
//! decided it (acts-r10 r29 L4 (b)). Beside each device's keys, the key its
//! update receiver is taken by, where its caller names one ([`Beside`];
//! simpler-r53's finding 7): a row where the device stands, locked where it
//! was withdrawn, never one for a class's device. A table of nothing is
//! never made: the last good table answers.
//!
//! **Entry by entry** (the coordinator's ruling 1 on 47-registeranswer's
//! review, 2026-12-31). An entry of the log that does not read, or that
//! the register's rule refuses, grants nothing: its subject's keys -- those
//! its act names and those the register binds to its subject -- are locked
//! under its act, and its caller names it ([`compile_beside`],
//! [`crate::kept::read_each`]). One refused entry never stops every table.
//!
//! **Its moment** is the time of the last register state the machine
//! holds: the time the writer logged the newest entry that reached it
//! connected, never the moment of the compile (the coordinator's answer 5
//! of 2026-12-28 03:15). A register's checkpoint carries no time of its
//! own; its writer logged its last entry when it signed it.
//!
//! **Carried entries** (0379 item 6; the coordinator's ruling of 2026-12-28
//! 13:05, D-20261228-0255, as acts-r10 bounded it). On a machine of a
//! project with a plane, an entry handed or carried in may have come to a
//! site cut off from the register, and this part cannot know whether the
//! site is connected: every entry past the ones that reached the machine
//! connected is taken as carried. What it restricts -- a lock, a revoke, a
//! wipe, a suspension, a removal -- goes into the table at once; what it
//! grants waits, kept as received and in no table, so that a grant never
//! lets a device in while the register cannot be asked. In a project
//! without a plane every logged entry the machine holds is connected:
//! there is no register to be cut off from.
//!
//! **Where it is compiled.** A project without a plane: by its command
//! line, as it builds each image, from the register its store keeps -- the
//! image carries the table, never the register's log, whose grants name
//! the administrators' keys (D-20261230-0023) --, and each start installs
//! the table its image carries ([`answered`]). A project with a plane: on
//! the machine, from the entries the register's stream brings
//! (47-registeranswerstream).
//!
//! **Written once** ([`install`]): the table's bytes replace the file whole,
//! synced with their directory before the call returns, so that a reader
//! meets the old table or the new, never half of one and never a file of
//! no byte. A table that cannot be installed writes nothing: the last good
//! table stays, and its caller says why with the table's age -- or that it
//! is not known, where no clock read ([`Kept`]); and a table of an earlier
//! moment than the one installed -- an image fallen back to, carrying the
//! table it was built with -- never replaces it, as it would lift what the
//! later one withdrew. Its caller keeps the file in a place that outlives
//! a start -- a dataset of the machine's pool, or its ESP where it has none
//! (`atomos-update`'s `standing`) --, so that this holds across starts.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::Path;

use atomos_cryptography::digest::{Standard, standard};
use atomos_cryptography::tls::revocation::Moment;
use atomos_revocation::standing::{self, Locked, Public, Row, Table};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::act::{ActId, Body, Kind, Role};
use crate::identity::{Id, Subject};
use crate::kept::{Read, Refused, Replay};
use crate::standing::{Register, Standing};

/// A table compiled, and the grants it keeps out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiled {
    /// The table.
    pub table: Table,
    /// The acts that grant and came carried: kept as received, in no table
    /// until the site is connected again.
    pub waiting: Vec<ActId>,
}

/// Why no table was compiled.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Uncompiled {
    /// The register stands no key and locks none: a table is never
    /// shortened to nothing (0379 item 9).
    #[error(
        "the register stands no key and locks none, and a table of standing is never shortened \
         to nothing (decision 0379 item 9)"
    )]
    Nothing,
}

/// Whether an act of `kind` restricts: a lock, a revoke, a wipe, a
/// suspension, a removal -- what goes into the table at once once it is
/// held. A lock acts at once wherever it arrives (D-20261230-0015-4); a
/// wipe and the revoke of an authority that issues for others wait for the
/// majority (D-20261230-0015-8), and a wipe is ordered only of a subject
/// already locked, so the table it makes is its lock's.
#[must_use]
pub fn restricts(kind: &Kind) -> bool {
    matches!(
        kind,
        Kind::Lock | Kind::Revoke | Kind::Wipe | Kind::Suspend | Kind::Removal
    )
}

/// What a table is compiled from beside the entries the register took.
#[derive(Debug, Clone, Copy, Default)]
pub struct Beside<'a> {
    /// The entries of its log that do not read or that its rule refuses
    /// ([`crate::kept::read_each`]): each grants nothing and locks its
    /// subject's keys -- those its act names, and those the register binds
    /// to its subject -- under its own act (the coordinator's ruling 1 on
    /// 47-registeranswer's review, 2026-12-31); one that does not read names
    /// no subject, and its caller says it.
    pub refused: &'a [Refused],
    /// The key each machine's update receiver is taken by, by the machine's
    /// name: the SHA-256 of its DER `SubjectPublicKeyInfo` (decision 0098).
    /// A row beside its device's keys where the register stands the device,
    /// a locked key where it withdrew it -- a class's device, whose
    /// devices keep no key of their own, never (simpler-r53's finding 7).
    pub receivers: &'a [(String, [u8; 32])],
}

/// The table of standing the register `read` makes, of which the first
/// `connected` entries reached the machine connected and every later one
/// is carried: its restrictions applied, its grants kept out.
///
/// # Errors
///
/// [`Uncompiled::Nothing`] where the register stands no key and locks none.
pub fn compile(read: &Read, connected: u64) -> Result<Compiled, Uncompiled> {
    compile_beside(read, Beside::default(), connected)
}

/// As [`compile`], with what `beside` holds: the entries the register
/// refused, each locking its subject's keys, and the moment the last of
/// them was logged where it is later than the last entry taken; and the
/// machines' receivers' keys, each by its device's standing.
///
/// # Errors
///
/// [`Uncompiled::Nothing`] where the register stands no key and locks none.
pub fn compile_beside(
    read: &Read,
    beside: Beside<'_>,
    connected: u64,
) -> Result<Compiled, Uncompiled> {
    let mut replay = Replay::new(read);
    let mut register = replay.at(read, connected).clone();
    let connected = usize::try_from(replay.size()).unwrap_or(usize::MAX);
    let mut acts: BTreeMap<Id, ActId> = BTreeMap::new();
    let mut waiting = Vec::new();
    for (index, entry) in read.entries.iter().enumerate() {
        let act = entry.act.act();
        if index >= connected {
            if !restricts(&act.kind) {
                waiting.push(act.id);
                continue;
            }
            register.enact(&entry.act);
        }
        acts.insert(act.about, act.id);
        if let Body::Renewal { replaces, .. } = &act.body {
            acts.insert(*replaces, act.id);
        }
    }
    let moment = connected
        .checked_sub(1)
        .and_then(|last| read.entries.get(last))
        .map_or(0, |entry| entry.logged);
    let moment = beside
        .refused
        .iter()
        .filter_map(|refused| refused.entry.as_ref())
        .map(|entry| entry.logged)
        .fold(moment, u64::max);
    let mut rows = rows(&register);
    let (received, unreceived) = receivers(&register, &acts, beside.receivers);
    rows.extend(received);
    let mut locked = locked(&register, &acts, &rows);
    locked.extend(unreceived);
    locked.extend(
        beside
            .refused
            .iter()
            .flat_map(|refused| refusal(&register, refused, beside.receivers)),
    );
    let table = Table::new(Moment(moment), &rows, &locked).map_err(|_| Uncompiled::Nothing)?;
    Ok(Compiled { table, waiting })
}

/// The rows of the receivers' keys `receivers` names of the devices
/// `register` stands, and the locked keys of those of devices it withdrew,
/// each with the act of `acts` that last decided its device: by the
/// device's name, and never a class's device's.
fn receivers(
    register: &Register,
    acts: &BTreeMap<Id, ActId>,
    receivers: &[(String, [u8; 32])],
) -> (Vec<Row>, Vec<Locked>) {
    let mut rows = Vec::new();
    let mut locked = Vec::new();
    for (id, held) in register
        .subjects()
        .filter(|(_, held)| held.kind == Subject::Device && held.admission.class.is_none())
    {
        let Some(name) = &held.admission.name else {
            continue;
        };
        for (_, digest) in receivers.iter().filter(|(machine, _)| machine == name) {
            if held.standing == Standing::Admitted {
                rows.push(Row {
                    subject: *digest,
                    kind: standing::Kind::Device,
                    role: match held.admission.role {
                        Role::Infrastructure => standing::Role::Infrastructure,
                        Role::Endpoint => standing::Role::Endpoint,
                    },
                    public: Public::Unnamed,
                });
            } else {
                locked.push(Locked {
                    digest: *digest,
                    act: acts.get(id).map_or([0; 32], |act| act.0),
                });
            }
        }
    }
    (rows, locked)
}

/// The keys the refused entry `refused` locks, under its own act: those
/// its act names -- an admission's, a digest's -- and those `register`
/// binds to its subject -- a device's receiver's of `receivers` among
/// them --, an administrator's by its fingerprint's digest. None for an
/// entry that does not read, which names no subject.
fn refusal(
    register: &Register,
    refused: &Refused,
    receivers: &[(String, [u8; 32])],
) -> Vec<Locked> {
    let Some(entry) = &refused.entry else {
        return Vec::new();
    };
    let act = entry.act.act();
    let mut keys: Vec<[u8; 32]> = match &act.body {
        Body::Admission(admission) | Body::Supersession { admission, .. } => admission.keys.clone(),
        Body::Digest(digest) => vec![*digest],
        _ => Vec::new(),
    };
    if let Some(held) = register.subject(&act.about) {
        keys.extend(held.admission.keys.iter().copied());
        if held.kind == Subject::Device && held.admission.class.is_none() {
            keys.extend(
                receivers
                    .iter()
                    .filter(|(machine, _)| held.admission.name.as_ref() == Some(machine))
                    .map(|(_, digest)| *digest),
            );
        }
    }
    keys.extend(
        register
            .administrators()
            .filter(|(id, _)| **id == act.about)
            .map(|(_, administrator)| {
                standard(Standard::OpenSshFingerprint, &administrator.key.blob())
            }),
    );
    keys.into_iter()
        .map(|digest| Locked {
            digest,
            act: act.id.0,
        })
        .collect()
}

/// The rows `register` stands: each key bound to a subject of a kind that
/// is a row, admitted and unlocked.
fn rows(register: &Register) -> Vec<Row> {
    register
        .subjects()
        .filter(|(_, held)| held.standing == Standing::Admitted)
        .filter_map(|(_, held)| {
            let kind = row_kind(held.kind)?;
            let role = match held.admission.role {
                Role::Infrastructure => standing::Role::Infrastructure,
                Role::Endpoint => standing::Role::Endpoint,
            };
            let public = match (
                kind,
                <[u8; 32]>::try_from(held.admission.identity.as_slice()),
            ) {
                (standing::Kind::Foreign, Ok(key)) => Public::WireGuard(key),
                _ => Public::Unnamed,
            };
            Some(held.admission.keys.iter().map(move |subject| Row {
                subject: *subject,
                kind,
                role,
                public,
            }))
        })
        .flatten()
        .collect()
}

/// The kind of row a subject of `kind` is, where it is one.
fn row_kind(kind: Subject) -> Option<standing::Kind> {
    Some(match kind {
        Subject::Device => standing::Kind::Device,
        Subject::Guest => standing::Kind::Guest,
        Subject::Foreign => standing::Kind::Foreign,
        Subject::Plane => standing::Kind::Plane,
        Subject::Authority => standing::Kind::Authority,
        Subject::Service => standing::Kind::Service,
        Subject::Administrator | Subject::Key => return None,
    })
}

/// The keys `register` holds locked: every key of a subject of a row's
/// kind it withdrew -- but one of `rows`, which another subject that
/// stands binds --, every administrator's key suspended or removed, and
/// every key locked by its digest, each with the act that last decided it
/// of `acts`.
fn locked(register: &Register, acts: &BTreeMap<Id, ActId>, rows: &[Row]) -> Vec<Locked> {
    let act = |id: &Id| acts.get(id).map_or([0; 32], |act| act.0);
    let standing = |key: &[u8; 32]| rows.iter().any(|row| row.subject == *key);
    let withdrawn = register
        .subjects()
        .filter(|(_, held)| held.standing != Standing::Admitted && row_kind(held.kind).is_some())
        .flat_map(|(id, held)| {
            held.admission
                .keys
                .iter()
                .filter(|key| !standing(key))
                .map(move |key| Locked {
                    digest: *key,
                    act: act(id),
                })
        });
    let administrators = register
        .administrators()
        .filter(|(_, administrator)| {
            matches!(
                administrator.standing,
                Standing::Suspended | Standing::Removed
            )
        })
        .map(|(id, administrator)| Locked {
            digest: standard(Standard::OpenSshFingerprint, &administrator.key.blob()),
            act: act(id),
        });
    let keys = register
        .keys()
        .filter(|(_, keyed)| keyed.standing == Standing::Locked)
        .map(|(_, keyed)| Locked {
            digest: keyed.digest,
            act: keyed.act.0,
        });
    withdrawn.chain(administrators).chain(keys).collect()
}

/// `table` written to `path` as its one writer writes it: replacing the
/// file whole, everyone's to read, synced with its directory.
///
/// # Errors
///
/// What the system said of the replacement; the table at `path` as it was.
pub fn install(path: &Path, table: &Table) -> Result<(), std::io::Error> {
    let bytes = table.write();
    replace(
        path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(&bytes),
    )
}

/// What the machine's install of a table came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answered {
    /// The table installed.
    Installed(Table),
    /// No table installed: the last good one answers, where there is one,
    /// and why is said with its age.
    Kept {
        /// Why: what the table's source, its moment or the write said.
        reason: String,
        /// The last good table, where one is there.
        kept: Option<Kept>,
    },
}

/// The last good table, kept where no new one was installed, and how old
/// it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The table that answers.
    pub table: Table,
    /// How old it is as of the install, in milliseconds from its moment:
    /// not known where no clock read -- never taken for a table of no age
    /// (0379 item 8: said, not hidden).
    pub age: Option<u64>,
}

/// `table` -- the table of standing the machine is handed, or why none is
/// -- installed at `path`, where it is of no earlier moment than the table
/// there; else the last good table there kept, and said with its age as of
/// `now`, in milliseconds since the epoch -- not known where no clock read.
#[must_use]
pub fn answered(table: Result<Table, String>, path: &Path, now: Option<u64>) -> Answered {
    let before = held(path).ok().flatten();
    let installed = table.and_then(|table| {
        if let Some(before) = before
            .as_ref()
            .filter(|before| before.moment() > table.moment())
        {
            return Err(format!(
                "the table handed is of {} ms since the epoch, earlier than the one installed, of \
                 {} ms, whose withdrawals it would lift",
                table.moment().0,
                before.moment().0
            ));
        }
        install(path, &table)
            .map(|()| table)
            .map_err(|why| format!("the table cannot be written to {}: {why}", path.display()))
    });
    match installed {
        Ok(table) => Answered::Installed(table),
        Err(reason) => Answered::Kept {
            reason,
            kept: before.map(|table| Kept {
                age: now.map(|now| now.saturating_sub(table.moment().0)),
                table,
            }),
        },
    }
}

/// Why the machine's table does not read.
#[derive(Debug, thiserror::Error)]
pub enum Unheld {
    /// The file cannot be read.
    #[error("{path} cannot be read")]
    File {
        /// Where it is.
        path: String,
        /// Why.
        #[source]
        why: std::io::Error,
    },
    /// Its bytes are no table.
    #[error("{path} is no table of standing")]
    Form {
        /// Where it is.
        path: String,
        /// Why.
        #[source]
        why: atomos_revocation::Unread,
    },
}

/// The table of standing at `path`, as every reader of standing on the
/// machine reads it: none where no table is there -- a project that keeps
/// no register, or a machine before its first install.
///
/// # Errors
///
/// [`Unheld`]: a file that cannot be read, or is no table.
pub fn held(path: &Path) -> Result<Option<Table>, Unheld> {
    let unread = |why| Unheld::File {
        path: path.display().to_string(),
        why,
    };
    let file = match std::fs::File::open(path) {
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        file => file.map_err(unread)?,
    };
    // Read no further than one byte past the longest table, which the
    // reader then refuses: memory in proportion to a table's bounds.
    let mut bytes = Vec::new();
    file.take(u64::try_from(standing::LONGEST).map_or(u64::MAX, |longest| longest + 1))
        .read_to_end(&mut bytes)
        .map_err(unread)?;
    Table::read(&bytes).map(Some).map_err(|why| Unheld::Form {
        path: path.display().to_string(),
        why,
    })
}

#[cfg(test)]
mod tests {
    use atomos_revocation::standing;

    use super::row_kind;
    use crate::identity::Subject;

    /// Verifies: REQ-REVOCATION-34. Technique: equivalence. Oracle:
    /// specification (D-20261230-0023: no administrator's key is a row; L4
    /// (b) of acts-r10 r29: a key locked by its digest is in the one list of
    /// locked keys, which grants nothing).
    ///
    /// Each subject of a kind that is a row is a row of its own kind; an
    /// administrator and a key are never one. Breaker: a kind mapped to a
    /// row would stand an administrator's key.
    #[test]
    fn an_administrator_and_a_key_are_never_a_row() {
        for kind in Subject::ALL {
            let expected = match kind {
                Subject::Device => Some(standing::Kind::Device),
                Subject::Guest => Some(standing::Kind::Guest),
                Subject::Foreign => Some(standing::Kind::Foreign),
                Subject::Plane => Some(standing::Kind::Plane),
                Subject::Authority => Some(standing::Kind::Authority),
                Subject::Service => Some(standing::Kind::Service),
                Subject::Administrator | Subject::Key => None,
            };
            assert_eq!(row_kind(kind), expected, "{kind}");
        }
    }
}
