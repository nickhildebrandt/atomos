// SPDX-License-Identifier: Apache-2.0

//! The disks atomos holds whole (roadmap M7.92): the disk the machine
//! started from and every disk a member of its pools is on -- each found by
//! an identity no order of the kernel's names changes -- where every
//! partition of the disk is one atomos laid out. Every other disk is
//! somebody else's: a disk of another system, a disk put in, a disk atomos
//! shares with another system. What is done to a disk's own state -- a
//! self-test, a setting -- is done to the disks atomos holds whole alone;
//! every other disk is only looked at. (A disk of the machine's own, in
//! `atomos_hardware`'s words, is another set: a disk fixed in the machine,
//! decision 0099 -- an external disk atomos runs from is held whole and is
//! none of the machine's own.)
//!
//! - **The disk it started from**: the one whose table holds the partition
//!   systemd-stub names in `LoaderDevicePartUUID`
//!   ([`Variable::LOADER_DEVICE_PART_UUID`]), the ESP the firmware
//!   loaded the UKI from -- as PID 1 finds it (`atomos_init::esp`).
//! - **A member's disk**: the one whose table holds a partition the list on
//!   the ESP names ([`crate::members`]), of atomos's member type, carried as
//!   it was when it was listed -- as the pools take a member.
//! - **Whole**: every entry the disk's table uses is a partition the
//!   installer recorded as laid out by atomos ([`crate::laid`]) or a member
//!   the list names -- by its GUID, which no other system's partition has
//!   unless it was copied, never by its type, which another system laid
//!   out to the same specification has too. A disk `atomos install
//!   --beside` shares with another system holds that system's partitions
//!   too, and is not held whole; a machine without the record holds no
//!   disk whole.
//!
//! **In doubt, a disk is not held whole.** A variable that cannot be read,
//! a list or a record that does not read, a partition GUID on two
//! partitions -- one a copy -- a member carried otherwise than listed, or a
//! table that cannot be read: each is said once, and the disk it concerns
//! is left as somebody else's. A disk whose table cannot be read leaves the
//! others as they are found.

use std::path::PathBuf;

use atomos_uefi_variables::{Variable, Variables};

use crate::tables;
use crate::{MEMBER_TYPE_STORED, Places, laid, members};

/// One of the disks atomos holds whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The kernel's name for it now: `sda`, `nvme0n1`.
    pub name: String,
    /// Its directory in sysfs.
    pub here: PathBuf,
    /// Why atomos holds it: the disk it started from, a member's, or both.
    pub because: Because,
    /// The GUID of every partition its table held when it was found, in the
    /// table's order: what a node opened later by the kernel's name must
    /// still hold to be this disk ([`still`]).
    pub partitions: Vec<[u8; 16]>,
}

/// Why atomos holds a disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Because {
    /// It holds the ESP the machine started from.
    pub started_from: bool,
    /// The members of its pools it holds, `<pool>:<n>`.
    pub members: Vec<String>,
}

/// The disks atomos holds whole, and what was said of the rest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Found {
    /// The disks it holds whole, in the order of their names.
    pub held: Vec<Held>,
    /// Each doubt, in a line: a disk left as somebody else's for it, or
    /// what could not be known.
    pub doubts: Vec<String>,
    /// Each disk that holds atomos beside another system, in a line.
    pub shared: Vec<String>,
}

/// The disks atomos holds whole, as the machine shows them now where
/// `places` says.
#[must_use]
pub fn found(places: &Places) -> Found {
    let mut out = Found::default();
    let Some(recorded) = recorded(places, &mut out.doubts) else {
        return out;
    };
    let started_from = started_from(places, &mut out.doubts);
    let listed = listed(places, &mut out.doubts);
    let (mut unread, mut tables) = (Vec::new(), Vec::new());
    let shown = tables::shown_apart(places, &mut unread, &mut tables);
    for (disk, error) in unread {
        out.doubts.push(format!(
            "the table of {disk} cannot be read ({}): it is not taken for held whole",
            atomos_error::said(&error)
        ));
    }
    let mut candidates = Candidates::default();
    // The members taken: a listed partition refused -- of another type, or
    // carried otherwise -- is not atomos's, and its disk not whole by it.
    let mut members: Vec<[u8; 16]> = Vec::new();
    for partition in &shown {
        let copies = shown
            .iter()
            .filter(|other| other.entry.partition == partition.entry.partition)
            .count();
        let started = started_from == Some(partition.entry.partition);
        let member = listed
            .iter()
            .find(|one| one.partition == partition.entry.partition);
        if copies > 1 && (started || member.is_some()) {
            out.doubts.push(format!(
                "the partition {} of {} carries a GUID another partition carries too: one is a \
                 copy, and neither disk is taken for held whole by it",
                partition.name, partition.disk
            ));
            continue;
        }
        if started {
            candidates.add(&partition.disk).started_from = true;
        }
        if let Some(one) = member {
            match as_listed(places, partition, one) {
                Ok(()) => {
                    members.push(one.partition);
                    candidates
                        .add(&partition.disk)
                        .members
                        .push(crate::member(&one.pool, one.number));
                }
                Err(doubt) => out.doubts.push(atomos_error::said(&doubt)),
            }
        }
    }
    candidates.0.sort_by(|(one, _), (other, _)| one.cmp(other));
    for (disk, because) in candidates.0 {
        // Whole: every entry its table uses -- as read once, with the
        // partitions it was found by, whatever the kernel shows of it -- is
        // one the record names or a member taken.
        let partitions: Vec<[u8; 16]> = tables
            .iter()
            .filter(|table| table.disk == disk)
            .flat_map(|table| table.partitions.iter().copied())
            .collect();
        let whole = partitions
            .iter()
            .all(|partition| recorded.contains(partition) || members.contains(partition));
        if whole {
            out.held.push(Held {
                here: places.block.join(&disk),
                name: disk,
                because,
                partitions,
            });
        } else {
            out.shared.push(format!(
                "{disk} holds a partition atomos did not lay out beside its own: it is not held \
                 whole, and is only watched"
            ));
        }
    }
    out
}

/// Why a disk opened by the kernel's name is not the disk atomos held
/// whole by that name.
#[derive(Debug, thiserror::Error)]
pub enum Changed {
    /// Its table could not be read through the node.
    #[error("its table cannot be read through the node")]
    Unread(#[source] crate::Unread),
    /// Its partitions are not those it was held whole by.
    #[error("its table holds other partitions than the disk held whole by that name")]
    Other,
}

/// Whether the disk read through `file` -- a node opened by the name of
/// `held`, after it was found -- is still that disk: its table, read
/// through the node itself, holds the partitions `held` was found with,
/// and no other. A disk taken out and another put in under the same name
/// and numbers holds other partitions.
///
/// # Errors
///
/// [`Changed`]: a table that cannot be read, or other partitions.
pub fn still(held: &Held, file: &mut std::fs::File) -> Result<(), Changed> {
    let partitions = tables::used_in(file, &held.here).map_err(Changed::Unread)?;
    if partitions.as_deref() == Some(held.partitions.as_slice()) {
        Ok(())
    } else {
        Err(Changed::Other)
    }
}

/// The partitions the record on the ESP names, where `places` says; nothing, said in
/// `doubts`, where there is no record or it does not read -- and then no
/// disk is held whole.
fn recorded(places: &Places, doubts: &mut Vec<String>) -> Option<Vec<[u8; 16]>> {
    let why = match std::fs::read_to_string(&places.laid) {
        Ok(text) => match laid::read(&text) {
            Ok(recorded) => return Some(recorded),
            Err(error) => format!("does not read ({})", atomos_error::said(&error)),
        },
        Err(error) => format!("cannot be read ({})", atomos_error::said(&error)),
    };
    doubts.push(format!(
        "the record of the partitions atomos laid out, {}, {why}: no disk is held whole -- \
         the installer writes the record",
        places.laid.display()
    ));
    None
}

/// The disks taken for held so far, each with why, before each is held to
/// having been taken whole.
#[derive(Debug, Default)]
struct Candidates(Vec<(String, Because)>);

impl Candidates {
    /// Why atomos holds the disk `disk`, taken in once.
    fn add(&mut self, disk: &str) -> &mut Because {
        let at = if let Some(at) = self.0.iter().position(|(name, _)| name == disk) {
            at
        } else {
            self.0.push((
                disk.to_owned(),
                Because {
                    started_from: false,
                    members: Vec::new(),
                },
            ));
            self.0.len() - 1
        };
        &mut self.0[at].1
    }
}

/// The GUID of the partition the machine started from, as systemd-stub
/// named it in its variable where `places` says efivarfs shows it, read by
/// the one reader of the firmware's variables; nothing, said in `doubts`,
/// where it is not there, cannot be read or names none.
fn started_from(places: &Places, doubts: &mut Vec<String>) -> Option<[u8; 16]> {
    let variables = Variables::at(&places.efivars);
    let variable = Variable::LOADER_DEVICE_PART_UUID;
    let file = variables.file(&variable);
    match variables.read(&variable) {
        Ok(Some(value)) => value
            .text()
            .as_deref()
            .and_then(atomos_init::esp::guid)
            .or_else(|| {
                doubts.push(format!(
                    "{} names no partition: the disk the machine started from is not known",
                    file.display()
                ));
                None
            }),
        Ok(None) => {
            doubts.push(format!(
                "{} is not there: the disk the machine started from is not known",
                file.display()
            ));
            None
        }
        Err(error) => {
            doubts.push(format!(
                "{}: the disk the machine started from is not known",
                atomos_error::said(&error)
            ));
            None
        }
    }
}

/// The pools' members the list on the ESP names, where `places` says: none on a machine
/// without pools, which has no list; none, said in `doubts`, where it
/// cannot be read.
fn listed(places: &Places, doubts: &mut Vec<String>) -> Vec<members::Listed> {
    match std::fs::read_to_string(&places.members) {
        Ok(text) => members::read(&text).unwrap_or_else(|error| {
            doubts.push(format!(
                "the list of the pools' members, {}, does not read ({}): no member's disk is \
                 known",
                places.members.display(),
                atomos_error::said(&error)
            ));
            Vec::new()
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            doubts.push(format!(
                "the list of the pools' members, {}, cannot be read ({}): no member's disk is \
                 known",
                places.members.display(),
                atomos_error::said(&error)
            ));
            Vec::new()
        }
    }
}

/// Why a listed member's disk is not taken for held whole by it.
#[derive(Debug, thiserror::Error)]
enum Unlisted {
    /// The partition is of a type other than atomos's member type.
    #[error(
        "the partition {partition} of {disk} is listed as the member {number} of the pool \
         {pool} and is of another type: its disk is not taken for held whole by it"
    )]
    OtherType {
        /// The partition, as `/dev` names it.
        partition: String,
        /// Its disk, as `/dev` names it.
        disk: String,
        /// The member's number in its pool.
        number: u32,
        /// The pool.
        pool: String,
    },
    /// The partition is carried otherwise than the list names.
    #[error(
        "the member {number} of the pool {pool} is listed on a disk {listed} and found on \
         {disk}, one {carried}: it is not taken for held whole by it"
    )]
    CarriedOtherwise {
        /// The member's number in its pool.
        number: u32,
        /// The pool.
        pool: String,
        /// How the list says it is carried.
        listed: &'static str,
        /// Its disk, as `/dev` names it.
        disk: String,
        /// How it is carried now.
        carried: &'static str,
    },
}

/// Whether the partition `partition` is the member `one` as the list names
/// it: of atomos's member type, carried as it was listed.
fn as_listed(
    places: &Places,
    partition: &tables::Shown,
    one: &members::Listed,
) -> Result<(), Unlisted> {
    if partition.entry.kind != MEMBER_TYPE_STORED {
        return Err(Unlisted::OtherType {
            partition: partition.name.clone(),
            disk: partition.disk.clone(),
            number: one.number,
            pool: one.pool.clone(),
        });
    }
    let disk_here = places.block.join(&partition.disk);
    let carried = match atomos_hardware::transport::external(&partition.here, &disk_here) {
        Some(_) => members::Transport::External,
        None => members::Transport::Internal,
    };
    if carried != one.transport {
        return Err(Unlisted::CarriedOtherwise {
            number: one.number,
            pool: one.pool.clone(),
            listed: one.transport.word(),
            disk: partition.disk.clone(),
            carried: carried.word(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
