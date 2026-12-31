// SPDX-License-Identifier: Apache-2.0

//! What holds a machine back from its updates, judged in one place
//! (decision 0067 as amended 2026-12-30; Q-383, "the device reports"): the
//! writer refuses or waits by it, the claim `updates:unheld` asks it, and
//! the machine says it at every start and at every pass of the writer
//! (`atomos-update held-back`, [`crate::program`]), so that all three read
//! the same. Each state is said with its cause and its one next step, and
//! nothing is lifted by atomos (detect and warn, never self-repair):
//!
//! - **a pin** ([`crate::esp::Esp::pinned`]): the boot loader told to start
//!   an entry by its name -- `LoaderEntryOneShot`, `LoaderEntryDefault`, or
//!   `default` in `loader.conf` -- rather than the newest version: no
//!   version is written while it stands, as one written would not be
//!   started, or not kept;
//! - **a version that did not start here**: its system entry on the ESP
//!   with no try left, never written again;
//! - **a version on the refused list** (`EFI/ATOMOS/update-refused`): one
//!   whose bytes were not what it was signed as -- or one a line names that
//!   anyone who held the disk wrote, as the list is plain text on the ESP,
//!   which nothing signs: each line is said with the version it names, as
//!   many as the writer keeps ([`crate::esp::REFUSED_KEPT`]); a longer list
//!   is said once, as one the writer did not write;
//! - **an entry under another version's name**: the boot loader started an
//!   entry (`LoaderEntrySelected`) whose name says another version than
//!   the one that runs -- an entry put on the ESP under a name the writer
//!   never gives it, which the boot loader starts before any written, so
//!   no version is written while it stands (the coordinator's ruling of
//!   2026-12-30 20:45 on the review of pinheld, finding 5 (b));
//! - **the version that runs below its floor**, as [`crate::floor::held`]
//!   judges it: of an earlier day than the minimum the TPM holds, or than
//!   the last version the TPM records marked good -- started from the
//!   menu, or from an ESP changed;
//! - **an expired release** (Q-383): the version that runs, as its own
//!   verified root says it ([`crate::machine::Machine::version`]) -- the
//!   newest moment of the inputs it was built from (decision 0078, amended
//!   2026-12-23) -- is more than [`crate::manifest::VALID_DAYS`] days -- as
//!   many as a release is signed for -- before today, judged as a
//!   manifest's days are ([`crate::judged::within_its_days`]), by a clock
//!   its keeper set alone. Said, and the next step is newer inputs locked;
//!   it alone fails no claim ([`HeldBack::fails_the_claim`]), so that the
//!   publication that cures it is never refused for it (the coordinator,
//!   2026-12-30 20:45, finding 1 (a) and (b));
//! - **an older version chosen at the menu**: the version that runs is
//!   older than a version marked good on the ESP -- a person started an
//!   older entry at the boot loader's menu. A version written now would go
//!   into the free slot, which holds the newest version marked good, and
//!   take it away: so nothing is written while it holds, and the machine
//!   starts the newest version marked good at its next start of any cause
//!   (the coordinator's ruling of 2026-12-30 on realuse-r10-1; the owner's
//!   D-20261229-2152-4: an ordinary update waits for the next restart).
//!   Nothing here asks a restart. Where a pin holds, or an entry under
//!   another version's name, that says it: the next start is that entry's,
//!   not the newest version marked good.
//!
//! The ESP and the firmware's variables are read as the writer reads them,
//! never from a store of their own: each of these states is plain on the
//! ESP or in a variable, and whoever holds the disk or stands at the
//! machine at power-on can make one -- which is why each is said whenever
//! it holds, so that one made by a passer-by is seen.

use atomos_vault::administrator::Day;

use crate::esp::{Esp, Pin};
use crate::floor::{Clock, Proven};
use crate::machine::{self, Machine};

/// What the machine's state is read as, to be judged ([`held_back`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// The version that runs, as its image says it.
    pub running: String,
    /// What tells the boot loader to start another entry, if anything does.
    pub pin: Option<Pin>,
    /// The versions whose system entry is on the ESP with no try left.
    pub out_of_tries: Vec<String>,
    /// The lines of the refused list on the ESP, as many as the writer
    /// keeps ([`crate::esp::REFUSED_KEPT`]).
    pub refused: Vec<String>,
    /// Whether the refused list holds more than the writer keeps.
    pub refused_overlong: bool,
    /// The entry the boot loader says it started (`LoaderEntrySelected`),
    /// where it names a version's entry or begins as one's name: none where
    /// the variable is not there, or names another system's entry.
    pub selected: Option<Selected>,
    /// The versions whose system entry is on the ESP counting no boots:
    /// marked good, or the one that runs.
    pub marked_good: Vec<String>,
    /// The minimum the TPM holds, and its record of the last version marked
    /// good, as the unit that reads the TPM left them: none where it left
    /// none that reads -- that unit says why.
    pub floor: Option<(atomos_version_floor::Floor, Proven)>,
    /// The clock: its day where its keeper set it.
    pub clock: Clock,
}

/// The entry the boot loader started, as `LoaderEntrySelected` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
    /// The entry, as systemd-boot gave it.
    pub entry: String,
    /// The version its name says, exactly as a version's entry is named:
    /// none for a name that begins as one's and is not one.
    pub version: Option<String>,
}

/// One state that holds the machine back from its updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldBack {
    /// The boot loader is told to start an entry other than the newest
    /// version.
    Pinned {
        /// What tells it, and what it names.
        pin: Pin,
        /// The version that runs.
        running: String,
    },
    /// A version did not start here, three times.
    OutOfTries {
        /// It.
        version: String,
    },
    /// A line of the refused list names a version.
    Refused {
        /// The line.
        version: String,
    },
    /// The refused list holds more than the writer keeps: one it did not
    /// write, said once rather than a line each.
    RefusedOverlong,
    /// The boot loader started an entry whose name says another version
    /// than the one that runs, or no version exactly.
    Misnamed {
        /// The entry, and the version its name says.
        selected: Selected,
        /// The version that runs.
        running: String,
    },
    /// The version that runs is of an earlier day than its floor.
    BelowFloor(crate::floor::Error),
    /// The version that runs -- the newest moment of its inputs -- is past
    /// the days a release is signed for.
    Expired {
        /// The version that runs.
        running: String,
        /// The last of its days: its inputs' newest moment's day, and
        /// [`crate::manifest::VALID_DAYS`] more.
        expired: Day,
        /// Today, by a clock its keeper set.
        today: Day,
    },
    /// The version that runs is older than a version marked good on the
    /// ESP: chosen at the boot loader's menu.
    ChosenOlder {
        /// The version that runs.
        running: String,
        /// The newest version marked good.
        good: String,
    },
}

impl HeldBack {
    /// What it is about, by the name of its message in the journal's
    /// catalogue: one entry each (`atomos_journal::message::update`).
    #[must_use]
    pub fn message(&self) -> &'static atomos_catalogue::Entry {
        use atomos_journal::message::update;
        match self {
            Self::Pinned { .. } => &update::HELD_BACK_PINNED,
            Self::OutOfTries { .. } => &update::HELD_BACK_OUT_OF_TRIES,
            Self::Refused { .. } | Self::RefusedOverlong => &update::HELD_BACK_REFUSED,
            Self::Misnamed { .. } => &update::HELD_BACK_MISNAMED,
            Self::BelowFloor(_) => &update::HELD_BACK_BELOW_FLOOR,
            Self::Expired { .. } => &update::HELD_BACK_EXPIRED,
            Self::ChosenOlder { .. } => &update::HELD_BACK_CHOSEN_OLDER,
        }
    }

    /// The priority it is said at: the floor's at an error's, as the
    /// version that runs is one the machine went back from; every other a
    /// warning.
    #[must_use]
    pub const fn priority(&self) -> atomos_journal::Priority {
        match self {
            Self::BelowFloor(_) => atomos_journal::Priority::Error,
            _ => atomos_journal::Priority::Warning,
        }
    }

    /// Whether it fails the claim `updates:unheld` (`atomos-update
    /// held-back`'s exit): every state but an expired release, which is
    /// said and fails nothing, so that the publication that cures it is
    /// never refused for it (the coordinator, 2026-12-30 20:45).
    #[must_use]
    pub const fn fails_the_claim(&self) -> bool {
        !matches!(self, Self::Expired { .. })
    }
}

impl std::fmt::Display for HeldBack {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pinned { pin, running } => write!(
                formatter,
                "{} tells the boot loader to start {}, not the newest version: no version is \
                 written while it does, as one written would not be started, or not kept, and \
                 the machine stays on {running} -- where it was not set on purpose, {}",
                pin.by,
                pin.entry.escape_debug(),
                pin.by.lifted()
            ),
            Self::OutOfTries { version } => write!(
                formatter,
                "{version} did not start here three times, and is never written again: the \
                 machine stays on the version before it until a newer one is published -- the \
                 journal of its starts says why it did not start"
            ),
            Self::Refused { version } => write!(
                formatter,
                "the ESP's list of versions not taken again ({}) names {}, which is never \
                 written: a write of it whose bytes were not what it was signed as left the \
                 line, or whoever held the disk wrote it -- where no such write is in this \
                 machine's journal, take the line out",
                crate::esp::REFUSED,
                version.escape_debug()
            ),
            Self::RefusedOverlong => write!(
                formatter,
                "the ESP's list of versions not taken again ({}) holds more than the {} lines \
                 the writer keeps: the writer did not write it, whoever held the disk did -- \
                 the versions of its first {} lines, each said, are never written, and the \
                 rest is not read; take the list away",
                crate::esp::REFUSED,
                crate::esp::REFUSED_KEPT,
                crate::esp::REFUSED_KEPT
            ),
            Self::Misnamed { selected, running } => write!(
                formatter,
                "the boot loader started {}, {}, and the version that runs is {running}: an \
                 entry is on the ESP under a name the writer never gives it, which the boot loader \
                 starts before any version written -- so none is written while it stands; \
                 whoever held the disk put it there -- take the file of that name off the ESP",
                selected.entry.escape_debug(),
                selected.version.as_ref().map_or_else(
                    || "a name that is no version's entry's exactly".to_owned(),
                    |version| format!("the name of {version}")
                )
            ),
            Self::BelowFloor(below) => write!(
                formatter,
                "{below} -- the next version written and marked good lifts it, and so does a start \
                 of the newest version marked good"
            ),
            Self::Expired {
                running,
                expired,
                today,
            } => write!(
                formatter,
                "{running} runs, and the newest of the inputs it was built from -- its version's \
                 moment -- is more than {} days, as many as a release is signed for, before \
                 today, {today}, the last of them {expired}: no newer inputs were locked for \
                 this machine, or no version built from them runs here -- lock newer inputs \
                 (`atomos lock update`) and publish the version built from them",
                crate::manifest::VALID_DAYS
            ),
            Self::ChosenOlder { running, good } => write!(
                formatter,
                "{running} runs, chosen at the boot loader's menu, and {good}, newer and marked \
                 good, is on the ESP: no version is written over it while {running} runs, and \
                 the machine starts {good} at its next start, whatever its cause -- a restart \
                 when nobody's work is in the way"
            ),
        }
    }
}

/// Every state of `facts` that holds the machine back, in the order the
/// module names them.
#[must_use]
pub fn held_back(facts: &Facts) -> Vec<HeldBack> {
    let running = &facts.running;
    let mut held = Vec::new();
    if let Some(pin) = &facts.pin {
        held.push(HeldBack::Pinned {
            pin: pin.clone(),
            running: running.clone(),
        });
    }
    held.extend(
        facts
            .out_of_tries
            .iter()
            .map(|version| HeldBack::OutOfTries {
                version: version.clone(),
            }),
    );
    held.extend(facts.refused.iter().map(|version| HeldBack::Refused {
        version: version.clone(),
    }));
    if facts.refused_overlong {
        held.push(HeldBack::RefusedOverlong);
    }
    let misnamed = facts
        .selected
        .as_ref()
        .filter(|selected| selected.version.as_ref() != Some(running));
    if let Some(selected) = misnamed {
        held.push(HeldBack::Misnamed {
            selected: selected.clone(),
            running: running.clone(),
        });
    }
    if let Some((floor, proven)) = facts.floor
        && let Err(below) = crate::floor::held(floor, running, || facts.clock, proven)
        && below_it(&below)
    {
        held.push(HeldBack::BelowFloor(below));
    }
    if let Clock::Synchronised(today) = facts.clock
        && let Some(moment) = crate::floor::day_of(running)
        && let Some(expired) = past_release_days(moment, today)
    {
        held.push(HeldBack::Expired {
            running: running.clone(),
            expired,
            today,
        });
    }
    // A version is written so that it sorts as it reads (Q-325). Where a
    // pin holds, or an entry under another's name, the next start is its
    // entry's: that alone says so.
    if facts.pin.is_none()
        && misnamed.is_none()
        && let Some(good) = facts
            .marked_good
            .iter()
            .filter(|good| good.as_str() > running.as_str())
            .max()
    {
        held.push(HeldBack::ChosenOlder {
            running: running.clone(),
            good: good.clone(),
        });
    }
    held
}

/// The last of the days a release is signed for counted from `moment` --
/// the newest moment of a version's inputs, its version -- where `today`
/// is past it, judged as a manifest's days are
/// ([`crate::judged::within_its_days`]): what the machine says of the
/// version that runs ([`HeldBack::Expired`]), and what `atomos validate`
/// and `atomos publish` warn of before (the coordinator, 2026-12-30 20:45).
#[must_use]
pub fn past_release_days(moment: Day, today: Day) -> Option<Day> {
    let last = moment.days_later(crate::manifest::VALID_DAYS);
    crate::judged::within_its_days(last, today)
        .err()
        .map(|_| last)
}

/// Whether the floor's verdict `error` says the version that runs is below
/// it -- the minimum, the record of the last version marked good, or the
/// last thirty days where neither holds -- rather than that it could not
/// be judged, which the floor's own unit says.
const fn below_it(error: &crate::floor::Error) -> bool {
    matches!(
        error,
        crate::floor::Error::Below { .. }
            | crate::floor::Error::BelowProven { .. }
            | crate::floor::Error::Unsynchronised { .. }
            | crate::floor::Error::Unrecorded { .. }
    )
}

/// Why the facts could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The machine's version.
    #[error(transparent)]
    Machine(#[from] machine::Error),
    /// The ESP.
    #[error(transparent)]
    Esp(#[from] crate::esp::Error),
}

impl Facts {
    /// The facts of `machine`, by `clock`: the ESP and the firmware's
    /// variables as the writer reads them, and the floor as the unit that
    /// reads the TPM left it.
    ///
    /// # Errors
    ///
    /// [`Unread`] where the version that runs or the ESP does not read.
    pub fn read(machine: &Machine, clock: Clock) -> Result<Self, Unread> {
        let running = machine.version()?;
        let esp = Esp::at(&machine.path(machine::ESP));
        // A floor not read is judged by nothing: its unit says why. A
        // record not read is no record, as the floor's check takes it.
        let floor = machine.floor().ok().map(|floor| {
            (
                floor,
                machine
                    .proven()
                    .unwrap_or(Proven::Lost(crate::floor::Lost::Unread)),
            )
        });
        let (refused, refused_overlong) = esp.refused_kept()?;
        Ok(Self {
            pin: esp.pinned(&machine.variables()),
            selected: selected(&machine.variables()),
            out_of_tries: esp.out_of_tries()?,
            refused,
            refused_overlong,
            marked_good: esp.versions_marked_good()?,
            floor,
            clock,
            running,
        })
    }
}

/// The entry the boot loader says it started, from the firmware's
/// `variables`: none where `LoaderEntrySelected` is not there, does not
/// read, or names no entry that begins as a version's entry's name; its
/// name kept as a pin's is ([`crate::esp::kept_name`]), so that what the
/// variable says stays bounded in the report.
fn selected(variables: &atomos_uefi_variables::Variables) -> Option<Selected> {
    use atomos_boot_disk::slot::{Entry, version};
    let variable = variables
        .read(&atomos_uefi_identifiers::Variable::LOADER_ENTRY_SELECTED)
        .ok()
        .flatten()?;
    match version(&variable) {
        Ok(version) => Some(Selected {
            entry: crate::esp::kept_name(&variable.text().unwrap_or_default()),
            version: Some(version),
        }),
        Err(Entry::Irregular { entry }) => Some(Selected {
            entry: crate::esp::kept_name(&entry),
            version: None,
        }),
        Err(Entry::Unnamed) => None,
    }
}

#[cfg(test)]
mod tests;
