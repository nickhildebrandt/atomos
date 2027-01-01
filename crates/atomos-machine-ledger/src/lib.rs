// SPDX-License-Identifier: Apache-2.0

//! The ledger per machine (roadmap M16.2, "the ledger per machine kept ...
//! every step since 1.0 chained"; update-compatibility §2.5): the path a
//! machine took, a line per event -- a version written with its manifest's
//! digest, the moment it left service for its hop, its trial started, its
//! blessing or its fallback, each conversion of its own state with its
//! snapshot's name and result -- appended to a log of the one engine,
//! `atomos-ledger` (decision 0307; the coordinator's R8-5: one engine, no
//! chain of its own).
//!
//! It is a crate of its own, on the engine and nothing from the build side,
//! so that the machine's updater writes it and the planner and the plane
//! read it by one format: the device links it, as it links the engine.
//!
//! **What it is not.** It is no security anchor: the TPM's counter and the
//! proven manifest stay the anchors (decision 0078), and whether a
//! conversion was done is read from the data, never only from here
//! (atomos-migrations §2.8, rule 2). The velocity brake's ledger of acts
//! (decision 0097) is another log, untouched. It is the history the
//! planner reads its first cost coefficients from -- each hop's isolated
//! window, as this machine took it ([`isolated_windows`]) -- and the plane
//! the path each machine took.
//!
//! **The entry** is one line of text, its fields separated by one space:
//!
//! ```text
//! <seconds> written <version> <manifest SHA-256, 64 lowercase hex digits>
//! <seconds> isolated <version>
//! <seconds> trial <version>
//! <seconds> blessed <version>
//! <seconds> fell-back <version> <the version it runs again>
//! <seconds> converted <component> <from> <to> <migration> <snapshot> done|failed
//! ```
//!
//! the seconds since the Unix epoch on the machine's clock, a [`Version`]
//! and a [`Snapshot`] of letters, digits and `-._:@/+`, a component and a
//! migration a [`Name`] in kebab case, a [`Generation`] of one to three
//! numbers joined by dots. Each field is a type that holds only its form,
//! so that every entry made is one [`read`] takes back: [`read`] takes that
//! one form and nothing else.
//!
//! **The path** ([`path`]) holds the events to their order: a hop begins
//! with its version written, may leave service, starts its trial, and ends
//! blessed or fallen back to the version blessed before it; a conversion
//! follows a blessing, never during a trial. A version written before the
//! one staged started -- the staged manifest pushed again, freshly signed
//! (decision 0078), or a newer one -- begins the hop anew; nothing is
//! written while a version is on trial (decision 0098). [`Ledger::record`]
//! appends only what the path takes, so that the log, append-only, never
//! holds an entry its readers refuse.
//!
//! A hop read back from its entries, each entry written again as it was
//! read:
//!
//! ```
//! use atomos_machine_ledger::{path, read};
//!
//! let manifest = "0".repeat(64);
//! let lines = [
//!     format!("100 written 20270101t0000z {manifest}"),
//!     "130 isolated 20270101t0000z".to_owned(),
//!     "190 trial 20270101t0000z".to_owned(),
//!     "250 blessed 20270101t0000z".to_owned(),
//! ];
//! let entries = lines
//!     .iter()
//!     .map(|line| read(line.as_bytes()))
//!     .collect::<Result<Vec<_>, _>>()?;
//! let hops = path(&entries)?;
//! assert_eq!(hops.len(), 1);
//! assert_eq!(hops[0].version.as_str(), "20270101t0000z");
//! assert_eq!(entries[0].text(), lines[0]);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

use std::fmt;

use atomos_ledger::key::Signer;
use atomos_ledger::log::{Log, Reader};
use atomos_ledger::store::Store;

atomos_error::error! {
    /// A field that is not of its form: what the form is.
    #[error("not {expected}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Misnamed {
        /// What it should be.
        pub expected: &'static str,
    }
}

/// What a version and a snapshot's name are said as.
const TOKEN: &str = "letters, digits and -._:@/+, one to 255";

/// What a component and a migration are said as.
const KEBAB: &str = "a name in kebab case";

/// What a generation is said as.
const NUMBERS: &str = "a generation: one to three numbers joined by dots";

/// Whether `text` is a version's or a snapshot's name: letters, digits and
/// `-._:@/+`, at least one, at most 255.
fn token(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 255
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._:@/+".contains(&byte))
}

/// Whether `text` is in kebab case: lowercase letters, digits and inner
/// hyphens, a letter first, at most 63.
fn kebab(text: &str) -> bool {
    text.bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase())
        && text.len() <= 63
        && !text.ends_with('-')
        && !text.contains("--")
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// A version of atomos, as a machine's slot holds it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(String);

impl Version {
    /// The version `text`.
    ///
    /// # Errors
    ///
    /// [`Misnamed`]: not letters, digits and `-._:@/+`, one to 255.
    pub fn new(text: &str) -> Result<Self, Misnamed> {
        token(text)
            .then(|| Self(text.to_owned()))
            .ok_or(Misnamed { expected: TOKEN })
    }

    /// Its text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A snapshot's name, as the filesystem names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Snapshot(String);

impl Snapshot {
    /// The snapshot `text`.
    ///
    /// # Errors
    ///
    /// [`Misnamed`]: not letters, digits and `-._:@/+`, one to 255.
    pub fn new(text: &str) -> Result<Self, Misnamed> {
        token(text)
            .then(|| Self(text.to_owned()))
            .ok_or(Misnamed { expected: TOKEN })
    }
}

impl fmt::Display for Snapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A component's or a migration's declared name, in kebab case.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

impl Name {
    /// The name `text`.
    ///
    /// # Errors
    ///
    /// [`Misnamed`]: not lowercase letters, digits and inner hyphens, a
    /// letter first, at most 63.
    pub fn new(text: &str) -> Result<Self, Misnamed> {
        kebab(text)
            .then(|| Self(text.to_owned()))
            .ok_or(Misnamed { expected: KEBAB })
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A data generation of a component: one to three numbers, the module
/// kit's generation as the ledger writes it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(Vec<u32>);

impl Generation {
    /// The generation of `numbers`.
    ///
    /// # Errors
    ///
    /// [`Misnamed`]: none, or more than three.
    pub fn new(numbers: &[u32]) -> Result<Self, Misnamed> {
        (1..=3)
            .contains(&numbers.len())
            .then(|| Self(numbers.to_vec()))
            .ok_or(Misnamed { expected: NUMBERS })
    }

    /// The generation `text` says: one to three numbers joined by dots,
    /// each in decimal without a leading zero.
    ///
    /// # Errors
    ///
    /// [`Misnamed`]: any other text.
    pub fn read(text: &str) -> Result<Self, Misnamed> {
        let numbers: Option<Vec<u32>> = text
            .split('.')
            .map(|part| {
                part.parse::<u32>()
                    .ok()
                    .filter(|number| number.to_string() == part)
            })
            .collect();
        Self::new(&numbers.ok_or(Misnamed { expected: NUMBERS })?)
    }

    /// Its numbers.
    #[must_use]
    pub fn numbers(&self) -> &[u32] {
        &self.0
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let numbers: Vec<String> = self.0.iter().map(ToString::to_string).collect();
        formatter.write_str(&numbers.join("."))
    }
}

/// How a conversion ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    /// It completed and verified.
    Done,
    /// It failed: its snapshot restored, or the unit held.
    Failed,
}

/// A conversion of the machine's own state (update-compatibility Class U).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Conversion {
    /// The component whose state it converts.
    pub component: Name,
    /// The generation it converts from.
    pub from: Generation,
    /// The generation it converts to.
    pub to: Generation,
    /// The migration, by its declared name.
    pub migration: Name,
    /// The snapshot taken before it.
    pub snapshot: Snapshot,
    /// How it ended.
    pub outcome: Outcome,
}

/// What happened.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Event {
    /// A version written into the free slot, with its manifest's SHA-256.
    Written {
        /// The version.
        version: Version,
        /// Its manifest's digest.
        manifest: [u8; 32],
    },
    /// The machine left service for its hop to the version.
    Isolated {
        /// The version.
        version: Version,
    },
    /// The version started, on trial.
    Trial {
        /// The version.
        version: Version,
    },
    /// The version marked good.
    Blessed {
        /// The version.
        version: Version,
    },
    /// The version's trial failed, and the machine runs the one before.
    FellBack {
        /// The version that failed.
        version: Version,
        /// The version it runs again.
        to: Version,
    },
    /// A conversion of its own state.
    Converted(Conversion),
}

/// One entry: when, on the machine's clock, and what.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Entry {
    /// Seconds since the Unix epoch.
    pub at: u64,
    /// What happened.
    pub event: Event,
}

impl Entry {
    /// Its one line, without a line's end: what [`read`] takes back.
    #[must_use]
    pub fn text(&self) -> String {
        let at = self.at;
        match &self.event {
            Event::Written { version, manifest } => {
                format!(
                    "{at} written {version} {}",
                    atomos_hexadecimal::encode(manifest)
                )
            }
            Event::Isolated { version } => format!("{at} isolated {version}"),
            Event::Trial { version } => format!("{at} trial {version}"),
            Event::Blessed { version } => format!("{at} blessed {version}"),
            Event::FellBack { version, to } => format!("{at} fell-back {version} {to}"),
            Event::Converted(conversion) => {
                let outcome = match conversion.outcome {
                    Outcome::Done => "done",
                    Outcome::Failed => "failed",
                };
                format!(
                    "{at} converted {} {} {} {} {} {outcome}",
                    conversion.component,
                    conversion.from,
                    conversion.to,
                    conversion.migration,
                    conversion.snapshot
                )
            }
        }
    }

    /// The version it names first; none for a conversion.
    fn version(&self) -> Option<&Version> {
        match &self.event {
            Event::Written { version, .. }
            | Event::Isolated { version }
            | Event::Trial { version }
            | Event::Blessed { version }
            | Event::FellBack { version, .. } => Some(version),
            Event::Converted(_) => None,
        }
    }
}

atomos_error::error! {
    /// Why an entry does not read: the field, from one, that is not what its
    /// place holds, and what that is.
    #[error("field {field} of the machine's ledger entry is not {expected}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Malformed {
        /// The field, from one.
        pub field: usize,
        /// What it should be.
        pub expected: &'static str,
    }
}

/// The entry `bytes` hold, in its one form.
///
/// # Errors
///
/// [`Malformed`]: the first field that is not what its place holds -- a
/// field past the last counted as one more.
pub fn read(bytes: &[u8]) -> Result<Entry, Malformed> {
    let text = std::str::from_utf8(bytes).map_err(|_| Malformed {
        field: 1,
        expected: "text",
    })?;
    let fields: Vec<&str> = text.split(' ').collect();
    let field = |at: usize, expected: &'static str| {
        fields.get(at - 1).copied().ok_or(Malformed {
            field: at,
            expected,
        })
    };
    let seconds = "the seconds since the epoch, in decimal without a leading zero";
    let at = field(1, seconds)?;
    let at = at
        .parse::<u64>()
        .ok()
        .filter(|parsed| parsed.to_string() == at)
        .ok_or(Malformed {
            field: 1,
            expected: seconds,
        })?;
    let version = |at: usize| {
        Version::new(field(at, TOKEN)?).map_err(|misnamed| Malformed {
            field: at,
            expected: misnamed.expected,
        })
    };
    let (event, count) = match field(2, "what happened")? {
        "written" => {
            let expected = "a manifest's SHA-256, 64 lowercase hexadecimal digits";
            let version = version(3)?;
            let manifest = field(4, expected)
                .ok()
                .and_then(|text| atomos_hexadecimal::decode(text).ok())
                .ok_or(Malformed { field: 4, expected })?;
            (Event::Written { version, manifest }, 4)
        }
        "isolated" => (
            Event::Isolated {
                version: version(3)?,
            },
            3,
        ),
        "trial" => (
            Event::Trial {
                version: version(3)?,
            },
            3,
        ),
        "blessed" => (
            Event::Blessed {
                version: version(3)?,
            },
            3,
        ),
        "fell-back" => (
            Event::FellBack {
                version: version(3)?,
                to: version(4)?,
            },
            4,
        ),
        "converted" => (Event::Converted(conversion(&fields)?), 8),
        _ => {
            return Err(Malformed {
                field: 2,
                expected: "what happened",
            });
        }
    };
    if fields.len() > count {
        return Err(Malformed {
            field: count + 1,
            expected: "the line's end",
        });
    }
    Ok(Entry { at, event })
}

/// The conversion of a `converted` entry's `fields`, from the third.
fn conversion(fields: &[&str]) -> Result<Conversion, Malformed> {
    fn field<T>(
        fields: &[&str],
        at: usize,
        expected: &'static str,
        made: impl FnOnce(&str) -> Result<T, Misnamed>,
    ) -> Result<T, Malformed> {
        let text = fields.get(at - 1).ok_or(Malformed {
            field: at,
            expected,
        })?;
        made(text).map_err(|misnamed| Malformed {
            field: at,
            expected: misnamed.expected,
        })
    }
    let outcome = |text: &str| match text {
        "done" => Ok(Outcome::Done),
        "failed" => Ok(Outcome::Failed),
        _ => Err(Misnamed {
            expected: "done or failed",
        }),
    };
    Ok(Conversion {
        component: field(fields, 3, KEBAB, Name::new)?,
        from: field(fields, 4, NUMBERS, Generation::read)?,
        to: field(fields, 5, NUMBERS, Generation::read)?,
        migration: field(fields, 6, KEBAB, Name::new)?,
        snapshot: field(fields, 7, TOKEN, Snapshot::new)?,
        outcome: field(fields, 8, "done or failed", outcome)?,
    })
}

/// How a hop ended, where it has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// Not yet: written, perhaps on trial.
    Open,
    /// Blessed, at this moment.
    Blessed(u64),
    /// Fallen back to the version named, at this moment.
    FellBack {
        /// The version it runs again.
        to: Version,
        /// When.
        at: u64,
    },
}

/// One hop of a machine's path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    /// The version it took.
    pub version: Version,
    /// Its manifest's digest.
    pub manifest: [u8; 32],
    /// When it was written.
    pub written: u64,
    /// When the machine left service for it, where it was recorded.
    pub isolated: Option<u64>,
    /// When its trial started.
    pub trial: Option<u64>,
    /// How it ended.
    pub ended: Ended,
    /// The conversions after its blessing.
    pub conversions: Vec<Conversion>,
}

atomos_error::error! {
    /// An entry the path cannot take where it stands: its place in the ledger,
    /// from nought, and what the path expected.
    #[error("entry {index} of the machine's ledger does not follow: expected {expected}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct OutOfOrder {
        /// The entry's place.
        pub index: usize,
        /// What the path expected there.
        pub expected: &'static str,
    }
}

/// The path `entries` record, hop by hop.
///
/// # Errors
///
/// [`OutOfOrder`]: the first entry the path cannot take where it stands --
/// a step of a version not written, a trial before its writing, an end
/// before its trial, a second end, a fall-back to another version than
/// the one blessed before, a conversion before any blessing or while a
/// version is on trial.
pub fn path(entries: &[Entry]) -> Result<Vec<Hop>, OutOfOrder> {
    let mut hops: Vec<Hop> = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        step(&mut hops, entry, index)?;
    }
    Ok(hops)
}

/// `hops` with `entry`, at `index`, taken: else what the path expected
/// instead.
fn step(hops: &mut Vec<Hop>, entry: &Entry, index: usize) -> Result<(), OutOfOrder> {
    let out_of_order = |expected| OutOfOrder { index, expected };
    // The last hop, where it is open.
    let open = hops
        .last()
        .is_some_and(|hop| hop.ended == Ended::Open)
        .then(|| hops.len() - 1);
    let on_trial = open.is_some_and(|at| hops[at].trial.is_some());
    // The open hop, where the entry names its version.
    let named = open.filter(|&at| entry.version() == Some(&hops[at].version));
    match (&entry.event, named) {
        (Event::Written { .. }, _) if on_trial => {
            return Err(out_of_order("the trial's end before a version is written"));
        }
        (Event::Written { version, manifest }, _) => {
            // A version staged and never started is written over: its hop
            // never began.
            if open.is_some() {
                hops.pop();
            }
            hops.push(Hop {
                version: version.clone(),
                manifest: *manifest,
                written: entry.at,
                isolated: None,
                trial: None,
                ended: Ended::Open,
                conversions: Vec::new(),
            });
        }
        (Event::Isolated { .. }, Some(at))
            if hops[at].isolated.is_none() && hops[at].trial.is_none() =>
        {
            hops[at].isolated = Some(entry.at);
        }
        (Event::Trial { .. }, Some(at)) if hops[at].trial.is_none() => {
            hops[at].trial = Some(entry.at);
        }
        (Event::Blessed { .. }, Some(at)) if hops[at].trial.is_some() => {
            hops[at].ended = Ended::Blessed(entry.at);
        }
        (Event::FellBack { to, .. }, Some(at)) if hops[at].trial.is_some() => {
            // Back to the version blessed before, where one was.
            let before = hops[..at]
                .iter()
                .rev()
                .find(|hop| matches!(hop.ended, Ended::Blessed(_)));
            if before.is_some_and(|before| before.version != *to) {
                return Err(out_of_order("a fall-back to the version blessed before"));
            }
            hops[at].ended = Ended::FellBack {
                to: to.clone(),
                at: entry.at,
            };
        }
        (Event::Converted(_), _) if on_trial => {
            return Err(out_of_order("the trial's end before a conversion"));
        }
        (Event::Converted(conversion), _) => {
            let blessed = hops
                .iter_mut()
                .rev()
                .find(|hop| matches!(hop.ended, Ended::Blessed(_)))
                .ok_or_else(|| out_of_order("a blessed version before a conversion"))?;
            blessed.conversions.push(conversion.clone());
        }
        (Event::Isolated { .. } | Event::Trial { .. }, _) => {
            return Err(out_of_order(
                "its version written, and that step not taken yet",
            ));
        }
        (Event::Blessed { .. } | Event::FellBack { .. }, _) => {
            return Err(out_of_order("its version's trial, not yet ended"));
        }
    }
    Ok(())
}

/// The isolated windows the machine's hops took, in seconds -- from
/// leaving service to the blessing, the trial included -- each hop that
/// recorded both: the planner's measured range (`Source::Ledger`).
#[must_use]
pub fn isolated_windows(hops: &[Hop]) -> Vec<u64> {
    hops.iter()
        .filter_map(|hop| match hop.ended {
            Ended::Blessed(at) => at.checked_sub(hop.isolated?),
            _ => None,
        })
        .collect()
}

atomos_error::error! {
    /// Why the ledger could not be written or read.
    #[derive(Debug)]
    pub enum Error {
        /// The engine refused.
        #[error("the machine's ledger failed")]
        Log(#[from] atomos_ledger::log::Error),
        /// An entry does not read.
        #[error("entry {index} of the machine's ledger does not read")]
        Entry {
            /// Its place.
            index: u64,
            /// Why.
            #[source]
            cause: Malformed,
        },
        /// An entry does not follow the machine's path: refused before it was
        /// written, or found so in the log.
        #[error("the machine's ledger refuses the entry")]
        OutOfOrder(#[from] OutOfOrder),
    }
}

/// The origin of the ledger of the machine `machine`: what its checkpoints
/// name.
#[must_use]
pub fn origin(machine: &str) -> String {
    format!("atomos-machine-ledger/{machine}")
}

/// A machine's ledger, opened by its writer: the log, and what it holds.
pub struct Ledger<S: Store, G: Signer> {
    log: Log<S, G>,
    entries: Vec<Entry>,
}

impl<S: Store, G: Signer> fmt::Debug for Ledger<S, G> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ledger")
            .field("size", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl<S: Store, G: Signer> Ledger<S, G> {
    /// The ledger of `machine` in `store`, signed by `signer`: begun where
    /// the store holds none, its entries read and held to their path.
    ///
    /// # Errors
    ///
    /// [`Error::Log`]: the engine's refusal -- a name no origin takes, a
    /// head another key signed, the store failing; [`Error::Entry`] and
    /// [`Error::OutOfOrder`]: a log another writer wrote that this one
    /// would not have.
    pub fn open(store: S, signer: G, machine: &str) -> Result<Self, Error> {
        let log = Log::open(store, signer, &origin(machine))?;
        let entries = entries(log.reader())?;
        path(&entries)?;
        Ok(Self { log, entries })
    }

    /// `entry` appended where the machine's path takes it: its place in
    /// the ledger.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfOrder`]: the path does not take it -- nothing is
    /// written; [`Error::Log`]: the engine's refusal. Either way the
    /// ledger is as it was.
    pub fn record(&mut self, entry: &Entry) -> Result<u64, Error> {
        let mut next = self.entries.clone();
        next.push(entry.clone());
        path(&next)?;
        let head = self.log.append(&[entry.text().as_bytes()], None)?;
        self.entries = next;
        Ok(head.size - 1)
    }

    /// Every entry, in order, each proven in the tree the head signs.
    ///
    /// # Errors
    ///
    /// As [`entries`].
    pub fn entries(&self) -> Result<Vec<Entry>, Error> {
        entries(self.log.reader())
    }
}

/// Every entry of the ledger `reader` holds, in order, each proven in the
/// tree its head signs: what the plane and the planner read.
///
/// # Errors
///
/// [`Error::Log`] where an entry is not the one the head signs, or was
/// lost; [`Error::Entry`] where it does not read.
pub fn entries<S: Store>(reader: &Reader<S>) -> Result<Vec<Entry>, Error> {
    (0..reader.checkpoint().size)
        .map(|index| {
            let bytes = reader.entry(index)?;
            read(&bytes).map_err(|cause| Error::Entry { index, cause })
        })
        .collect()
}

#[cfg(test)]
mod tests;
