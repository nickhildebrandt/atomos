// SPDX-License-Identifier: Apache-2.0

//! The record of the datasets a pool has been given, which its root
//! dataset carries (the owner's D-20261225-0413-3: "a missing dataset is
//! reported and its service not started, never created empty"): what tells
//! a dataset never made from one lost, so that a dataset is made once, and
//! one the pool lost is said and held -- never made again, empty.
//!
//! The record is one user property of the pool's root dataset,
//! [`PROPERTY`], read and written by [`Record`] alone: each dataset as ZFS
//! names it and its [`Stage`], `<dataset>=planned`, `<dataset>=made` or
//! `<dataset>=found`,
//! apart by a space, in the order of their names -- the root itself first,
//! always made. It is atomos's one record of what was made before: its keys
//! admit a thing made in a dataset as well, `<dataset>#<thing>` (`#` is in
//! no dataset's name) -- a file a program makes with its dataset, a
//! cluster's founding --, each told "never made" from "made and now
//! missing" the same way; this module makes datasets alone, and keeps every
//! other entry as it reads it. A dataset is made only by [`given`], and only where the
//! record never had it -- a new pool, or an image that names a new dataset
//! --, as a planned step of that start, said in the journal. Its three
//! steps are ordered so that a power lost between any two is told apart
//! from a loss: the dataset recorded as planned, then made, then recorded
//! as made, each written whole by ZFS before the next begins (a property
//! set and a dataset made are each a sync task, on the disks once ZFS
//! answers). So the next start reads
//!
//! | recorded | there | it is | and is |
//! | --- | --- | --- | --- |
//! | made | yes | the dataset made | used |
//! | made | no | lost | said, held ([`held`]), and nothing made |
//! | planned | no | a creation cut short before its dataset | made, recorded made |
//! | planned | yes | a creation cut short after its dataset | recorded made |
//! | not | no | new | planned, made, recorded made |
//! | not | yes | made by somebody else | said once at notice, used as it is, recorded found |
//! | found | yes | the dataset found | used |
//! | found | no | lost | said, held ([`held`]), and nothing made |
//!
//! A dataset found is recorded as there the first time it is seen -- the
//! word says it was found, not made: atomos made none of it --, so that it
//! is never taken for new once it is lost and made again, empty.
//!
//! A pool is created with its record, [`Record::created`] -- its root made
//! and its headroom planned ([`crate::headroom`]) --, one of the root
//! properties `zpool_create()` sets before it answers (atomos-pools'
//! creation), so a pool atomos made carries one from its first import on.
//! A pool that carries none -- received, restored whole, or its property
//! taken away by hand -- is said, and nothing on it is made: each dataset
//! there is used as it is, none is guessed made or lost; its record is
//! written once, from what is there, where Setup or an adoption takes it in
//! -- never at an ordinary start. A record that cannot be read is said, and nothing is
//! made either. A dataset new to the record below one it lost is not made
//! either, said: it would be made into the place of what was lost. Each
//! dataset lost, and each not made below one, is held ([`held`]): the act
//! leaves a fact of it where its mount's assertion reads it, and a unit of
//! the pool's without root says each lost one as the journal's catalogue's
//! `dataset-missing`, with its fields.
//!
//! What a dataset is made with follows what it holds ([`made_with`]): one
//! that holds people's files -- a dataset the configuration declares, which
//! an act's word marks with [`PEOPLE_S`] -- is made with its names in
//! Unicode's form D, every name UTF-8 (the owner's D-20261224-0145,
//! -0146); one that holds programs' data -- the journal, the device vault,
//! a service's state, a cluster's images, the headroom -- is made as ZFS
//! makes one, so that a program that writes a name of any bytes still
//! can. Both are properties set once, at the making.
//!
//! The record is written by the acts of the pool's units one at a time:
//! the import, then each unit that loads a key, ordered after it and
//! after each other (atomos-modules' `storage`), each reading it anew
//! before it writes it.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_journal::Priority;
use atomos_journal::message::pools::{
    DATASET_BELOW_LOST, DATASET_FOUND, DATASET_HELD, DATASET_NOT_ASKED, DATASET_NOT_MADE,
    DATASET_RECORDED_LATE,
};

use crate::acts::Told;

pub mod held;
pub mod things;

/// The user property of a pool's root dataset its record is: atomos's own
/// namespace, which ZFS keeps as a user property and inherits to nothing
/// that reads it.
pub const PROPERTY: &str = "atomos:made";

/// How long the record may be, in bytes: what ZFS keeps of a user
/// property's value, `ZAP_MAXVALUELEN` (8192) less its NUL
/// (`zfs_check_userprops()`, OpenZFS 2.4.5).
pub const LONGEST: usize = 8191;

/// The mark before a dataset's name, in an act's words, of a dataset that
/// holds people's files: a character no dataset's name holds (ZFS takes
/// letters, digits, `_`, `-`, `:`, `.` and a space in a name's parts).
pub const PEOPLE_S: char = '+';

/// A dataset an act names, whether it holds people's files, and the
/// properties it is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// Its name, as ZFS names it.
    pub name: String,
    /// Whether it holds people's files: marked [`PEOPLE_S`].
    pub people_s: bool,
    /// Its profile by what it holds (roadmap M19.20): every property its
    /// configuration gives it, each OpenZFS's own name and value -- set by
    /// a start only where the configuration changed it since atomos last
    /// gave it -- named by an act after it as `<property>=<value>`, which
    /// no dataset's name can hold.
    pub properties: Vec<(String, String)>,
}

impl Named {
    /// The dataset the word `word` names: `+<dataset>` one that holds
    /// people's files, any other one that holds programs' data; none for
    /// a mark alone.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        let (name, people_s) = word
            .strip_prefix(PEOPLE_S)
            .map_or((word, false), |name| (name, true));
        (!name.is_empty() && !name.starts_with(PEOPLE_S) && !name.contains('=')).then(|| Self {
            name: name.to_owned(),
            people_s,
            properties: Vec::new(),
        })
    }

    /// The datasets `words` name, each word a dataset ([`Named::of`]) and
    /// each `<property>=<value>` after it one of its properties: none where
    /// a property comes before every dataset, or a word is neither.
    #[must_use]
    pub fn all_of<S: AsRef<str>>(words: &[S]) -> Option<Vec<Self>> {
        let mut named: Vec<Self> = Vec::new();
        for word in words {
            let word = word.as_ref();
            match word.split_once('=') {
                Some((property, value)) if !property.is_empty() && !value.is_empty() => named
                    .last_mut()?
                    .properties
                    .push((property.to_owned(), value.to_owned())),
                Some(_) => return None,
                None => named.push(Self::of(word)?),
            }
        }
        Some(named)
    }

    /// The word an act names it by.
    #[must_use]
    pub fn word(&self) -> String {
        if self.people_s {
            format!("{PEOPLE_S}{}", self.name)
        } else {
            self.name.clone()
        }
    }

    /// The words an act names it by: its own ([`Named::word`]), then each
    /// of its properties.
    #[must_use]
    pub fn words(&self) -> Vec<String> {
        std::iter::once(self.word())
            .chain(
                self.properties
                    .iter()
                    .map(|(property, value)| format!("{property}={value}")),
            )
            .collect()
    }
}

/// What a dataset is made with by what it holds: its names in form D,
/// every name UTF-8, where it holds people's files (`people_s`), so that a
/// name a Mac writes decomposed and the same name a Linux program writes
/// composed are one name, as on APFS (the owner's D-20261224-0145, -0146);
/// nothing besides where it holds programs' data, whose names may be any
/// bytes -- a container's layers, a program's own files.
#[must_use]
pub fn made_with(people_s: bool) -> Vec<atomos_zfs_model::made::Made> {
    if people_s {
        vec![atomos_zfs_model::made::Made::NamesInFormD]
    } else {
        Vec::new()
    }
}

/// How long a dataset's name may be, in bytes: `ZFS_MAX_DATASET_NAME_LEN`
/// (256) less its NUL.
pub const LONGEST_NAME: usize = 255;

/// Where a dataset recorded is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// To be made: recorded before it is, so that a start cut short in
    /// between finishes it.
    Planned,
    /// Made: never made again.
    Made,
    /// Found there, made by somebody else, the first time an act named
    /// it: never made either.
    Found,
}

impl Stage {
    /// The word the record says it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Made => "made",
            Self::Found => "found",
        }
    }

    /// The stage `word` says.
    fn of(word: &str) -> Option<Self> {
        match word {
            "planned" => Some(Self::Planned),
            "made" => Some(Self::Made),
            "found" => Some(Self::Found),
            _ => None,
        }
    }
}

/// The record of what a pool was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Each dataset, by its name as ZFS names it, and each thing made in
    /// one, `<dataset>#<thing>`, and its stage; the pool's root among them,
    /// made.
    datasets: BTreeMap<String, Stage>,
}

/// Why a record was not read: what it holds that a record does not.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the record of the pool {pool}'s datasets, its root's {PROPERTY}, holds {text:?}, which is \
     no record of its: {why}"
)]
pub struct Unreadable {
    /// The pool.
    pub pool: String,
    /// What the property holds.
    pub text: String,
    /// What is wrong with it.
    pub why: String,
}

/// Whether `key` is a key of the record of `pool`'s: a dataset of the pool
/// ([`of_the_pool`]), or a thing made in one, `<dataset>#<thing>`, the
/// thing of lowercase ASCII letters, digits and `-`.
fn key_of_the_pool(pool: &str, key: &str) -> bool {
    match key.split_once('#') {
        None => of_the_pool(pool, key),
        Some((dataset, thing)) => {
            of_the_pool(pool, dataset)
                && !thing.is_empty()
                && thing
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        }
    }
}

/// Whether `name` is a name atomos gives a dataset of `pool`: the pool
/// itself, or its parts below it apart by `/`, each of ASCII letters,
/// digits and `-_.:` -- as atomos-modules' mounts take one -- and at most
/// [`LONGEST_NAME`] bytes.
fn of_the_pool(pool: &str, name: &str) -> bool {
    let part = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
    };
    let below = name.strip_prefix(pool).filter(|rest| {
        rest.is_empty()
            || rest
                .strip_prefix('/')
                .is_some_and(|parts| parts.split('/').all(part))
    });
    part(pool) && below.is_some() && name.len() <= LONGEST_NAME
}

impl Record {
    /// The record of the pool `pool` that has been given nothing yet: its
    /// root, made.
    #[must_use]
    pub fn begun(pool: &str) -> Self {
        Self {
            datasets: BTreeMap::from([(pool.to_owned(), Stage::Made)]),
        }
    }

    /// The record a pool atomos creates is created with: its root made,
    /// and its headroom planned ([`crate::headroom`]), which its first
    /// import makes.
    #[must_use]
    pub fn created(pool: &str) -> Self {
        let mut record = Self::begun(pool);
        record.put(&crate::headroom::dataset(pool), Stage::Planned);
        record
    }

    /// The record of the pool `pool` that `text`, its root's [`PROPERTY`],
    /// says: each `<key>=<stage>` once, in the order of their keys, apart
    /// by one space, each a dataset of the pool or a thing made in one,
    /// `<dataset>#<thing>`, its root first and made.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] for anything else, saying what.
    pub fn read(pool: &str, text: &str) -> Result<Self, Unreadable> {
        let unreadable = |why: String| Unreadable {
            pool: pool.to_owned(),
            text: text.to_owned(),
            why,
        };
        let mut datasets = BTreeMap::new();
        let mut last: Option<&str> = None;
        for word in text.split(' ') {
            let (name, stage) = word
                .split_once('=')
                .ok_or_else(|| unreadable(format!("{word:?} is no key and its stage")))?;
            let stage = Stage::of(stage).ok_or_else(|| {
                unreadable(format!("{stage:?} is no stage: planned, made or found"))
            })?;
            if !key_of_the_pool(pool, name) {
                return Err(unreadable(format!(
                    "{name:?} is no dataset of the pool, nor a thing made in one"
                )));
            }
            if last.is_some_and(|last| last >= name) {
                return Err(unreadable(format!(
                    "{name:?} is not after the key before it"
                )));
            }
            last = Some(name);
            datasets.insert(name.to_owned(), stage);
        }
        if datasets.get(pool) != Some(&Stage::Made) {
            return Err(unreadable(format!("it does not begin with {pool}=made")));
        }
        Ok(Self { datasets })
    }

    /// The record as its root's [`PROPERTY`] holds it.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = String::new();
        for (name, stage) in &self.datasets {
            if !text.is_empty() {
                text.push(' ');
            }
            let _ = write!(text, "{name}={}", stage.word());
        }
        text
    }

    /// Where the dataset `name` is, as recorded; none where the record
    /// never had it.
    #[must_use]
    pub fn stage(&self, name: &str) -> Option<Stage> {
        self.datasets.get(name).copied()
    }

    /// `name` recorded at `stage`.
    fn put(&mut self, name: &str, stage: Stage) {
        self.datasets.insert(name.to_owned(), stage);
    }
}

/// Where a pool's record and its datasets are kept and made: its root's
/// [`PROPERTY`], and the datasets themselves. ZFS's, through the pools'
/// program; a test's own in memory, cut where it chooses.
pub trait Store {
    /// Why the store did not answer: ZFS's reason, as its library gives it.
    type Error: std::error::Error;

    /// The root's [`PROPERTY`], as set on it; none where it is not.
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    fn recorded(&self) -> Result<Option<String>, Self::Error>;

    /// The root's [`PROPERTY`] set to `text`, on the disks once it answers.
    ///
    /// # Errors
    ///
    /// Why it was not set.
    fn record(&mut self, text: &str) -> Result<(), Self::Error>;

    /// Whether the dataset `name` is there.
    ///
    /// # Errors
    ///
    /// Why it could not be asked.
    fn there(&self, name: &str) -> Result<bool, Self::Error>;

    /// The dataset `name` made, never mounted, on the disks once it
    /// answers.
    ///
    /// # Errors
    ///
    /// Why it was not made.
    fn make(&mut self, name: &str) -> Result<(), Self::Error>;
}

/// What became of a dataset an act names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Given {
    /// There, made before: to be used -- its key loaded, where it has one.
    There,
    /// Made now, by this act: its key loaded with it, where it has one.
    Made,
    /// Recorded as made or found, and not there: lost, said, and never
    /// made again -- its mount held ([`held`]).
    Lost,
    /// New to the record and not there, below the dataset named, which the
    /// pool lost: not made into its place -- its mount held ([`held`]).
    Below(String),
    /// Not there, and not made: refused, or on a pool whose record says
    /// nothing of it.
    Absent,
}

/// What is said of the dataset `name` of `pool`, recorded as made or
/// found, which is not there: by the act that finds it so, and by the
/// pool's unit that says it as the catalogue's `dataset-missing`
/// ([`held::said`], [`Told::missing`]).
#[must_use]
pub fn missing(pool: &str, name: &str) -> String {
    format!(
        "the dataset {name} of the pool {pool} is recorded as given to it, and is not there: \
         what it kept is lost, or was taken away. It is not made again, empty: its mount is \
         held, and nothing that keeps its state there starts. A restore of the pool from its \
         backups brings it back (atomos restore); atomos cannot make it anew, empty, yet"
    )
}

/// What the act that finds the dataset `name` lost says of it, at the
/// notice level: that it holds it -- the alarm, the error the catalogue's
/// `dataset-missing` is, the pool's unit without root says ([`missing`]).
#[must_use]
pub fn holding(name: &str) -> String {
    format!(
        "{name} is recorded as given to the pool, and is not there: it is not made again, empty, \
         and its mount is held; the pool's unit that says what it lost says it"
    )
}

/// Each of `named` -- datasets of the pool `pool`, as ZFS names them --
/// given to the pool as its record says, through `store`: used where it is
/// there, made where the record never had it or a start cut short its
/// creation, and said where it is lost, never made again ([module
/// documentation](self)); what became of each, in `named`'s order. Each of
/// `things` -- `<dataset>#<thing>`, made by its own maker in one of `named`
/// ([`things`]) -- is planned in the same write that plans its dataset,
/// where the record never had the dataset: so a thing is planned only with
/// what it lives in, and an entry absent beside a dataset made is a loss
/// (the device vault's form, the coordinator's rulings of 2026-12-29). What
/// is done is said in `told`, at the notice level for what is made and
/// what is held, and at the error level for what is not right -- failing
/// the act where a dataset could not be made or its record written, or the
/// store not asked.
pub fn given<S: Store>(
    store: &mut S,
    pool: &str,
    (named, things): (&[String], &[String]),
    told: &mut Told,
) -> Vec<Given> {
    let mut there = Vec::with_capacity(named.len());
    for name in named {
        match store.there(name) {
            Ok(is) => there.push(is),
            Err(why) => {
                told.fail(
                    &DATASET_NOT_ASKED,
                    format!(
                        "whether {name} is there was not asked: {}",
                        atomos_error::said(&why)
                    ),
                );
                return vec![Given::Absent; named.len()];
            }
        }
    }
    let Some(record) = recorded(store, pool, told) else {
        return there
            .iter()
            .map(|is| if *is { Given::There } else { Given::Absent })
            .collect();
    };
    let (mut given, planned, held) = judged((&record, named, &there), things, told);
    if planned != record && !written(store, (pool, &planned), told) {
        return given;
    }
    let mut made = planned.clone();
    for ((place, name), is) in named.iter().enumerate().zip(&there) {
        if held[place] {
            continue;
        }
        match (planned.stage(name), *is) {
            (Some(Stage::Planned), true) => made.put(name, Stage::Made),
            (Some(Stage::Planned), false) => match store.make(name) {
                Ok(()) => {
                    made.put(name, Stage::Made);
                    given[place] = Given::Made;
                }
                Err(why) => {
                    told.fail(
                        &DATASET_NOT_MADE,
                        format!(
                            "{name} is not made: nothing is mounted from it ({})",
                            atomos_error::said(&why)
                        ),
                    );
                }
            },
            _ => {}
        }
    }
    if made != planned {
        written(store, (pool, &made), told);
    }
    given
}

/// The record of the pool `pool` in `store`, where one is there to give
/// datasets by; none, said in `told`, otherwise: nothing is made then.
fn recorded<S: Store>(store: &S, pool: &str, told: &mut Told) -> Option<Record> {
    match store.recorded() {
        Err(why) => {
            crate::journal::record_not_read(
                told,
                format!(
                    "the record of the pool {pool}'s datasets was not read: nothing is made ({})",
                    atomos_error::said(&why)
                ),
            );
            told.failing();
            None
        }
        Ok(None) => {
            crate::journal::record_absent(
                told,
                format!(
                    "the pool {pool} carries no record of the datasets it was given \
                     ({PROPERTY}), which its creation writes: nothing is made on it, as nothing \
                     tells a dataset never made from one lost -- each that is there is used as \
                     it is"
                ),
            );
            None
        }
        Ok(Some(text)) => match Record::read(pool, &text) {
            Ok(record) => Some(record),
            Err(why) => {
                crate::journal::record_not_read(
                    told,
                    format!("{}: nothing is made", atomos_error::said(&why)),
                );
                None
            }
        },
    }
}

/// What `record` makes of each of `named`, each `there` or not:
/// what became of it so far, each said in `told` -- a dataset to make is
/// absent until it is made --, the record with each dataset new to it
/// planned, each of `things` in it with it, and which are held from being
/// made: each below a dataset the pool lost, which would be made into its
/// place.
fn judged(
    (record, named, there): (&Record, &[String], &[bool]),
    things: &[String],
    told: &mut Told,
) -> (Vec<Given>, Record, Vec<bool>) {
    let mut planned = record.clone();
    let lost: Vec<&str> = named
        .iter()
        .zip(there)
        .filter(|(name, is)| {
            !**is && matches!(record.stage(name), Some(Stage::Made | Stage::Found))
        })
        .map(|(name, _)| name.as_str())
        .collect();
    let within = |name: &str| {
        lost.iter()
            .find(|lost| {
                name.strip_prefix(**lost)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
            .copied()
    };
    let mut held = vec![false; named.len()];
    let given = named
        .iter()
        .zip(there)
        .zip(&mut held)
        .map(|((name, is), held)| match (record.stage(name), *is) {
            (Some(Stage::Made | Stage::Found), true) => Given::There,
            (Some(Stage::Made | Stage::Found), false) => {
                told.say(Priority::Notice, &DATASET_HELD, holding(name));
                Given::Lost
            }
            (Some(Stage::Planned), true) => {
                told.say(
                    Priority::Notice,
                    &DATASET_RECORDED_LATE,
                    format!(
                        "{name} was made at a start that ended before it was recorded: it is \
                         recorded now"
                    ),
                );
                Given::There
            }
            (Some(Stage::Planned) | None, false) if let Some(within) = within(name) => {
                told.say(
                    Priority::Error,
                    &DATASET_BELOW_LOST,
                    format!(
                        "{name} is not made: the dataset it is made in, {within}, is lost (said \
                         above)"
                    ),
                );
                *held = true;
                Given::Below(within.to_owned())
            }
            (Some(Stage::Planned), false) => {
                crate::journal::making(
                    told,
                    format!(
                        "making {name}, which the record plans: the pool's creation planned \
                         it, or a start that ended, or was refused it, before it was made"
                    ),
                );
                Given::Absent
            }
            (None, false) => {
                crate::journal::making(
                    told,
                    format!("making {name}: the image names it, and the pool never had it"),
                );
                planned.put(name, Stage::Planned);
                for thing in things.iter().filter(|thing| {
                    thing
                        .split_once('#')
                        .is_some_and(|(dataset, _)| dataset == name)
                }) {
                    planned.put(thing, Stage::Planned);
                }
                Given::Absent
            }
            (None, true) => {
                told.say(
                    Priority::Notice,
                    &DATASET_FOUND,
                    format!(
                        "{name} is there, and the pool's record never had it: atomos did not \
                         make it; it is used as it is and recorded as found, so that it is \
                         never made again, empty, once it is lost"
                    ),
                );
                planned.put(name, Stage::Found);
                Given::There
            }
        })
        .collect();
    (given, planned, held)
}

/// `record` of `pool` written through `store`, where it is not longer
/// than ZFS keeps; whether it was, said and the act failed where not.
fn written<S: Store>(store: &mut S, (pool, record): (&str, &Record), told: &mut Told) -> bool {
    let text = record.written();
    if text.len() > LONGEST {
        let line = format!(
            "the record of the pool {pool}'s datasets would be {} bytes, more than the {LONGEST} \
             ZFS keeps of a property: nothing more is made",
            text.len()
        );
        crate::journal::record_not_written(told, line);
        return false;
    }
    match store.record(&text) {
        Ok(()) => true,
        Err(why) => {
            let line = format!(
                "the record of the pool {pool}'s datasets was not written: nothing more is made \
                 ({})",
                atomos_error::said(&why)
            );
            crate::journal::record_not_written(told, line);
            false
        }
    }
}

#[cfg(test)]
mod tests;
