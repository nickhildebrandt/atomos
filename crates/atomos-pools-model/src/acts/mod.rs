// SPDX-License-Identifier: Apache-2.0

//! What a pool's units ask of the program, each act done through ZFS's own
//! libraries by the program (`atomos-zfs`), never a
//! shell and never `zpool` or `zfs` (the owner's of 2026-12-22, evening
//! item 6.1): the words a unit asks an act with, and what the program
//! decides of what ZFS answers -- the parts that need no library, here, so
//! that every program that links this crate links no ZFS:
//!
//! - `create <pool> <disks> <survives> <internal|external>
//!   [<property>=<value>...] [<dataset>#<thing>...]`: the pool created at
//!   the machine's first start with the pool's own properties, on the
//!   members [`crate::creation`] decides, its record planning each thing
//!   named ([`crate::datasets::things`]), and its GUID kept
//!   ([`crate::kept`]); nothing where it is kept already;
//! - `import <pool> <internal|external> <standard|percent>
//!   [<property>=<value>...] [<dataset>...]`: the pool imported by the
//!   GUID the machine created it with, from its members alone, its root
//!   dataset given the properties, and each dataset that has no key of its
//!   own given to it as its record says ([`crate::datasets`]): made where
//!   the record never had it, held where the pool lost it ([`import`]) --
//!   its headroom among them where the record plans it, of the share the
//!   third word says ([`crate::headroom::Share`]); a dataset marked `+`
//!   holds people's files, and is made with its names in form D
//!   ([`crate::datasets::made_with`]);
//! - `reserve <pool> <journals> <record|no-record> (<dataset>
//!   <bytes|journal>)...`: the diagnostic record's place in the journal's
//!   directory laid as a link to its dataset, or taken away, as the third
//!   word says ([`linked`]), and the room each dataset keeps
//!   ([`upkeep::Room`]), the journal's for as many journals as the second
//!   word says ([`atomos_journal::room`]);
//! - `reserved <pool> <journals> (<dataset> <bytes|journal>)...`: the
//!   same room read back and judged ([`upkeep::kept`]), a claim's check;
//! - `properties <pool> <failmode> <standard|percent>
//!   [<property>=<value>...]`: the pool's failure mode, its root's
//!   properties and its headroom's share read back and judged
//!   ([`properties`]), a claim's check;
//! - `shared <pool> <dataset>...`: each dataset a backup hub receives a
//!   machine into bounded by a quota, its even share of what the pool's
//!   datasets have beside its headroom
//!   ([`atomos_zfs_model::state::Room::shared`]);
//! - `key <pool> <encryption> <dataset>...`: the pool's own key handed as
//!   a credential loaded into each dataset, or the dataset made with it of
//!   the encryption -- one atomos makes ([`Encryption`]), any other no act
//!   --, a dataset marked `+` as `import`'s; nothing loaded or made while
//!   a restore order of the pool is begun, has moved a dataset aside and
//!   is not carried out ([`crate::restoring`]);
//!   `early-key <pool> <encryption> <dataset>...` the same of the early
//!   key, whose datasets no restore puts back;
//! - `scrub <pool>`, `trim <pool>`, `health <pool>` and `room <pool>
//!   <full>`: a pool looked after ([`upkeep`]);
//! - `vault <pool> <dataset>`: the device vault's entry in the pool's
//!   record, `<dataset>#vault`, read and its maker, the keyring, told what
//!   it says -- recorded made once the keyring made it
//!   ([`crate::datasets::things::made_once`]);
//! - `lost <pool>`: each dataset the pool's acts found lost said as the
//!   journal's catalogue's `dataset-missing`, by a unit without root ([`crate::datasets::held::said`]).
//!
//! Each act's first word is its verb, and the claim's question,
//! `recorded <pool> <internal|external>` ([`crate::Asked`]), has a verb no
//! act has: a pool of any name, `create` and `recorded` among them, is
//! asked for each the same way.

pub mod import;
pub mod linked;
pub mod properties;
pub mod upkeep;

use atomos_catalogue::Entry;
use atomos_journal::message::pools::{
    DATASET_MISSING, POOL_ACT_FAILED, POOL_MEMBER_EXTERNAL, POOL_MEMBER_PASSED_OVER,
    POOL_NOT_ANSWERED,
};
use atomos_journal::{Priority, Said};
use atomos_zfs_model::encryption::Encryption;

/// An act a unit asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// The pool created, where the machine did not create it before.
    Create {
        /// The pool, its members and its layout.
        pool: crate::Pool,
        /// The pool's own properties it is created with, each a name and
        /// its value.
        properties: Vec<Property>,
        /// The things its record is created planning, each
        /// `<dataset>#<thing>` ([`crate::datasets::things`]).
        planned: Vec<String>,
    },
    /// The pool imported, its root dataset's properties set, and its
    /// datasets without a key of their own made.
    Import {
        /// The pool.
        pool: String,
        /// Whether its members may be on a disk anybody can take out.
        external: bool,
        /// The share of it its headroom keeps, where its record plans one.
        headroom: crate::headroom::Share,
        /// The properties its root dataset is given, each a name and its
        /// value.
        root: Vec<Property>,
        /// Its datasets without a key of their own, each as ZFS names it
        /// and whether it holds people's files.
        plain: Vec<crate::datasets::Named>,
        /// Those of [`Act::Import::plain`] made apart -- never mounted,
        /// written by a receive alone ([`atomos_zfs_model::made::Made::Apart`]) --,
        /// each written `<dataset>,apart`, which no dataset's name can
        /// hold: a backup hub's tree.
        apart: Vec<String>,
        /// The things made in them, each `<dataset>#<thing>`, its dataset
        /// among them: planned with their dataset, where it is new to the
        /// record ([`crate::datasets::given`]).
        things: Vec<String>,
        /// Where the pool is encrypted, what the image declares of it: what
        /// the import proves the pool against before anything of it is
        /// mounted ([`crate::datasets::proven`]).
        encrypted: Option<Declaration>,
    },
    /// The diagnostic record's place laid or taken away, and the room each
    /// dataset keeps.
    Reserve {
        /// The pool.
        pool: String,
        /// How many journals journald may rotate at once: the journal's
        /// room is reckoned for them.
        journals: u64,
        /// Whether the image raises detail: the record's place is then a
        /// link to its dataset, and otherwise no link ([`linked`]).
        recorded: bool,
        /// Each dataset, and its room.
        room: Vec<(String, upkeep::Room)>,
    },
    /// The room each dataset keeps read back and judged: a claim's check.
    Reserved {
        /// The pool.
        pool: String,
        /// How many journals journald may rotate at once.
        journals: u64,
        /// Each dataset, and its room.
        room: Vec<(String, upkeep::Room)>,
    },
    /// The pool's properties read back and judged: a claim's check.
    Properties {
        /// The pool.
        pool: String,
        /// Its role's failure mode, as `zpool get failmode` names it.
        failmode: String,
        /// The share of it its headroom keeps.
        headroom: crate::headroom::Share,
        /// The properties its root dataset is given, each a name and its
        /// value.
        root: Vec<Property>,
    },
    /// Each dataset a backup hub receives a machine into given its quota.
    Shared {
        /// The pool.
        pool: String,
        /// The datasets, as ZFS names them, one for each machine.
        datasets: Vec<String>,
    },
    /// The key loaded into each dataset, or the dataset made with it.
    Key {
        /// The pool.
        pool: String,
        /// The encryption a dataset is made with.
        encryption: Encryption,
        /// The datasets, each as ZFS names it and whether it holds people's
        /// files.
        datasets: Vec<crate::datasets::Named>,
        /// Whether its datasets are those a restore order puts back -- the
        /// pool's own key's, `key`, never the early key's, `early-key` --,
        /// so that it loads and makes nothing while one is due
        /// ([`crate::restoring::due`]).
        restored: bool,
        /// The things made in them, each `<dataset>#<thing>`, its dataset
        /// among them: planned with their dataset, where it is new to the
        /// record ([`crate::datasets::given`]).
        things: Vec<String>,
        /// The containers atomos makes plain on the pool, as ZFS names
        /// them ([`Declaration::containers`]).
        containers: Vec<String>,
    },
    /// The pool scrubbed.
    Scrub(String),
    /// The pool's disks trimmed.
    Trim(String),
    /// The pool's health and its devices' checked.
    Health(String),
    /// How full the pool is, checked.
    Room {
        /// The pool.
        pool: String,
        /// How full it may get, in per cent, before it is said.
        full: u64,
    },
    /// Each dataset the pool's acts found lost, said as `dataset-missing`.
    Lost(String),
    /// The device vault's entry in the pool's record read, and the
    /// keyring told what it says.
    Vault {
        /// The pool.
        pool: String,
        /// The device vault's dataset, as ZFS names it.
        dataset: String,
    },
    /// The question of k3s's unit on its standard input answered from
    /// the entry of etcd's data in the pool's record, on its standard
    /// output ([`crate::datasets::things::founding`]).
    Founding {
        /// The pool.
        pool: String,
        /// k3s's dataset, as ZFS names it.
        dataset: String,
        /// etcd's member directory, whose presence alone records the
        /// founding: an absolute path.
        member: String,
    },
}

/// `named`, an act's words of the pool `pool`, as its datasets and then
/// the things made in them, each `<dataset>#<thing>` -- one its record may
/// plan ([`crate::datasets::Record::with_planned`]), its dataset among the
/// datasets --; none where a thing comes before a dataset, or is none of
/// theirs.
fn with_things(pool: &str, mut named: Vec<String>) -> Option<(Vec<String>, Vec<String>)> {
    let first = named
        .iter()
        .position(|word| word.contains('#'))
        .unwrap_or(named.len());
    let things = named.split_off(first);
    let of_them = |thing: &String| {
        named.iter().any(|dataset| {
            thing.split_once('#').is_some_and(|(its, _)| {
                its == dataset.trim_start_matches(crate::datasets::PEOPLE_S)
            })
        }) && crate::datasets::Record::begun(pool)
            .with_planned(pool, thing)
            .is_some()
    };
    things.iter().all(of_them).then_some((named, things))
}

/// The word that marks a dataset of an import made apart:
/// `<dataset>,apart`.
pub const APART: &str = ",apart";

/// `named`, an import's datasets and things, each dataset as ZFS names it,
/// and those of them marked [`APART`]; none where a word holds a comma
/// otherwise, which no dataset's name can.
fn held_apart(named: Vec<String>) -> Option<(Vec<String>, Vec<String>)> {
    let mut apart = Vec::new();
    let named = named
        .into_iter()
        .map(|word| match word.strip_suffix(APART) {
            Some(dataset) if !dataset.contains(',') && !dataset.contains('#') => {
                apart.push(
                    dataset
                        .trim_start_matches(crate::datasets::PEOPLE_S)
                        .to_owned(),
                );
                Some(dataset.to_owned())
            }
            _ => (!word.contains(',')).then_some(word),
        })
        .collect::<Option<Vec<_>>>()?;
    Some((named, apart))
}

/// `words` owned.
fn owned(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

/// A property's name and its value.
type Property = (String, String);

/// The datasets `words` name, each marked where it holds people's files
/// ([`crate::datasets::Named::of`]): none where one names none.
fn named<S: AsRef<str>>(words: &[S]) -> Option<Vec<crate::datasets::Named>> {
    words
        .iter()
        .map(|word| crate::datasets::Named::of(word.as_ref()))
        .collect()
}

/// The failure modes a pool may have (zpoolprops(7), `failmode`).
const FAILMODES: [&str; 3] = ["wait", "continue", "panic"];

/// The datasets and their rooms `words` say, each a dataset and its room:
/// none where there is none, one lacks its room, or a room does not read.
fn rooms(words: &[&str]) -> Option<Vec<(String, upkeep::Room)>> {
    if words.is_empty() || words.len() % 2 != 0 {
        return None;
    }
    words
        .chunks(2)
        .map(|pair| Some((pair[0].to_owned(), upkeep::Room::of(pair[1])?)))
        .collect()
}

/// The word of an import's arguments after which an encrypted pool's
/// encryption and its datasets the image names follow: no property, which
/// holds `=`, and no dataset, which holds `/`.
pub const ENCRYPTED: &str = "encrypted";

/// The word of an import's or a key's arguments after which the containers
/// atomos makes plain on an encrypted pool follow, last: no property and no
/// dataset either.
pub const BESIDE: &str = "beside";

/// What the image declares of an encrypted pool, which an act proves the
/// pool against ([`crate::datasets::proven`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    /// The encryption each of its datasets has.
    pub encryption: Encryption,
    /// Every dataset the image names on it, as ZFS names them.
    pub named: Vec<String>,
    /// The containers atomos makes plain on it, as ZFS names them, each
    /// just below the pool's root: a backup hub's machines, a restore's
    /// staging and what it replaced (the storage schema's `CONTAINERS`).
    pub containers: Vec<String>,
}

/// Whether `word` names a dataset of the pool `pool` below its root.
fn below_the_root(pool: &str, word: &str) -> bool {
    !word.contains('=')
        && word
            .strip_prefix(pool)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|below| !below.is_empty())
}

/// `words` of an act on the pool `pool` split at [`BESIDE`]: the words
/// before it, and the containers after it -- each a dataset just below the
/// pool's root, none of `named` and above none of them --, all of `words`
/// and no container where it is not there; none where they are not so.
fn beside<'w>(
    pool: &str,
    words: &'w [&'w str],
    named: impl Fn(&'w [&'w str]) -> &'w [&'w str],
) -> Option<(&'w [&'w str], Vec<String>)> {
    let Some(at) = words.iter().position(|word| *word == BESIDE) else {
        return Some((words, Vec::new()));
    };
    let (before, containers) = (&words[..at], &words[at + 1..]);
    let holds = |container: &str, one: &str| {
        // A dataset that holds people's files is named with its mark.
        let one = one.strip_prefix(crate::datasets::PEOPLE_S).unwrap_or(one);
        one == container
            || one
                .strip_prefix(container)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    let sound = !containers.is_empty()
        && containers.iter().all(|container| {
            below_the_root(pool, container)
                && !container[pool.len() + 1..].contains('/')
                && !named(before).iter().any(|one| holds(container, one))
        });
    sound.then(|| (before, owned(containers)))
}

/// The properties and then the datasets of an import's `words`: each
/// property `<name>=<value>`, which no dataset's name can hold, before
/// every dataset.
fn split(words: &[&str]) -> Option<(Vec<Property>, Vec<String>)> {
    let first = words
        .iter()
        .position(|word| !word.contains('='))
        .unwrap_or(words.len());
    let (properties, datasets) = words.split_at(first);
    if datasets.iter().any(|word| word.contains('=')) {
        return None;
    }
    let properties = properties
        .iter()
        .map(|word| {
            word.split_once('=')
                .filter(|(name, value)| !name.is_empty() && !value.is_empty())
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
        })
        .collect::<Option<_>>()?;
    Some((properties, owned(datasets)))
}

/// `words` of an encrypted pool's import split at [`ENCRYPTED`]: the words
/// before it, and what the image declares of the pool after it -- the
/// encryption, the datasets it names, each a dataset of this pool below its
/// root, which alone is proven by no rule, and the containers beside them;
/// all of `words` and no declaration where the word is not there; none
/// where what follows it is not so.
fn encrypted<'w>(pool: &str, words: &'w [&'w str]) -> Option<(&'w [&'w str], Option<Declaration>)> {
    let Some(at) = words.iter().position(|word| *word == ENCRYPTED) else {
        return Some((words, None));
    };
    let (declared, containers) = beside(pool, &words[at + 1..], |words| {
        words.get(1..).unwrap_or(&[])
    })?;
    match declared {
        [encryption, named @ ..]
            if !named.is_empty() && named.iter().all(|word| below_the_root(pool, word)) =>
        {
            Some((
                &words[..at],
                Some(Declaration {
                    encryption: Encryption::named(encryption)?,
                    named: owned(named),
                    containers,
                }),
            ))
        }
        _ => None,
    }
}

impl Act {
    /// The import of the pool `pool`, `carried` whether its members may be
    /// on a disk anybody can take out, `rest` its root's properties, its
    /// datasets -- each made apart marked [`APART`] -- and their things,
    /// and, on an encrypted pool, what the image declares of it after
    /// [`ENCRYPTED`]; none where they do not read.
    fn import(pool: &str, (carried, share): (&str, &str), rest: &[&str]) -> Option<Self> {
        let (rest, encrypted) = encrypted(pool, rest)?;
        let (root, words) = split(rest)?;
        let (words, apart) = held_apart(words)?;
        let (plain, things) = with_things(pool, words)?;
        Some(Self::Import {
            pool: pool.to_owned(),
            external: crate::carried(carried)?,
            headroom: crate::headroom::Share::of(share)?,
            root,
            plain: named(&plain)?,
            apart,
            things,
            encrypted,
        })
    }

    /// The key of the pool `pool`'s datasets `words` -- each beside its
    /// things -- by `encryption`, `restored` whether a restore order puts
    /// its datasets back (the pool's own key, not the early key), with the
    /// containers after [`BESIDE`]; none where they do not read or name no
    /// dataset.
    fn key(pool: &str, encryption: &str, words: &[&str], restored: bool) -> Option<Self> {
        let (words, containers) = beside(pool, words, |words| words)?;
        let (datasets, things) = with_things(pool, owned(words))?;
        if datasets.is_empty() {
            return None;
        }
        Some(Self::Key {
            pool: pool.to_owned(),
            encryption: Encryption::named(encryption)?,
            datasets: named(&datasets)?,
            restored,
            things,
            containers,
        })
    }

    /// The act `arguments` -- the program's, after its name -- ask for;
    /// none where they ask for none of these.
    #[must_use]
    pub fn of(arguments: &[String]) -> Option<Self> {
        let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
        Some(match words.as_slice() {
            ["create", pool, _, _, _, rest @ ..] => {
                let (properties, planned) = split(rest)?;
                // The block shift is the act's own, read from the members'
                // disks (decision 0054, amended 2026-12-24): one given too
                // would be set twice. Beside the properties, things alone,
                // each one its record may plan.
                let begun = crate::datasets::Record::begun(pool);
                if properties
                    .iter()
                    .any(|(name, _)| name == atomos_zfs_model::vdev::ASHIFT)
                    || planned
                        .iter()
                        .try_fold(begun, |record, key| record.with_planned(pool, key))
                        .is_none()
                {
                    return None;
                }
                Self::Create {
                    pool: crate::Pool::of(&arguments[1..5]).ok()?,
                    properties,
                    planned,
                }
            }
            ["import", pool, carried, share, rest @ ..] => {
                Self::import(pool, (carried, share), rest)?
            }
            ["reserve", pool, journals, recorded, room @ ..] => Self::Reserve {
                pool: (*pool).to_owned(),
                journals: journals.parse().ok()?,
                recorded: linked::recorded(recorded)?,
                room: rooms(room)?,
            },
            ["reserved", pool, journals, room @ ..] => Self::Reserved {
                pool: (*pool).to_owned(),
                journals: journals.parse().ok()?,
                room: rooms(room)?,
            },
            ["properties", pool, failmode, share, rest @ ..] => {
                let (root, datasets) = split(rest)?;
                if !datasets.is_empty() || !FAILMODES.contains(failmode) {
                    return None;
                }
                Self::Properties {
                    pool: (*pool).to_owned(),
                    failmode: (*failmode).to_owned(),
                    headroom: crate::headroom::Share::of(share)?,
                    root,
                }
            }
            ["shared", pool, datasets @ ..] if !datasets.is_empty() => Self::Shared {
                pool: (*pool).to_owned(),
                datasets: owned(datasets),
            },
            [verb @ ("key" | "early-key"), pool, encryption, words @ ..] => {
                Self::key(pool, encryption, words, *verb == "key")?
            }
            ["scrub", pool] => Self::Scrub((*pool).to_owned()),
            ["trim", pool] => Self::Trim((*pool).to_owned()),
            ["health", pool] => Self::Health((*pool).to_owned()),
            ["lost", pool] => Self::Lost((*pool).to_owned()),
            ["vault", pool, dataset]
                if crate::datasets::Record::begun(pool)
                    .with_planned(
                        pool,
                        &crate::datasets::things::key(dataset, crate::datasets::things::VAULT),
                    )
                    .is_some() =>
            {
                Self::Vault {
                    pool: (*pool).to_owned(),
                    dataset: (*dataset).to_owned(),
                }
            }
            ["founding", pool, dataset, member]
                if member.starts_with('/')
                    && crate::datasets::Record::begun(pool)
                        .with_planned(
                            pool,
                            &crate::datasets::things::key(
                                dataset,
                                crate::datasets::things::founding::ETCD,
                            ),
                        )
                        .is_some() =>
            {
                Self::Founding {
                    pool: (*pool).to_owned(),
                    dataset: (*dataset).to_owned(),
                    member: (*member).to_owned(),
                }
            }
            ["room", pool, full] => Self::Room {
                pool: (*pool).to_owned(),
                full: full.parse().ok().filter(|full| *full <= 100)?,
            },
            _ => return None,
        })
    }
}

/// What an act says, each line at its priority as a message of the
/// catalogue (decision 0256), and whether it did what it was asked; each line written as it is said where [`Told::to`] names
/// where -- the program's standard error, which the journal reads as the
/// act goes on, so that a line is there before what it announces is done
/// and none is lost where the act is killed.
#[derive(Default)]
pub struct Told {
    /// The lines, in order.
    lines: Vec<Said>,
    /// Whether it failed: the unit fails with it.
    failed: bool,
    /// The journal each line is said in as it is said.
    heard: Option<Box<dyn atomos_journal::Journal>>,
}

impl std::fmt::Debug for Told {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Told")
            .field(
                "lines",
                &self
                    .lines
                    .iter()
                    .map(|(priority, message, line)| (priority, message.id, line))
                    .collect::<Vec<_>>(),
            )
            .field("failed", &self.failed)
            .field("heard", &self.heard.is_some())
            .finish()
    }
}

impl Told {
    /// What an act says, each line said in the journal `heard` as it is
    /// said, through atomos-journal's one facade (decision 0256): at its
    /// priority, as its message.
    #[must_use]
    pub fn to(heard: Box<dyn atomos_journal::Journal>) -> Self {
        Self {
            heard: Some(heard),
            ..Self::default()
        }
    }

    /// `line`, an instance of `message`, said at `priority`. A line the
    /// journal cannot take is still kept: the act goes on, as its unit's
    /// does where the journal is away.
    #[track_caller]
    pub fn say(&mut self, priority: Priority, message: &'static Entry, line: String) {
        if let Some(heard) = &mut self.heard {
            heard.say(priority, message, &line);
        }
        self.lines.push((priority, message, line));
    }

    /// The dataset `name` of the pool `pool`, recorded as made or found, said not
    /// there at the error level ([`crate::datasets::missing`]): an instance
    /// of the journal's catalogue's `dataset-missing`, the pool and the
    /// dataset named in its text. Said by the pool's unit that says what it
    /// lost ([`crate::datasets::held::said`]), whose program ends by itself
    /// and so says it by its stream, where no field of its own goes
    /// (decision 0256 as amended 2026-12-26); that unit does not fail for
    /// it.
    #[track_caller]
    pub fn missing(&mut self, pool: &str, name: &str) {
        self.unlike(&crate::datasets::missing(pool, name));
    }

    /// `line`, saying that a dataset is not as the image declares it
    /// ([`crate::datasets::proven`]), said at the error level as the
    /// catalogue's `dataset-missing` -- its one error form for a dataset
    /// the machine cannot use as the image declares it -- and the act not
    /// failed: the pool's datasets are held, as one lost is.
    #[track_caller]
    pub fn unlike(&mut self, line: &str) {
        self.say(Priority::Error, &DATASET_MISSING, line.to_owned());
    }

    /// What `other` said, each line said here in its order, and its
    /// failure taken: what the model decided, said where this act says.
    pub fn heard_from(&mut self, other: Self) {
        for (priority, message, line) in other.lines {
            self.say(priority, message, line);
        }
        self.failed |= other.failed;
    }

    /// The lines said, in order, each at its priority as its message.
    #[must_use]
    pub fn lines(&self) -> &[Said] {
        &self.lines
    }

    /// Whether the act failed: its unit fails with it.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// The act failed, with nothing more said: what it said says why.
    pub fn failing(&mut self) {
        self.failed = true;
    }

    /// `line`, an instance of `message`, said at the error level, and the
    /// act failed.
    #[track_caller]
    pub fn fail(&mut self, message: &'static Entry, line: String) {
        self.say(Priority::Error, message, line);
        self.failed = true;
    }

    /// `line` said at the error level as the act's failure
    /// ([`POOL_ACT_FAILED`]), and the act failed: what the program could not
    /// do through ZFS's libraries.
    #[track_caller]
    pub fn act_failed(&mut self, line: String) {
        self.fail(&POOL_ACT_FAILED, line);
    }

    /// What a look at the disks `noticed` said, each once: what it passed
    /// over at the warning level, then what it took from a disk anybody
    /// can put in at the notice level.
    pub fn noticed(&mut self, noticed: &crate::Noticed) {
        for line in &noticed.passed {
            self.say(Priority::Warning, &POOL_MEMBER_PASSED_OVER, line.clone());
        }
        for line in &noticed.transported {
            self.say(Priority::Notice, &POOL_MEMBER_EXTERNAL, line.clone());
        }
    }
}

/// What the program says of what it `answered`, and how it exits: the line
/// for its standard output and 0, or why not, in `journal` at its error
/// level, and 1.
#[must_use]
pub fn told(
    answered: Result<String, crate::Unanswered>,
    journal: &mut dyn atomos_journal::Journal,
) -> (String, i32) {
    match answered {
        Ok(line) => (format!("{line}\n"), 0),
        Err(why) => {
            journal.say(
                Priority::Error,
                &POOL_NOT_ANSWERED,
                atomos_error::said(&why),
            );
            (String::new(), 1)
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_journal::message::pools::{
        DATASET_MISSING, POOL_ACT_FAILED, POOL_CREATING, POOL_DISK_NOT_WRITABLE, POOL_FULL,
        POOL_HEALTHY, POOL_MEMBER_EXTERNAL, POOL_MEMBER_PASSED_OVER, POOL_SCRUBBED,
    };
    use atomos_zfs_model::encryption::Encryption;

    use super::{Act, Declaration, Told, upkeep};
    use crate::Unanswered;
    use crate::headroom::Share;

    /// [`super::told`], with what it says in the journal as its text.
    fn told(answered: Result<String, Unanswered>) -> (String, String, i32) {
        let mut journal = Vec::new();
        let (out, code) = super::told(answered, &mut journal);
        (out, String::from_utf8_lossy(&journal).into_owned(), code)
    }

    /// `words` as the program's arguments.
    fn arguments(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// The datasets `names` name, none of them people's files.
    fn programs_held(names: &[&str]) -> Vec<crate::datasets::Named> {
        names
            .iter()
            .map(|name| crate::datasets::Named {
                name: (*name).to_owned(),
                people_s: false,
            })
            .collect()
    }

    /// Verifies: REQ-ZFS-11 and archreview r35 (the reserve unit hands the
    /// journals' count, and the act reckons the journal's room by the one
    /// function). Technique: equivalence partitioning, the reserve act and
    /// the check of what it set, each in its full form. Oracle:
    /// specification (the reserve unit and the claim of atomos-modules'
    /// and atomos-config's `storage`).
    #[test]
    fn the_reserve_act_and_its_check_are_read_with_the_journals_count() {
        let words = ["state", "4", "state/j", "journal", "state/k", "100"];
        let room = vec![
            ("state/j".to_owned(), upkeep::Room::Journal),
            ("state/k".to_owned(), upkeep::Room::Bytes(100)),
        ];
        let asked = |verb: &str| {
            let mut asked = vec![verb];
            asked.extend(words);
            Act::of(&arguments(&asked))
        };
        for (word, recorded) in [("record", true), ("no-record", false)] {
            let mut reserve = vec!["reserve", "state", "4", word];
            reserve.extend(&words[2..]);
            assert_eq!(
                Act::of(&arguments(&reserve)),
                Some(Act::Reserve {
                    pool: "state".to_owned(),
                    journals: 4,
                    recorded,
                    room: room.clone(),
                })
            );
        }
        assert_eq!(asked("reserve"), None);
        assert_eq!(
            asked("reserved"),
            Some(Act::Reserved {
                pool: "state".to_owned(),
                journals: 4,
                room,
            })
        );
    }

    /// Verifies: decision 0054, Q-509 and the review of poolhardening
    /// (findings 4 and 7: the pool's properties a check of atomos-pools,
    /// and a hub's quotas its act). Technique: equivalence partitioning,
    /// each act in its full form. Oracle: specification (the claim of
    /// atomos-config's `storage:properties` and the hub's delegation).
    #[test]
    fn the_check_of_a_pool_s_properties_and_a_hub_s_shares_are_read() {
        assert_eq!(
            Act::of(&arguments(&[
                "properties",
                "data",
                "wait",
                "standard",
                "setuid=off",
                "acltype=posixacl"
            ])),
            Some(Act::Properties {
                pool: "data".to_owned(),
                failmode: "wait".to_owned(),
                headroom: crate::headroom::Share::Standard,
                root: vec![
                    ("setuid".to_owned(), "off".to_owned()),
                    ("acltype".to_owned(), "posixacl".to_owned())
                ],
            })
        );
        assert_eq!(
            Act::of(&arguments(&["properties", "data", "continue", "7"])),
            Some(Act::Properties {
                pool: "data".to_owned(),
                failmode: "continue".to_owned(),
                headroom: crate::headroom::Share::Written(7),
                root: Vec::new(),
            })
        );
        assert_eq!(
            Act::of(&arguments(&["shared", "hub", "hub/r/a", "hub/r/b"])),
            Some(Act::Shared {
                pool: "hub".to_owned(),
                datasets: vec!["hub/r/a".to_owned(), "hub/r/b".to_owned()],
            })
        );
    }

    /// Verifies: D-20261225-0413-3. Technique: equivalence partitioning
    /// of the words madeonce added: a backup hub's tree marked to be made
    /// apart, and etcd's member directory the founding is judged by.
    /// Oracle: the acts' grammar -- a dataset marked `,apart`, a comma no
    /// dataset's name holds otherwise; the directory named whole.
    #[test]
    fn a_hub_s_tree_made_apart_and_etcd_s_member_directory_are_read_from_their_words() {
        // A backup hub's tree made apart, each of its datasets marked.
        assert_eq!(
            Act::of(&arguments(&[
                "import",
                "vault",
                "internal",
                "standard",
                "vault/a",
                "vault/atomos-backups,apart",
                "vault/atomos-backups/office,apart"
            ])),
            Some(Act::Import {
                pool: "vault".to_owned(),
                external: false,
                headroom: Share::Standard,
                root: Vec::new(),
                plain: programs_held(&[
                    "vault/a",
                    "vault/atomos-backups",
                    "vault/atomos-backups/office"
                ]),
                apart: arguments(&["vault/atomos-backups", "vault/atomos-backups/office"]),
                things: Vec::new(),
                encrypted: None,
            })
        );
        for refused in [
            // A comma is no dataset's, marked or not; a thing is not made
            // apart.
            &["import", "vault", "internal", "standard", "vault/a,b"][..],
            &["import", "vault", "internal", "standard", "vault/a,b,apart"],
            &[
                "import",
                "vault",
                "internal",
                "standard",
                "vault/a,together",
            ],
            &[
                "import",
                "vault",
                "internal",
                "standard",
                "vault/a",
                "vault/a#etcd,apart",
            ],
        ] {
            assert_eq!(Act::of(&arguments(refused)), None, "{refused:?}");
        }
        assert_eq!(
            Act::of(&arguments(&[
                "founding",
                "data",
                "data/atomos-k3s",
                "/var/lib/rancher/k3s/server/db/etcd/member"
            ])),
            Some(Act::Founding {
                pool: "data".to_owned(),
                dataset: "data/atomos-k3s".to_owned(),
                member: "/var/lib/rancher/k3s/server/db/etcd/member".to_owned()
            })
        );
        // etcd's member directory named, and named whole.
        for refused in [
            &["founding", "data", "data/atomos-k3s"][..],
            &[
                "founding",
                "data",
                "data/atomos-k3s",
                "server/db/etcd/member",
            ],
        ] {
            assert_eq!(Act::of(&arguments(refused)), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-ZFS-9, REQ-ZFS-21. Technique: equivalence partitioning, each act
    /// in its full form. Oracle: specification (the units of
    /// atomos-modules' `storage`).
    #[test]
    fn each_act_is_read_from_its_words() {
        assert_eq!(
            Act::of(&arguments(&[
                "import",
                "data",
                "external",
                "standard",
                "atime=off",
                "xattr=sa",
                "data/a",
                "+data/b"
            ])),
            Some(Act::Import {
                pool: "data".to_owned(),
                external: true,
                headroom: Share::Standard,
                root: vec![
                    ("atime".to_owned(), "off".to_owned()),
                    ("xattr".to_owned(), "sa".to_owned())
                ],
                plain: vec![
                    crate::datasets::Named {
                        name: "data/a".to_owned(),
                        people_s: false
                    },
                    crate::datasets::Named {
                        name: "data/b".to_owned(),
                        people_s: true
                    }
                ],
                apart: Vec::new(),
                things: Vec::new(),
                encrypted: None,
            })
        );
        assert_eq!(
            Act::of(&arguments(&["import", "data", "internal", "3"])),
            Some(Act::Import {
                pool: "data".to_owned(),
                external: false,
                headroom: Share::Written(3),
                root: Vec::new(),
                plain: Vec::new(),
                apart: Vec::new(),
                things: Vec::new(),
                encrypted: None,
            })
        );
        // Every share from 1 to 100 per cent, as written.
        for percent in [1_u8, 9, 100] {
            assert_eq!(
                Share::of(&percent.to_string()).map(Share::word),
                Some(percent.to_string())
            );
        }
    }

    /// Verifies: REQ-ZFS-9, D-20261225-0413-3. Technique: equivalence
    /// partitioning of the import's and the key's datasets and their
    /// things. Oracle: specification (the units of atomos-modules'
    /// `storage`; a thing is its dataset's, named after it).
    #[test]
    fn the_things_made_in_an_act_s_datasets_are_read_after_them() {
        // A plain dataset's things after it, as a key's are.
        assert_eq!(
            Act::of(&arguments(&[
                "import",
                "data",
                "internal",
                "standard",
                "+data/atomos-k3s",
                "data/atomos-k3s#etcd"
            ])),
            Some(Act::Import {
                pool: "data".to_owned(),
                external: false,
                headroom: Share::Standard,
                root: Vec::new(),
                plain: vec![crate::datasets::Named {
                    name: "data/atomos-k3s".to_owned(),
                    people_s: true
                }],
                apart: Vec::new(),
                things: arguments(&["data/atomos-k3s#etcd"]),
                encrypted: None,
            })
        );
        assert_eq!(
            Act::of(&arguments(&[
                "import",
                "data",
                "internal",
                "standard",
                "data/b#etcd"
            ])),
            None
        );
        assert_eq!(
            Share::of("standard").map(Share::word),
            Some("standard".to_owned())
        );
        assert_eq!(
            Act::of(&arguments(&["key", "data", "aes-256-gcm", "+data/h"])),
            Some(Act::Key {
                pool: "data".to_owned(),
                encryption: Encryption::Aes256Gcm,
                datasets: vec![crate::datasets::Named {
                    name: "data/h".to_owned(),
                    people_s: true
                }],
                restored: true,
                things: Vec::new(),
                containers: Vec::new(),
            })
        );
        // The early key's: its datasets are never put back by a restore.
        assert_eq!(
            Act::of(&arguments(&["early-key", "data", "aes-256-gcm", "data/j"])),
            Some(Act::Key {
                pool: "data".to_owned(),
                encryption: Encryption::Aes256Gcm,
                datasets: vec![crate::datasets::Named {
                    name: "data/j".to_owned(),
                    people_s: false
                }],
                restored: false,
                things: Vec::new(),
                containers: Vec::new(),
            })
        );
        // The things made in them after the datasets, each its dataset's.
        assert_eq!(
            Act::of(&arguments(&[
                "key",
                "data",
                "aes-256-gcm",
                "data/h",
                "data/atomos-k3s",
                "data/atomos-k3s#etcd"
            ])),
            Some(Act::Key {
                pool: "data".to_owned(),
                encryption: Encryption::Aes256Gcm,
                datasets: programs_held(&["data/h", "data/atomos-k3s"]),
                restored: true,
                things: arguments(&["data/atomos-k3s#etcd"]),
                containers: Vec::new(),
            })
        );
        for refused in [
            // A thing of no dataset named, before its dataset, of another
            // pool, or none at all; and only things.
            &["key", "data", "aes-256-gcm", "data/h", "data/k#etcd"][..],
            &["key", "data", "aes-256-gcm", "data/k#etcd", "data/k"],
            &["key", "data", "aes-256-gcm", "data/k", "other/k#etcd"],
            &["key", "data", "aes-256-gcm", "data/k", "data/k#"],
            &["key", "data", "aes-256-gcm", "data/k#etcd"],
            &["key", "data", "aes-256-gcm"],
        ] {
            assert_eq!(Act::of(&arguments(refused)), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-ZFS-9. Technique: equivalence partitioning, each act
    /// on a whole pool. Oracle: specification (the units of
    /// atomos-modules' `storage`).
    #[test]
    fn each_act_on_a_whole_pool_is_read_from_its_words() {
        assert_eq!(
            Act::of(&arguments(&["scrub", "data"])),
            Some(Act::Scrub("data".to_owned()))
        );
        assert_eq!(
            Act::of(&arguments(&["trim", "data"])),
            Some(Act::Trim("data".to_owned()))
        );
        assert_eq!(
            Act::of(&arguments(&["health", "data"])),
            Some(Act::Health("data".to_owned()))
        );
        assert_eq!(
            Act::of(&arguments(&["lost", "data"])),
            Some(Act::Lost("data".to_owned()))
        );
        assert_eq!(
            Act::of(&arguments(&["room", "data", "90"])),
            Some(Act::Room {
                pool: "data".to_owned(),
                full: 90
            })
        );
    }

    /// Verifies: REQ-ZFS-9. Technique: equivalence partitioning, the
    /// creation with the pool's properties, of a pool named as a verb.
    /// Oracle: specification (the creating unit of atomos-modules'
    /// `storage`).
    #[test]
    fn the_creation_is_read_from_its_words() {
        // A pool named as a verb is a pool all the same.
        assert_eq!(
            Act::of(&arguments(&[
                "create",
                "create",
                "2",
                "1",
                "external",
                "cachefile=none",
                "autotrim=off"
            ])),
            Some(Act::Create {
                pool: crate::Pool {
                    name: "create".to_owned(),
                    disks: 2,
                    survives: 1,
                    external: true
                },
                properties: vec![
                    ("cachefile".to_owned(), "none".to_owned()),
                    ("autotrim".to_owned(), "off".to_owned())
                ],
                planned: Vec::new(),
            })
        );
    }

    /// Verifies: D-20261225-0413-3, REQ-VAULT-343. Technique: equivalence
    /// partitioning of the things a creation plans and the device vault's
    /// act. Oracle: the coordinator's ruling of 2026-12-29 (the creation
    /// alone plans the device vault, in the record it creates the pool
    /// with; one act reads it and tells the keyring).
    #[test]
    fn the_creation_plans_things_of_its_pool_and_the_vault_act_names_one() {
        assert_eq!(
            Act::of(&arguments(&[
                "create",
                "data",
                "1",
                "0",
                "internal",
                "cachefile=none",
                "data/atomos-keyring#vault"
            ])),
            Some(Act::Create {
                pool: crate::Pool {
                    name: "data".to_owned(),
                    disks: 1,
                    survives: 0,
                    external: false
                },
                properties: vec![("cachefile".to_owned(), "none".to_owned())],
                planned: vec!["data/atomos-keyring#vault".to_owned()],
            })
        );
        assert_eq!(
            Act::of(&arguments(&["vault", "data", "data/atomos-keyring"])),
            Some(Act::Vault {
                pool: "data".to_owned(),
                dataset: "data/atomos-keyring".to_owned()
            })
        );
        for refused in [
            // A dataset is no thing to plan, nor another pool's thing, nor
            // one planned twice.
            &[
                "create",
                "data",
                "1",
                "0",
                "internal",
                "data/atomos-keyring",
            ][..],
            &["create", "data", "1", "0", "internal", "other/k#vault"][..],
            &[
                "create",
                "data",
                "1",
                "0",
                "internal",
                "data/k#vault",
                "data/k#vault",
            ][..],
            &["vault", "data", "other/atomos-keyring"][..],
            &["vault", "data"][..],
            &["founding", "data", "other/atomos-k3s"][..],
            &["founding", "data"][..],
        ] {
            assert_eq!(Act::of(&arguments(refused)), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-ZFS-22. Technique: equivalence partitioning, over an
    /// encrypted pool's import and a key's act, with the containers atomos
    /// makes beside the named or without. Oracle: specification (the units
    /// of atomos-modules' `storage`; the coordinator's ruling of 2026-12-30
    /// 22:13: atomos's containers declared and read through the one proof).
    #[test]
    fn an_encrypted_pool_s_declaration_is_read() {
        assert_eq!(
            Act::of(&arguments(&[
                "import",
                "data",
                "internal",
                "standard",
                "canmount=off",
                "encrypted",
                "aes-256-gcm",
                "data/home",
                "data/atomos-journal",
                "beside",
                "data/atomos-backups",
                "data/atomos-restore"
            ])),
            Some(Act::Import {
                pool: "data".to_owned(),
                external: false,
                headroom: Share::Standard,
                root: vec![("canmount".to_owned(), "off".to_owned())],
                plain: Vec::new(),
                apart: Vec::new(),
                things: Vec::new(),
                encrypted: Some(Declaration {
                    encryption: Encryption::Aes256Gcm,
                    named: arguments(&["data/home", "data/atomos-journal"]),
                    containers: arguments(&["data/atomos-backups", "data/atomos-restore"]),
                })
            })
        );
        assert_eq!(
            Act::of(&arguments(&["key", "data", "aes-256-gcm", "+data/h"])),
            Some(Act::Key {
                pool: "data".to_owned(),
                encryption: Encryption::Aes256Gcm,
                datasets: vec![crate::datasets::Named {
                    name: "data/h".to_owned(),
                    people_s: true
                }],
                restored: true,
                things: Vec::new(),
                containers: Vec::new(),
            })
        );
        assert_eq!(
            Act::of(&arguments(&[
                "key",
                "data",
                "aes-256-gcm",
                "+data/h",
                "beside",
                "data/atomos-replaced"
            ])),
            Some(Act::Key {
                pool: "data".to_owned(),
                encryption: Encryption::Aes256Gcm,
                datasets: vec![crate::datasets::Named {
                    name: "data/h".to_owned(),
                    people_s: true
                }],
                restored: true,
                things: Vec::new(),
                containers: arguments(&["data/atomos-replaced"]),
            })
        );
        // The early key's: its datasets are never put back by a restore.
        assert_eq!(
            Act::of(&arguments(&["early-key", "data", "aes-256-gcm", "data/j"])),
            Some(Act::Key {
                pool: "data".to_owned(),
                encryption: Encryption::Aes256Gcm,
                datasets: vec![crate::datasets::Named {
                    name: "data/j".to_owned(),
                    people_s: false
                }],
                restored: false,
                things: Vec::new(),
                containers: Vec::new(),
            })
        );
    }

    /// Verifies: REQ-ZFS-22. Technique: error guessing, each malformed
    /// form of an encrypted pool's declaration. Oracle: specification.
    #[test]
    fn an_encrypted_pool_s_declaration_said_otherwise_is_refused() {
        /// An encrypted pool's import, its words after `encrypted`.
        fn import<'a>(words: &[&'a str]) -> Vec<&'a str> {
            let mut whole = vec!["import", "data", "internal", "standard", "encrypted"];
            whole.extend(words);
            whole
        }
        for refused in [
            // No encryption, no dataset, an encryption atomos makes none
            // with, or a property after it.
            import(&[]),
            import(&["aes-256-gcm"]),
            import(&["off", "data/h"]),
            import(&["aes-256-gcm", "data/h", "atime=off"]),
            // A named one that is the pool's root, of another pool, or no
            // dataset at all.
            import(&["aes-256-gcm", "data"]),
            import(&["aes-256-gcm", "data/"]),
            import(&["aes-256-gcm", "other/h"]),
            import(&["aes-256-gcm", "database/h"]),
            // Containers beside the named that are none, are deeper than
            // just below the root, of another pool, or hold a named one or
            // are one; and a key whose containers come before its datasets.
            import(&["aes-256-gcm", "data/h", "beside"]),
            import(&["aes-256-gcm", "data/h", "beside", "data/c/d"]),
            import(&["aes-256-gcm", "data/h", "beside", "other/c"]),
            import(&["aes-256-gcm", "data/c/h", "beside", "data/c"]),
            vec!["key", "data", "aes-256-gcm", "data/h", "beside", "data/h"],
            vec![
                "key",
                "data",
                "aes-256-gcm",
                "+data/c/h",
                "beside",
                "data/c",
            ],
            vec!["key", "data", "aes-256-gcm", "beside", "data/c"],
        ] {
            assert_eq!(Act::of(&arguments(&refused)), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-ZFS-9. Technique: error guessing, each malformed
    /// form of each act. Oracle: specification.
    #[test]
    fn words_that_ask_no_act_ask_none() {
        for refused in [
            &[][..],
            &["import", "data", "usb", "standard"][..],
            &["import", "data", "internal"][..],
            &["import", "data", "internal", "0"][..],
            &["import", "data", "internal", "101"][..],
            &["import", "data", "internal", "05"][..],
            &["import", "data", "internal", "most"][..],
            &["import", "data", "internal", "data/a"][..],
            &[
                "import",
                "data",
                "internal",
                "standard",
                "data/a",
                "atime=off",
            ][..],
            &["import", "data", "internal", "standard", "=off"][..],
            &["import", "data", "internal", "standard", "atime="][..],
            &["reserve", "state", "many", "record", "state/j", "journal"][..],
            &["reserve", "state", "-1", "record", "state/j", "journal"][..],
            &["reserve", "state", "4", "record", "state/j"][..],
            &["reserve", "state", "4", "record"][..],
            &["reserve", "state", "4", "no-record", "state/j", "half"][..],
            &["reserve", "state", "4", "raised", "state/j", "journal"][..],
            &["reserve", "state", "4", "state/j", "journal"][..],
            &["reserved", "state", "4"][..],
            &["reserved", "state", "4", "state/j", "half"][..],
            &["properties", "data", "wait"][..],
            &["properties", "data", "stop", "standard"][..],
            &["properties", "data", "wait", "0"][..],
            &["properties", "data", "wait", "standard", "data/a"][..],
            &["properties", "data", "wait", "standard", "atime="][..],
            &["shared", "hub"][..],
            &["key", "data", "aes-256-gcm"][..],
            &["early-key", "data", "aes-256-gcm"][..],
            &["early-key", "data", "aes-128-ccm", "data/j"][..],
            // An encryption atomos makes no dataset with.
            &["key", "data", "aes-128-ccm", "data/h"][..],
            &["key", "data", "on", "data/j"][..],
            &["key", "data", "aes-256-gcm", "+"][..],
            &["import", "data", "internal", "standard", "++data/a"][..],
            &["scrub"][..],
            &["room", "data", "101"][..],
            &["room", "data", "full"][..],
            &["create", "data", "1", "0"][..],
            &["create", "data", "0", "0", "internal"][..],
            &["create", "data", "1", "raidz", "internal"][..],
            &["create", "da:ta", "1", "0", "internal"][..],
            &["create", "data", "1", "0", "internal", "17"][..],
            &["create", "data", "1", "0", "internal", "ashift="][..],
            // The block shift is the act's own, read from the disks.
            &["create", "data", "1", "0", "internal", "ashift=12"][..],
            &[
                "create",
                "data",
                "1",
                "0",
                "internal",
                "cachefile=none",
                "ashift=9",
            ][..],
            &["data", "1", "0", "internal"][..],
            &["data", "internal"][..],
        ] {
            assert_eq!(Act::of(&arguments(refused)), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-ZFS-9. Technique: state transition of what is told.
    /// Oracle: sd-daemon(3)'s priority prefix.
    #[test]
    fn a_failure_is_said_at_the_error_level_and_fails_the_act() {
        let heard = Heard::default();
        let mut told = Told::to(Box::new(heard.clone()));
        told.say(Priority::Info, &POOL_SCRUBBED, "done".to_owned());
        assert_eq!(
            (heard.text().as_str(), told.failed()),
            ("<6>[pool-scrubbed] done\n", false)
        );
        told.act_failed("not done".to_owned());
        assert_eq!(
            (heard.text().as_str(), told.failed()),
            (
                "<6>[pool-scrubbed] done\n<3>[pool-act-failed] not done\n",
                true
            )
        );
    }

    /// Verifies: REQ-ZFS-22. Technique: example. Oracle: `Told::unlike`'s
    /// documentation -- a dataset not as the image declares it is heard as
    /// the catalogue's `dataset-missing` at the error level, kept among the
    /// act's lines, and fails nothing.
    #[test]
    fn a_dataset_unlike_is_heard_as_missing_and_fails_nothing() {
        let heard = Heard::default();
        let mut told = Told::to(Box::new(heard.clone()));
        told.unlike("data/home is not encrypted");
        assert_eq!(
            (heard.text().as_str(), told.failed()),
            ("<3>[dataset-missing] data/home is not encrypted\n", false)
        );
        assert_eq!(
            told.lines(),
            [(
                Priority::Error,
                &DATASET_MISSING,
                "data/home is not encrypted".to_owned()
            )]
        );
    }

    /// A sink that keeps what was written to it, readable while it is the
    /// act's.
    #[derive(Clone, Default)]
    struct Heard(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);

    impl std::io::Write for Heard {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Heard {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.borrow()).into_owned()
        }
    }

    /// Verifies: REQ-ZFS-9. Technique: state transition of what is told,
    /// read between two lines. Oracle: storage.md -- the creating line is
    /// in the journal before the creation, and a creation killed at its stop
    /// timeout leaves every line it said (review of 2026-12-24, 1).
    #[test]
    fn each_line_is_heard_as_it_is_said_before_the_act_ends() {
        let heard = Heard::default();
        let mut told = Told::to(Box::new(heard.clone()));
        told.say(
            Priority::Info,
            &POOL_CREATING,
            "creating the pool data on /dev/vdb".to_owned(),
        );
        assert_eq!(
            heard.text(),
            "<6>[pool-creating] creating the pool data on /dev/vdb\n",
            "heard before anything else is done"
        );
        told.act_failed("not created".to_owned());
        assert_eq!(
            heard.text(),
            "<6>[pool-creating] creating the pool data on /dev/vdb\n<3>[pool-act-failed] not \
             created\n"
        );
        assert!(told.failed(), "the act failed");
    }

    /// Verifies: REQ-ZFS-9. Technique: state transition, what the model
    /// decided said through the act's own. Oracle: `Told::heard_from`'s
    /// documentation -- each line heard where the act is heard, in order,
    /// and a failure taken (the trim's, the health check's and the room's).
    #[test]
    fn what_the_model_decided_is_heard_where_the_act_is() {
        let heard = Heard::default();
        let mut told = Told::to(Box::new(heard.clone()));
        told.say(Priority::Info, &POOL_HEALTHY, "looked".to_owned());
        let mut decided = Told::default();
        decided.say(
            Priority::Warning,
            &POOL_FULL,
            "the pool data is 95 % full".to_owned(),
        );
        decided.failing();
        told.heard_from(decided);
        assert_eq!(
            heard.text(),
            "<6>[pool-healthy] looked\n<4>[pool-full] the pool data is 95 % full\n"
        );
        assert!(told.failed(), "the model's failure is the act's");
        told.heard_from(Told::default());
        assert!(told.failed(), "a later success fails nothing back");
    }

    /// A sink that refuses every write.
    struct Refusing;

    impl std::io::Write for Refusing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }

    /// Verifies: REQ-ZFS-9. Technique: fault injection, a sink that
    /// refuses. Oracle: `Told::say`'s documentation -- the line is kept and
    /// the act goes on.
    #[test]
    fn a_line_that_cannot_be_heard_is_kept_and_the_act_goes_on() {
        let mut told = Told::to(Box::new(Refusing));
        told.say(
            Priority::Warning,
            &POOL_DISK_NOT_WRITABLE,
            "a disk is away".to_owned(),
        );
        assert_eq!(
            told.lines(),
            [(
                Priority::Warning,
                &POOL_DISK_NOT_WRITABLE,
                "a disk is away".to_owned()
            )]
        );
        assert!(!told.failed());
        assert_eq!(
            format!("{told:?}"),
            "Told { lines: [(Warning, \"pool-disk-not-writable\", \"a disk is away\")], failed: \
             false, heard: true }"
        );
    }

    #[test]
    fn what_is_answered_is_told_on_its_stream_with_its_exit() {
        assert_eq!(
            told(Ok("recorded 1 /dev/vda2".to_owned())),
            ("recorded 1 /dev/vda2\n".to_owned(), String::new(), 0)
        );
        let (out, error, code) = told(Err(Unanswered::Refused("no".to_owned())));
        assert_eq!(
            (out.as_str(), error.as_str(), code),
            ("", "<3>[pool-not-answered] no\n", 1)
        );
        // What the creation passed, at the warning level, and what it took
        // from a disk anybody can put in, at the notice level, before what
        // it then says.
        let mut told = Told::default();
        told.noticed(&crate::Noticed {
            passed: std::collections::BTreeSet::from(["a".to_owned(), "b".to_owned()]),
            transported: std::collections::BTreeSet::from(["c".to_owned()]),
        });
        told.act_failed("no".to_owned());
        assert_eq!(
            told.lines(),
            [
                (Priority::Warning, &POOL_MEMBER_PASSED_OVER, "a".to_owned()),
                (Priority::Warning, &POOL_MEMBER_PASSED_OVER, "b".to_owned()),
                (Priority::Notice, &POOL_MEMBER_EXTERNAL, "c".to_owned()),
                (Priority::Error, &POOL_ACT_FAILED, "no".to_owned()),
            ]
        );
        assert!(told.failed());
    }
}
