// SPDX-License-Identifier: Apache-2.0

//! What a pool's units ask of the program, each act done through ZFS's own
//! libraries by the program (`atomos-zfs`), never a
//! shell and never `zpool` or `zfs` (the owner's of 2026-12-22, evening
//! item 6.1): the words a unit asks an act with, and what the program
//! decides of what ZFS answers -- the parts that need no library, here, so
//! that every program that links this crate links no ZFS:
//!
//! - `create <pool> <disks> <survives> <internal|external>
//!   [<property>=<value>...]`: the pool created at the machine's first
//!   start with the pool's own properties, on the members
//!   [`crate::creation`] decides, and its GUID kept ([`crate::kept`]);
//!   nothing where it is kept already;
//! - `import <pool> <internal|external> [<property>=<value>...]
//!   [<dataset>...]`: the pool imported by the GUID the machine created it
//!   with, from its members alone, its root dataset given the properties,
//!   and each dataset that has no key of its own given to it as its record
//!   says ([`crate::datasets`]): made where the record never had it, held
//!   where the pool lost it ([`import`]);
//! - `reserve <pool> <most> <share> <least> <room-most> <rotation>
//!   (<dataset> <bytes|journal>)...`: the room each dataset keeps
//!   ([`upkeep::Room`]), the journal's of its bounds ([`upkeep::Journal`]);
//! - `key <pool> <encryption> <dataset>...`: the key handed as a
//!   credential loaded into each dataset, or the dataset made with it of
//!   the encryption -- one atomos makes ([`Encryption`]), any other no act;
//! - `scrub <pool>`, `trim <pool>`, `health <pool>` and `room <pool>
//!   <full>`: a pool looked after ([`upkeep`]);
//! - `lost <pool>`: each dataset the pool's acts found lost said as the
//!   journal's catalogue's `dataset-missing`, with its fields, by a unit
//!   without root ([`crate::datasets::held::said`]).
//!
//! Each act's first word is its verb, and the claim's question,
//! `recorded <pool> <internal|external>` ([`crate::Asked`]), has a verb no
//! act has: a pool of any name, `create` and `recorded` among them, is
//! asked for each the same way.

pub mod import;
pub mod upkeep;

use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::message::{DATASET_MISSING, Message};
use atomos_zfs_model::encryption::Encryption;

/// The field of an entry that names the pool it is of.
const POOL: FieldName = FieldName::new("ATOMOS_POOL");

/// The field of an entry that names the dataset it is of, as ZFS names it.
const DATASET: FieldName = FieldName::new("ATOMOS_DATASET");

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
    },
    /// The pool imported, its root dataset's properties set, and its
    /// datasets without a key of their own made.
    Import {
        /// The pool.
        pool: String,
        /// Whether its members may be on a disk anybody can take out.
        external: bool,
        /// The properties its root dataset is given, each a name and its
        /// value.
        root: Vec<Property>,
        /// Its datasets without a key of their own, as ZFS names them.
        plain: Vec<String>,
    },
    /// The room each dataset keeps.
    Reserve {
        /// The pool.
        pool: String,
        /// The room the journal's dataset keeps.
        journal: upkeep::Journal,
        /// Each dataset, and its room.
        room: Vec<(String, upkeep::Room)>,
    },
    /// The key loaded into each dataset, or the dataset made with it.
    Key {
        /// The pool.
        pool: String,
        /// The encryption a dataset is made with.
        encryption: Encryption,
        /// The datasets, as ZFS names them.
        datasets: Vec<String>,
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
    /// Each dataset the pool's acts found lost, said with its fields.
    Lost(String),
}

/// `words` owned.
fn owned(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

/// A property's name and its value.
type Property = (String, String);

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

impl Act {
    /// The act `arguments` -- the program's, after its name -- ask for;
    /// none where they ask for none of these.
    #[must_use]
    pub fn of(arguments: &[String]) -> Option<Self> {
        let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
        Some(match words.as_slice() {
            ["create", _, _, _, _, rest @ ..] => {
                let (properties, datasets) = split(rest)?;
                // The block shift is the act's own, read from the members'
                // disks (decision 0054, amended 2026-12-24): one given too
                // would be set twice.
                if !datasets.is_empty()
                    || properties
                        .iter()
                        .any(|(name, _)| name == atomos_zfs_model::vdev::ASHIFT)
                {
                    return None;
                }
                Self::Create {
                    pool: crate::Pool::of(&arguments[1..5]).ok()?,
                    properties,
                }
            }
            ["import", pool, carried, rest @ ..] => {
                let (root, plain) = split(rest)?;
                Self::Import {
                    pool: (*pool).to_owned(),
                    external: crate::carried(carried)?,
                    root,
                    plain,
                }
            }
            [
                "reserve",
                pool,
                most,
                share,
                least,
                room_most,
                rotation,
                room @ ..,
            ] if !room.is_empty() && room.len() % 2 == 0 => Self::Reserve {
                pool: (*pool).to_owned(),
                journal: upkeep::Journal::of([most, share, least, room_most, rotation])?,
                room: room
                    .chunks(2)
                    .map(|pair| Some((pair[0].to_owned(), upkeep::Room::of(pair[1])?)))
                    .collect::<Option<_>>()?,
            },
            ["key", pool, encryption, datasets @ ..] if !datasets.is_empty() => Self::Key {
                pool: (*pool).to_owned(),
                encryption: Encryption::named(encryption)?,
                datasets: owned(datasets),
            },
            ["scrub", pool] => Self::Scrub((*pool).to_owned()),
            ["trim", pool] => Self::Trim((*pool).to_owned()),
            ["health", pool] => Self::Health((*pool).to_owned()),
            ["lost", pool] => Self::Lost((*pool).to_owned()),
            ["room", pool, full] => Self::Room {
                pool: (*pool).to_owned(),
                full: full.parse().ok().filter(|full| *full <= 100)?,
            },
            _ => return None,
        })
    }
}

/// What an act says, each line at its priority, and whether it did what
/// it was asked; each line written as it is said where [`Told::to`] names
/// where -- the program's standard error, which the journal reads as the
/// act goes on, so that a line is there before what it announces is done
/// and none is lost where the act is killed.
#[derive(Default)]
pub struct Told {
    /// The lines, in order.
    lines: Vec<(Priority, String)>,
    /// Whether it failed: the unit fails with it.
    failed: bool,
    /// The journal each line is said in as it is said.
    heard: Option<Box<dyn atomos_journal::Journal>>,
}

impl std::fmt::Debug for Told {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Told")
            .field("lines", &self.lines)
            .field("failed", &self.failed)
            .field("heard", &self.heard.is_some())
            .finish()
    }
}

impl Told {
    /// What an act says, each line said in the journal `heard` as it is
    /// said, through atomos-journal's one facade (decision 0256): at its
    /// priority, after the program's name.
    #[must_use]
    pub fn to(heard: Box<dyn atomos_journal::Journal>) -> Self {
        Self {
            heard: Some(heard),
            ..Self::default()
        }
    }

    /// `line` said at `priority`. A line the journal cannot take is still
    /// kept: the act goes on, as its unit's does where the journal is away.
    #[track_caller]
    pub fn say(&mut self, priority: Priority, line: String) {
        if let Some(heard) = &mut self.heard {
            say(heard.as_mut(), priority, &line, None);
        }
        self.lines.push((priority, line));
    }

    /// The dataset `name` of the pool `pool`, recorded as made or found, said not
    /// there at the error level ([`crate::datasets::missing`]): an instance
    /// of the journal's catalogue's `dataset-missing`, the pool and the
    /// dataset in fields of its own -- `ATOMOS_POOL`, `ATOMOS_DATASET` --
    /// by which a reader finds it. Said by the pool's unit that says what it
    /// lost ([`crate::datasets::held::said`]), which reaches the journal's
    /// socket, as an act of root's does not (§12b); that unit does not fail
    /// for it.
    #[track_caller]
    pub fn missing(&mut self, pool: &str, name: &str) {
        let line = crate::datasets::missing(pool, name);
        if let Some(heard) = &mut self.heard {
            let fields = [(POOL, pool), (DATASET, name)];
            say(
                heard.as_mut(),
                Priority::Error,
                &line,
                Some((&DATASET_MISSING, &fields)),
            );
        }
        self.lines.push((Priority::Error, line));
    }

    /// What `other` said, each line said here in its order, and its
    /// failure taken: what the model decided, said where this act says.
    pub fn heard_from(&mut self, other: Self) {
        for (priority, line) in other.lines {
            self.say(priority, line);
        }
        self.failed |= other.failed;
    }

    /// The lines said, in order, each at its priority.
    #[must_use]
    pub fn lines(&self) -> &[(Priority, String)] {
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

    /// `line` said at the error level, and the act failed.
    pub fn fail(&mut self, line: String) {
        self.say(Priority::Error, line);
        self.failed = true;
    }

    /// What a look at the disks `noticed` said, each once: what it passed
    /// over at the warning level, then what it took from a disk anybody
    /// can put in at the notice level.
    pub fn noticed(&mut self, noticed: &crate::Noticed) {
        for line in &noticed.passed {
            self.say(Priority::Warning, line.clone());
        }
        for line in &noticed.transported {
            self.say(Priority::Notice, line.clone());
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
            say(
                journal,
                atomos_journal::Priority::Error,
                &atomos_error::said(&why),
                None,
            );
            (String::new(), 1)
        }
    }
}

/// Says `line` in `journal` at `priority`, from the line that calls it --
/// where it is `of` a message of the journal's catalogue, as an instance of
/// it with its fields --: the one place the program's library says a line
/// (§5d rule 27).
#[track_caller]
pub(crate) fn say(
    journal: &mut dyn atomos_journal::Journal,
    priority: atomos_journal::Priority,
    line: &str,
    of: Option<(&'static Message, &[(FieldName, &str)])>,
) {
    let line = format!("atomos-pools: {line}");
    let entry = Entry::new(priority, &line);
    journal.record(&match of {
        Some((message, fields)) => entry.of(message).with(fields),
        None => entry,
    });
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_zfs_model::encryption::Encryption;

    use super::{Act, Told, upkeep};
    use crate::Unanswered;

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

    /// Verifies: REQ-ZFS-11. Technique: equivalence partitioning, the
    /// reserve act in its full form. Oracle: specification (the reserve
    /// unit of atomos-modules' `storage`).
    #[test]
    fn the_reserve_act_is_read_with_the_bounds_of_the_journal_s_room() {
        assert_eq!(
            Act::of(&arguments(&[
                "reserve",
                "state",
                "4294967296",
                "100",
                "134217728",
                "536870912",
                "1",
                "state/j",
                "journal",
                "state/k",
                "100"
            ])),
            Some(Act::Reserve {
                pool: "state".to_owned(),
                journal: upkeep::Journal {
                    most: 4_294_967_296,
                    share: 100,
                    least: 134_217_728,
                    room_most: 536_870_912,
                    rotation: 1
                },
                room: vec![
                    ("state/j".to_owned(), upkeep::Room::Journal),
                    ("state/k".to_owned(), upkeep::Room::Bytes(100))
                ]
            })
        );
    }

    /// Verifies: REQ-ZFS-9. Technique: equivalence partitioning, each act
    /// in its full form. Oracle: specification (the units of
    /// atomos-modules' `storage`).
    #[test]
    fn each_act_is_read_from_its_words() {
        assert_eq!(
            Act::of(&arguments(&[
                "import",
                "data",
                "external",
                "atime=off",
                "xattr=sa",
                "data/a",
                "data/b"
            ])),
            Some(Act::Import {
                pool: "data".to_owned(),
                external: true,
                root: vec![
                    ("atime".to_owned(), "off".to_owned()),
                    ("xattr".to_owned(), "sa".to_owned())
                ],
                plain: arguments(&["data/a", "data/b"])
            })
        );
        assert_eq!(
            Act::of(&arguments(&["import", "data", "internal"])),
            Some(Act::Import {
                pool: "data".to_owned(),
                external: false,
                root: Vec::new(),
                plain: Vec::new()
            })
        );
        assert_eq!(
            Act::of(&arguments(&["key", "data", "aes-256-gcm", "data/h"])),
            Some(Act::Key {
                pool: "data".to_owned(),
                encryption: Encryption::Aes256Gcm,
                datasets: arguments(&["data/h"])
            })
        );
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
                ]
            })
        );
    }

    /// Verifies: REQ-ZFS-9. Technique: error guessing, each malformed
    /// form of each act. Oracle: specification.
    #[test]
    fn words_that_ask_no_act_ask_none() {
        for refused in [
            &[][..],
            &["import", "data", "usb"][..],
            &["import", "data"][..],
            &["import", "data", "internal", "data/a", "atime=off"][..],
            &["import", "data", "internal", "=off"][..],
            &["import", "data", "internal", "atime="][..],
            &[
                "reserve", "state", "many", "100", "1", "2", "0", "state/j", "journal",
            ][..],
            &[
                "reserve", "state", "1", "0", "1", "2", "0", "state/j", "journal",
            ][..],
            &["reserve", "state", "1", "100", "1", "2", "0", "state/j"][..],
            &["reserve", "state", "1", "100", "1", "2", "0"][..],
            &[
                "reserve", "state", "1", "100", "1", "2", "0", "state/j", "half",
            ][..],
            &["reserve", "state", "1", "state/j", "journal"][..],
            &["key", "data", "aes-256-gcm"][..],
            // An encryption atomos makes no dataset with.
            &["key", "data", "aes-128-ccm", "data/h"][..],
            &["key", "data", "on", "data/j"][..],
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
        told.say(Priority::Info, "done".to_owned());
        assert_eq!(
            (heard.text().as_str(), told.failed()),
            ("<6>atomos-pools: done\n", false)
        );
        told.fail("not done".to_owned());
        assert_eq!(
            (heard.text().as_str(), told.failed()),
            ("<6>atomos-pools: done\n<3>atomos-pools: not done\n", true)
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
            "creating the pool data on /dev/vdb".to_owned(),
        );
        assert_eq!(
            heard.text(),
            "<6>atomos-pools: creating the pool data on /dev/vdb\n",
            "heard before anything else is done"
        );
        told.fail("not created".to_owned());
        assert_eq!(
            heard.text(),
            "<6>atomos-pools: creating the pool data on /dev/vdb\n<3>atomos-pools: not created\n"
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
        told.say(Priority::Info, "looked".to_owned());
        let mut decided = Told::default();
        decided.say(Priority::Warning, "the pool data is 95 % full".to_owned());
        decided.failing();
        told.heard_from(decided);
        assert_eq!(
            heard.text(),
            "<6>atomos-pools: looked\n<4>atomos-pools: the pool data is 95 % full\n"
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
        told.say(Priority::Warning, "a disk is away".to_owned());
        assert_eq!(
            told.lines(),
            [(Priority::Warning, "a disk is away".to_owned())]
        );
        assert!(!told.failed());
        assert_eq!(
            format!("{told:?}"),
            "Told { lines: [(Warning, \"a disk is away\")], failed: false, heard: true }"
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
            ("", "<3>atomos-pools: no\n", 1)
        );
        // What the creation passed, at the warning level, and what it took
        // from a disk anybody can put in, at the notice level, before what
        // it then says.
        let mut told = Told::default();
        told.noticed(&crate::Noticed {
            passed: std::collections::BTreeSet::from(["a".to_owned(), "b".to_owned()]),
            transported: std::collections::BTreeSet::from(["c".to_owned()]),
        });
        told.fail("no".to_owned());
        assert_eq!(
            told.lines(),
            [
                (Priority::Warning, "a".to_owned()),
                (Priority::Warning, "b".to_owned()),
                (Priority::Notice, "c".to_owned()),
                (Priority::Error, "no".to_owned()),
            ]
        );
        assert!(told.failed());
    }
}
