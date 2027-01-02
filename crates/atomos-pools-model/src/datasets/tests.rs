// SPDX-License-Identifier: Apache-2.0

//! The tests of a pool's record of its datasets: what it reads and writes,
//! and what it makes of a pool at each start, cut where a power lost cuts
//! it.

use std::collections::BTreeSet;

use atomos_journal::Priority;
use proptest::prelude::*;

use super::{
    Begun, Given, LONGEST, Named, PROPERTY, Record, Stage, Store, finished, given, made_with,
};
use crate::acts::Told;

/// A pool in memory: its root's record, its datasets, and how many more
/// writes it takes before its power is lost -- every write after that one,
/// and every one after, refused, as a process killed writes nothing more.
#[derive(Debug, Clone, Default)]
struct Pool {
    /// The root's [`PROPERTY`], where it is set.
    recorded: Option<String>,
    /// The datasets there.
    datasets: BTreeSet<String>,
    /// How many writes it takes yet; any number where none is said.
    writes: Option<usize>,
    /// Each dataset made, in order.
    made: Vec<String>,
    /// What the store answers to each of its calls instead, where a test
    /// provokes a refusal: the call's name.
    refusing: Option<&'static str>,
    /// The pool's [`super::BEGUN`], where it is set.
    begun: Option<String>,
    /// Whether the root has a snapshot or a bookmark.
    snapshots: bool,
}

impl Pool {
    /// The pool `data` with `record` set on its root, where one is, and
    /// `datasets` there.
    fn of(record: Option<&str>, datasets: &[&str]) -> Self {
        Self {
            recorded: record.map(str::to_owned),
            datasets: datasets.iter().map(|one| (*one).to_owned()).collect(),
            ..Self::default()
        }
    }

    /// Whether a write may be done: a write spent, or refused once the
    /// power is lost.
    fn spent(&mut self) -> bool {
        match &mut self.writes {
            Some(0) => false,
            Some(left) => {
                *left -= 1;
                true
            }
            None => true,
        }
    }

    /// The record as read from the root.
    fn record(&self) -> Option<Record> {
        self.recorded
            .as_deref()
            .map(|text| Record::read("data", text).expect("a record written is read"))
    }
}

/// Why the pool in memory refused a call, as ZFS would.
#[derive(Debug, thiserror::Error)]
enum Refused {
    /// Whether a dataset is there was not asked.
    #[error("not asked")]
    NotAsked,
    /// The record was not read.
    #[error("not read")]
    NotRead,
    /// The record was not written: refused, or the power lost.
    #[error("not written")]
    NotWritten,
    /// The dataset was not made: refused, or the power lost.
    #[error("no room")]
    NoRoom,
    /// The dataset to make is there already.
    #[error("{0} exists")]
    Exists(String),
    /// The dataset to make is below one that is not there.
    #[error("{0} is not there")]
    NoParent(String),
}

impl Store for Pool {
    type Error = Refused;

    fn recorded(&self) -> Result<Option<String>, Refused> {
        match self.refusing {
            Some("recorded") => Err(Refused::NotRead),
            _ => Ok(self.recorded.clone()),
        }
    }

    fn record(&mut self, text: &str) -> Result<(), Refused> {
        if self.refusing == Some("record") || !self.spent() {
            return Err(Refused::NotWritten);
        }
        self.recorded = Some(text.to_owned());
        Ok(())
    }

    fn there(&self, name: &str) -> Result<bool, Refused> {
        match self.refusing {
            Some("there") => Err(Refused::NotAsked),
            _ => Ok(self.datasets.contains(name)),
        }
    }

    fn make(&mut self, name: &str) -> Result<(), Refused> {
        if self.datasets.contains(name) {
            return Err(Refused::Exists(name.to_owned()));
        }
        // ZFS makes no dataset below one that is not there.
        if let Some((parent, _)) = name.rsplit_once('/')
            && !self.datasets.contains(parent)
        {
            return Err(Refused::NoParent(parent.to_owned()));
        }
        if self.refusing == Some("make") || !self.spent() {
            return Err(Refused::NoRoom);
        }
        self.datasets.insert(name.to_owned());
        self.made.push(name.to_owned());
        Ok(())
    }
}

impl Begun for Pool {
    fn begun(&self) -> Result<Option<String>, Refused> {
        match self.refusing {
            Some("begun") => Err(Refused::NotRead),
            _ => Ok(self.begun.clone()),
        }
    }

    fn alone(&self) -> Result<bool, Refused> {
        match self.refusing {
            Some("alone") => Err(Refused::NotAsked),
            _ => Ok(!self.snapshots && self.datasets.iter().all(|one| one == "data")),
        }
    }
}

/// `names` owned.
fn named(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// What [`given`] makes of `named` on `pool`: what became of each, what it
/// said -- each line at its priority, and as its message's name --, and
/// whether it failed.
fn started(pool: &mut Pool, named: &[String]) -> (Vec<Given>, Vec<(Priority, String)>, bool) {
    let mut told = Told::default();
    let given = given(pool, "data", (named, &[]), &mut told);
    (given, said(&told), told.failed())
}

/// What `told` said, each line at its priority, its message's name
/// checked against the line's kind: what is held as `dataset-held`.
fn said(told: &Told) -> Vec<(Priority, String)> {
    told.lines()
        .iter()
        .map(|(priority, message, line)| {
            assert_eq!(
                line.contains("its mount is held; the pool's unit that says what it lost says it"),
                message.id == "dataset-held",
                "{line}"
            );
            (*priority, line.clone())
        })
        .collect()
}

/// Verifies: REQ-ZFS-20. Technique: partition. Oracle: specification.
/// The classes of a record -- its root alone, datasets of each stage,
/// nested ones, a thing made in one -- read as written (the module's
/// grammar), each key at its stage, and none it does not hold.
/// Verifies: the owner's D-20261224-0145/-0146 (people's files made with
/// names in form D, UTF-8 alone; programs' data made as ZFS makes it, by a
/// rule from what the dataset holds) and the review of poolhardening
/// (finding 2: set through the one creation function). Technique:
/// equivalence partitioning of an act's dataset word -- marked, plain, a
/// mark alone, a mark doubled. Oracle: specification.
#[test]
fn a_dataset_that_holds_people_s_files_is_made_with_names_in_form_d_and_no_other() {
    let people_s = Named::of("+data/srv").expect("a dataset");
    assert_eq!(
        people_s,
        Named {
            name: "data/srv".to_owned(),
            people_s: true,
            properties: Vec::new()
        }
    );
    assert_eq!(people_s.word(), "+data/srv");
    let programs = Named::of("data/atomos-journal").expect("a dataset");
    assert!(!programs.people_s);
    assert_eq!(programs.word(), "data/atomos-journal");
    assert_eq!(Named::of("+"), None);
    assert_eq!(Named::of("++data/srv"), None);
    assert_eq!(Named::of(""), None);
    assert_eq!(
        made_with(true),
        [atomos_zfs_model::made::Made::NamesInFormD]
    );
    assert_eq!(made_with(false), []);
}

/// Verifies: roadmap M19.20 (each dataset named with the properties its
/// profile gives it). Technique: equivalence partitioning of an act's
/// words -- datasets alone, each with its properties, a property before
/// every dataset, one without a name or a value -- and a round trip.
/// Oracle: specification (the acts' grammar: each `<property>=<value>`
/// after a dataset one of its own, which no dataset's name can hold).
#[test]
fn each_dataset_is_named_with_the_properties_after_it_and_read_back_so() {
    let words = [
        "+data/srv",
        "recordsize=1M",
        "compression=lz4",
        "data/atomos-journal",
        "data/db",
        "logbias=latency",
    ];
    let named = Named::all_of(&words).expect("datasets");
    assert_eq!(
        named
            .iter()
            .map(|one| (one.name.as_str(), one.people_s, one.properties.len()))
            .collect::<Vec<_>>(),
        [
            ("data/srv", true, 2),
            ("data/atomos-journal", false, 0),
            ("data/db", false, 1)
        ]
    );
    let again: Vec<String> = named.iter().flat_map(Named::words).collect();
    assert_eq!(again, words);
    assert_eq!(Named::all_of::<&str>(&[]), Some(Vec::new()));
    for refused in [
        &["recordsize=1M", "data/srv"][..],
        &["data/srv", "=1M"][..],
        &["data/srv", "recordsize="][..],
        &["data/srv", "+"][..],
    ] {
        assert_eq!(Named::all_of(refused), None, "{refused:?}");
    }
    assert_eq!(Named::of("data/a=b"), None);
}

#[test]
fn a_record_is_read_as_it_is_written() {
    assert_eq!(Record::begun("data").written(), "data=made");
    // A pool atomos creates plans its headroom from its creation on (Q-509).
    let created = Record::created("data", &[]).expect("a creation's record");
    assert_eq!(created.written(), "data=made data/atomos-headroom=planned");
    assert_eq!(
        Record::read("data", &created.written()).as_ref(),
        Ok(&created)
    );
    let text = "data=made data/a.b:c-d_e=planned data/db=found data/srv=made \
                data/srv#vault-1=planned data/srv/x=made";
    let record = Record::read("data", text).expect("read");
    assert_eq!(record.written(), text);
    assert_eq!(record.stage("data"), Some(Stage::Made));
    assert_eq!(record.stage("data/srv#vault-1"), Some(Stage::Planned));
    assert_eq!(record.stage("data/a.b:c-d_e"), Some(Stage::Planned));
    assert_eq!(record.stage("data/srv/x"), Some(Stage::Made));
    assert_eq!(record.stage("data/db"), Some(Stage::Found));
    assert_eq!(record.stage("data/other"), None);
    assert_eq!(Stage::Planned.word(), "planned");
    assert_eq!(Stage::Found.word(), "found");
    assert_eq!(PROPERTY, "atomos:made");
}

/// Verifies: REQ-ZFS-20. Technique: syntax. Oracle: specification.
/// Each production of the module's grammar mutated -- a word without its
/// stage, a stage that is none, a key of no dataset of the pool's, out of
/// order, twice, the root missing or planned -- refused, saying what is
/// wrong, never a record.
#[test]
fn a_text_that_is_no_record_of_the_pool_s_is_refused_saying_what() {
    let long = format!("data=made data/{}=made", "a".repeat(251));
    for (text, why) in [
        ("", "\"\" is no key and its stage"),
        ("data", "\"data\" is no key and its stage"),
        ("data=made  data/a=made", "\"\" is no key and its stage"),
        (
            "data=made data/a=kept",
            "\"kept\" is no stage: planned, made or found",
        ),
        (
            "data=made other/a=made",
            "\"other/a\" is no dataset of the pool, nor a thing made in one",
        ),
        (
            "data=made datas=made",
            "\"datas\" is no dataset of the pool, nor a thing made in one",
        ),
        (
            "data=made data//a=made",
            "\"data//a\" is no dataset of the pool, nor a thing made in one",
        ),
        (
            "data=made data/a/=made",
            "\"data/a/\" is no dataset of the pool, nor a thing made in one",
        ),
        (
            "data=made data/a b=made",
            "\"data/a\" is no key and its stage",
        ),
        (
            "data=made data/a@s=made",
            "\"data/a@s\" is no dataset of the pool, nor a thing made in one",
        ),
        (
            "data=made data/b=made data/a=made",
            "\"data/a\" is not after the key before it",
        ),
        (
            "data=made data/a=made data/a=planned",
            "\"data/a\" is not after the key before it",
        ),
        ("data/a=made", "it does not begin with data=made"),
        (
            "data=planned data/a=made",
            "it does not begin with data=made",
        ),
        (
            long.as_str(),
            "is no dataset of the pool, nor a thing made in one",
        ),
        (
            "data=made data/a#=made",
            "\"data/a#\" is no dataset of the pool, nor a thing made in one",
        ),
        (
            "data=made data/a#Vault=made",
            "\"data/a#Vault\" is no dataset of the pool, nor a thing made in one",
        ),
        (
            "data=made other#vault=made",
            "\"other#vault\" is no dataset of the pool, nor a thing made in one",
        ),
        (
            "data=made data/a/b=made data/a#vault=made",
            "\"data/a#vault\" is not after the key before it",
        ),
    ] {
        let refused = Record::read("data", text).expect_err(text);
        assert_eq!(
            (refused.pool.as_str(), refused.text.as_str()),
            ("data", text)
        );
        assert!(refused.why.contains(why), "{text:?}: {}", refused.why);
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with("the record of the pool data's datasets, its root's atomos:made"),
            "{said}"
        );
    }
    // A name of the longest ZFS keeps is one.
    let longest = format!("data=made data/{}=made", "a".repeat(250));
    assert!(Record::read("data", &longest).is_ok());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-ZFS-20. Technique: property. Oracle: invariant.
    /// Any text a person or a fault may leave in the property is read or
    /// refused, never a panic, and what is read is written as it was.
    #[test]
    fn any_text_is_read_as_it_was_written_or_refused(text in "[a-z/=: #.-]{0,40}") {
        if let Ok(record) = Record::read("data", &text) {
            prop_assert_eq!(record.written(), text);
        }
    }

    /// Verifies: REQ-ZFS-20. Technique: property. Oracle: relation.
    /// Any record of the pool's, written, reads as itself.
    #[test]
    fn any_record_written_is_read_as_itself(
        datasets in proptest::collection::btree_map(
            "[a-z]{1,3}(/[a-z]{1,3}){0,2}(#[a-z0-9-]{1,4})?",
            any::<bool>(),
            0..6,
        ),
    ) {
        let mut record = Record::begun("data");
        for (name, made) in &datasets {
            let stage = if *made { Stage::Made } else { Stage::Planned };
            record.put(&format!("data/{name}"), stage);
        }
        prop_assert_eq!(Record::read("data", &record.written()), Ok(record));
    }
}

/// Verifies: REQ-ZFS-20. Technique: decision-table. Oracle: specification.
/// Each rule of the module's table -- a dataset recorded made, planned or
/// not, there or not -- as the owner's D-20261225-0413-3 asks: made what
/// is new or a creation cut short, recorded what a cut left unrecorded,
/// said and never made what was lost, said and left unrecorded what atomos
/// did not make, each said at its level; an entry of a thing made in a
/// dataset kept as it was read.
#[test]
fn each_dataset_is_given_as_its_record_and_the_pool_say() {
    let mut pool = Pool::of(
        Some(
            "data=made data/cut-after=planned data/cut-before=planned data/kept=made \
             data/kept#vault=planned data/lost=made",
        ),
        &["data", "data/kept", "data/cut-after", "data/foreign"],
    );
    let asked = named(&[
        "data/kept",
        "data/lost",
        "data/cut-before",
        "data/cut-after",
        "data/new",
        "data/foreign",
    ]);
    let (given, lines, failed) = started(&mut pool, &asked);
    assert_eq!(
        given,
        [
            Given::There,
            Given::Lost,
            Given::Made,
            Given::There,
            Given::Made,
            Given::There
        ]
    );
    assert!(!failed, "a lost dataset fails no act: {lines:?}");
    assert_eq!(pool.made, named(&["data/cut-before", "data/new"]));
    assert_eq!(
        pool.recorded.as_deref(),
        Some(
            "data=made data/cut-after=made data/cut-before=made data/foreign=found \
             data/kept=made data/kept#vault=planned data/lost=made data/new=made"
        ),
        "nothing lost recorded otherwise, everything made recorded made, the foreign one \
         recorded found, a thing made in a dataset kept as it was"
    );
    assert!(!pool.datasets.contains("data/lost"), "the lost never made");
    let said: Vec<(Priority, &str)> = lines
        .iter()
        .map(|(priority, line)| (*priority, line.as_str()))
        .collect();
    assert_eq!(
        said,
        [
            (Priority::Notice, super::holding("data/lost").as_str()),
            (
                Priority::Notice,
                "making data/cut-before, which the record plans: the pool's creation planned it, \
                 or a start that ended, or was refused it, before it was made"
            ),
            (
                Priority::Notice,
                "data/cut-after was made at a start that ended before it was recorded: it is \
                 recorded now"
            ),
            (
                Priority::Notice,
                "making data/new: the image names it, and the pool never had it"
            ),
            (
                Priority::Notice,
                "data/foreign is there, and the pool's record never had it: atomos did not make \
                 it; it is used as it is and recorded as found, so that it is never made again, \
                 empty, once it is lost"
            ),
        ]
    );
    assert!(super::missing("data", "data/lost").starts_with(
        "the dataset data/lost of the pool data is recorded as given to it, and is not there"
    ));
    assert!(super::holding("data/lost").starts_with(
        "data/lost is recorded as given to the pool, and is not there: it is not made again, \
             empty, and its mount is held"
    ));
    // The start after: the same, but nothing is made and nothing written.
    let before = pool.recorded.clone();
    let (given, lines, _) = started(&mut pool, &asked);
    assert_eq!(
        given,
        [
            Given::There,
            Given::Lost,
            Given::There,
            Given::There,
            Given::There,
            Given::There
        ]
    );
    assert_eq!(pool.recorded, before);
    assert_eq!(pool.made.len(), 2, "made once");
    assert_eq!(lines.len(), 1, "the lost said again, alone: {lines:?}");
}

/// Verifies: REQ-ZFS-20. Technique: scenario. Oracle: specification. The
/// review's case to its end (the coordinator's ruling 1 of 2026-12-27): a
/// person makes `data/db` by hand; an image then names it, and the start
/// finds it there -- used, and recorded found; the pool loses it; the next
/// start says it missing and never makes it again, empty, nor at the start
/// after.
#[test]
fn a_dataset_a_person_made_is_recorded_found_and_never_made_again_once_lost() {
    let mut pool = Pool::of(Some("data=made data/srv=made"), &["data", "data/srv"]);
    // By hand, outside atomos.
    pool.datasets.insert("data/db".to_owned());
    let asked = named(&["data/srv", "data/db"]);
    let (given, lines, failed) = started(&mut pool, &asked);
    assert_eq!((given, failed), (vec![Given::There, Given::There], false));
    assert_eq!(
        pool.recorded.as_deref(),
        Some("data=made data/db=found data/srv=made")
    );
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, Priority::Notice);
    // Said once: known from then on, the next start says nothing of it.
    let (given, lines, failed) = started(&mut pool, &asked);
    assert_eq!((given, failed), (vec![Given::There, Given::There], false));
    assert_eq!(lines, Vec::new(), "said again");
    // Its service filled it; the disk lost it.
    pool.datasets.remove("data/db");
    for _ in 0..2 {
        let (given, lines, failed) = started(&mut pool, &asked);
        assert_eq!((given, failed), (vec![Given::There, Given::Lost], false));
        assert_eq!(pool.made, Vec::<String>::new(), "made again, empty");
        assert!(!pool.datasets.contains("data/db"));
        assert_eq!(lines, [(Priority::Notice, super::holding("data/db"))]);
        assert_eq!(
            pool.recorded.as_deref(),
            Some("data=made data/db=found data/srv=made")
        );
    }
}

/// Verifies: REQ-ZFS-20. Technique: decision-table. Oracle: specification.
/// A pool without a record -- none of its datasets there, some there --
/// and one whose record cannot be read (the owner's D-20261225-0413-3;
/// the brief's item 5): a pool atomos created carries its mark from its
/// creating transaction on and its record once its creation has ended, or
/// once the start that found its GUID not kept finished it, so one without
/// a record is said, nothing on it made -- each dataset there used as it
/// is --, and nothing guessed or written.
#[test]
fn a_pool_without_a_record_is_said_and_nothing_on_it_made() {
    let asked = named(&["data/a", "data/b"]);
    let mut bare = Pool::of(None, &["data"]);
    let (given, lines, failed) = started(&mut bare, &asked);
    assert_eq!((given, failed), (vec![Given::Absent, Given::Absent], false));
    assert_eq!((bare.recorded, bare.made.len()), (None, 0));
    assert_eq!(
        lines,
        [(
            Priority::Error,
            "the pool data carries no record of the datasets it was given (atomos:made), which \
             its creation writes: nothing is made on it, as nothing tells a dataset never made \
             from one lost -- each that is there is used as it is"
                .to_owned()
        )]
    );
    let mut unrecorded = Pool::of(None, &["data", "data/b"]);
    let (given, lines, failed) = started(&mut unrecorded, &asked);
    assert_eq!((given, failed), (vec![Given::Absent, Given::There], false));
    assert_eq!((unrecorded.recorded, unrecorded.made.len()), (None, 0));
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].0, Priority::Error);
    assert!(lines[0].1.contains("carries no record"), "{lines:?}");
    let mut unreadable = Pool::of(Some("data=made data/a"), &["data"]);
    let (given, lines, failed) = started(&mut unreadable, &asked);
    assert_eq!((given, failed), (vec![Given::Absent, Given::Absent], false));
    assert_eq!(unreadable.made.len(), 0);
    assert_eq!(lines[0].0, Priority::Error);
    assert!(
        lines[0]
            .1
            .ends_with("\"data/a\" is no key and its stage: nothing is made"),
        "{lines:?}"
    );
}

/// Verifies: REQ-ZFS-20. Technique: fault-injection. Oracle: specification.
/// Each call of the store refused: what is not asked, not read or
/// not written makes nothing after it, fails the act and says why; a
/// dataset not made stays planned, so that the next start makes it.
#[test]
fn a_refused_call_makes_nothing_after_it_and_fails_the_act() {
    let asked = named(&["data/a"]);
    for (refusing, why) in [
        ("there", "whether data/a is there was not asked: not asked"),
        (
            "recorded",
            "the record of the pool data's datasets was not read: nothing is made (not read)",
        ),
        (
            "record",
            "the record of the pool data's datasets was not written: nothing more is made (not \
             written)",
        ),
        (
            "make",
            "data/a is not made: nothing is mounted from it (no room)",
        ),
    ] {
        let mut pool = Pool::of(Some("data=made"), &["data"]);
        pool.refusing = Some(refusing);
        let (given, lines, failed) = started(&mut pool, &asked);
        assert_eq!(given, [Given::Absent], "{refusing}");
        assert!(failed, "{refusing}");
        assert_eq!(lines.last(), Some(&(Priority::Error, why.to_owned())));
        assert!(pool.made.is_empty(), "{refusing}");
        if refusing == "make" {
            assert_eq!(pool.recorded.as_deref(), Some("data=made data/a=planned"));
        }
    }
}

/// Verifies: REQ-ZFS-20. Technique: boundary. Oracle: specification.
/// The record's length, [`LONGEST`] bytes and one more
/// (`zfs_check_userprops()`, OpenZFS 2.4.5: a user
/// property's value is at most `ZAP_MAXVALUELEN` (8192) bytes with its
/// NUL): the longest ZFS keeps is planned and made; one byte more plans
/// nothing, fails the act and says why.
#[test]
fn a_record_is_written_up_to_the_longest_zfs_keeps_and_never_longer() {
    // "data=made" and 31 entries of " data/<name>=planned": 9 + 30 * 264 +
    // (14 + the last name's length) bytes.
    let many = |last: usize| -> Vec<String> {
        (0..30)
            .map(|n| format!("data/{n:02}{}", "a".repeat(248)))
            .chain([format!("data/30{}", "a".repeat(last - 2))])
            .collect()
    };
    let mut pool = Pool::of(Some("data=made"), &["data"]);
    let (given, lines, failed) = started(&mut pool, &many(248));
    assert!(!failed, "{lines:?}");
    assert!(given.iter().all(|one| *one == Given::Made));
    assert_eq!(pool.made.len(), 31);
    let mut pool = Pool::of(Some("data=made"), &["data"]);
    let (given, lines, failed) = started(&mut pool, &many(249));
    assert!(failed);
    assert!(given.iter().all(|one| *one == Given::Absent));
    assert_eq!(pool.made, Vec::<String>::new());
    assert_eq!(pool.recorded.as_deref(), Some("data=made"));
    assert_eq!(
        lines.last().map(|(_, line)| line.as_str()),
        Some(
            format!(
                "the record of the pool data's datasets would be {} bytes, more than the \
                 {LONGEST} ZFS keeps of a property: nothing more is made",
                LONGEST + 1
            )
            .as_str()
        )
    );
}

/// Verifies: REQ-ZFS-20. Technique: decision-table. Oracle: specification.
/// A dataset below one the pool lost -- new to the record, or planned by
/// a start cut short (the owner's D-20261225-0413-3): made, it would be
/// made into the place of what was lost, so it is said and not made, and
/// the act -- which holds the rest of the pool -- does not fail.
#[test]
fn a_dataset_below_one_the_pool_lost_is_said_and_not_made() {
    for record in [
        "data=made data/a=made data/c=made",
        "data=made data/a=made data/c=made data/c/d=planned",
    ] {
        let mut pool = Pool::of(Some(record), &["data", "data/a"]);
        let (given, lines, failed) = started(&mut pool, &named(&["data/a", "data/c", "data/c/d"]));
        assert_eq!(
            (given, failed),
            (
                vec![Given::There, Given::Lost, Given::Below("data/c".to_owned())],
                false
            ),
            "{record}: {lines:?}"
        );
        assert_eq!(pool.made, Vec::<String>::new(), "{record}");
        assert_eq!(pool.recorded.as_deref(), Some(record));
        assert_eq!(
            lines.last(),
            Some(&(
                Priority::Error,
                "data/c/d is not made: the dataset it is made in, data/c, is lost (said above)"
                    .to_owned()
            )),
            "{record}"
        );
    }
}

/// One start of the machine, as the property test plays it: the datasets
/// its image names, how many writes it makes before its power is lost
/// (none: it ends), and the datasets lost before it, by their place among
/// the datasets there.
#[derive(Debug, Clone)]
struct Start {
    /// Which of [`UNIVERSE`] the image names.
    named: Vec<bool>,
    /// The writes it makes before its power is lost.
    cut: Option<usize>,
    /// The datasets there destroyed before it, by a person or a fault.
    lost: Vec<usize>,
}

/// Every dataset an image of the property test may name.
const UNIVERSE: [&str; 4] = ["data/a", "data/b", "data/c", "data/c/d"];

fn a_start() -> impl Strategy<Value = Start> {
    (
        proptest::collection::vec(any::<bool>(), UNIVERSE.len()),
        proptest::option::of(0..6_usize),
        proptest::collection::vec(0..8_usize, 0..2),
    )
        .prop_map(|(named, cut, lost)| Start { named, cut, lost })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-ZFS-20. Technique: property, state-transition. Oracle:
    /// invariant. Starts that name any datasets, each cut at any of its
    /// writes or not, datasets destroyed between them; the owner's
    /// D-20261225-0413-3 and the brief's item 1 as invariants: a dataset
    /// destroyed once its record said it made is never made again, and is
    /// said lost at every start that names it; a start that is not cut
    /// leaves every other dataset it names there and recorded made; the
    /// record is always one the reader reads.
    #[test]
    fn a_dataset_recorded_made_is_never_made_again_and_a_cut_start_is_finished(
        starts in proptest::collection::vec(a_start(), 1..8),
    ) {
        // Created with its record, as atomos-pools' creation creates it.
        let mut pool = Pool::of(Some("data=made"), &["data"]);
        let mut lost: BTreeSet<String> = BTreeSet::new();
        for start in starts {
            let there: Vec<String> = pool
                .datasets
                .iter()
                .filter(|one| *one != "data")
                .cloned()
                .collect();
            for place in start.lost {
                let Some(gone) = there.get(place % there.len().max(1)) else {
                    continue;
                };
                // Destroyed with what is below it, as `zfs destroy -r` does:
                // each lost that its record says was made.
                let record = pool.record();
                let below = format!("{gone}/");
                let destroyed: Vec<String> = pool
                    .datasets
                    .iter()
                    .filter(|one| *one == gone || one.starts_with(&below))
                    .cloned()
                    .collect();
                for one in destroyed {
                    pool.datasets.remove(&one);
                    if matches!(
                        record.as_ref().and_then(|record| record.stage(&one)),
                        Some(Stage::Made | Stage::Found)
                    ) {
                        lost.insert(one);
                    }
                }
            }
            // An image that names a dataset names the one it is below.
            let mut asked: Vec<String> = UNIVERSE
                .iter()
                .zip(&start.named)
                .filter(|(_, named)| **named)
                .map(|(name, _)| (*name).to_owned())
                .collect();
            let names = |name: &str| asked.iter().any(|one| one == name);
            if names("data/c/d") && !names("data/c") {
                asked.insert(asked.len() - 1, "data/c".to_owned());
            }
            pool.writes = start.cut;
            pool.made.clear();
            let mut told = Told::default();
            let given = given(&mut pool, "data", (&asked, &[]), &mut told);
            pool.writes = None;
            for made in &pool.made {
                prop_assert!(!lost.contains(made), "{made} was made again");
            }
            prop_assert!(start.cut.is_some() || !told.failed(), "{:?}", told.lines());
            prop_assert!(pool.recorded.is_none() || pool.record().is_some());
            for (name, given) in asked.iter().zip(&given) {
                let below_a_lost = lost.iter().any(|one| name.starts_with(&format!("{one}/")));
                if lost.contains(name) {
                    prop_assert_eq!(given, &Given::Lost);
                    prop_assert!(
                        said(&told).contains(&(Priority::Notice, super::holding(name))),
                        "{} not said lost", name
                    );
                } else if below_a_lost {
                    prop_assert!(matches!(given, Given::Below(_)), "{:?}", given);
                    prop_assert!(!pool.made.contains(name), "{} made below a lost one", name);
                } else if start.cut.is_none() {
                    prop_assert!(pool.datasets.contains(name), "{} not there", name);
                    prop_assert_eq!(
                        pool.record().and_then(|record| record.stage(name)),
                        Some(Stage::Made)
                    );
                }
            }
        }
    }
}

/// Verifies: D-20261225-0413-3. Technique: state transition of a dataset
/// and the thing made in it (never had, planned and cut short, made, lost),
/// with a power lost after each write. Oracle: the device vault's form for
/// every later thing (the coordinator's rulings of 2026-12-29; the brief of
/// madeonce, item 0): a thing is planned in the same write that plans what
/// it lives in, and never by an act that finds its dataset made already --
/// so an entry absent beside a dataset made stays absent, a loss.
#[test]
fn a_thing_is_planned_with_the_dataset_it_lives_in_and_never_beside_one_made() {
    let k3s = named(&["data/atomos-k3s"]);
    let etcd = named(&["data/atomos-k3s#etcd"]);
    // New to the record: planned with its dataset in one write, the first.
    let mut pool = Pool {
        writes: Some(1),
        ..Pool::of(Some("data=made"), &["data"])
    };
    let mut told = Told::default();
    let _ = given(&mut pool, "data", (&k3s, &etcd), &mut told);
    assert!(told.failed(), "the power lost after the plan");
    assert_eq!(
        pool.recorded.as_deref(),
        Some("data=made data/atomos-k3s=planned data/atomos-k3s#etcd=planned")
    );
    // The next start makes the dataset; the thing stays planned for its
    // maker, written by no dataset's act.
    let (given_now, _, failed) = {
        pool.writes = None;
        let mut told = Told::default();
        let given_now = given(&mut pool, "data", (&k3s, &etcd), &mut told);
        (given_now, said(&told), told.failed())
    };
    assert_eq!((given_now, failed), (vec![Given::Made], false));
    assert_eq!(
        pool.recorded.as_deref(),
        Some("data=made data/atomos-k3s=made data/atomos-k3s#etcd=planned")
    );
    // A dataset made before, its thing never planned: nothing planned now.
    let mut pool = Pool::of(
        Some("data=made data/atomos-k3s=made"),
        &["data", "data/atomos-k3s"],
    );
    let mut told = Told::default();
    assert_eq!(
        given(&mut pool, "data", (&k3s, &etcd), &mut told),
        [Given::There]
    );
    assert_eq!(
        pool.recorded.as_deref(),
        Some("data=made data/atomos-k3s=made")
    );
    // Found there: recorded found, its thing not planned either.
    let mut pool = Pool::of(Some("data=made"), &["data", "data/atomos-k3s"]);
    let mut told = Told::default();
    assert_eq!(
        given(&mut pool, "data", (&k3s, &etcd), &mut told),
        [Given::There]
    );
    assert_eq!(
        pool.recorded.as_deref(),
        Some("data=made data/atomos-k3s=found")
    );
    // A thing of another dataset is not planned with this one.
    let mut pool = Pool::of(Some("data=made"), &["data"]);
    let mut told = Told::default();
    let _ = given(
        &mut pool,
        "data",
        (&k3s, &named(&["data/atomos-keyring#vault"])),
        &mut told,
    );
    assert_eq!(
        pool.recorded.as_deref(),
        Some("data=made data/atomos-k3s=made")
    );
}

/// The device vault's thing on the pool `data`, which its creation plans
/// (decision 0033 as amended 2026-12-27).
const VAULT: &str = "data/atomos-keyring#vault";

/// The record a creation of the pool `data` begins with, the device vault
/// planned, as its mark and its root hold it: what atomos-pools' creation
/// writes in both.
fn begun() -> String {
    Record::created("data", &named(&[VAULT]))
        .expect("a creation's record")
        .written()
}

/// What [`finished`] does on `pool`: what it said, each line at its
/// priority and by its message's name, and whether it failed.
fn finishing(pool: &mut Pool) -> (Vec<(Priority, &'static str)>, bool) {
    let mut told = Told::default();
    finished(pool, "data", &mut told);
    let lines = told
        .lines()
        .iter()
        .map(|(priority, message, _)| (*priority, message.id))
        .collect();
    (lines, told.failed())
}

/// Verifies: REQ-ZFS-24, D-20270101-1950, D-20261223-0423-2,
/// D-20261225-0413-3, D-20261230-0055. Technique: decision-table,
/// partition. Oracle: specification.
///
/// Every cell of the finish's three conditions -- the pool's mark there or
/// not, its root's record there, not there or not read, and what stands on
/// it: the root alone, a dataset below it, the device vault's dataset
/// (empty or holding the key, one cell to the pool), a snapshot or a
/// bookmark of the root. The creation is finished only where the mark
/// stands, the root carries no record and stands alone (the brief
/// poolbegunmark, items 3 and 4, and its addendum); every other cell writes
/// nothing, makes nothing and says nothing of its own, and a pool without a
/// record is said as `dataset-record-absent` and given nothing. Where the
/// finish runs -- only at the start that found the GUID not kept, never at
/// the import (finding simpler-r90-2) -- is the create act's, held on a
/// machine: atomos-cli's QEMU test
/// `a_pool_whose_guid_cannot_be_kept_is_let_go_and_the_next_start_keeps_it`,
/// its import asked over a marked pool whose root stands alone unrecorded.
#[test]
fn a_creation_is_finished_only_where_its_mark_stands_and_its_root_is_bare_and_unrecorded() {
    let recorded = "data=made data/atomos-headroom=made";
    let asked = named(&["data/atomos-journal", "data/srv"]);
    for mark in [Some(begun()), None] {
        for record in [Some(recorded), None, Some("not read")] {
            for stands in ["alone", "data/srv", "data/atomos-keyring", "snapshot"] {
                let cell = (mark.is_some(), record, stands);
                let mut pool = Pool {
                    begun: mark.clone(),
                    snapshots: stands == "snapshot",
                    refusing: (record == Some("not read")).then_some("recorded"),
                    ..Pool::of(record.filter(|one| *one == recorded), &["data"])
                };
                if stands.starts_with("data/") {
                    pool.datasets.insert(stands.to_owned());
                }
                let before = pool.recorded.clone();
                let (lines, failed) = finishing(&mut pool);
                let finishes = mark.is_some() && record.is_none() && stands == "alone";
                if finishes {
                    assert_eq!(pool.recorded, Some(begun()), "{cell:?}");
                    assert_eq!(
                        (lines, failed),
                        (vec![(Priority::Notice, "pool-creation-finished")], false),
                        "{cell:?}"
                    );
                } else {
                    assert_eq!(pool.recorded, before, "{cell:?}");
                    assert_eq!((lines, failed), (Vec::new(), false), "{cell:?}");
                }
                assert_eq!(pool.made, Vec::<String>::new(), "{cell:?}");
                if record.is_none() && !finishes {
                    // Said as today, and given nothing: no dataset made
                    // -- the device vault's none, so no host key made
                    // in it.
                    let mut told = Told::default();
                    let _ = given(&mut pool, "data", (&asked, &[]), &mut told);
                    let lines: Vec<(Priority, &str)> = told
                        .lines()
                        .iter()
                        .map(|(priority, message, _)| (*priority, message.id))
                        .collect();
                    assert_eq!(
                        lines,
                        [(Priority::Error, "dataset-record-absent")],
                        "{cell:?}"
                    );
                    assert_eq!((&pool.recorded, pool.made.len()), (&None, 0), "{cell:?}");
                }
            }
        }
    }
}

/// Verifies: REQ-ZFS-24. Technique: fault-injection, partition. Oracle:
/// specification.
///
/// Each call of the finish refused -- the mark not read, the pool not
/// asked what stands on it, the record not written -- fails the act and
/// finishes nothing, and the next start, answered, finishes it: the act
/// keeps the GUID only once the finish did not fail, so that start finds
/// the pool made again (`Creation::Made`); and each class of mark no
/// creation writes -- no record at all, the root alone, the headroom made,
/// a dataset made, planned or found, a thing made, another pool's -- is
/// said at the error level, and nothing is written.
#[test]
fn a_mark_or_a_pool_not_read_finishes_nothing_and_says_why() {
    for (refusing, message) in [
        ("begun", "dataset-record-not-read"),
        ("alone", "dataset-not-asked"),
        ("record", "dataset-record-not-written"),
    ] {
        let mut pool = Pool {
            begun: Some(begun()),
            refusing: Some(refusing),
            ..Pool::of(None, &["data"])
        };
        let (lines, failed) = finishing(&mut pool);
        assert_eq!(
            (lines, failed),
            (vec![(Priority::Error, message)], true),
            "{refusing}"
        );
        assert_eq!(pool.recorded, None, "{refusing}");
        // The next start, answered, finishes it.
        pool.refusing = None;
        let (lines, failed) = finishing(&mut pool);
        assert_eq!(
            (lines, failed),
            (vec![(Priority::Notice, "pool-creation-finished")], false)
        );
        assert_eq!(pool.recorded, Some(begun()), "{refusing}");
    }
    for text in [
        "begun",
        "data=made",
        "data=made data/atomos-headroom=made",
        "data=made data/atomos-headroom=planned data/srv=made",
        "data=made data/atomos-headroom=planned data/srv=planned",
        "data=made data/atomos-headroom=planned data/atomos-keyring#vault=made",
        "data=made data/atomos-headroom=planned data/srv=found",
        "other=made other/atomos-headroom=planned",
    ] {
        let mut pool = Pool {
            begun: Some(text.to_owned()),
            ..Pool::of(None, &["data"])
        };
        let (lines, failed) = finishing(&mut pool);
        assert_eq!(
            (lines, failed),
            (vec![(Priority::Error, "dataset-record-not-read")], false),
            "{text}"
        );
        assert_eq!(pool.recorded, None, "{text}");
        assert_eq!(Record::begun_with("data", text), None, "{text}");
    }
}

/// Verifies: REQ-ZFS-24, D-20261230-0055. Technique: scenario. Oracle:
/// specification (decision 0033 as amended 2026-12-27: the creation alone
/// plans the device vault, by [`Record::with_planned`]).
///
/// The record the finish writes plans the device vault's entry exactly as
/// the creation's does, and not its dataset, which the key's act then makes
/// as a new pool's, the vault's entry still planned for the keyring.
#[test]
fn the_finish_plans_the_device_vault_exactly_as_the_creation_does() {
    assert_eq!(
        begun(),
        "data=made data/atomos-headroom=planned data/atomos-keyring#vault=planned"
    );
    let planned = Record::begun("data")
        .with_planned("data", VAULT)
        .expect("the vault planned");
    let mut pool = Pool {
        begun: Some(begun()),
        ..Pool::of(None, &["data"])
    };
    let _ = finishing(&mut pool);
    let record = pool.record().expect("written");
    assert_eq!(record.stage(VAULT), planned.stage(VAULT));
    assert_eq!(record.stage("data/atomos-keyring"), None);
    assert_eq!(Record::begun_with("data", &begun()), Some(record));
    let mut told = Told::default();
    let keyring = named(&["data/atomos-keyring"]);
    assert_eq!(
        given(&mut pool, "data", (&keyring, &[]), &mut told),
        [Given::Made]
    );
    assert_eq!(
        pool.recorded.as_deref(),
        Some(
            "data=made data/atomos-headroom=planned data/atomos-keyring=made \
             data/atomos-keyring#vault=planned"
        )
    );
}

/// Verifies: REQ-ZFS-24. Technique: metamorphic. Oracle: relation.
///
/// A start on a pool whose creation was cut before its root's record,
/// finished, ends where a start on the same pool never cut ends -- its
/// record, the datasets made and their order --: the start then goes on
/// as for a new pool, and every dataset the image names is made (the brief
/// poolbegunmark, item 3).
#[test]
fn a_start_after_a_finish_ends_where_a_start_of_a_pool_never_cut_ends() {
    let asked = named(&["data/atomos-headroom", "data/atomos-journal", "data/srv"]);
    let mut uncut = Pool {
        begun: Some(begun()),
        ..Pool::of(Some(&begun()), &["data"])
    };
    let mut cut = Pool {
        begun: Some(begun()),
        ..Pool::of(None, &["data"])
    };
    for pool in [&mut uncut, &mut cut] {
        let _ = finishing(pool);
        let mut told = Told::default();
        let given = given(pool, "data", (&asked, &[]), &mut told);
        assert_eq!(given, [Given::Made, Given::Made, Given::Made]);
        assert!(!told.failed());
    }
    assert_eq!(cut.made, asked);
    assert_eq!(
        (cut.recorded, cut.made, cut.datasets),
        (uncut.recorded, uncut.made, uncut.datasets)
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-ZFS-24. Technique: property. Oracle: relation.
    ///
    /// For any things a creation may plan, the round trip holds: the mark's
    /// text reads back as a creation's record ([`Record::begun_with`]) whose
    /// text is the mark's own, and the finish writes exactly that text to
    /// the root.
    #[test]
    fn the_finish_writes_the_record_its_creation_began_with(
        things in prop::collection::btree_set("[a-z]{1,6}#[a-z0-9-]{1,6}", 0..4)
    ) {
        let planned: Vec<String> = things.iter().map(|thing| format!("data/{thing}")).collect();
        let text = Record::created("data", &planned).expect("a creation's record").written();
        let read = Record::begun_with("data", &text).expect("read as a creation's");
        prop_assert_eq!(read.written(), text.clone());
        let mut pool = Pool {
            begun: Some(text.clone()),
            ..Pool::of(None, &["data"])
        };
        let _ = finishing(&mut pool);
        prop_assert_eq!(pool.recorded, Some(text));
    }
}
