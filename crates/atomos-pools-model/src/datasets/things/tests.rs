// SPDX-License-Identifier: Apache-2.0

//! The tests of a thing made once by its maker as the pool's record says:
//! each state of its entry, the starts cut where a power lost cuts them,
//! and a record or a maker that does not answer.

use atomos_journal::Priority;

use super::{Answer, Done, Maker, VAULT, Word, key, made_once};
use crate::acts::Told;
use crate::datasets::{Record, Stage, Store};

/// The device vault's key on the pool `data`.
fn vault() -> String {
    key("data/atomos-keyring", VAULT)
}

/// A pool in memory: its root's record, and how many more writes it takes
/// before its power is lost.
#[derive(Debug, Default)]
struct Pool {
    /// The root's record, where it is set.
    recorded: Option<String>,
    /// How many writes it takes yet; any number where none is said.
    writes: Option<usize>,
    /// Whether reading the record fails, as ZFS may.
    unreadable: bool,
}

atomos_error::error! {
    /// Why the pool in memory refused a call.
    #[derive(Debug)]
    enum Refused {
        /// The record was not read.
        #[error("not read")]
        NotRead,
        /// The record was not written: the power lost.
        #[error("not written")]
        NotWritten,
    }
}

impl Store for Pool {
    type Error = Refused;

    fn recorded(&self) -> Result<Option<String>, Refused> {
        if self.unreadable {
            return Err(Refused::NotRead);
        }
        Ok(self.recorded.clone())
    }

    fn record(&mut self, text: &str) -> Result<(), Refused> {
        match &mut self.writes {
            Some(0) => return Err(Refused::NotWritten),
            Some(left) => *left -= 1,
            None => {}
        }
        self.recorded = Some(text.to_owned());
        Ok(())
    }

    fn there(&self, _: &str) -> Result<bool, Refused> {
        Ok(true)
    }

    fn make(&mut self, _: &str) -> Result<(), Refused> {
        Ok(())
    }
}

/// The keyring as the thing's maker: whether its file is there, how many
/// times it made it, what it was told, and whether it answers.
#[derive(Debug, Default)]
struct Keyring {
    /// Whether the device vault's file is there.
    there: bool,
    /// How many times it was made.
    made: usize,
    /// Each word it was told.
    told: Vec<Word>,
    /// Whether it answers nothing, its socket gone.
    silent: bool,
}

atomos_error::error! {
    /// Why the keyring did not answer.
    #[error("the keyring did not answer")]
    #[derive(Debug)]
    struct Silent;
}

impl Maker for Keyring {
    type Error = Silent;

    fn told(&mut self, word: Word) -> Result<Answer, Silent> {
        if self.silent {
            return Err(Silent);
        }
        self.told.push(word);
        // Its own wall: never made over a file there, and a loss of one
        // that is there changes nothing.
        Ok(match (word, self.there) {
            (_, true) => Answer::Kept,
            (Word::Make, false) => {
                self.there = true;
                self.made += 1;
                Answer::Made
            }
            (Word::Lost, false) => Answer::Lost,
        })
    }
}

/// The record a pool atomos creates is created with: its root made and the
/// device vault planned, in one property.
fn created() -> String {
    Record::begun("data")
        .with_planned("data", &vault())
        .expect("the device vault is a thing of the pool's")
        .written()
}

/// One start's act on `pool` with `keyring`: what it did, what it said --
/// each line at its priority, as its message's name -- and whether it
/// failed.
fn started(pool: &mut Pool, keyring: &mut Keyring) -> (Done, Vec<(Priority, &'static str)>, bool) {
    let mut told = Told::default();
    let done = made_once(pool, ("data", &vault()), keyring, &mut told);
    let said = told
        .lines()
        .iter()
        .map(|(priority, message, _)| (*priority, message.name))
        .collect();
    (done, said, told.failed())
}

/// The stage the pool's record holds the device vault at.
fn stage(pool: &Pool) -> Option<Stage> {
    Record::read("data", pool.recorded.as_deref().expect("a record"))
        .expect("a record written is read")
        .stage(&vault())
}

/// Verifies: D-20261225-0413-3, REQ-VAULT-343. Technique: boundary and
/// equivalence partitioning of what the one writer of a planned entry
/// takes. Oracle: specification (the record's keys, `<dataset>#<thing>`,
/// `atomos_pools_model::datasets`; the coordinator's ruling of 2026-12-29:
/// the creation alone plans the entry, with the pool).
#[test]
fn a_thing_is_planned_only_as_a_thing_of_the_pool_and_only_once() {
    assert_eq!(created(), "data=made data/atomos-keyring#vault=planned");
    let begun = || Record::begun("data");
    for refused in [
        "data/atomos-keyring",
        "other/atomos-keyring#vault",
        "data/atomos-keyring#",
        "data/atomos-keyring#Vault",
        "data#vault#again",
    ] {
        assert!(begun().with_planned("data", refused).is_none(), "{refused}");
    }
    let planned = begun().with_planned("data", &vault()).expect("planned");
    assert!(planned.with_planned("data", &vault()).is_none());
}

/// Verifies: D-20261225-0413-3, REQ-VAULT-342, REQ-VAULT-343,
/// REQ-VAULT-345. Technique: decision table over the device vault's entry
/// (planned, made, found, absent from a record that is there, no record,
/// a record not read, not one) and its file (there or not) to the word told,
/// the maker's answer and the record after. Oracle: the coordinator's
/// rulings of 2026-12-29 -- `make` where planned, recorded made after;
/// `lost` where made, found or absent; nothing told where the record says
/// nothing, which the maker takes for not known.
#[test]
fn the_maker_is_told_what_the_record_says_and_nothing_where_it_says_nothing() {
    let entry = |stage: &str| format!("data=made data/atomos-keyring#vault={stage}");
    for (record, there, done, after) in [
        (
            Some(entry("planned")),
            false,
            Done::Told(Word::Make, Answer::Made),
            Some(Stage::Made),
        ),
        (
            Some(entry("planned")),
            true,
            Done::Told(Word::Make, Answer::Kept),
            Some(Stage::Made),
        ),
        (
            Some(entry("made")),
            false,
            Done::Told(Word::Lost, Answer::Lost),
            Some(Stage::Made),
        ),
        (
            Some(entry("made")),
            true,
            Done::Told(Word::Lost, Answer::Kept),
            Some(Stage::Made),
        ),
        (
            Some(entry("found")),
            false,
            Done::Told(Word::Lost, Answer::Lost),
            Some(Stage::Found),
        ),
        // Absent from a record that is there: never taken for planned.
        (
            Some("data=made".to_owned()),
            false,
            Done::Told(Word::Lost, Answer::Lost),
            None,
        ),
        (None, false, Done::Untold, None),
        (Some("not a record".to_owned()), false, Done::Untold, None),
    ] {
        let mut pool = Pool {
            recorded: record.clone(),
            ..Pool::default()
        };
        let mut keyring = Keyring {
            there,
            ..Keyring::default()
        };
        let (did, said, failed) = started(&mut pool, &mut keyring);
        assert_eq!(did, done, "{record:?} {there}");
        assert!(!failed, "{record:?}: {said:?}");
        assert_eq!(
            keyring.made,
            usize::from(done == Done::Told(Word::Make, Answer::Made))
        );
        if record
            .as_deref()
            .is_some_and(|text| text.starts_with("data="))
        {
            assert_eq!(stage(&pool), after, "{record:?}");
        } else {
            assert_eq!(
                pool.recorded, record,
                "nothing written where nothing was read"
            );
            assert!(keyring.told.is_empty(), "told nothing: {:?}", keyring.told);
            assert_eq!(said.len(), 1, "{said:?}");
            assert_eq!(said[0].0, Priority::Error);
        }
    }
    // A record ZFS does not read: nothing told, nothing written.
    let mut pool = Pool {
        recorded: Some(entry("planned")),
        unreadable: true,
        ..Pool::default()
    };
    let mut keyring = Keyring::default();
    let (did, said, failed) = started(&mut pool, &mut keyring);
    assert_eq!((did, failed), (Done::Untold, false));
    assert_eq!(said, [(Priority::Error, "dataset-record-not-read")]);
    assert!(keyring.told.is_empty() && keyring.made == 0);
}

/// Verifies: D-20261225-0413-3, REQ-VAULT-343. Technique: fault-injection,
/// every start cut at each write -- after the creation and before the
/// making (a), and after the making and before its record (b) -- and the
/// next start. Oracle: the coordinator's ruling 3 of 2026-12-29 and its
/// conditions to ruling R: (a) the next start makes it and says it once;
/// (b) the next start finds the file with the entry still planned, records
/// it made and makes nothing; it is made once whatever the cut.
#[test]
fn a_start_cut_anywhere_makes_the_thing_once_and_never_again() {
    // (a) The creation, then a start that ended before it asked: nothing
    // made yet, the entry planned.
    let mut pool = Pool {
        recorded: Some(created()),
        ..Pool::default()
    };
    let mut keyring = Keyring::default();
    assert_eq!(stage(&pool), Some(Stage::Planned));
    let (did, said, _) = started(&mut pool, &mut keyring);
    assert_eq!(did, Done::Told(Word::Make, Answer::Made));
    assert_eq!(said, [(Priority::Info, "thing-made")]);
    assert_eq!((keyring.made, stage(&pool)), (1, Some(Stage::Made)));

    // (b) Made, the power lost before its record was written: the next
    // start finds it there and planned, makes nothing, records it made.
    let mut pool = Pool {
        recorded: Some(created()),
        writes: Some(0),
        ..Pool::default()
    };
    let mut keyring = Keyring::default();
    let (_, said, failed) = started(&mut pool, &mut keyring);
    assert!(failed, "the record not written fails the act: {said:?}");
    assert_eq!(said, [(Priority::Error, "dataset-record-not-written")]);
    assert_eq!((keyring.made, stage(&pool)), (1, Some(Stage::Planned)));
    pool.writes = None;
    let (did, said, failed) = started(&mut pool, &mut keyring);
    assert_eq!(did, Done::Told(Word::Make, Answer::Kept));
    assert_eq!(
        (said.as_slice(), failed),
        ([(Priority::Info, "thing-made")].as_slice(), false)
    );
    assert_eq!((keyring.made, stage(&pool)), (1, Some(Stage::Made)));

    // Every later start: told lost, the file there, nothing made -- and the
    // file gone, lost, never made again.
    for _ in 0..3 {
        let (did, _, _) = started(&mut pool, &mut keyring);
        assert_eq!(did, Done::Told(Word::Lost, Answer::Kept));
    }
    keyring.there = false;
    let (did, said, _) = started(&mut pool, &mut keyring);
    assert_eq!(did, Done::Told(Word::Lost, Answer::Lost));
    assert_eq!(said, [(Priority::Notice, "thing-lost")]);
    assert_eq!(keyring.made, 1);
}

/// A keyring that refuses to make it.
struct Refusing;
impl Maker for Refusing {
    type Error = Silent;
    fn told(&mut self, _: Word) -> Result<Answer, Silent> {
        Ok(Answer::of("refused: the pool is full\n").expect("an answer"))
    }
}

/// Verifies: D-20261225-0413-3, REQ-VAULT-345. Technique: error guessing,
/// a maker that does not answer -- its unit killed, its socket gone -- and
/// one that refuses. Oracle: the coordinator's ruling of 2026-12-29: no
/// answer records nothing and fails the act, which the maker takes for not
/// known; a refusal leaves the entry planned, so the next start asks again.
#[test]
fn a_maker_that_does_not_answer_or_refuses_leaves_the_entry_as_it_was() {
    let mut pool = Pool {
        recorded: Some(created()),
        ..Pool::default()
    };
    let mut keyring = Keyring {
        silent: true,
        ..Keyring::default()
    };
    let (did, said, failed) = started(&mut pool, &mut keyring);
    assert_eq!((did, failed), (Done::Untold, true));
    assert_eq!(said, [(Priority::Error, "thing-maker-not-answered")]);
    assert_eq!(stage(&pool), Some(Stage::Planned));

    let mut told = Told::default();
    let did = made_once(&mut pool, ("data", &vault()), &mut Refusing, &mut told);
    assert_eq!(
        did,
        Done::Told(Word::Make, Answer::Refused("the pool is full".to_owned()))
    );
    assert!(!told.failed());
    assert_eq!(told.lines()[0].1.name, "thing-not-made");
    assert_eq!(stage(&pool), Some(Stage::Planned));
    // What is no answer of a maker's is none.
    assert_eq!(Answer::of("yes"), None);
    assert_eq!(Answer::of("made\n"), Some(Answer::Made));
}
