// SPDX-License-Identifier: Apache-2.0

//! The tests of a cluster's founding recorded in its member's pool: each
//! state of its entry asked both questions, the starts cut where a power
//! lost cuts them, the words over a real socket, and a record that says
//! nothing.

use std::os::unix::net::{UnixListener, UnixStream};

use atomos_journal::Priority;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

use super::{Answer, ETCD, Question, Unanswered, answered, asked, question};
use crate::acts::Told;
use crate::datasets::things::key;
use crate::datasets::{Record, Stage, Store};

/// etcd's key on the pool `data`.
fn etcd() -> String {
    key("data/atomos-k3s", ETCD)
}

/// A pool in memory: its root's record, how many more writes it takes
/// before its power is lost, whether it is read at all, and whether k3s's
/// etcd keeps its member directory on it.
#[derive(Debug)]
struct Pool {
    /// The root's record, where it is set.
    recorded: Option<String>,
    /// How many writes it takes yet; any number where none is said.
    writes: Option<usize>,
    /// Whether reading the record fails, as ZFS may.
    unreadable: bool,
    /// Whether etcd's member directory is there: k3s founded or joined.
    member: Result<bool, String>,
}

impl Default for Pool {
    /// A pool whose k3s has founded or joined, its record not set.
    fn default() -> Self {
        Self {
            recorded: None,
            writes: None,
            unreadable: false,
            member: Ok(true),
        }
    }
}

/// Why the pool in memory refused a call.
#[derive(Debug, thiserror::Error)]
enum Refused {
    /// The record was not read.
    #[error("not read")]
    NotRead,
    /// The record was not written: the power lost.
    #[error("not written")]
    NotWritten,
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

/// The record of a pool whose k3s's dataset was made with etcd's data
/// planned, in one write.
fn planned() -> String {
    Record::begun("data")
        .with_planned("data", &etcd())
        .expect("etcd's data are a thing of the pool's")
        .written()
}

/// `question` asked of `pool`: the answer, what was said -- each line at
/// its priority, as its message's name -- and whether the act failed.
fn asking(pool: &mut Pool, question: Question) -> (Answer, Vec<(Priority, &'static str)>, bool) {
    let mut told = Told::default();
    let member = pool.member.clone();
    let answer = answered(pool, ("data", &etcd()), question, || member, &mut told);
    let said = told
        .lines()
        .iter()
        .map(|(priority, message, _)| (*priority, message.name))
        .collect();
    (answer, said, told.failed())
}

/// The stage the pool's record holds etcd's data at.
fn stage(pool: &Pool) -> Option<Stage> {
    Record::read("data", pool.recorded.as_deref().expect("a record"))
        .expect("a record written is read")
        .stage(&etcd())
}

/// Verifies: D-20261225-0413-3. Technique: decision table over the entry
/// (planned, made, found, absent from a record that is there, no record, a
/// record not read, not one) and the two questions, to the answer and the
/// record after. Oracle: the coordinator's note of 2026-12-27 13:35 and
/// the brief's item 1: a member recorded founded never founds again; the
/// first founding of a never-founded cluster unchanged; nothing founded
/// where the record says nothing.
#[test]
fn only_a_member_whose_record_holds_etcd_planned_may_found_and_founded_records_it_once() {
    let entry = |stage: &str| format!("data=made data/atomos-k3s#etcd={stage}");
    for (record, found, founded, after) in [
        (
            Some(entry("planned")),
            Answer::Never,
            Answer::Recorded,
            Some(Stage::Made),
        ),
        (
            Some(entry("made")),
            Answer::Founded,
            Answer::Kept,
            Some(Stage::Made),
        ),
        (
            Some(entry("found")),
            Answer::Founded,
            Answer::Kept,
            Some(Stage::Found),
        ),
        // Absent from a record that is there: never taken for planned,
        // never written by an act that is not its dataset's creation.
        (
            Some("data=made".to_owned()),
            Answer::Founded,
            Answer::Kept,
            None,
        ),
    ] {
        let mut pool = Pool {
            recorded: record.clone(),
            ..Pool::default()
        };
        let (answer, said, failed) = asking(&mut pool, Question::Found);
        assert_eq!(answer, found, "{record:?}");
        assert!(!failed, "{record:?}");
        assert_eq!(
            said,
            if found == Answer::Founded {
                vec![(Priority::Warning, "thing-lost")]
            } else {
                Vec::new()
            },
            "{record:?}"
        );
        assert_eq!(
            pool.recorded, record,
            "a question of founding writes nothing"
        );
        let (answer, said, failed) = asking(&mut pool, Question::Founded);
        assert_eq!((answer, failed), (founded.clone(), false), "{record:?}");
        assert_eq!(stage(&pool), after, "{record:?}");
        if founded == Answer::Recorded {
            assert_eq!(said, [(Priority::Info, "thing-made")]);
        } else {
            assert!(said.is_empty(), "{said:?}");
        }
    }
    // The record says nothing: nothing founded, nothing written, said.
    for (pool, said) in [
        (Pool::default(), "dataset-record-absent"),
        (
            Pool {
                recorded: Some("not a record".to_owned()),
                ..Pool::default()
            },
            "dataset-record-not-read",
        ),
        (
            Pool {
                recorded: Some(entry("planned")),
                unreadable: true,
                ..Pool::default()
            },
            "dataset-record-not-read",
        ),
    ] {
        for question in [Question::Found, Question::Founded] {
            let mut pool = Pool {
                recorded: pool.recorded.clone(),
                unreadable: pool.unreadable,
                ..Pool::default()
            };
            let before = pool.recorded.clone();
            let (answer, told, failed) = asking(&mut pool, question);
            assert!(matches!(answer, Answer::Unknown(_)), "{answer:?}");
            assert_eq!(
                (told.as_slice(), failed),
                ([(Priority::Error, said)].as_slice(), false)
            );
            assert_eq!(pool.recorded, before);
        }
    }
}

/// Verifies: D-20261225-0413-3. Technique: state transition never founded
/// -> founded -> lost, with the start cut after the founding and before its
/// record. Oracle: the brief's item 1 -- the founding recorded once etcd is
/// up; a cut there finds the entry planned and etcd's data there, and
/// records it at the next start; once recorded, a member that lost its
/// data never founds again.
#[test]
fn a_founding_cut_before_its_record_is_recorded_at_the_next_start_and_never_founded_again() {
    let mut pool = Pool {
        recorded: Some(planned()),
        writes: Some(0),
        ..Pool::default()
    };
    assert_eq!(asking(&mut pool, Question::Found).0, Answer::Never);
    // k3s founded; the power lost before the record was written.
    let (answer, said, failed) = asking(&mut pool, Question::Founded);
    assert!(matches!(answer, Answer::Unknown(_)), "{answer:?}");
    assert!(failed, "the record not written fails the act");
    assert_eq!(said, [(Priority::Error, "dataset-record-not-written")]);
    assert_eq!(stage(&pool), Some(Stage::Planned));
    // The next start: etcd's data there, k3s starts from them -- nothing
    // asked of founding -- and the entry is recorded then.
    pool.writes = None;
    assert_eq!(asking(&mut pool, Question::Founded).0, Answer::Recorded);
    assert_eq!(stage(&pool), Some(Stage::Made));
    // etcd's data lost since: never founded again.
    assert_eq!(asking(&mut pool, Question::Found).0, Answer::Founded);
    assert_eq!(asking(&mut pool, Question::Founded).0, Answer::Kept);
    assert_eq!(stage(&pool), Some(Stage::Made));
}

/// Verifies: D-20261225-0413-3. Technique: decision table over etcd's
/// member directory (there, not there, not told) under a planned entry,
/// told `founded` -- by k3s's unit once etcd is up, or by any process that
/// reaches the socket before any founding. Oracle: the review of madeonce,
/// finding 4 (a word from any root peer must not record the founding), and
/// the brief's item 1: only a member whose etcd keeps its data is recorded
/// founded; the word alone records nothing, the entry stays planned and
/// the founder may still found.
#[test]
fn founded_is_recorded_only_where_etcd_keeps_its_member_directory_never_on_the_word() {
    for (member, wanted, said) in [
        (
            Ok(true),
            Answer::Recorded,
            vec![(Priority::Info, "thing-made")],
        ),
        (
            Ok(false),
            Answer::Unfounded,
            vec![(Priority::Error, "thing-not-made")],
        ),
        (
            Err("permission denied".to_owned()),
            Answer::Unknown(String::new()),
            Vec::new(),
        ),
    ] {
        let mut pool = Pool {
            recorded: Some(planned()),
            member: member.clone(),
            ..Pool::default()
        };
        let (answer, told, failed) = asking(&mut pool, Question::Founded);
        match &wanted {
            Answer::Unknown(_) => assert!(
                matches!(&answer, Answer::Unknown(why) if why.contains("permission denied")),
                "{answer:?}"
            ),
            _ => assert_eq!(answer, wanted, "{member:?}"),
        }
        assert_eq!((told, failed), (said, false), "{member:?}");
        if wanted == Answer::Recorded {
            assert_eq!(stage(&pool), Some(Stage::Made));
        } else {
            // Nothing recorded: the founder that asks next may found.
            assert_eq!(stage(&pool), Some(Stage::Planned), "{member:?}");
            assert_eq!(asking(&mut pool, Question::Found).0, Answer::Never);
        }
    }
    // Asked whether it may found, the act reads no directory: k3s holds
    // none then, by the question's own precondition.
    let mut pool = Pool {
        recorded: Some(planned()),
        member: Err("never asked".to_owned()),
        ..Pool::default()
    };
    assert_eq!(asking(&mut pool, Question::Found).0, Answer::Never);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: D-20261225-0413-3. Technique: property, every sequence
    /// of questions and cut writes over a record planned at the creation.
    /// Oracle: the brief's item 0 -- the record's three states, and the
    /// founding allowed only while the entry is planned: once any question
    /// was answered `recorded`, no later `found` is answered `never`.
    #[test]
    fn once_recorded_a_founding_is_never_allowed_again(
        steps in proptest::collection::vec((any::<bool>(), any::<bool>()), 1..12),
    ) {
        let mut pool = Pool { recorded: Some(planned()), ..Pool::default() };
        let mut recorded = false;
        for (founded, cut) in steps {
            pool.writes = cut.then_some(0);
            let question = if founded { Question::Founded } else { Question::Found };
            let (answer, _, _) = asking(&mut pool, question);
            match answer {
                Answer::Recorded => recorded = true,
                Answer::Never => prop_assert!(!recorded),
                _ => {}
            }
            prop_assert_eq!(stage(&pool) == Some(Stage::Made), recorded);
        }
    }
}

/// Verifies: D-20261225-0413-3. Technique: equivalence partitioning of
/// the words, both ways. Oracle: the act's grammar -- one word asked, one
/// answered, a line each; anything else no question and no answer.
#[test]
fn each_question_and_answer_reads_back_as_it_is_said_and_nothing_else_does() {
    for question in [Question::Found, Question::Founded] {
        assert_eq!(
            Question::of(&format!("{}\n", question.said())),
            Some(question)
        );
        assert_eq!(Question::of(question.said()), Some(question));
    }
    for refused in ["", "make", "found\n\n", "FOUND", "found now"] {
        assert_eq!(Question::of(refused), None, "{refused:?}");
    }
    for answer in [
        Answer::Never,
        Answer::Founded,
        Answer::Recorded,
        Answer::Kept,
        Answer::Unfounded,
        Answer::Unknown("why".to_owned()),
    ] {
        assert_eq!(Answer::of(&format!("{}\n", answer.said())), Some(answer));
    }
    for refused in ["", "yes", "unknown", "made"] {
        assert_eq!(Answer::of(refused), None, "{refused:?}");
    }
    assert_eq!(
        question(&b"founded\n"[..]).expect("read"),
        Some(Question::Founded)
    );
    assert_eq!(question(&b"nothing"[..]).expect("read"), None);
}

/// Verifies: D-20261225-0413-3. Technique: integration over a real Unix
/// socket, the act's side served by a thread as an instance of it serves a
/// connection, and a socket nobody listens at. Oracle: the act's grammar --
/// the question arrives whole, the answer is read whole; a socket that is
/// not there is no answer, never a founding.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server, standing for the instance of the pools' act systemd starts \
              for each connection"
)]
fn a_question_crosses_a_real_socket_and_a_missing_act_is_no_answer() {
    let directory = tempfile::tempdir().expect("a directory");
    let socket = directory.path().join("socket");
    let listener = listening(&socket);
    let served = std::thread::spawn(move || {
        let mut connection = next_connection(&listener);
        let asked = question(&mut connection).expect("read");
        std::io::Write::write_all(&mut connection, b"never\n").expect("answered");
        asked
    });
    assert_eq!(
        asked(&socket, Question::Found).expect("answered"),
        Answer::Never
    );
    assert_eq!(served.join().expect("served"), Some(Question::Found));
    let nobody = directory.path().join("nobody");
    assert!(matches!(
        asked(&nobody, Question::Found),
        Err(Unanswered::Unreached { .. })
    ));
    let listener = listening(&socket.with_extension("other"));
    let served = std::thread::spawn(move || {
        let mut connection = next_connection(&listener);
        let _ = question(&mut connection);
        std::io::Write::write_all(&mut connection, b"perhaps\n").expect("answered");
    });
    assert!(matches!(
        asked(&socket.with_extension("other"), Question::Founded),
        Err(Unanswered::Unread(text)) if text == "perhaps\n"
    ));
    served.join().expect("served");
}

/// A socket at `socket`, listening, its connections taken as they come
/// (`next_connection`).
fn listening(socket: &std::path::Path) -> UnixListener {
    let listener = UnixListener::bind(socket).expect("bound");
    listener.set_nonblocking(true).expect("taken as they come");
    listener
}

/// The next connection to `listener`, waited for within an answer's time
/// and taken by atomos-serving's one accept (decision 0381).
fn next_connection(listener: &UnixListener) -> UnixStream {
    assert!(
        atomos_testkit::peers::readable(listener, Timeout::Answer),
        "no connection came"
    );
    atomos_serving::accepting::Listener::accept_stream(listener)
        .expect("accepted")
        .expect("a connection waits")
}
