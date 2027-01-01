// SPDX-License-Identifier: Apache-2.0

//! A scanner's status: its state, its feeder's and its jobs, read from
//! what devices answer -- and refused where it is no status, whatever its
//! bytes.

mod common;

use atomos_escl::Malformed;
use atomos_escl::status::{Feeder, Job, State, Status, read};
use proptest::prelude::*;

use common::{PWG, SCAN};

/// A status holding `body`, its namespaces under prefixes of its own, as
/// devices choose them.
fn status_with(body: &str) -> String {
    common::document(
        "s",
        "p",
        "ScannerStatus",
        &format!("<p:Version>2.63</p:Version>{body}"),
    )
}

fn status_read(text: &str) -> Status {
    read(text.as_bytes()).unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

#[test]
fn a_status_is_read_with_its_feeder_and_its_jobs() {
    let read = status_read(&status_with(
        "<p:State>Processing</p:State><s:AdfState> ScannerAdfLoaded </s:AdfState><s:Jobs>\
         <s:JobInfo><p:JobUri>/eSCL/ScanJobs/1</p:JobUri><p:JobUuid>u</p:JobUuid><p:JobState>\
         Completed</p:JobState><p:JobStateReasons><p:JobStateReason>JobCompletedSuccessfully\
         </p:JobStateReason><p:JobStateReason>Other</p:JobStateReason></p:JobStateReasons>\
         </s:JobInfo><s:JobInfo><p:JobUri>/eSCL/ScanJobs/2</p:JobUri><p:JobState>Processing\
         </p:JobState></s:JobInfo></s:Jobs>",
    ));
    assert_eq!(
        read,
        Status {
            state: State::Processing,
            feeder: Some(Feeder::Loaded),
            jobs: vec![
                Job {
                    uri: "/eSCL/ScanJobs/1".to_owned(),
                    state: "Completed".to_owned(),
                    reasons: vec!["JobCompletedSuccessfully".to_owned(), "Other".to_owned()],
                },
                Job {
                    uri: "/eSCL/ScanJobs/2".to_owned(),
                    state: "Processing".to_owned(),
                    reasons: Vec::new(),
                },
            ],
        }
    );
    let idle = status_read(&status_with(
        "<p:State>Idle</p:State><s:AdfState></s:AdfState>",
    ));
    assert_eq!(
        (idle.state, idle.feeder, idle.jobs),
        (State::Idle, None, Vec::new())
    );
}

#[test]
fn every_state_is_read_by_its_word() {
    for (state, word) in [
        (State::Idle, "Idle"),
        (State::Processing, "Processing"),
        (State::Testing, "Testing"),
        (State::Stopped, "Stopped"),
        (State::Down, "Down"),
    ] {
        assert_eq!(state.word(), word);
        assert_eq!(
            status_read(&status_with(&format!("<p:State>{word}</p:State>"))).state,
            state
        );
    }
}

#[test]
fn a_feeders_state_is_read_from_its_word() {
    for (word, feeder) in [
        ("ScannerAdfLoaded", Feeder::Loaded),
        ("ScannerAdfEmpty", Feeder::Empty),
        ("ScannerAdfJam", Feeder::Jam),
        ("ScannerAdfMultipickDetected", Feeder::Jam),
        ("ScannerAdfDoorOpen", Feeder::Open),
        ("ScannerAdfHatchOpen", Feeder::Open),
        ("ScannerAdfMispick", Feeder::Mispick),
        (
            "ScannerAdfProcessing",
            Feeder::Other("ScannerAdfProcessing".to_owned()),
        ),
    ] {
        assert_eq!(Feeder::of(word), feeder, "{word}");
    }
}

#[test]
fn what_is_no_status_is_refused_and_named() {
    let refused = |text: &str| read(text.as_bytes()).expect_err("refused");
    assert!(matches!(
        refused(&status_with("")),
        Malformed::Missing {
            element: "pwg:State"
        }
    ));
    assert!(matches!(
        refused(&status_with("<p:State>Sleeping</p:State>")),
        Malformed::Invalid {
            element: "pwg:State"
        }
    ));
    let job = |info: &str| {
        status_with(&format!(
            "<p:State>Idle</p:State><s:Jobs><s:JobInfo>{info}</s:JobInfo></s:Jobs>"
        ))
    };
    assert!(matches!(
        refused(&job("<p:JobState>Completed</p:JobState>")),
        Malformed::Missing {
            element: "pwg:JobUri"
        }
    ));
    assert!(matches!(
        refused(&job("<p:JobUri>/a</p:JobUri><p:JobState> </p:JobState>")),
        Malformed::Missing {
            element: "pwg:JobState"
        }
    ));
    assert!(matches!(
        refused(&format!(
            "<s:ScannerCapabilities xmlns:s=\"{SCAN}\" xmlns:p=\"{PWG}\"/>"
        )),
        Malformed::Unexpected {
            expected: "scan:ScannerStatus"
        }
    ));
    assert!(matches!(
        refused("<a>"),
        Malformed::Document(atomos_xml::Error {
            why: atomos_xml::Refused::Malformed(atomos_xml::Malformed::Unended),
            ..
        })
    ));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn reading_any_bytes_ends_in_a_status_or_a_refusal(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = read(&bytes);
    }

    #[test]
    fn any_state_and_feeders_word_is_read_back(state in 0..5_usize, feeder in "[A-Za-z]{1,30}") {
        let state = [State::Idle, State::Processing, State::Testing, State::Stopped, State::Down][state];
        let read = status_read(&status_with(&format!(
            "<p:State>{}</p:State><s:AdfState>{feeder}</s:AdfState>",
            state.word()
        )));
        prop_assert_eq!(read.state, state);
        prop_assert_eq!(read.feeder, Some(Feeder::of(&feeder)));
    }
}
