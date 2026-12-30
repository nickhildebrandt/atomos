// SPDX-License-Identifier: Apache-2.0

//! A round its test daemon held open as the test cut the machine's power
//! (docs/boot/testd.md, "Its transcript"; `atomos_test_answer::lost`): the
//! test's own end where the record keeps the harness's word that it ended
//! the machine there, and a transcript that stops within its round --
//! fewer answers than the round's, none saying which are missing --
//! without it. Live, on a machine whose daemon waits for the host; the
//! harness's own unit test holds the same rule over a transcript written
//! by hand (`a_dropped_machine_leaves_its_open_round_red_and_one_whose_power_was_cut_does_not`,
//! atomos-testkit).

use std::path::Path;

use atomos_test_answer::{lost, transcript};
use atomos_testkit::evidence::{
    CONSOLE_CUT, ENDED_BY_THE_TEST, KEPT_TRANSCRIPTS, kept_at, kept_transcript,
};
use atomos_testkit::qemu::{deferred, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::pooled::{pooled_built, pooled_started_as};
use crate::acceptance::router::DEFERRING;

/// Each transcript the record at `record` keeps, by its number in the
/// record, judged as the CI's claims job judges a kept record
/// (atomos-claims's `claims`, which this target does not link): its lines as
/// the record keeps them, the line where the record cut one left out, held
/// by the one rule (`lost::stopped`) to the words its `ended` holds of that
/// number -- none where the record keeps no `ended`.
///
/// # Panics
///
/// Where the record cannot be read: its transcripts, a transcript that is
/// no gzip or is not numbered, or an `ended` that holds a line that is no
/// word.
fn kept_transcripts_judged(record: &Path) -> Vec<(usize, Result<(), lost::Unended>)> {
    let words = match std::fs::read_to_string(record.join(ENDED_BY_THE_TEST)) {
        Ok(said) => lost::read_numbered(&said)
            .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!(
            "{} could not be read: {}",
            record.join(ENDED_BY_THE_TEST).display(),
            atomos_error::said(&error)
        ),
    };
    let transcripts = record.join(KEPT_TRANSCRIPTS);
    let mut judged = Vec::new();
    for entry in std::fs::read_dir(&transcripts).expect("the record's transcripts") {
        let file = entry.expect("a transcript").path();
        // `<number>-<where>.gz`, numbered as `claims` numbers them.
        let number: usize = file
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.split_once('-'))
            .and_then(|(number, _)| number.parse().ok())
            .unwrap_or_else(|| panic!("{} is not numbered", file.display()));
        let said =
            kept_transcript(&file).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let lines: Vec<&str> = transcript::lines(&said)
            .filter(|line| !line.starts_with(CONSOLE_CUT))
            .collect();
        let of_it = words
            .iter()
            .filter(|(numbered, _)| *numbered == number)
            .map(|(_, word)| word);
        judged.push((
            number,
            lost::stopped(lines.len(), lines.iter().copied(), of_it),
        ));
    }
    judged.sort_by_key(|(number, _)| *number);
    judged
}

/// Verifies: REQ-TEST-893. Technique: fault-injection -- the machine's
/// power cut while its daemon's round is open, waiting for the host's
/// `ask`, which never comes. Oracle: specification
/// (`atomos_test_answer::lost`'s strict rule over the kept record: the
/// harness's word that it ended the machine accounts for the round left
/// open, and without the record's `ended` the transcript stops within its
/// round, red).
#[test]
fn a_round_open_as_the_power_is_cut_is_accepted_with_the_test_s_word_and_refused_without() {
    let at = workspace();
    let own = pooled_built(&at);
    // Its start's round deferred until its line asks it: the daemon says
    // so, and waits for an `ask` the test never sends.
    let (machine, _port) = pooled_started_as(&at, &at, &own, (None, &[deferred()]));
    let said = machine.until(&[DEFERRING], Timeout::Boot.duration());
    let held: Vec<&str> = transcript::lines(said.transcript().as_str()).collect();
    assert_eq!(
        lost::unended(held.iter().copied()),
        Some(lost::Open { round: None }),
        "the start's round is not open as the power is cut: {held:?}"
    );
    machine.cut_power();
    // The record kept as the harness keeps every test's, once its
    // workspace is given back.
    let test = std::thread::current()
        .name()
        .expect("a test's own thread, named for it")
        .to_owned();
    drop(at);
    let record = kept_at(&test).unwrap_or_else(|unkept| panic!("{}", atomos_error::said(&unkept)));

    let words = std::fs::read_to_string(record.join(ENDED_BY_THE_TEST)).expect("its ended");
    let words = lost::read_numbered(&words).expect("its words");
    let worded = kept_transcripts_judged(&record);
    assert!(
        worded.iter().any(|(number, _)| words
            .iter()
            .any(|(numbered, word)| numbered == number && word.open && word.round.is_none())),
        "no word of the round open as the power was cut: {words:?} beside {worded:?}"
    );
    assert!(
        worded.iter().all(|(_, judged)| judged.is_ok()),
        "the record with the test's word is refused: {worded:?}"
    );

    // The same record without its `ended` -- a copy: the record itself is
    // the CI's claims job's to judge.
    let unworded = tempfile::Builder::new()
        .prefix("atomos-ended-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let copied = unworded.path().join(KEPT_TRANSCRIPTS);
    std::fs::create_dir(&copied).expect("its transcripts");
    for entry in std::fs::read_dir(record.join(KEPT_TRANSCRIPTS)).expect("the transcripts") {
        let file = entry.expect("a transcript").path();
        std::fs::copy(&file, copied.join(file.file_name().expect("named"))).expect("copied");
    }
    let refused = kept_transcripts_judged(unworded.path());
    let numbers = |judged: &[(usize, Result<(), lost::Unended>)]| -> Vec<usize> {
        judged.iter().map(|(number, _)| *number).collect()
    };
    assert_eq!(numbers(&refused), numbers(&worded), "the same transcripts");
    assert!(
        refused.iter().any(|(number, judged)| {
            *judged == Err(lost::Unended::Unsummed)
                && words.iter().any(|(numbered, _)| numbered == number)
        }),
        "the round left open is not refused without the test's word: {refused:?}"
    );
}
