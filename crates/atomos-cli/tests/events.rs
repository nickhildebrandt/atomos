// SPDX-License-Identifier: Apache-2.0

//! The command's display as the process's listener (`atomos_cli::events`),
//! in a test binary of its own: it is set once per process, and every
//! thread without a listener of its own tells it what is said there.

use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName, LibraryPlace};
use atomos_journal::event::EVERY;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::Message;
use atomos_journal::message::build::{FILE_ATTRIBUTE_LEFT_OUT, PLAN_COUNTED, STAGE_OVERRAN};
use atomos_output::Output;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The field each line of [`SAID`] is said with.
const STEP: FieldName = FieldName::new("ATOMOS_STEP");

/// A line said through the build side's events, with the field [`STEP`].
type Say = fn(&str);

/// One line of each priority the build side says (decision 0023 as amended
/// 2026-12-28), each with the word `--verbose` shows it under, the message
/// of the catalogue it is an instance of -- none for the debug line, whose
/// text is a constant (decision 0352) --, its text and the event that says
/// it; the notice of two lines, which the display lays out under each other
/// and the journal's text prefixes each.
const SAID: [(Priority, &str, Option<&Message>, &str, Say); 4] = [
    (
        Priority::Error,
        "error",
        Some(&STAGE_OVERRAN),
        "a stage overran its bound",
        |text| {
            atomos_journal::event!(Error, &STAGE_OVERRAN, fields = &[(STEP, "apt")], "{text}");
        },
    ),
    (
        Priority::Notice,
        "info",
        Some(&FILE_ATTRIBUTE_LEFT_OUT),
        "a notice\nof two lines",
        |text| {
            atomos_journal::event!(
                Notice,
                &FILE_ATTRIBUTE_LEFT_OUT,
                fields = &[(STEP, "apt")],
                "{text}"
            );
        },
    ),
    (
        Priority::Info,
        "info",
        Some(&PLAN_COUNTED),
        "the plan: 3 step(s)",
        |text| {
            atomos_journal::event!(Info, &PLAN_COUNTED, fields = &[(STEP, "apt")], "{text}");
        },
    ),
    (EVERY, "debug", None, "a step planned", |_| {
        atomos_journal::event!(Debug, fields = &[(STEP, "apt")], "a step planned");
    }),
];

/// The variable that makes this test's process the one that says
/// [`SAID`] through a display, as `atomos -v` binds one.
const SHOWN: &str = "ATOMOS_TEST_EVENTS_SHOWN";

/// Verifies: REQ-OUT-6. Technique: scenario. Oracle: specification -- once
/// the display listens, every thread of the process is heard down to
/// debugging, and a span of information said on another thread is timed
/// in the command's timeline; a second display that asks is no error.
#[test]
fn the_display_listens_for_every_thread_of_the_process() {
    assert!(
        !atomos_journal::event::heard(Priority::Emergency),
        "nobody listens before"
    );
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("timeline.json");
    let (output, _kept) = Output::kept(false);
    output.timed_into(&path).expect("made");
    atomos_cli::events::listen(&output);
    atomos_cli::events::listen(&Output::kept(false).0);
    assert!(atomos_journal::event::heard(EVERY));
    std::thread::spawn(|| {
        assert!(
            atomos_journal::event::heard(EVERY),
            "another thread is heard too"
        );
        drop(atomos_journal::span!(Info, "resolve"));
    })
    .join()
    .expect("said");
    drop(output);
    let read = std::fs::read_to_string(&path).expect("the timeline");
    assert!(read.contains(r#""name":"resolve""#), "{read}");
}

/// What standard error shows of the entry whose line, after its head --
/// when, `word`, `events` --, starts with `first`: that line's message and
/// each line laid out under it, as it stands there.
fn on_standard_error(lines: &[&str], word: &str, first: &str) -> Vec<String> {
    let at = lines
        .iter()
        .position(|line| {
            let mut words = line.split_whitespace();
            let when = words.next().unwrap_or_default();
            when.parse::<f64>().is_ok()
                && words.next() == Some(word)
                && words.next() == Some("events")
                && words.collect::<Vec<_>>().join(" ").starts_with(first)
        })
        .unwrap_or_else(|| panic!("no line {word} {first:?} in {lines:#?}"));
    let head = lines[at].find(" events").expect("the part") + " events".len();
    let message = lines[at][head..].trim_start();
    let indent = lines[at].len() - message.len();
    std::iter::once(message.to_owned())
        .chain(
            lines[at + 1..]
                .iter()
                .take_while(|line| line.len() > indent && line[..indent].trim().is_empty())
                .map(|line| line[indent..].to_owned()),
        )
        .collect()
}

/// Verifies: REQ-OUT-6. Technique: scenario, over the priorities the build
/// side says. Oracle: reference -- the journal's text of the same entry
/// (`Entry::text`). A process whose display listens as `atomos -v`'s does
/// (`atomos_cli::events::listen` over `Output::new(true)`, the binary's two
/// calls) says one line of each priority, with a field; what its standard
/// error shows of each is what a person sees: the word of the priority,
/// and the journal's text of that entry line by line without its prefix,
/// the field after its last line. The process is this test's own, started
/// again: the real `atomos` says lines at the priorities of information and
/// of debugging alone where a test can make it say any without a build.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the process started again is a program of its own: it makes the process's one display, whose standard error the test reads (CONTRIBUTING.md §6b, ci/owners.tsv)"
)]
fn what_atomos_v_shows_of_each_priority_is_the_journal_s_text_of_it() {
    if std::env::var_os(SHOWN).is_some() {
        atomos_cli::events::listen(&Output::new(true));
        for (_, _, _, text, say) in SAID {
            say(text);
        }
        return;
    }
    let ran = Run::new(std::env::current_exe().expect("this test's binary"))
        .args([
            "--exact",
            "what_atomos_v_shows_of_each_priority_is_the_journal_s_text_of_it",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(SHOWN, "1")
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let stderr = String::from_utf8_lossy(&ran.stderr);
    assert!(ran.status.success(), "{}: {stderr}", ran.status);
    let lines: Vec<&str> = stderr.lines().collect();
    for (priority, word, message, text, _) in SAID {
        let fields = [Field::new(STEP, &Technical("apt"))];
        // An entry of no catalogue's message, as the debug line is: its
        // place, which its text does not show, aside.
        let journal = match message {
            Some(message) => Entry::new(priority, message, text),
            None => Entry::library(priority, text, LibraryPlace::default()),
        }
        .with(&fields)
        .text();
        // The prefix of the priority's level, `<N>`, as the journal's text
        // begins each of its lines: the level is the journal's own to write
        // (decision 0352).
        let prefix = &journal[..=journal.find('>').expect("the journal's prefix")];
        let mut expected: Vec<String> = journal
            .lines()
            .map(|line| {
                line.strip_prefix(prefix)
                    .expect("the journal's prefix")
                    .to_owned()
            })
            .collect();
        if let Some(last) = expected.last_mut() {
            last.push_str(" ATOMOS_STEP=apt");
        }
        assert_eq!(
            on_standard_error(&lines, word, &expected[0]),
            expected,
            "{stderr}"
        );
    }
}
