// SPDX-License-Identifier: Apache-2.0

//! What a daemon says, told a line per claim as each answer arrives and counted
//! across a boot; and the operator's tests left to the prober, asked once each
//! (Q-186).

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Error, bail};
use atomos_output::{Outcome, Output};
use atomos_test_world::answer::Speaker;

use super::breaking::A_TEST;
use super::connections::Windows;
use super::record::Listening;
use super::report::{Answer, Broken};
use super::running::WIRES;
use super::{Carried, OPERATOR_TESTS, Told, qemu, report};

/// The step that asks the operator's tests.
const ASKING_THE_OPERATOR_S: &str = "Ask the prober the operator's tests it asks, once each";

/// The step that asks the operator's tests the image leaves to the prober,
/// where a prober runs and the image carries any of the operator's tests.
pub(super) fn operators_step(
    route: &atomos_output::Route,
    carried: &Carried,
    prober: Option<&qemu::Machine<'_>>,
) -> Option<usize> {
    prober
        .filter(|_| report::tests_in(&carried.claims))
        .map(|_| route.add_timed(ASKING_THE_OPERATOR_S, OPERATOR_TESTS))
}

/// A telling of what the prober answers.
type ByTheProber<'a> = Telling<'a, fn(&str) -> Option<Told>>;

/// How the operator's tests asked once on the prober's line are told and
/// kept: at the first boot, counted with the boot's claims, heard by the
/// run's record where one listens, and drawn into the windows of the
/// captures the run keeps; on the breaking run, none of these.
pub(super) struct Asking<'a> {
    /// How many claims of how many are told, where they are counted.
    counting: Option<&'a Counting>,
    /// The run's record, where a report is asked for.
    listening: Option<Listening<'a>>,
    /// Where the captures of the machine's cards stood around each test.
    windows: Option<&'a mut Windows>,
}

impl<'a> Asking<'a> {
    /// The first boot's: each test counted by `counting`, heard by
    /// `listening` and drawn into `windows`.
    pub(super) fn first(
        counting: &'a Counting,
        listening: Option<Listening<'a>>,
        windows: &'a mut Windows,
    ) -> Self {
        Self {
            counting: Some(counting),
            listening,
            windows: Some(windows),
        }
    }

    /// The breaking run's: the tests asked as at the first boot, and none
    /// counted, heard or drawn.
    pub(super) fn again() -> Self {
        Self {
            counting: None,
            listening: None,
            windows: None,
        }
    }

    /// The telling of the prober's answers on `output` this asks for, and
    /// the windows the tests are drawn into, where any are.
    fn told(self, output: &'a Output) -> (ByTheProber<'a>, Option<&'a mut Windows>) {
        let by_the_prober: fn(&str) -> Option<Told> = |line| answer_told(line, Speaker::Prober);
        let telling = Telling::new(output, by_the_prober).listened(self.listening);
        let telling = match self.counting {
            Some(counting) => telling.counted(counting),
            None => telling,
        };
        (telling, self.windows)
    }
}

/// The operator's tests the image's daemon left to the prober (Q-186),
/// asked on the prober's line once each -- now that the machine has answered
/// for itself, which is when it has come up: the lines the prober answered
/// them with, each told as it comes, and, as `asking` says, counted, heard
/// and drawn into the windows of the machine's captures.
pub(super) fn asked_once<'a>(
    output: &'a Output,
    prober: &mut qemu::Running,
    image_said: &str,
    asking: Asking<'a>,
) -> Result<String, Error> {
    let (mut telling, mut windows) = asking.told(output);
    let mut said = String::new();
    for id in report::left_to_the_prober(image_said) {
        let line = Windows::around_any(windows.as_deref_mut(), &id, || {
            prober.told(&format!("ask {id}"), A_TEST, |line| {
                report::answered(line, Speaker::Prober).is_some_and(|claim| claim.id == id)
            })
        })?;
        said.push_str(&line);
        said.push('\n');
        telling.heard(&said);
    }
    Ok(said)
}

/// What a daemon says, told a line per claim as each answer arrives (round
/// 14's proposals for the user's side): what holds, what does not and why,
/// what is not built -- or, on a run that breaks them, how each came out of
/// being broken. The summary at the end is the whole of it again.
pub(super) struct Telling<'a, F> {
    output: &'a Output,
    /// What one line of the daemon's tells, if anything.
    told_by: F,
    /// How much of what it said has been read: whole lines, up to here.
    read: usize,
    /// Each claim's answer as it was told, so that a line the journal says
    /// again is told once -- and a claim answered again, differently, is
    /// told again.
    told: BTreeMap<String, (Outcome, String)>,
    /// How many of how many are told, where they are counted.
    counting: Option<&'a Counting>,
    /// The run's record, which hears each line told as it is, where a
    /// report is asked for.
    listening: Option<Listening<'a>>,
}

/// How many claims of how many are told, across every telling of one boot
/// (round 15's 3.2): each the first time it is told.
pub(super) struct Counting {
    told: std::cell::Cell<usize>,
    of: usize,
}

impl Counting {
    /// None told yet of `of`, which is said: each claim as it is answered.
    pub(super) fn said(output: &Output, of: usize) -> Self {
        Self::saying(output, of, "answered")
    }

    /// None told yet of `of`, which is said: each claim as it is `done`.
    pub(super) fn saying(output: &Output, of: usize, done: &str) -> Self {
        output.note(&format!("{of} claims, each said as it is {done}"));
        Self {
            told: std::cell::Cell::new(0),
            of,
        }
    }

    /// `what`, told as the next of how many there are.
    pub(super) fn next(&self, what: &str) -> String {
        self.told.set(self.told.get() + 1);
        format!("{what} {} of {}", self.told.get(), self.of)
    }
}

/// How many claims the machines answer of what `carried` claims (round
/// 15's 3.2): every one but those `left` out and those the run answers
/// itself -- what crossed the wires, and each file the build wrote.
pub(super) fn answered_by_the_machines(
    carried: &Carried,
    left: &BTreeMap<String, String>,
) -> usize {
    carried
        .claims
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|fields| {
            fields
                .first()
                .is_some_and(|id| !left.contains_key(*id) && *id != WIRES)
                && fields.get(3) != Some(&"artefact")
        })
        .count()
}

impl<'a, F: Fn(&str) -> Option<Told>> Telling<'a, F> {
    /// A telling on `output`, each line of what a daemon says read by `told_by`.
    pub(super) fn new(output: &'a Output, told_by: F) -> Self {
        Self {
            output,
            told_by,
            read: 0,
            told: BTreeMap::new(),
            counting: None,
            listening: None,
        }
    }

    /// This, each claim told the first time with how many of how many it is.
    pub(super) fn counted(self, counting: &'a Counting) -> Self {
        Self {
            counting: Some(counting),
            ..self
        }
    }

    /// This, each line it tells heard by the run's record too, where
    /// `listening`.
    pub(super) fn listened(self, listening: Option<Listening<'a>>) -> Self {
        Self { listening, ..self }
    }

    /// Tell what is new in `said`, all the daemon has said so far.
    pub(super) fn heard(&mut self, said: &str) {
        let whole = said.rfind('\n').map_or(0, |end| end + 1);
        for line in said.get(self.read..whole).unwrap_or_default().lines() {
            let Some(told) = (self.told_by)(line) else {
                continue;
            };
            let now = (told.outcome, told.why);
            if self.told.get(&told.id) == Some(&now) {
                continue;
            }
            if let Some(listening) = &self.listening {
                listening.heard(line);
            }
            let what = match self.counting {
                Some(counting) if !self.told.contains_key(&told.id) => counting.next(&told.what),
                _ => told.what,
            };
            self.output.outcome(now.0, &what, &now.1);
            self.told.insert(told.id, now);
        }
        self.read = self.read.max(whole);
    }
}

/// A telling on `output` of `speaker`'s answers, each counted by
/// `counting` and heard by `listening`, where a report is asked for.
pub(super) fn answers_of<'a>(
    output: &'a Output,
    speaker: Speaker,
    (counting, listening): (&'a Counting, Option<Listening<'a>>),
) -> Telling<'a, impl Fn(&str) -> Option<Told>> {
    Telling::new(output, move |line: &str| answer_told(line, speaker))
        .counted(counting)
        .listened(listening)
}

/// What a line of `speaker`'s answers tells: a claim not asked there is told
/// by whoever asks it.
pub(super) fn answer_told(line: &str, speaker: Speaker) -> Option<Told> {
    let claim = report::answered(line, speaker)?;
    let (outcome, why) = match claim.answer {
        Answer::Held => (Outcome::Held, String::new()),
        Answer::Failed(why) => (Outcome::Failed, why),
        Answer::Unbuilt(why) => (Outcome::Unbuilt, why),
        Answer::Unasked(_) => return None,
    };
    Some(Told {
        what: format!("{} [{}]", claim.id, claim.origin),
        id: claim.id,
        outcome,
        why,
    })
}

/// What a line of the breaking run tells (Q-230): a claim that failed while
/// broken and held again once mended is as it should be, and says why it
/// failed while broken.
pub(super) fn broken_told(line: &str) -> Option<Told> {
    let claim = report::broken(line)?;
    let (outcome, why) = match claim.broken {
        Broken::Failed(why) => (Outcome::Held, why),
        Broken::Held(why) | Broken::Unmended(why) => (Outcome::Failed, why),
        Broken::None(why) => (Outcome::Unbuilt, why),
    };
    Some(Told {
        what: format!("{} [{}]", claim.id, claim.origin),
        id: claim.id,
        outcome,
        why,
    })
}

/// [`last_said`], for a round of the machine's own that ends in its summary,
/// and the round held to it ([`qemu::Running::whole`]): where lines were
/// lost on the console, what it said and the round its daemon says again on
/// its line, which `done` is asked of as well, so that what it tells is
/// told of the answers the console lost too.
///
/// # Errors
///
/// As [`last_said`] and [`qemu::Running::whole`].
pub(super) fn last_round(
    (running, output): (&mut qemu::Running, &Output),
    machine: &str,
    waiting_for: &str,
    patience: Duration,
    prefix: &str,
    mut done: impl FnMut(&str) -> bool,
) -> Result<String, Error> {
    let said = last_said(running, machine, waiting_for, patience, prefix, &mut done)?;
    let said = running.whole(output, said)?;
    done(&said);
    Ok(said)
}

/// Wait until a machine's daemon has said what `done` looks for -- or that it
/// can ask nothing, which ends what it says as surely and is an error. `done`
/// is asked of all it has said each time it has said more.
pub(super) fn last_said(
    running: &mut qemu::Running,
    machine: &str,
    waiting_for: &str,
    patience: Duration,
    prefix: &str,
    mut done: impl FnMut(&str) -> bool,
) -> Result<String, Error> {
    let said = running.until(waiting_for, patience, |said| {
        done(said) || report::could_not(said, prefix).is_some()
    })?;
    match report::could_not(&said, prefix) {
        Some(why) => bail!("{machine} could ask nothing: {why}"),
        None => Ok(said),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_test_world::answer::Speaker;
    use atomos_testkit::timeout::Timeout;

    #[test]
    fn a_machine_s_round_whole_on_its_console_is_taken_from_it_and_told_once_more() {
        // Technique: interface test against a stand-in machine whose console
        // holds a round that adds up to its summary. Oracle: the console's
        // text as it is, and `done` asked of it once more after the wait.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-round-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let round = "[    0.000000] Secure boot enabled\nTESTD ok a:one [a:1]\n\
            TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
        std::fs::write(at.join("serial.log"), round).expect("what it said");
        let mut running =
            super::super::qemu::tests::running_on_a_stand_in(at, at.join("serial.log"));
        let output = atomos_output::Output::new(false);
        let mut asked = Vec::new();
        let said = super::last_round(
            (&mut running, &output),
            "gw",
            "the summary of its answers",
            Timeout::Answer.duration(),
            "TESTD ",
            |said| {
                asked.push(said.to_owned());
                super::report::summed_up(said, "TESTD ")
            },
        )
        .expect("its round");
        assert_eq!(said, round);
        assert_eq!(asked.last().map(String::as_str), Some(round));
        assert!(asked.len() >= 2, "asked once more of the round: {asked:?}");
    }

    #[test]
    fn each_claim_is_counted_once_as_it_is_first_told() {
        // Round 15's 3.2: each claim told with how many of how many it is,
        // once -- a line the journal says again is no claim more, and a claim
        // answered again, differently, is told again but not counted again.
        let output = atomos_output::Output::new(false);
        let counting = super::Counting::said(&output, 3);
        let mut telling = super::Telling::new(&output, |line: &str| {
            super::answer_told(line, Speaker::Machine)
        })
        .counted(&counting);
        telling.heard("TESTD ok a:one [a:1]\nTESTD ok a:two [a:2]\nTESTD ok a:one [a:1]\n");
        assert_eq!(counting.told.get(), 2);
        telling.heard(
            "TESTD ok a:one [a:1]\nTESTD ok a:two [a:2]\nTESTD ok a:one [a:1]\nTESTD failed \
             a:two [a:2]\tno\nTESTD ok a:three [a:3]\n",
        );
        assert_eq!(counting.told.get(), 3);
    }

    #[test]
    fn the_first_boot_s_tests_are_counted_and_drawn_and_the_breaking_run_s_neither() {
        // Technique: partition -- the first boot and the breaking run.
        // Oracle: round 15's 3.2 (each claim counted once as it is told)
        // and decision 0277 §9 (the first boot's tests drawn into the
        // windows of its captures; the breaking run's not).
        let output = atomos_output::Output::new(false);
        let counting = super::Counting::said(&output, 2);
        let mut windows = super::Windows::default();
        let (mut telling, drawn) =
            super::Asking::first(&counting, None, &mut windows).told(&output);
        telling.heard("TESTD probed ok tests:web [tests:1]\n");
        assert_eq!(counting.told.get(), 1);
        assert!(drawn.is_some());
        let (mut telling, drawn) = super::Asking::again().told(&output);
        telling.heard("TESTD probed ok tests:mail [tests:2]\n");
        assert_eq!(counting.told.get(), 1);
        assert!(drawn.is_none() && telling.counting.is_none() && telling.listening.is_none());
    }

    #[test]
    fn each_line_told_is_heard_by_the_run_s_record_once() {
        // Technique: a repeated input. Oracle: decision 0277 §6 -- each
        // claim streamed as it is answered, a line said again no attempt
        // more.
        let output = atomos_output::Output::new(false);
        let run = tempfile::Builder::new()
            .prefix("atomos-telling-")
            .tempdir()
            .expect("a directory of the test's own");
        let subject = crate::testing::record::Subject::new(
            "gw",
            (std::path::Path::new("gw.efi"), None, None),
            run.path(),
        );
        let file = run.path().join("events.jsonl");
        let recording = crate::testing::record::Recording::new(
            &[crate::command_line::arguments::Report {
                format: crate::command_line::arguments::ReportFormat::Events,
                file: file.clone(),
            }],
            std::time::SystemTime::now(),
        )
        .expect("begun");
        let kinds = std::collections::BTreeMap::new();
        let counting = super::Counting::said(&output, 2);
        let listening = Some(crate::testing::record::Listening {
            recording: &recording,
            subject: &subject,
            phase: crate::testing::record::Phase::First,
            kinds: &kinds,
        });
        let mut telling = super::answers_of(&output, Speaker::Machine, (&counting, listening));
        telling.heard("TESTD ok a:one [a:1]\nTESTD ok a:one [a:1]\nTESTD ok a:two [a:2]\n");
        let stream = std::fs::read_to_string(&file).expect("written");
        assert_eq!(stream.matches("\"event\":\"attempt.finished\"").count(), 2);
        assert_eq!(counting.told.get(), 2);
    }

    #[test]
    fn each_claim_broken_is_counted_once_wherever_it_was_broken() {
        // The breaking run counts what the prober broke from the networks
        // and what the image broke inside as one: each once, as it is told.
        let output = atomos_output::Output::new(false);
        let counting = super::Counting::saying(&output, 3, "broken");
        assert_eq!(counting.next("a:one [a:1]"), "a:one [a:1] 1 of 3");
        let mut telling = super::Telling::new(&output, super::broken_told).counted(&counting);
        telling.heard(
            "TESTD broken failed a:two [a:2]\nTESTD broken held a:three [a:3]\tit held\n\
             TESTD broken failed a:two [a:2]\n",
        );
        assert_eq!(counting.told.get(), 3);
    }

    #[test]
    fn a_claim_that_failed_while_broken_is_told_with_why() {
        use atomos_output::Outcome;
        let told = super::broken_told(
            "[ 39.0] TESTD broken failed a:two [a:2]\tnothing in /etc/hostname matched \"gw\"",
        )
        .expect("a line of the breaking run");
        assert_eq!(
            (told.what.as_str(), told.outcome, told.why.as_str()),
            (
                "a:two [a:2]",
                Outcome::Held,
                "nothing in /etc/hostname matched \"gw\""
            )
        );
        // And without a reason, as an older daemon says it, nothing beside it.
        let told = super::broken_told("TESTD broken failed a:two [a:2]").expect("a line");
        assert_eq!((told.outcome, told.why.as_str()), (Outcome::Held, ""));
    }

    #[test]
    fn the_machines_answer_every_claim_but_those_left_out_and_those_the_run_answers() {
        // Technique: equivalence partitioning over a claim -- one a machine
        // answers, one left out, the wires' that the run answers from its
        // captures, and a file the build wrote. Oracle: round 15's 3.2, the
        // count `answered_by_the_machines` documents.
        let claims = format!(
            "base:a/one\t1\tbase\tfile-contains\t/etc/a\ta\n\
             base:a/two\t2\tbase\tfile-contains\t/etc/b\tb\n\
             {}\t3\tbase\tcaptured\n\
             base:a/three\t4\tbase\tartefact\tbill.json\n",
            super::WIRES
        );
        let carried = super::super::tests::wired("", &claims, Vec::new());
        let left = BTreeMap::from([("base:a/two".to_owned(), "--leave-out base:a/two".to_owned())]);
        assert_eq!(super::answered_by_the_machines(&carried, &left), 1);
        assert_eq!(
            super::answered_by_the_machines(&carried, &BTreeMap::new()),
            2
        );
    }
}
