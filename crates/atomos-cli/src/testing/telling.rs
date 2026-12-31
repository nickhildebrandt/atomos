// SPDX-License-Identifier: Apache-2.0

//! What a daemon says, told a line per claim as each answer arrives and counted
//! across a boot; and the operator's tests left to the prober, asked once each
//! (Q-186).

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Error, bail};
use atomos_output::{Outcome, Output};
use atomos_test_world::answer::Speaker;
use atomos_test_world::steps::{STEPS, a_step};

use super::breaking::A_TEST;
use super::connections::Windows;
use super::record::Listening;
use super::report::BrokenClaim;
use super::running::WIRES;
use super::{Carried, FLOODS, OPERATOR_TESTS, Told, qemu, report};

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

/// The step that logs in from the network again once the image's attacks
/// are made.
const LOGGING_IN_AFTER_THE_ATTACKS: &str =
    "Log in again from the network by the prober, the machine's attacks made";

/// The prober's logins (`ssh:logs_in/<account>`), by the start of their ids.
const LOGS_IN: &str = "ssh:logs_in/";

/// The step that asks the prober its logins again after the image's attack
/// round (decision 0152) -- `exhaustion:out_of_memory` among it, which runs
/// the machine out of memory whole -- so that a login is the attacks'
/// oracle, not a listener that answers (decision 0354; oomprotected's
/// review, item 5 (b)): where a prober runs and the image carries both an
/// attack and a login.
pub(super) fn logins_step(
    route: &atomos_output::Route,
    carried: &Carried,
    prober: Option<&qemu::Machine<'_>>,
) -> Option<usize> {
    prober
        .filter(|_| {
            !report::attacks(&carried.claims).is_empty()
                && carried.claims.lines().any(|line| line.starts_with(LOGS_IN))
        })
        .map(|_| route.add_timed(LOGGING_IN_AFTER_THE_ATTACKS, OPERATOR_TESTS))
}

/// What the prober said, `prober_said`, and after it what it answered
/// when `step` asked it its logins again ([`asked_again`]), where the step
/// is planned and the prober runs.
pub(super) fn logins_again(
    route: &atomos_output::Route,
    (step, prober): (Option<usize>, Option<&mut qemu::Running>),
    output: &Output,
    prober_said: String,
) -> Result<String, Error> {
    match (step, prober) {
        (Some(step), Some(prober)) => {
            let again = route.run(step, || asked_again(output, prober, &prober_said))?;
            Ok(prober_said + &again)
        }
        _ => Ok(prober_said),
    }
}

/// The prober's logins it answered at the first boot, asked again on its
/// line once each, now that the image's attack round is over: the lines it
/// answered them with, told as they come and neither counted, heard nor
/// drawn again -- the first answers were.
fn asked_again(
    output: &Output,
    prober: &mut qemu::Running,
    prober_said: &str,
) -> Result<String, Error> {
    let mut logins: Vec<String> = Vec::new();
    for answered in prober_said
        .lines()
        .filter_map(|line| report::answered(line, Speaker::Prober))
    {
        if answered.id.starts_with(LOGS_IN) && !logins.contains(&answered.id) {
            logins.push(answered.id);
        }
    }
    asked(output, prober, logins, Asking::again())
}

/// The steps of a first boot that ask the prober after the image's answers,
/// planned in their order: the operator's tests ([`operators_step`]), its
/// logins again ([`logins_step`]), and the connection table counted around
/// each of `floods`, where the image carries any.
pub(super) fn asking_steps(
    route: &atomos_output::Route,
    carried: &Carried,
    prober: Option<&qemu::Machine<'_>>,
    floods: &[String],
) -> (Option<usize>, Option<usize>, Option<usize>) {
    (
        operators_step(route, carried, prober),
        logins_step(route, carried, prober),
        prober
            .filter(|_| !floods.is_empty())
            .map(|_| route.add_timed("Count its connection table around each flood", FLOODS)),
    )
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
    asked(
        output,
        prober,
        report::left_to_the_prober(image_said),
        asking,
    )
}

/// Each of `ids` asked on the prober's line, in their order: the lines it
/// answered them with, told as `asking` says.
fn asked<'a>(
    output: &'a Output,
    prober: &mut qemu::Running,
    ids: Vec<String>,
    asking: Asking<'a>,
) -> Result<String, Error> {
    let (mut telling, mut windows) = asking.told(output);
    let mut said = String::new();
    for id in ids {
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
/// itself -- what crossed the wires, and each file the build wrote -- and
/// the tests of steps and their steps, each told in its own world
/// (decision 0277 §3).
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
                .is_some_and(|id| !left.contains_key(*id) && *id != WIRES && !a_step(id))
                && ![Some(&"artefact"), Some(&STEPS)].contains(&fields.get(3))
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
    let (outcome, why) = claim.given.told();
    let why = why.to_owned();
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
    report::broken(line).map(told_broken)
}

/// What a claim the breaking run broke tells, as [`broken_told`] tells its
/// line.
pub(super) fn told_broken(claim: BrokenClaim) -> Told {
    let (outcome, why) = claim.broken.told();
    let why = why.to_owned();
    Told {
        what: format!("{} [{}]", claim.id, claim.origin),
        id: claim.id,
        outcome,
        why,
    }
}

/// Wait until a machine's daemon has said what `done` looks for -- or that it
/// can ask nothing, which ends what it says as surely and is an error. `done`
/// is asked of all it has said each time it has said more.
pub(super) fn last_said(
    running: &mut dyn qemu::Asked,
    machine: &str,
    waiting_for: &str,
    patience: Duration,
    prefix: &str,
    done: impl FnMut(&str) -> bool,
) -> Result<String, Error> {
    // Asked of all it said each time it says more, one ask at a time.
    let done = std::cell::RefCell::new(done);
    let said = running.until(waiting_for, patience, &|said| {
        (done.borrow_mut())(said) || report::could_not(said, prefix).is_some()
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
        // Not judged is told as its own outcome, which fails the run, and
        // why (decision 0152); its line says the word beside the cross.
        let told = super::answer_told("TESTD unjudged a:four [a:4]\tnot made", Speaker::Machine)
            .expect("told");
        assert_eq!(
            (told.id.as_str(), told.outcome, told.why.as_str()),
            ("a:four", atomos_output::Outcome::NotJudged, "not made")
        );
        assert!(told.outcome.fails());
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
        // captures, a file the build wrote, and a test of steps and its step,
        // told in the test's own world. Oracle: round 15's 3.2, the count
        // `answered_by_the_machines` documents.
        let claims = format!(
            "base:a/one\t1\tbase\tfile-contains\t/etc/a\ta\n\
             base:a/two\t2\tbase\tfile-contains\t/etc/b\tb\n\
             {}\t3\tbase\tcaptured\n\
             base:a/three\t4\tbase\tartefact\tbill.json\n\
             tests:t\t3\ttests.steps:4\tsteps\tcheck\n\
             tests:t/1\t3\ttests.steps.file:5\tfile-exists\t/x\n",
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

    /// Requirement: Q-186 -- the operator's tests the image leaves to the
    /// prober are a step of their own, where a prober runs and the image
    /// carries any. Technique: partition over the two conditions. Oracle:
    /// the step planned, or none.
    #[test]
    fn the_operator_s_tests_are_a_step_where_a_prober_runs_and_the_image_carries_one() {
        let output = atomos_output::Output::new(false);
        let route = output.route("Test gw.efi");
        let firmware = super::qemu::Firmware::enforcing_unread(Vec::new());
        let prober = super::super::qemu::tests::gateway(&firmware);
        let with = super::super::tests::wired(
            "",
            "tests:page\t4\ttests.page:15\thttp\tlan\tlan\thttp://x/\t200\t10\tGET\t-\t-\t-\n",
            Vec::new(),
        );
        let without = super::super::tests::wired(
            "",
            "system:hostname/live\t4\thostname:4\tcommand-contains\tgw\thostname\n",
            Vec::new(),
        );
        assert!(super::operators_step(&route, &with, Some(&prober)).is_some());
        assert_eq!(super::operators_step(&route, &with, None), None);
        assert_eq!(super::operators_step(&route, &without, Some(&prober)), None);
    }

    /// Requirement: decision 0354 (oomprotected's review, item 5 (b)) --
    /// the prober's logins are asked again as a step of their own where a
    /// prober runs and the image carries an attack and a login. Technique:
    /// decision table over the three conditions. Oracle: the step planned,
    /// or none.
    #[test]
    fn the_logins_are_a_step_again_where_a_prober_runs_and_the_image_attacks() {
        let output = atomos_output::Output::new(false);
        let route = output.route("Test gw.efi");
        let firmware = super::qemu::Firmware::enforcing_unread(Vec::new());
        let prober = super::super::qemu::tests::gateway(&firmware);
        let attack = "exhaustion:out_of_memory\t3\texhaustion:1\tattack\tx\n";
        let login = "ssh:logs_in/ada\t4\tssh.users.keys:9\tlogs-in\tlan\tada\n";
        let both = super::super::tests::wired("", &format!("{attack}{login}"), Vec::new());
        let no_login = super::super::tests::wired("", attack, Vec::new());
        let no_attack = super::super::tests::wired("", login, Vec::new());
        assert!(super::logins_step(&route, &both, Some(&prober)).is_some());
        // Planned after the operator's tests, where both are.
        let operators =
            "tests:page\t4\ttests.page:15\thttp\tlan\tlan\thttp://x/\t200\t10\tGET\t-\t-\t-\n";
        let all =
            super::super::tests::wired("", &format!("{operators}{attack}{login}"), Vec::new());
        let floods = ["firewall:flood/lan".to_owned()];
        let (testing, again, flooding) = super::asking_steps(&route, &all, Some(&prober), &floods);
        assert!(
            testing
                .zip(again)
                .is_some_and(|(testing, again)| testing < again)
        );
        assert!(
            again
                .zip(flooding)
                .is_some_and(|(again, flooding)| again < flooding)
        );
        assert_eq!(
            super::asking_steps(&route, &all, Some(&prober), &[]).2,
            None
        );
        assert_eq!(
            super::asking_steps(&route, &all, None, &floods),
            (None, None, None)
        );
        assert_eq!(super::logins_step(&route, &both, None), None);
        assert_eq!(super::logins_step(&route, &no_login, Some(&prober)), None);
        assert_eq!(super::logins_step(&route, &no_attack, Some(&prober)), None);
    }

    /// Requirement: decision 0354 (oomprotected's review, item 5 (b)) --
    /// each login the prober answered is asked again on its line once, in
    /// the order it answered them, and nothing else. Technique: scenario
    /// against a prober standing in on its line, a login answered twice
    /// beside a claim of another kind and one left elsewhere. Oracle: the
    /// lines asked and the answers returned.
    #[test]
    fn each_login_the_prober_answered_is_asked_again_once() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let (mut prober, heard) =
            super::super::qemu::tests::answering_on_a_stand_in(at.path(), |line| {
                format!(
                    "TESTD probed ok {} [ssh.users.keys:9]",
                    line.trim_start_matches("ask ")
                )
            });
        let prober_said = "TESTD probed ok ssh:logs_in/ada [ssh.users.keys:9]\n\
                           TESTD probed ok dns:answers/lan [dns:3]\n\
                           TESTD probed failed ssh:logs_in/root [ssh.users.keys:12]\trefused\n\
                           TESTD probed ok ssh:logs_in/ada [ssh.users.keys:9]\n\
                           TESTD probed elsewhere ssh:logs_in/kiosk [ssh.users.keys:14]\tx\n";
        let output = atomos_output::Output::new(false);
        let route = output.route("Test gw.efi");
        let step = route.add_timed("Log in again", super::OPERATOR_TESTS);
        // Without its step, nothing is asked.
        let unasked =
            super::logins_again(&route, (None, Some(&mut prober)), &output, "x\n".to_owned());
        assert_eq!(unasked.expect("nothing asked"), "x\n");
        let said = super::logins_again(
            &route,
            (Some(step), Some(&mut prober)),
            &output,
            prober_said.to_owned(),
        )
        .expect("each asked");
        assert_eq!(
            said,
            format!(
                "{prober_said}TESTD probed ok ssh:logs_in/ada [ssh.users.keys:9]\n\
                 TESTD probed ok ssh:logs_in/root [ssh.users.keys:9]\n"
            )
        );
        drop(prober);
        assert_eq!(
            heard.join().expect("the prober's daemon"),
            ["ask ssh:logs_in/ada", "ask ssh:logs_in/root"]
        );
    }

    /// Requirement: Q-186 -- each of the operator's tests the image's daemon
    /// left to the prober is asked on the prober's line once, in the order
    /// the image said them, and its answer told, counted and heard by the
    /// run's record as it comes. Technique: scenario against a prober
    /// standing in on its line, a test said twice by the image. Oracle: the
    /// daemon's protocol (docs/boot/testd.md, "Asked on its line"), round
    /// 15's 3.2 (each counted once) and decision 0277 section 6 (each
    /// streamed before the next is asked).
    #[test]
    fn each_test_left_to_the_prober_is_asked_once_and_told_as_it_comes() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let file = at.path().join("events.jsonl");
        // What the run's record held when the second test was asked.
        let streamed_before = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let (mut prober, heard) = {
            let (file, streamed_before) = (file.clone(), streamed_before.clone());
            super::super::qemu::tests::answering_on_a_stand_in(at.path(), move |line| {
                if line == "ask tests:page" {
                    return "TESTD probed ok tests:page [tests.page:15]".to_owned();
                }
                *streamed_before.lock().expect("unpoisoned") =
                    std::fs::read_to_string(&file).expect("written");
                format!(
                    "TESTD probed failed {} [tests.scan:20]\tport 22 is open",
                    line.trim_start_matches("ask ")
                )
            })
        };
        let image_said = "TESTD elsewhere tests:page [tests.page:15]\tthe prober asks it\n\
                          TESTD ok system:hostname/live [hostname:4]\n\
                          TESTD elsewhere tests:scan [tests.scan:20]\tthe prober asks it\n\
                          TESTD elsewhere tests:page [tests.page:15]\tthe prober asks it\n";
        let output = atomos_output::Output::new(false);
        let recording = crate::testing::record::Recording::new(
            &[crate::command_line::arguments::Report {
                format: crate::command_line::arguments::ReportFormat::Events,
                file: file.clone(),
            }],
            std::time::SystemTime::now(),
        )
        .expect("begun");
        let subject = crate::testing::record::Subject::new(
            "gw",
            (std::path::Path::new("gw.efi"), None, None),
            at.path(),
        );
        let kinds = BTreeMap::new();
        let listening = Some(crate::testing::record::Listening {
            recording: &recording,
            subject: &subject,
            phase: crate::testing::record::Phase::First,
            kinds: &kinds,
        });
        let counting = super::Counting::said(&output, 3);
        let mut windows = super::Windows::default();
        let said = super::asked_once(
            &output,
            &mut prober,
            image_said,
            super::Asking::first(&counting, listening, &mut windows),
        )
        .expect("each asked");
        assert_eq!(
            said,
            "TESTD probed ok tests:page [tests.page:15]\n\
             TESTD probed failed tests:scan [tests.scan:20]\tport 22 is open\n"
        );
        assert_eq!(counting.told.get(), 2);
        let stream = std::fs::read_to_string(&file).expect("written");
        assert!(
            stream.contains("tests:page") && stream.contains("port 22 is open"),
            "{stream}"
        );
        let before = streamed_before.lock().expect("unpoisoned").clone();
        assert!(
            before.contains("tests:page") && !before.contains("tests:scan"),
            "{before}"
        );
        drop(prober);
        assert_eq!(
            heard.join().expect("the prober's daemon"),
            ["ask tests:page", "ask tests:scan"]
        );
    }

    /// Requirement: a machine's daemon is waited for until it says what the
    /// step waits for, or that it can ask nothing (docs/boot/testd.md,
    /// `TESTD nothing` and `TESTD probed nothing`), which ends the wait as
    /// an error naming the machine. Technique: partition over the daemon's
    /// last words. Oracle: the protocol's two endings.
    #[test]
    fn a_daemon_is_waited_for_until_it_says_enough_or_that_it_can_ask_nothing() {
        use super::super::qemu::tests::{BOOTED, running_on_a_stand_in, said_on};
        let patience = atomos_testkit::timeout::Timeout::Answer.duration();
        let summed = tempfile::tempdir().expect("a directory of the test's own");
        let serial = summed.path().join("serial.log");
        said_on(&serial, format!("{BOOTED}TESTD summary 1 answered\n")).expect("written");
        let mut running = running_on_a_stand_in(summed.path(), serial);
        let said = super::last_said(
            &mut running,
            "gw",
            "the summary of its answers",
            patience,
            "TESTD ",
            |said| said.contains("TESTD summary"),
        )
        .expect("summed up");
        assert!(said.ends_with("TESTD summary 1 answered\n"), "{said}");
        let unable = tempfile::tempdir().expect("a directory of the test's own");
        let serial = unable.path().join("serial.log");
        said_on(
            &serial,
            format!("{BOOTED}TESTD probed nothing\tno wire answers\n"),
        )
        .expect("written");
        let mut running = running_on_a_stand_in(unable.path(), serial);
        let refused = super::last_said(
            &mut running,
            "the prober",
            "standing on its wires",
            patience,
            "TESTD probed ",
            |_| false,
        )
        .expect_err("it can ask nothing");
        assert_eq!(
            refused.to_string(),
            "the prober could ask nothing: no wire answers"
        );
    }

    /// Requirement: round 14's telling -- what is built and asked is told,
    /// a claim left to another is told by whoever asks it, not here, and a
    /// line that is no answer tells nothing. Technique: partition of a line's verdicts,
    /// and of the breaking run's outcomes. Oracle: docs/boot/testd.md's
    /// verdict words and Q-230's outcomes.
    #[test]
    fn a_claim_not_built_is_told_and_one_not_asked_and_any_other_line_is_not() {
        use atomos_output::Outcome;
        let told = super::answer_told(
            "TESTD unbuilt vault:sealed [vault.unlock:-]\tthe TPM's seal waits for the installer",
            Speaker::Machine,
        )
        .expect("told");
        assert_eq!(
            (told.outcome, told.why.as_str()),
            (Outcome::NotBuilt, "the TPM's seal waits for the installer")
        );
        assert!(
            super::answer_told(
                "TESTD elsewhere tests:page [tests.page:15]\tthe prober asks it",
                Speaker::Machine
            )
            .is_none()
        );
        assert!(
            super::answer_told(
                "TESTD skipped mounts:mounted/srv [mounts:3]\tno disk",
                Speaker::Machine
            )
            .is_none()
        );
        let none = super::broken_told("TESTD broken none d:four [d:4]\tno breaker")
            .expect("a line of the breaking run");
        assert_eq!(
            (none.outcome, none.why.as_str()),
            (Outcome::NotBreakable, "no breaker")
        );
        let output = atomos_output::Output::new(false);
        let counting = super::Counting::said(&output, 1);
        let mut telling = super::answers_of(&output, Speaker::Machine, (&counting, None));
        telling.heard("[ 1.0] booted\nTESTD summary 0 answered\nTESTD ok a:one [a:1]\n");
        assert_eq!(counting.told.get(), 1, "the answer alone told");
    }
}
