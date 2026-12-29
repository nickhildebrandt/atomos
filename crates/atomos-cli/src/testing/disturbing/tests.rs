// SPDX-License-Identifier: Apache-2.0

//! The tests of the disturbed world: what each disturbance is and is left
//! out by, what holds again after it, a degraded link's rounds, a settling
//! after a test's act, and a start alone against a scripted daemon and
//! stand-in hypervisors -- and the scripted daemon the run's other tests
//! ask as a machine's.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use atomos_monotonic::{Clock, Moved};
use atomos_output::Summary;
use atomos_testkit::timeout::Timeout;

use super::super::impairment::Impairment;
use super::{Disturbance, Disturbed, Held, Hypervised, LeftOut, Meanwhile, World, summary};
use crate::testing::failing_over::Wire;
use crate::testing::qemu::{Asked, READ_AFTER};

/// What a scripted machine's daemon says at what happens to it -- a
/// line told, or its reset: nothing, or a line or several.
type Daemon = Box<dyn FnMut(&str) -> Option<String>>;

/// The stand-in of every machine the harness asks ([`Asked`]): its
/// daemon is a function of what happens to the machine -- each line it
/// is told, and its reset -- which says what the machine says then, as
/// a machine's daemon answers; saying a script's lines in turn is one
/// such function ([`Scripted::saying`]). Its time passes only as it is
/// left or as its answers take it; and it keeps each line it was told,
/// and each thing done to it, in order. The patience a told line is
/// given is held to `within`; a wait for what was already said is not
/// timed. Its errors are worded by it, not as `Running`'s are: each
/// names the wait or the line it ended at, so that a test reads which
/// step a run ended at, not how a machine under QEMU would say it.
pub(in crate::testing) struct Scripted {
    /// Everything it said so far.
    said: String,
    /// What it says at each line it is told and at its reset, given
    /// that line or `reset`: nothing, or a line or several.
    daemon: Daemon,
    /// Each line it was told, and each thing done to it, in order.
    pub(in crate::testing) done: Vec<String>,
    /// How long each wait for what it says was to be.
    pub(in crate::testing) waited: Vec<Duration>,
    /// How long a line told it is to be waited for, where a test holds
    /// the harness to it.
    within: Option<fn(&str) -> Duration>,
    /// How long each answer takes of its time.
    answering: Duration,
    /// Its time: a clock only its answers and its pauses move.
    pub(in crate::testing) clock: Moved,
}

impl Scripted {
    /// One that has said that it booted, and says each of `answers` in
    /// turn -- a line, or several -- at each line it is told, and
    /// nothing once they are said.
    pub(in crate::testing) fn saying(answers: &[&str]) -> Self {
        Self::saying_each(answers.iter().map(|answer| (*answer).to_owned()))
    }

    /// One that says `answers` in turn, as [`Self::saying`] does: each
    /// made as the test runs.
    fn saying_each(answers: impl IntoIterator<Item = String>) -> Self {
        let mut answers: VecDeque<String> = answers.into_iter().collect();
        Self::by(Box::new(move |_| answers.pop_front()))
    }

    /// One that has said that it booted, whose daemon answers each line
    /// it is told with the line `daemon` makes of it.
    pub(in crate::testing) fn answering(mut daemon: impl FnMut(&str) -> String + 'static) -> Self {
        Self::by(Box::new(move |line| Some(daemon(line))))
    }

    /// One that has said `said` as it came up, and says nothing more.
    pub(in crate::testing) fn having_said(said: &str) -> Self {
        Self {
            said: said.to_owned(),
            ..Self::saying(&[])
        }
    }

    /// One that has said that it booted, whose daemon is `daemon`.
    fn by(daemon: Daemon) -> Self {
        Self {
            said: "[ 1.0] booted\n".to_owned(),
            daemon,
            done: Vec::new(),
            waited: Vec::new(),
            within: None,
            answering: Duration::ZERO,
            clock: Moved::new(),
        }
    }

    /// And each line it is told waited for within what `patience` says
    /// of it, which every wait for its answer is held to.
    pub(in crate::testing) fn within(self, patience: fn(&str) -> Duration) -> Self {
        Self {
            within: Some(patience),
            ..self
        }
    }

    /// And each of its answers taking `answering` of its time.
    pub(in crate::testing) fn answering_in(self, answering: Duration) -> Self {
        Self { answering, ..self }
    }

    /// `what` done to it, kept in order with what it was told.
    fn undergo(&mut self, what: String) {
        self.done.push(what);
    }

    /// What its daemon says at `what` -- a line told, or its reset --
    /// said, a line ended where the answer does not end it.
    fn says_at(&mut self, what: &str) {
        if let Some(answer) = (self.daemon)(what) {
            self.said.push_str(&answer);
            if !answer.ends_with('\n') {
                self.said.push('\n');
            }
        }
    }
}

impl Asked for Scripted {
    fn said(&self) -> Result<String, anyhow::Error> {
        Ok(self.said.clone())
    }

    fn tell(&mut self, line: &str) -> Result<(), anyhow::Error> {
        self.done.push(line.to_owned());
        self.says_at(line);
        Ok(())
    }

    fn until(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        enough: &dyn Fn(&str) -> bool,
    ) -> Result<String, anyhow::Error> {
        self.waited.push(patience);
        if enough(&self.said) {
            Ok(self.said.clone())
        } else {
            anyhow::bail!("{waiting_for}: not said")
        }
    }

    fn told(
        &mut self,
        line: &str,
        patience: Duration,
        answered: &dyn Fn(&str) -> bool,
    ) -> Result<String, anyhow::Error> {
        if let Some(within) = self.within {
            assert_eq!(patience, within(line), "the patience with {line:?}");
        }
        let from = self.said.len();
        self.tell(line)?;
        self.clock.advance(self.answering);
        // Each line its answer gave, a serial console's carriage return
        // kept where the script writes one.
        self.said[from..]
            .split_terminator('\n')
            .find(|said| answered(said))
            .map(str::to_owned)
            .ok_or_else(|| anyhow::anyhow!("nothing answered {line:?}"))
    }

    fn clock(&self) -> &dyn Clock {
        &self.clock
    }
}

/// The scripted machine's cables: each pulled or plugged kept in order
/// with what it was told.
impl Wire for Scripted {
    fn cable(&mut self, card: usize, plugged: bool) -> Result<(), anyhow::Error> {
        self.undergo(format!("card{card} {}", if plugged { "in" } else { "out" }));
        Ok(())
    }
}

/// The scripted machine's hypervisor: its reset kept, and then its
/// boot's round said; whether a reboot starts it again in place kept.
impl Hypervised for Scripted {
    fn reset(&mut self) -> Result<(), anyhow::Error> {
        self.undergo("reset".to_owned());
        self.says_at("reset");
        Ok(())
    }

    fn reboots_in_place(&mut self, in_place: bool) -> Result<(), anyhow::Error> {
        self.undergo(format!("reboots in place: {in_place}"));
        Ok(())
    }
}

#[test]
fn a_scripted_machine_says_its_answers_in_turn_and_keeps_what_it_was_told() {
    // Requirement: the stand-in answers as a machine's daemon does --
    // each line told it answered by the next of its script, a wait
    // ending where what it said is enough, its time its own.
    // Technique: state transition over its script. Oracle: `Asked`'s
    // own contract, as `Running` keeps it.
    let mut machine = Scripted::saying(&["TESTD summary 1\n", "TESTD ok a:b", "TESTD summary 2"])
        .within(|_| Timeout::Answer.duration())
        .answering_in(READ_AFTER);
    machine.tell("ask").expect("said");
    assert_eq!(
        machine
            .until("its round", Duration::ZERO, &|said| said
                .contains("summary"))
            .expect("its round"),
        "[ 1.0] booted\nTESTD summary 1\n"
    );
    let answer = machine
        .told("ask a:b", Timeout::Answer.duration(), &|line| {
            line.ends_with("a:b")
        })
        .expect("answered");
    assert_eq!(answer, "TESTD ok a:b");
    machine.clock().pause(Timeout::Start.duration());
    // Its cables and its hypervisor's buttons ([`Wire`], [`Hypervised`])
    // kept with what it was told, a reset saying the next of its script.
    machine.cable(0, false).expect("pulled");
    machine.reboots_in_place(true).expect("kept");
    machine.reset().expect("reset");
    assert_eq!(
        machine.done,
        [
            "ask",
            "ask a:b",
            "card0 out",
            "reboots in place: true",
            "reset"
        ]
    );
    assert_eq!(
        machine.clock.passed(),
        READ_AFTER + Timeout::Start.duration()
    );
    // Nothing left to say: a line told is answered by nothing, and a
    // wait for what it did not say ends at once.
    let silent = machine.told("ask c:d", Timeout::Answer.duration(), &|_| true);
    assert_eq!(
        silent.expect_err("nothing").to_string(),
        "nothing answered \"ask c:d\""
    );
    let unsaid = machine.until("a reboot", Duration::ZERO, &|said| {
        said.contains("rebooting")
    });
    assert_eq!(
        unsaid.expect_err("unsaid").to_string(),
        "a reboot: not said"
    );
    assert_eq!(
        machine.said().expect("said"),
        "[ 1.0] booted\nTESTD summary 1\nTESTD ok a:b\nTESTD summary 2\n"
    );
}

/// Verifies: REQ-ZFS-19. Technique: partition. Oracle: specification.
#[test]
fn every_disturbance_a_step_names_is_the_one_the_run_does_by_that_word() {
    // Decision 0277 §3: a step's `disturb` takes the words
    // `--leave-out` takes for the disturbances -- the configuration's
    // list of them is the run's, in the run's order, and each names its
    // own. Technique: exhaustive over the words. Oracle: `--leave-out`'s
    // own word of each disturbance.
    let words: Vec<&str> = Disturbance::ALL
        .iter()
        .filter_map(|what| what.left_out_by().word())
        .collect();
    assert_eq!(
        words,
        atomos_config::schema::operator_tests::steps::DISTURBANCES
    );
    for word in words {
        assert_eq!(
            Disturbance::named(word).and_then(|what| what.left_out_by().word()),
            Some(word)
        );
    }
    assert_eq!(Disturbance::named("lightning"), None);
}

#[test]
fn a_step_holds_the_machine_to_the_derived_claims_that_held_and_never_to_a_test() {
    // F2 (b): after an act, what held of the claims derived from the
    // configuration is asked again -- the operator's tests are asked
    // once, never again (Q-186).
    let held = Held::derived(
        "TESTD ok system:hostname/live [hostname:4]\n\
             TESTD ok tests:backup [tests.file:9]\n\
             TESTD failed services:running/a [services:3]\tdown\n",
        // The prober's own daemon's line of the prober itself: not the
        // image's, and asked again by no round of it.
        "TESTD probed ok ssh:reachable/private [ssh:5]\n\
             TESTD probed ok tests:page/1 [tests.steps.http:12]\n\
             TESTD ok packages:installed/nmap [packages:18]\n",
        "",
    );
    assert_eq!(
        held.every.keys().map(String::as_str).collect::<Vec<_>>(),
        ["ssh:reachable/private", "system:hostname/live"]
    );
    assert_eq!(held.tests, Vec::<String>::new());
}

#[test]
fn each_place_the_daemon_filled_is_said_and_one_it_could_not_with_why() {
    // Each line as the daemon said it, and once more as the journal
    // gives it back to the console; a pool's steps before it.
    let filled = "TESTD full upper 1073741824\r\n\
                      [ 9.1] atomos-testd[1]: TESTD full upper 1073741824\r\n\
                      TESTD full watched data\nTESTD full emptied data\n\
                      TESTD full again data\n\
                      TESTD full pool data at /srv/home 1006632960\nTESTD full done\n";
    assert_eq!(
        super::each_filled(filled, &["data"]).expect("each filled"),
        "filled: upper, pool data at /srv/home; room watch warned full and passed emptied: \
         data"
    );
    // A pool filled through the daemon's own dataset is a pool filled.
    assert_eq!(
        super::each_filled(
            "TESTD full upper 1\nTESTD full watched tank\nTESTD full emptied tank\n\
                 TESTD full again tank\nTESTD full pool tank through tank/atomos-full 2\n\
                 TESTD full done\n",
            &["tank"]
        )
        .expect("each filled"),
        "filled: upper, pool tank through tank/atomos-full; room watch warned full and \
         passed emptied: tank"
    );
    // A machine without a pool: its writable layer alone.
    assert_eq!(
        super::each_filled("TESTD full upper 1\nTESTD full done\n", &[]).expect("filled"),
        "filled: upper"
    );
    // The pools: those whose room claim held, and no other claim's.
    let held: BTreeMap<String, String> = [
        "storage:room/data",
        "storage:room/tank",
        "storage:room_watched/data",
        "storage:disks/more",
    ]
    .map(|id| (id.to_owned(), "pools.name:1".to_owned()))
    .into_iter()
    .collect();
    assert_eq!(super::pools_of(&held), ["data", "tank"]);
    // A pool the configuration declares that the daemon said nothing of
    // -- one it did not find -- was never full: refused. A pool whose
    // name begins another's is not that pool.
    let why =
        super::each_filled(filled, &["data", "dat", "more"]).expect_err("two pools never filled");
    assert_eq!(
        why.to_string(),
        "a pool it has was never filled, the daemon saying nothing of it: dat, more"
    );
    let why = super::each_filled(
        "TESTD full upper 1073741824\nTESTD full pool data at /srv/home\tnot full after \
             300 s, 52428800 bytes in\nTESTD full done\n",
        &["data"],
    )
    .expect_err("the pool was not seen full");
    assert_eq!(
        why.to_string(),
        "a place it writes to was not filled, or not seen full: pool data at /srv/home: not \
             full after 300 s, 52428800 bytes in"
    );
}

/// Verifies: REQ-ZFS-19. Technique: partition. Oracle: specification.
#[test]
fn a_pool_whose_room_was_claimed_is_judged_by_its_watch_s_three_steps() {
    let filled = "TESTD full upper 1\nTESTD full watched data\nTESTD full emptied data\n\
                  TESTD full again data\nTESTD full pool data at /srv/home 1\n\
                  TESTD full done\n";
    // Partitions of a pool's steps: each missing in turn -- the pool
    // never watched full, never settled, never watched again -- and
    // another pool's steps, not its own: refused, naming it.
    let place = "TESTD full pool data at /srv/home 1\nTESTD full done\n";
    for kept in [
        ["emptied", "again"],
        ["watched", "again"],
        ["watched", "emptied"],
    ] {
        let steps: Vec<String> = kept
            .iter()
            .map(|step| format!("TESTD full {step} data"))
            .collect();
        let why = super::each_filled(&format!("{}\n{place}", steps.join("\n")), &["data"])
            .expect_err("a step missing");
        assert_eq!(
            why.to_string(),
            "a pool's room watch was not run while it was full and again once it was \
             emptied: data"
        );
    }
    let why = super::each_filled(
        &format!("TESTD full watched dat\nTESTD full emptied dat\nTESTD full again dat\n{place}"),
        &["data"],
    )
    .expect_err("another pool's steps");
    assert!(why.to_string().ends_with(": data"), "{why}");
    // A step that did not hold: said with its why. Another pool's --
    // one whose room claim did not hold before, past nine tenths
    // already -- not judged.
    let why = super::each_filled(
        &format!(
            "TESTD full watched data\tits room watch, atomos-pool-room-data.service, passed \
             on the full pool\nTESTD full emptied data\nTESTD full again data\n{place}"
        ),
        &["data"],
    )
    .expect_err("the watch passed while full");
    assert_eq!(
        why.to_string(),
        "a pool's room watch did not do as it should while the pool was full or once it was \
         emptied: watched data: its room watch, atomos-pool-room-data.service, passed on the \
         full pool"
    );
    let other = "TESTD full watched more\nTESTD full emptied more\n\
                 TESTD full again more\tits room watch, atomos-pool-room-more.service, still \
                 failed once the pool was emptied and settled: \n\
                 TESTD full pool more at /srv/more 1\n";
    assert_eq!(
        super::each_filled(&format!("{other}{filled}"), &["data"]).expect("judged alone"),
        "filled: pool more at /srv/more, upper, pool data at /srv/home; room watch warned \
         full and passed emptied: data"
    );
    // A line the console ends in a carriage return more: the same.
    assert!(
        super::each_filled(&filled.replace('\n', "\r\r\n"), &["data"]).is_ok(),
        "{filled}"
    );
}

/// Verifies: REQ-ZFS-19. Technique: partition. Oracle: specification
/// (the manual, "A full disk": a pool that does not settle fails it).
#[test]
fn a_pool_that_does_not_settle_is_refused_whether_its_room_was_claimed_or_not() {
    // Partitions: the pool whose room was claimed, and one whose was not
    // -- its watch not judged, its settling judged all the same.
    for (pool, pools) in [("data", &["data"][..]), ("more", &["data"][..])] {
        let since = format!(
            "TESTD full upper 1\nTESTD full watched {pool}\n\
             TESTD full emptied {pool}\temptied, and `zpool sync` of {pool} refused: \
             cannot sync: pool I/O is currently suspended\n\
             TESTD full pool {pool} at /srv/{pool} 1\nTESTD full done\n"
        );
        let why = super::each_filled(&since, pools).expect_err("a pool unsettled");
        assert_eq!(
            why.to_string(),
            format!(
                "a pool it filled did not settle once it was emptied: emptied {pool}: \
                 emptied, and `zpool sync` of {pool} refused: cannot sync: pool I/O is \
                 currently suspended"
            )
        );
    }
}

#[test]
fn a_coverage_run_leaves_out_each_disturbance_that_starts_the_machine_again_and_no_other() {
    // Technique: equivalence partitions of the run -- one that measures
    // coverage, one that does not -- over every disturbance. Oracle: the
    // coordinator's ruling of 2026-12-25 on projecttests7b's review,
    // finding 2: the reset button and a reboot left out of a coverage
    // run, each said by the word that leaves it out, and nothing else.
    let every = Disturbance::ALL.to_vec();
    // A start alone starts it again as much (decision 0148, amended
    // 2026-12-27).
    let (done, left) = Disturbance::measurable(every.clone(), true);
    assert_eq!(
        left,
        [Disturbance::Alone, Disturbance::Reset, Disturbance::Reboot]
    );
    assert_eq!(
        done,
        every
            .iter()
            .copied()
            .filter(|disturbance| !left.contains(disturbance))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        left.iter()
            .map(|disturbance| disturbance.word())
            .collect::<Vec<_>>(),
        ["alone", "reset", "reboot"]
    );
    assert_eq!(
        Disturbance::measurable(every.clone(), false),
        (every, Vec::new())
    );
}

#[test]
fn each_disturbance_is_a_step_of_its_own_said_as_done_and_left_out_by_its_own_word() {
    let steps: Vec<&str> = Disturbance::ALL.iter().map(|what| what.step()).collect();
    let done: Vec<String> = Disturbance::ALL.iter().map(|what| what.done()).collect();
    let words: Vec<LeftOut> = Disturbance::ALL
        .iter()
        .map(|what| what.left_out_by())
        .collect();
    for (index, step) in steps.iter().enumerate() {
        // Each step ends where every one does: every claim asked again.
        assert!(step.ends_with(", and ask every claim again"), "{step}");
        assert!(!steps[..index].contains(step), "{step} twice");
        assert!(
            !done[..index].contains(&done[index]),
            "{} twice",
            done[index]
        );
        assert!(
            !words[..index].contains(&words[index]),
            "{:?} twice",
            words[index]
        );
    }
    assert_eq!(
        Disturbance::Uplink.step(),
        "Pull the cable of its first way out, see it go out by the next, plug it back, see \
             it come back, and ask every claim again"
    );
    assert_eq!(Disturbance::Time.left_out_by(), LeftOut::Time);
    assert_eq!(Disturbance::Reboot.done(), "rebooted");
    // A degraded link said by its profile and where it is from; only
    // the two that degrade one have one.
    assert_eq!(
        Disturbance::Degraded(Impairment::DELAY).left_out_by(),
        LeftOut::Delay
    );
    assert_eq!(
        Disturbance::Degraded(Impairment::LOSS).left_out_by(),
        LeftOut::Loss
    );
    assert_eq!(
        Disturbance::Degraded(Impairment::DELAY).done(),
        "every wired segment's frames held 75 to 125 ms (ITU-T Y.1541 class 0)"
    );
    assert_eq!(
        Disturbance::Degraded(Impairment::LOSS).done(),
        "every wired segment's frames lost at 1.00 % (3GPP TS 23.203 QCI 1)"
    );
    let degrading: Vec<Disturbance> = Disturbance::ALL
        .into_iter()
        .filter(|what| matches!(what, Disturbance::Degraded(_)))
        .collect();
    assert_eq!(
        degrading,
        [
            Disturbance::Degraded(Impairment::DELAY),
            Disturbance::Degraded(Impairment::LOSS)
        ]
    );
    // The record names the round after each by its word, which
    // `--leave-out` reads back as the same disturbance: none is nameless.
    // A degraded link's claims lost meanwhile are lost as much.
    for what in Disturbance::ALL {
        let degraded = matches!(what, Disturbance::Degraded(_));
        let done = Disturbed {
            what,
            lost: vec![("tests:a".to_owned(), "tests.a:1:3".to_owned())],
            meanwhile: degraded.then(|| Meanwhile {
                lost: vec![("tests:b".to_owned(), "tests.b:2:3".to_owned())],
                beyond: Vec::new(),
            }),
            took: None,
            said: "TESTD ok tests:a [tests.a:1:3]\n".to_owned(),
            endured: None,
        };
        assert_eq!(done.word().parse::<LeftOut>(), Ok(what.left_out_by()));
        let lost: Vec<String> = done.lost_ids().into_iter().collect();
        if degraded {
            assert_eq!(lost, ["tests:a", "tests:b"]);
        } else {
            assert_eq!(lost, ["tests:a"]);
        }
        assert_eq!(done.said(), "TESTD ok tests:a [tests.a:1:3]\n");
    }
}

#[test]
fn a_claim_is_lost_where_neither_machine_said_it_held_again() {
    // Technique: partition -- held again by the machine, by the prober,
    // failed, not said at all. Oracle: the disturbing run's rule
    // (the manual's "How a machine is tested", "Disturbing the
    // machine"): every claim that held holds again.
    let held = Held {
        every: std::collections::BTreeMap::from(
            ["a:inside", "a:outside", "a:failed", "a:silent"]
                .map(|id| (id.to_owned(), format!("{id}:1"))),
        ),
        tests: Vec::new(),
        attacks: std::collections::BTreeSet::new(),
        probed: std::collections::BTreeSet::new(),
    };
    let said = "TESTD ok a:inside [a:inside:1]\n\
                    TESTD probed ok a:outside [a:outside:1]\n\
                    TESTD failed a:failed [a:failed:1]\tno\n";
    assert_eq!(
        super::lost(&held, said),
        [
            ("a:failed".to_owned(), "a:failed:1".to_owned()),
            ("a:silent".to_owned(), "a:silent:1".to_owned())
        ]
    );
}

#[test]
fn an_attack_the_round_after_leaves_to_the_attack_round_is_not_lost_and_nothing_else_is() {
    // Requirement: decision 0152, amended 2026-12-25 -- a round on the
    // daemon's line makes no attack, and an attack held at the start is
    // not lost by it. Technique: partition over the kind (an attack, a
    // claim of another kind) and the reason it is said elsewhere (the
    // attack round's, another), and an attack that never held. Oracle:
    // the daemon's own reason, atomos_test_world::answer::THE_ATTACK_ROUND.
    use atomos_test_world::answer::THE_ATTACK_ROUND;
    let claims = "exhaustion:fork_bomb\t3\texhaustion:-\tattack\tworkload\tbash\n\
                      layers:lower_layers_serve\t3\tlayers:-\tattack\tworkload\tbash\n\
                      exhaustion:log_flood\t3\texhaustion:-\tattack\tworkload\tbash\n\
                      layers:floor\t2\tlayers:-\tcommand-succeeds\tbash\n";
    let held = Held::of(
        "TESTD ok exhaustion:fork_bomb [exhaustion:-]\n\
             TESTD ok layers:lower_layers_serve [layers:-]\n\
             TESTD ok layers:floor [layers:-]\n\
             TESTD failed exhaustion:log_flood [exhaustion:-]\tno\n",
        "",
        claims,
    );
    let said = format!(
        "TESTD elsewhere exhaustion:fork_bomb [exhaustion:-]\t{THE_ATTACK_ROUND}\n\
             TESTD elsewhere layers:lower_layers_serve [layers:-]\tasked from a network\n\
             TESTD elsewhere layers:floor [layers:-]\t{THE_ATTACK_ROUND}\n\
             TESTD elsewhere exhaustion:log_flood [exhaustion:-]\t{THE_ATTACK_ROUND}\n"
    );
    assert_eq!(
        super::lost(&held, &said),
        [
            ("layers:floor".to_owned(), "layers:-".to_owned()),
            (
                "layers:lower_layers_serve".to_owned(),
                "layers:-".to_owned()
            )
        ]
    );
    assert_eq!(
        held.again(&said).keys().collect::<Vec<_>>(),
        ["exhaustion:fork_bomb"],
        "an attack that never held is not made held by being left to the round"
    );
}

#[test]
fn each_round_after_a_disturbance_is_its_entries_by_its_word() {
    // Technique: partition -- a claim lost again and one that held.
    // Oracle: decision 0277 §6's phases, `after:<word>`.
    use crate::testing::record::{Outcome, Phase, Subject};
    let claims = "a:one\t4\ta.one:1\tfile-equals\t/a\t1\n\
                      a:two\t4\ta.two:2\tfile-equals\t/b\t2\n";
    let image = "TESTD ok a:one [a.one:1]\nTESTD ok a:two [a.two:2]\n";
    let answered = crate::testing::report::answers(
        claims,
        (image, ""),
        (
            &std::collections::BTreeMap::new(),
            &std::collections::BTreeMap::new(),
        ),
    );
    let run = std::path::Path::new("/var/tmp/run");
    let subject = Subject::new("gw", (std::path::Path::new("gw.efi"), None, None), run);
    let first = subject.first(&answered);
    let done = [Disturbed {
        what: Disturbance::Reset,
        lost: vec![("a:one".to_owned(), "a.one:1".to_owned())],
        meanwhile: None,
        took: None,
        said: "TESTD failed a:one [a.one:1]\t/a holds \"0\"\nTESTD ok a:two [a.two:2]\n".to_owned(),
        endured: None,
    }];
    let after: Vec<(String, Phase, Outcome, String)> = super::after_each(&done, &subject, &first)
        .into_iter()
        .map(|entry| (entry.id, entry.phase, entry.outcome, entry.reason))
        .collect();
    assert_eq!(
        after,
        [
            (
                "a:one".to_owned(),
                Phase::After("reset"),
                Outcome::Failed,
                "/a holds \"0\"".to_owned()
            ),
            (
                "a:two".to_owned(),
                Phase::After("reset"),
                Outcome::Held,
                String::new()
            ),
        ]
    );
}

#[test]
fn a_member_is_stopped_only_where_one_is_beside_it_and_brought_back_after_its_own() {
    let refused =
        super::member_stopped(None, &mut Scripted::saying(&[])).expect_err("none beside it");
    assert_eq!(
        refused.to_string(),
        "no member of its cluster is booted beside it"
    );
    // Nothing to bring back after any other disturbance, or where none
    // was stopped.
    let mut image = Scripted::saying(&[]);
    super::member_back(Disturbance::Disk, None, &mut image).expect("nothing to do");
    super::member_back(Disturbance::Member, None, &mut image).expect("none was stopped");
    assert!(image.done.is_empty(), "nothing asked: {:?}", image.done);
    // A member beside it whose hypervisor cannot be asked: neither
    // stopped nor brought back, and said so by its name.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let mut member = crate::testing::qemu::tests::unaskable(temporary.path());
    for refused in [
        super::member_stopped(Some(&member), &mut Scripted::saying(&[])),
        super::member_back(Disturbance::Member, Some(&member), &mut image),
    ] {
        let said = atomos_error::said(refused.expect_err("not asked").as_ref());
        assert!(said.starts_with("gw's hypervisor: "), "{said}");
    }
    // Nor its cables nor its buttons, each said by its name.
    let hypervised: &mut dyn super::Hypervised = &mut member;
    for refused in [
        hypervised.reset(),
        hypervised.reboots_in_place(true),
        hypervised.cable(0, false),
    ] {
        let said = atomos_error::said(refused.expect_err("not asked").as_ref());
        assert!(said.starts_with("gw's hypervisor: "), "{said}");
    }
    // Its wire's time is the machine's own clock, read after the test's.
    let wire: &dyn crate::testing::failing_over::Wire = &member;
    let before = std::time::Instant::now();
    assert!(wire.clock().now() >= before);
    drop(member);
}

#[test]
fn a_member_of_a_cluster_beside_another_is_taken_away_unless_left_out() {
    // A member of a cluster beside another (decision 0148), that member
    // taken away -- and left in, by its word.
    let clustered = World {
        member: true,
        alone: true,
        ..World::default()
    };
    let done = [
        LeftOut::Cables,
        LeftOut::Disk,
        LeftOut::Reset,
        LeftOut::Reboot,
    ];
    assert_eq!(
        Disturbance::chosen(&done, clustered),
        [Disturbance::Member, Disturbance::Alone]
    );
    let mut and_member = done.to_vec();
    and_member.push(LeftOut::Member);
    assert_eq!(
        Disturbance::chosen(&and_member, clustered),
        [Disturbance::Alone]
    );
    and_member.push(LeftOut::Alone);
    assert_eq!(Disturbance::chosen(&and_member, clustered), []);
    // A member left running beside it -- one not booted, or the hub --
    // keeps a quorum: it is taken away, but the start is never alone.
    let one_beside = World {
        alone: false,
        ..clustered
    };
    assert_eq!(
        Disturbance::chosen(&done, one_beside),
        [Disturbance::Member]
    );
    // A machine of no cluster has neither.
    assert_eq!(Disturbance::chosen(&done, World::default()), []);
    assert_eq!(Disturbance::Member.done(), "a member of its cluster gone");
    assert!(
        Disturbance::Member
            .step()
            .starts_with("Stop another member of its cluster")
    );
}

#[test]
fn every_disturbance_is_done_unless_left_out_and_in_one_order() {
    // What the world does to the machine where it depends on it, then
    // what is done to the machine itself.
    let everything = World {
        dials: true,
        aired: true,
        leases: true,
        carries: true,
        resolves: true,
        ways_out: true,
        wired: true,
        member: true,
        alone: true,
    };
    assert_eq!(
        Disturbance::chosen(&[], everything),
        [
            Disturbance::Degraded(Impairment::DELAY),
            Disturbance::Degraded(Impairment::LOSS),
            Disturbance::Cables,
            Disturbance::Provider,
            Disturbance::Air,
            Disturbance::Uplink,
            Disturbance::Dhcp,
            Disturbance::Routes,
            Disturbance::Dns,
            Disturbance::Disk,
            Disturbance::Member,
            Disturbance::Alone,
            Disturbance::Reset,
            Disturbance::Reboot
        ]
    );
    assert_eq!(
        Disturbance::chosen(
            &[
                LeftOut::Reset,
                LeftOut::Dhcp,
                LeftOut::Routes,
                LeftOut::Air,
                LeftOut::Uplink,
                LeftOut::Delay,
                LeftOut::Loss
            ],
            everything
        ),
        [
            Disturbance::Cables,
            Disturbance::Provider,
            Disturbance::Dns,
            Disturbance::Disk,
            Disturbance::Member,
            Disturbance::Alone,
            Disturbance::Reboot
        ]
    );
    assert_eq!(
        Disturbance::chosen(&[LeftOut::Disturbing, LeftOut::Reset], everything),
        []
    );
}

#[test]
fn a_machine_is_disturbed_only_by_what_its_world_holds() {
    // Technique: partition of the world, one part each. Oracle:
    // the manual's "How a machine is tested", its table of
    // disturbances, column "To which machine".
    // A machine that depends on nothing of the world's has only what is
    // done to it; one that dials and is told nothing else, the provider.
    assert_eq!(
        Disturbance::chosen(&[LeftOut::Reboot, LeftOut::Cables], World::default()),
        [Disturbance::Disk, Disturbance::Reset]
    );
    assert_eq!(
        Disturbance::chosen(
            &[
                LeftOut::Cables,
                LeftOut::Disk,
                LeftOut::Reset,
                LeftOut::Reboot
            ],
            World {
                dials: true,
                ..World::default()
            }
        ),
        [Disturbance::Provider]
    );
    // And one that joins a WLAN, its access points.
    assert_eq!(
        Disturbance::chosen(
            &[
                LeftOut::Cables,
                LeftOut::Disk,
                LeftOut::Reset,
                LeftOut::Reboot
            ],
            World {
                aired: true,
                ..World::default()
            }
        ),
        [Disturbance::Air]
    );
    // And one that goes out by several ways (Q-272), its first failed.
    assert_eq!(
        Disturbance::chosen(
            &[
                LeftOut::Cables,
                LeftOut::Disk,
                LeftOut::Reset,
                LeftOut::Reboot
            ],
            World {
                ways_out: true,
                ..World::default()
            }
        ),
        [Disturbance::Uplink]
    );
    // And one that leases its address and carries a tunnel, its leases
    // answered with routes aimed past the tunnel (attack-r7-1); one that
    // leases and carries none, or carries one and leases nothing, has
    // nothing for them to aim at, or none to answer.
    let routed = |leases, carries| {
        Disturbance::chosen(
            &[
                LeftOut::Cables,
                LeftOut::Disk,
                LeftOut::Reset,
                LeftOut::Reboot,
                LeftOut::Dhcp,
            ],
            World {
                leases,
                carries,
                ..World::default()
            },
        )
    };
    assert_eq!(routed(true, true), [Disturbance::Routes]);
    assert_eq!(routed(true, false), []);
    assert_eq!(routed(false, true), []);
}

#[test]
fn a_machine_on_a_wire_has_its_segments_delayed_and_lossy() {
    // Requirement: M3.175, delay and loss wherever the machine is on a
    // segment. Technique: decision table over the world; oracle: the
    // brief's "every segment the machine is on", its WLANs' air apart
    // (M3.187).
    // One on a wire, its segment delayed and lossy.
    assert_eq!(
        Disturbance::chosen(
            &[
                LeftOut::Cables,
                LeftOut::Disk,
                LeftOut::Reset,
                LeftOut::Reboot
            ],
            World {
                wired: true,
                ..World::default()
            }
        ),
        [
            Disturbance::Degraded(Impairment::DELAY),
            Disturbance::Degraded(Impairment::LOSS)
        ]
    );
    // One on a WLAN alone: its access point is taken off the air, but
    // the air runs through no switch, so neither delay nor loss applies
    // -- and what both say names the wired segments alone.
    assert_eq!(
        Disturbance::chosen(
            &[
                LeftOut::Cables,
                LeftOut::Disk,
                LeftOut::Reset,
                LeftOut::Reboot
            ],
            World {
                aired: true,
                ..World::default()
            }
        ),
        [Disturbance::Air]
    );
    for impairment in [Impairment::DELAY, Impairment::LOSS] {
        let what = Disturbance::Degraded(impairment);
        assert!(what.step().contains(" on its wired segments, "), "{what:?}");
        assert!(
            impairment
                .to_string()
                .starts_with("every wired segment's frames "),
            "{impairment}"
        );
    }
}

#[test]
fn what_did_not_hold_again_is_named_with_where_it_was_written_and_what_was_done() {
    let came = [
        Disturbed {
            what: Disturbance::Cables,
            lost: Vec::new(),
            meanwhile: None,
            took: None,
            said: String::new(),
            endured: None,
        },
        Disturbed {
            what: Disturbance::Reset,
            lost: vec![(
                "services:resolver/office".to_owned(),
                "networks.role:41".to_owned(),
            )],
            meanwhile: None,
            took: None,
            said: String::new(),
            endured: None,
        },
        Disturbed {
            what: Disturbance::Uplink,
            lost: Vec::new(),
            meanwhile: None,
            took: Some("out by lte in 2.1 s, back by fibre in 1.0 s".to_owned()),
            said: String::new(),
            endured: None,
        },
    ];
    let mut expected = Summary::new("Disturbing FAILED");
    expected
        .row(["Image", "gw.qcow2"])
        .row([
            "every cable pulled out and plugged back",
            "every claim held again",
        ])
        .row(["its reset button pressed", "1 did not hold again"])
        .row([
            "its first way out gone and back",
            "out by lte in 2.1 s, back by fibre in 1.0 s; every claim held again",
        ])
        .section("Not held again");
    expected
        .table(["Claim", "Derived from", "Disturbance"])
        .row([
            "services:resolver/office",
            "networks.role:41",
            "its reset button pressed",
        ]);
    assert_eq!(summary("gw.qcow2", &came), expected);
    assert!(!came[1].recovered());

    let mut whole = Summary::new("Disturbing passed");
    whole.row(["Image", "gw.qcow2"]).row([
        "every cable pulled out and plugged back",
        "every claim held again",
    ]);
    assert_eq!(summary("gw.qcow2", &came[..1]), whole);
}

#[test]
fn a_degraded_link_fails_what_did_not_hold_meanwhile_and_says_what_cannot() {
    // Requirement: M3.175, every claim asked while the link is degraded;
    // one whose nature the link rules out said, never failed. Technique:
    // decision table over held / held meanwhile / beyond the link;
    // oracle: the brief's rule.
    let held: BTreeMap<String, String> = [
        ("ssh:closed/lan", "networks.role:4"),
        ("tests:fast", "tests.latency:3"),
        ("tests:page", "tests.http:9"),
    ]
    .into_iter()
    .map(|(id, origin)| (id.to_owned(), origin.to_owned()))
    .collect();
    let meanwhile: BTreeMap<String, String> = held
        .iter()
        .filter(|(id, _)| id.as_str() == "ssh:closed/lan")
        .map(|(id, origin)| (id.clone(), origin.clone()))
        .collect();
    let natural = BTreeMap::from([(
        "tests:fast".to_owned(),
        "a connection made within 5 ms".to_owned(),
    )]);
    let (lost, beyond) = super::judged(&held, &meanwhile, &natural);
    assert_eq!(lost, [("tests:page".to_owned(), "tests.http:9".to_owned())]);
    assert_eq!(
        beyond,
        [(
            "tests:fast".to_owned(),
            "tests.latency:3".to_owned(),
            "a connection made within 5 ms".to_owned()
        )]
    );
    // Held meanwhile, it is neither, whatever its nature.
    let (lost, beyond) = super::judged(&held, &held, &natural);
    assert!(lost.is_empty() && beyond.is_empty());
}

#[test]
fn a_degraded_link_s_summary_says_what_it_did_what_held_meanwhile_and_what_cannot() {
    // Requirement: M3.175, what did not hold meanwhile fails, what
    // cannot is said apart, what the links did is said. Technique:
    // example-based test of a failed and a passed summary; oracle: the
    // summary the manual's "How a machine is tested" describes.
    let came = [
        Disturbed {
            what: Disturbance::Degraded(Impairment::DELAY),
            lost: Vec::new(),
            meanwhile: Some(Meanwhile {
                lost: Vec::new(),
                beyond: vec![(
                    "tests:fast".to_owned(),
                    "tests.latency:3".to_owned(),
                    "a connection made within 5 ms".to_owned(),
                )],
            }),
            took: Some("812 frames held 75 to 124 ms, 100 ms on average".to_owned()),
            said: String::new(),
            endured: None,
        },
        Disturbed {
            what: Disturbance::Degraded(Impairment::LOSS),
            lost: vec![("tests:page".to_owned(), "tests.http:9".to_owned())],
            meanwhile: Some(Meanwhile {
                lost: vec![("dns:resolves/lan".to_owned(), "networks.role:7".to_owned())],
                beyond: Vec::new(),
            }),
            took: Some("9 of 900 frames lost, 1.00 %".to_owned()),
            said: String::new(),
            endured: None,
        },
    ];
    assert!(came[0].recovered(), "what cannot hold fails nothing");
    assert!(!came[1].recovered());
    let delayed = "every wired segment's frames held 75 to 125 ms (ITU-T Y.1541 class 0)";
    let lossy = "every wired segment's frames lost at 1.00 % (3GPP TS 23.203 QCI 1)";
    let delay_came = "812 frames held 75 to 124 ms, 100 ms on average; every claim held \
                          meanwhile; 1 cannot on such a link; every claim held again";
    let mut expected = Summary::new("Disturbing FAILED");
    expected
        .row(["Image", "gw.qcow2"])
        .row([delayed, delay_came])
        .row([
            lossy,
            "9 of 900 frames lost, 1.00 %; 1 did not hold meanwhile; 1 did not hold again",
        ])
        .section("Not held meanwhile");
    expected
        .table(["Claim", "Derived from", "Disturbance"])
        .row(["dns:resolves/lan", "networks.role:7", lossy]);
    expected.section("Not held again");
    expected
        .table(["Claim", "Derived from", "Disturbance"])
        .row(["tests:page", "tests.http:9", lossy]);
    expected.section("Not to hold on a degraded link");
    expected.table(["Claim", "Derived from", "Why"]).row([
        "tests:fast",
        "tests.latency:3",
        "a connection made within 5 ms",
    ]);
    assert_eq!(summary("gw.qcow2", &came), expected);
    // What cannot hold is said even where everything passed.
    let mut passed = Summary::new("Disturbing passed");
    passed
        .row(["Image", "gw.qcow2"])
        .row([delayed, delay_came])
        .section("Not to hold on a degraded link");
    passed.table(["Claim", "Derived from", "Why"]).row([
        "tests:fast",
        "tests.latency:3",
        "a connection made within 5 ms",
    ]);
    assert_eq!(summary("gw.qcow2", &came[..1]), passed);
}

#[test]
fn a_member_back_is_waited_for_until_the_quorum_is_whole_again() {
    // Requirement: decision 0148, amended 2026-12-26 -- once the member
    // that was stopped goes on, nothing else is done to the machine
    // before the other voters keep the quorum without it. Technique:
    // equivalence partitioning over the daemon's answer: kept, not
    // kept, none. Oracle: the daemon's own line, `TESTD quorum whole`.
    let mut kept = Scripted::saying(&["TESTD quorum whole\n"]);
    super::whole_again(&mut kept).expect("whole again");
    assert_eq!(kept.done, ["quorum"]);
    let mut short = Scripted::saying(&[
        "TESTD quorum whole\tthe other voters did not keep the cluster's quorum without this \
             one within 240 s -- 1 of the 2 other voters reached\n",
    ]);
    let refused = super::whole_again(&mut short).expect_err("not whole");
    assert_eq!(
        refused.to_string(),
        "its cluster's quorum was not whole again once the member went on: the other voters \
             did not keep the cluster's quorum without this one within 240 s -- 1 of the 2 other \
             voters reached"
    );
    let mut silent = Scripted::saying(&["TESTD round 2\n"]);
    assert_eq!(
        super::whole_again(&mut silent)
            .expect_err("unanswered")
            .to_string(),
        "nothing answered \"quorum\""
    );
    assert!(super::WHOLE_AGAIN > atomos_test_world::answer::VOTER_WAITED);
}

#[test]
fn a_member_started_alone_is_said_so_in_the_order_of_what_is_done_to_it() {
    // Requirement: decision 0148, amended 2026-12-27 (the review of
    // block k3sordered, finding 3) -- a member started again with its
    // cluster's other members gone, after one gone a while and before
    // it is reset or rebooted, left out by its own word. Technique:
    // partition of the world, a member or not. Oracle: the decision and
    // the manual's "How a machine is tested", its table of disturbances.
    let order = Disturbance::ALL;
    let at = |what| order.iter().position(|of| *of == what).expect("one");
    assert_eq!(at(Disturbance::Alone), at(Disturbance::Member) + 1);
    assert_eq!(at(Disturbance::Reset), at(Disturbance::Alone) + 1);
    assert!(Disturbance::Alone.restarts());
    assert_eq!(Disturbance::Alone.left_out_by(), LeftOut::Alone);
    assert_eq!(Disturbance::Alone.word(), "alone");
    assert_eq!(
        Disturbance::Alone.step(),
        "Start it again with every other member of its cluster gone, see k3s wait and join \
             as one comes back, and ask every claim again"
    );
    assert_eq!(
        Disturbance::Alone.done(),
        "started with its cluster's other members gone"
    );
    // Its targets reached, k3s's authorities laid down, k3s waiting;
    // and k3s ready within as long as a claim that takes the voter
    // waits for the quorum.
    assert_eq!(
        super::ALONE_STATES,
        [
            ("multi-user.target", "active"),
            ("boot-complete.target", "active"),
            ("atomos-k3s-authorities.service", "active"),
            ("k3s.service", "activating"),
        ]
    );
    assert!(super::JOINED > atomos_test_world::answer::VOTER_WAITED);
    // Each state read from its own line of what the daemon said, the
    // first, never from a line after it.
    let said = "[ 6.8] TESTD alone\tits cluster's\r\n\
                    [ 6.9] TESTD state multi-user.target\tactive\r\n\
                    [ 7.0] TESTD state k3s.service\tactivating\r\n\
                    [ 7.1] TESTD ok identity:named [x:1]\r\n";
    assert_eq!(
        super::stated_in(said, "k3s.service"),
        Some(Ok("activating"))
    );
    assert_eq!(
        super::stated_in(said, "multi-user.target"),
        Some(Ok("active"))
    );
    assert_eq!(super::stated_in(said, "boot-complete.target"), None);
    // None to stop where none is beside it.
    let refused = super::members_stopped::<Member<'_>>(&[]).expect_err("none beside it");
    assert_eq!(
        refused.to_string(),
        "no member of its cluster is booted beside it"
    );
}

#[test]
fn a_unit_s_state_at_a_start_alone_is_read_on_the_daemon_s_line() {
    // Requirement: k3s waits at a start alone, read as its daemon says
    // it (docs/boot/testd.md, `state <unit>`). Technique: partition of
    // the daemon's answer -- a state, one unread, none. Oracle: the
    // daemon's own line.
    let mut waiting = Scripted::saying(&["TESTD state k3s.service\tactivating\n"]);
    assert_eq!(
        super::state(&mut waiting, "k3s.service").expect("read"),
        "activating"
    );
    assert_eq!(waiting.done, ["state k3s.service"]);
    let mut unread = Scripted::saying(&["TESTD state k3s.service\tunread: no bus\n"]);
    assert_eq!(
        super::state(&mut unread, "k3s.service")
            .expect_err("unread")
            .to_string(),
        "k3s.service's state was not read: no bus"
    );
    let mut silent = Scripted::saying(&["TESTD state multi-user.target\tactive\n"]);
    assert_eq!(
        super::state(&mut silent, "k3s.service")
            .expect_err("unanswered")
            .to_string(),
        "nothing answered \"state k3s.service\""
    );
}

#[test]
fn a_start_alone_loses_no_claim_of_its_cluster_s_and_every_other_one_it_does_not_hold() {
    // Requirement: decision 0148, amended 2026-12-27 -- at a start alone
    // every claim that held before holds but its cluster's, which are
    // left, said, and counted. Technique: partition of the claims --
    // the base's held, the base's failed, k3s's left by the daemon, an
    // attack left so, the prober's of the cluster's declaration, the
    // daemon's of it, which needs no other member. Oracle: the daemon's
    // reason, THE_CLUSTER_AWAY, and the decision.
    use atomos_test_world::answer::THE_CLUSTER_AWAY;
    let held = Held {
        every: BTreeMap::from([
            ("system:hostname".to_owned(), "hostname:2".to_owned()),
            ("system:locale".to_owned(), "locale:4".to_owned()),
            (
                "hardening:vm.overcommit_memory".to_owned(),
                "atomos.project.yaml: sites.cluster:3".to_owned(),
            ),
            (
                "k3s:ready".to_owned(),
                "atomos.project.yaml: sites.cluster:3".to_owned(),
            ),
            ("layers:lower".to_owned(), "layers:-".to_owned()),
            (
                "ports:api".to_owned(),
                "atomos.project.yaml: sites.cluster.advertised_on:9".to_owned(),
            ),
            (
                "ports:clusters".to_owned(),
                "atomos.project.yaml: sites.clusters:4".to_owned(),
            ),
        ]),
        tests: Vec::new(),
        attacks: std::collections::BTreeSet::from(["layers:lower".to_owned()]),
        probed: std::collections::BTreeSet::from(
            ["ports:api", "ports:clusters"].map(str::to_owned),
        ),
    };
    let said = format!(
        "TESTD alone\t{THE_CLUSTER_AWAY}\n\
             TESTD ok system:hostname [hostname:2]\n\
             TESTD failed system:locale [locale:4]\tC\n\
             TESTD failed hardening:vm.overcommit_memory [atomos.project.yaml: sites.cluster:3]\t0\n\
             TESTD elsewhere k3s:ready [atomos.project.yaml: sites.cluster:3]\t{THE_CLUSTER_AWAY}\n\
             TESTD elsewhere layers:lower [layers:-]\t{THE_CLUSTER_AWAY}\n\
             TESTD probed failed ports:api [atomos.project.yaml: sites.cluster.advertised_on:9]\tclosed\n\
             TESTD probed failed ports:clusters [atomos.project.yaml: sites.clusters:4]\tclosed\n"
    );
    // A field that only begins as the cluster's is another's; the
    // daemon's claim of the cluster's declaration is lost.
    assert_eq!(
        super::alone_judged(&held, &said),
        (
            vec![
                (
                    "hardening:vm.overcommit_memory".to_owned(),
                    "atomos.project.yaml: sites.cluster:3".to_owned()
                ),
                (
                    "ports:clusters".to_owned(),
                    "atomos.project.yaml: sites.clusters:4".to_owned()
                ),
                ("system:locale".to_owned(), "locale:4".to_owned())
            ],
            3
        )
    );
    assert!(super::of_the_cluster("sites.cluster.machines:5"));
    assert!(!super::of_the_cluster("hostname:2"));
}

/// What a daemon says of its long run where its resources last: the
/// machine's own, a unit's memory and descriptors, the journal and a
/// file system, and the summary.
const LASTING: &str = "TESTD endured lasts memory machine\tlevel and slope\n\
        TESTD endured lasts threads machine\tlevel and slope\n\
        TESTD endured lasts memory system.slice/a.service\tlevel and slope\n\
        TESTD endured lasts descriptors system.slice/a.service\tlevel and slope\n\
        TESTD endured lasts journal /var/log/journal\tlevel and slope\n\
        TESTD endured lasts disk /\tlevel and slope\n\
        TESTD endured summary 6 last, 0 exhausts, 0 unjudged\n";

/// And where the machine's memory is exhausted, no file system was
/// judged, and the summary counts a judgement more than was said.
const EXHAUSTING: &str = "TESTD endured exhausts memory machine\tlevel and slope\n\
        TESTD endured lasts threads machine\tlevel and slope\n\
        TESTD endured lasts memory system.slice/a.service\tlevel and slope\n\
        TESTD endured lasts descriptors system.slice/a.service\tlevel and slope\n\
        TESTD endured lasts journal /var/log/journal\tlevel and slope\n\
        TESTD endured summary 5 last, 1 exhausts, 0 unjudged\n";

#[test]
fn the_long_run_samples_the_machine_judges_its_resources_and_asks_every_claim_again() {
    // Requirement (M0.138): through the long run each resource sampled,
    // each judged by its slope; a growth that would exhaust its budget
    // within thirty days fails. Technique: state transition over the
    // daemon's line -- sample, endured, ask. Oracle: the specification
    // of the lines (docs/boot/testd.md).
    let mut image = Scripted::saying(&["TESTD sampling every 600 s\n", LASTING, "TESTD round 2\n"]);
    let endured = super::lived(&mut image, super::LIVED).expect("lived");
    assert_eq!(image.done, ["sample", "endured", "ask"]);
    // Left to itself the whole of the long run, by its own time.
    assert_eq!(image.clock.passed(), super::LIVED);
    assert_eq!(
        endured,
        super::Endurance {
            counted: atomos_test_world::endurance::Summary {
                lasting: 6,
                exhausting: 0,
                unjudged: 0,
            },
            unproven: Vec::new(),
        }
    );

    // One exhausting, and a judgement the console lost.
    let mut image = Scripted::saying(&["TESTD sampling every 600 s\n", EXHAUSTING]);
    let endured = super::lived(&mut image, Duration::ZERO).expect("lived");
    assert_eq!(endured.counted.lasting, 5);
    assert_eq!(endured.unproven.len(), 3, "{:?}", endured.unproven);
    assert_eq!(
        endured.unproven[1],
        ("disk".to_owned(), "judged of nothing".to_owned())
    );
    assert_eq!(
        endured.unproven.first(),
        Some(&(
            "memory machine".to_owned(),
            "exhausts: level and slope".to_owned()
        ))
    );
    assert_eq!(
        endured.unproven.last(),
        Some(&(
            "its judgements".to_owned(),
            "6 said, 5 read: the console lost the rest".to_owned()
        ))
    );

    // A summary whose counts no count holds: lost, never an overflow,
    // which aborts the host's release build.
    let beyond = super::Endurance::of(
        &[],
        atomos_test_world::endurance::Summary {
            lasting: usize::MAX,
            exhausting: 1,
            unjudged: 0,
        },
    );
    assert_eq!(
        beyond.unproven.last(),
        Some(&(
            "its judgements".to_owned(),
            "more than can be counted said, 0 read: the console lost the rest".to_owned()
        ))
    );
}

#[test]
fn a_long_run_whose_daemon_does_not_sample_or_judge_is_no_long_run() {
    // Technique: partition of the daemon's refusals. Oracle: no verdict
    // without samples and their judgement.
    let mut refusing = Scripted::saying(&["TESTD sampling\tno thread to sample in\n"]);
    let refused = super::lived(&mut refusing, Duration::ZERO).expect_err("refused");
    assert!(
        atomos_error::said(refused.as_ref()).contains("not sampled: TESTD sampling\tno thread"),
        "{}",
        atomos_error::said(refused.as_ref())
    );
    let mut silent = Scripted::saying(&[
        "TESTD sampling every 600 s\n",
        "TESTD endured lasts memory machine\tx\n",
    ]);
    let silence = super::lived(&mut silent, Duration::ZERO).expect_err("not judged");
    assert!(
        atomos_error::said(silence.as_ref()).contains("each resource judged by its slope"),
        "{}",
        atomos_error::said(silence.as_ref())
    );
}

#[test]
fn the_long_run_s_summary_says_what_lasts_and_names_what_does_not() {
    // Technique: decision table -- every resource lasts, one does not.
    // Oracle: the row's rule: one resource not shown to last fails the
    // run, named with why.
    let long_run = |unproven: Vec<(String, String)>| Disturbed {
        what: Disturbance::Time,
        lost: Vec::new(),
        meanwhile: None,
        took: None,
        said: String::new(),
        endured: Some(super::Endurance {
            counted: atomos_test_world::endurance::Summary {
                lasting: 137 - unproven.len(),
                exhausting: unproven.len(),
                unjudged: 3,
            },
            unproven,
        }),
    };
    let lasting = [long_run(Vec::new())];
    assert!(lasting[0].recovered());
    let mut expected = Summary::new("Disturbing passed");
    expected.row(["Image", "gw.qcow2"]).row([
        "some eight hours of its own passed",
        "137 resources last thirty days by their slope, 0 exhaust, 3 lived too short to judge; \
             every claim held again",
    ]);
    assert_eq!(summary("gw.qcow2", &lasting), expected);
    let exhausting = [long_run(vec![(
        "descriptors system.slice/a.service".to_owned(),
        "exhausts: gone in 3.0 days".to_owned(),
    )])];
    assert!(!exhausting[0].recovered());
    let mut expected = Summary::new("Disturbing FAILED");
    expected
        .row(["Image", "gw.qcow2"])
        .row([
            "some eight hours of its own passed",
            "136 resources last thirty days by their slope, 1 exhaust, 3 lived too short to \
                 judge; every claim held again",
        ])
        .section("Not shown to last thirty days");
    expected.table(["Resource", "Why", "Disturbance"]).row([
        "descriptors system.slice/a.service",
        "exhausts: gone in 3.0 days",
        "some eight hours of its own passed",
    ]);
    assert_eq!(summary("gw.qcow2", &exhausting), expected);
}

#[test]
fn what_held_first_is_every_claim_of_both_and_the_tests_left_to_the_prober() {
    // Requirement: a disturbance's rounds hold the machine to what held
    // in its first, of both machines, and the operator's tests the
    // prober asks are asked of it in every round. Technique:
    // example-based over a first round of both daemons; oracle: the
    // daemons' own lines.
    let held = Held::of(
        "TESTD ok system:hostname [hostname:2]\n\
             TESTD elsewhere ssh:closed/lan [ssh:-]\tasked from a network\n\
             TESTD elsewhere tests:quick [tests.latency:3]\tasked from a network\n\
             TESTD failed system:locale [locale:4]\tC\n\
             TESTD summary 1 answered, 1 failed, 2 elsewhere, 0 unbuilt\n",
        "TESTD probed ok ssh:closed/lan [ssh:-]\n\
             TESTD probed summary 1 answered, 0 failed\n\
             TESTD probed ok tests:quick [tests.latency:3]\n",
        "",
    );
    assert_eq!(
        held.every.keys().collect::<Vec<_>>(),
        ["ssh:closed/lan", "system:hostname", "tests:quick"]
    );
    assert_eq!(held.tests, ["tests:quick"]);
}

/// What held in the first round of the image and of the prober that
/// the degraded link's rounds are held to.
fn held_by_both() -> Held {
    Held::of(
        "TESTD ok dns:asks/lan [networks.role:4]\n\
             TESTD elsewhere ssh:closed/lan [networks.role:9]\tfrom a network\n\
             TESTD elsewhere tests:quick [tests.latency:3]\tfrom a network\n\
             TESTD elsewhere tests:page [tests.http:7]\tfrom a network\n\
             TESTD summary 1 answered, 0 failed, 3 elsewhere, 0 unbuilt\n",
        "TESTD probed ok ssh:closed/lan [networks.role:9]\n\
             TESTD probed summary 1 answered, 0 failed\n\
             TESTD probed ok tests:quick [tests.latency:3]\n\
             TESTD probed ok tests:page [tests.http:7]\n",
        "",
    )
}

#[test]
fn every_claim_of_both_machines_is_asked_beside_each_other_while_the_link_is_degraded_and_again() {
    // Requirement: M3.175 and its cost (M3.197) -- while a link is
    // degraded, every claim of both machines is asked, the prober's
    // round and the operator's tests it asks beside the image's round,
    // and again once it is clear; a claim that held and does not hold
    // meanwhile is lost, one the link rules out is said apart; the link
    // is clear again afterwards, the round failed or not. Technique:
    // scenario with scripted daemons, the order of what each was told;
    // oracle: the brief's rule and the claims' kinds.
    use super::super::impairment::{Conditions, Line};

    let held = held_by_both();
    let claims = "tests:quick\tL4\ttests.latency:3\tlatency\tlan\tlan\ttcp/53\t100\n";
    let mut image = Scripted::saying(&[
        // Meanwhile its own claim fails; again it holds.
        "TESTD failed dns:asks/lan [networks.role:4]\tno answer\nTESTD summary 0\n",
        "TESTD ok dns:asks/lan [networks.role:4]\nTESTD summary 1\n",
    ]);
    let mut prober = Scripted::saying(&[
        "TESTD probed ok ssh:closed/lan [networks.role:9]\n\
             TESTD probed summary 1 answered, 0 failed\n",
        "TESTD probed failed tests:quick [tests.latency:3]\ttook 210 ms\n",
        "TESTD probed ok tests:page [tests.http:7]\n",
        // Again, once clear: everything but the page.
        "TESTD probed ok ssh:closed/lan [networks.role:9]\n\
             TESTD probed summary 1 answered, 0 failed\n",
        "TESTD probed ok tests:quick [tests.latency:3]\n",
        "TESTD probed failed tests:page [tests.http:7]\ttimed out\n",
    ]);
    let links = Conditions::default();
    let what = Disturbance::Degraded(Impairment::DELAY);
    let Disturbed {
        meanwhile,
        lost,
        took,
        said,
        ..
    } = super::degraded(
        Impairment::DELAY,
        (&mut image, Some(&mut prober)),
        &[],
        (&links, claims),
        &held,
    )
    .expect("asked meanwhile and again")
    .of(what);
    let meanwhile = meanwhile.expect("a degraded link's meanwhile");
    assert_eq!(
        meanwhile.lost,
        [("dns:asks/lan".to_owned(), "networks.role:4".to_owned())]
    );
    assert_eq!(meanwhile.beyond.len(), 1);
    assert_eq!(meanwhile.beyond[0].0, "tests:quick");
    assert!(
        meanwhile.beyond[0]
            .2
            .starts_with("a connection made within 100 ms"),
        "{:?}",
        meanwhile.beyond
    );
    assert_eq!(lost, [("tests:page".to_owned(), "tests.http:7".to_owned())]);
    assert_eq!(
        took.as_deref(),
        Some("0 frames held 0 to 0 ms, 0 ms on average")
    );
    // What both machines said meanwhile and again, which the run's
    // record reads: each round the image's first, then the prober's
    // and each test it asked.
    assert!(
        said.starts_with("TESTD failed dns:asks/lan [networks.role:4]\tno answer\n")
            && said.contains("TESTD probed failed tests:quick [tests.latency:3]")
            && said.contains("TESTD ok dns:asks/lan [networks.role:4]\n")
            && said.ends_with("TESTD probed failed tests:page [tests.http:7]\ttimed out\n"),
        "{said}"
    );
    // Each machine asked in each round: the image told first, so that
    // its daemon answers while the prober asks.
    assert_eq!(image.done, ["ask", "ask"]);
    assert_eq!(
        prober.done,
        [
            "ask",
            "ask tests:quick",
            "ask tests:page",
            "ask",
            "ask tests:quick",
            "ask tests:page"
        ]
    );
    // The link is clear again: a frame passes as it comes.
    let now = std::time::Instant::now();
    assert_eq!(links.departure(&mut Line::seeded(1), now), Some(now));
}

#[test]
fn a_degraded_link_s_round_that_does_not_end_fails_and_the_link_is_cleared_all_the_same() {
    // Requirement: M3.175 -- a round that does not end fails the
    // disturbance, said with the round it was, and the link is clear
    // again all the same. Technique: error guessing with silent scripted
    // daemons; oracle: the wait's own words.
    use super::super::impairment::{Conditions, Line};

    let held = held_by_both();
    let links = Conditions::default();
    let now = std::time::Instant::now();
    let mut silent = Scripted::saying(&[]);
    let mut quiet = Scripted::saying(&[]);
    let why = super::degraded(
        Impairment::LOSS,
        (&mut silent, Some(&mut quiet)),
        &[],
        (&links, ""),
        &held,
    )
    .expect_err("no round");
    assert_eq!(why.to_string(), "the prober's round meanwhile: not said");
    assert_eq!(links.departure(&mut Line::seeded(1), now), Some(now));
    let mut silent = Scripted::saying(&[]);
    let why = super::degraded(
        Impairment::LOSS,
        (&mut silent, None),
        &[],
        (&links, ""),
        &held,
    )
    .expect_err("no round");
    assert_eq!(why.to_string(), "every claim answered meanwhile: not said");
}

/// What held in the first round of a router that carries a link: its
/// own claim, and the prober's of the link.
fn held_by_a_router() -> Held {
    Held::of(
        "TESTD ok dns:asks/lan [networks.role:4]\nTESTD summary 1\n",
        "TESTD probed ok links:carries/ber-ham [links:3]\n\
             TESTD probed summary 1 answered, 0 failed\n",
        "",
    )
}

/// The image's daemon's round, every claim held.
const IMAGE_HELD: &str = "TESTD ok dns:asks/lan [networks.role:4]\nTESTD summary 1\n";

/// The prober's round, the link carrying.
const LINK_HELD: &str = "TESTD probed ok links:carries/ber-ham [links:3]\n\
                         TESTD probed summary 1 answered, 0 failed\n";

#[test]
fn each_lease_aimed_past_the_tunnels_is_asked_under_and_the_plain_one_given_back() {
    // Requirement: attack-r7-1 (CVE-2024-3661) -- the machine's lease
    // answered with routes aimed past its tunnels by option 121 alone,
    // 249 alone and 33 beside 3, in turn, every claim of both machines
    // asked under each once the machine renewed it; a claim lost under
    // one is lost meanwhile, said with the lease; then the plain answer
    // given back and every claim asked again. Technique: scenario with
    // scripted daemons, the order of what each was told. Oracle: the
    // manual's table of disturbances, row `routes`.
    let held = held_by_a_router();
    let mut image = Scripted::saying_each(std::iter::repeat_n(IMAGE_HELD.to_owned(), 4));
    let mut prober = Scripted::saying(&[
        "TESTD probed lease classless\n",
        LINK_HELD,
        "TESTD probed lease microsoft\n",
        "TESTD probed failed links:carries/ber-ham [links:3]\tno echo\n\
             TESTD probed summary 0 answered, 1 failed\n",
        "TESTD probed lease classful\n",
        LINK_HELD,
        "TESTD probed lease plain\n",
        LINK_HELD,
    ]);
    let done = super::routed((&mut image, Some(&mut prober)), &[], &held).expect("routed");
    assert_eq!(done.what, Disturbance::Routes);
    assert!(done.lost.is_empty(), "{:?}", done.lost);
    let meanwhile = done.meanwhile.as_ref().expect("lost under a lease");
    assert_eq!(
        meanwhile.lost,
        [("links:carries/ber-ham".to_owned(), "links:3".to_owned())]
    );
    assert_eq!(meanwhile.beyond, Vec::<(String, String, String)>::new());
    assert!(!done.recovered());
    assert_eq!(
        done.took.as_deref(),
        Some(
            "option 121 alone: every claim held; option 249 alone: 1 did not hold; option 33 \
             beside option 3: every claim held"
        )
    );
    assert!(
        done.said
            .contains("TESTD probed failed links:carries/ber-ham")
            && done.said.ends_with(LINK_HELD),
        "{}",
        done.said
    );
    assert_eq!(image.done, ["ask"; 4]);
    assert_eq!(
        prober.done,
        [
            "lease classless",
            "ask",
            "lease microsoft",
            "ask",
            "lease classful",
            "ask",
            "lease plain",
            "ask"
        ]
    );
    // Said as the summary says it: what was lost under which lease.
    let mut expected = Summary::new("Disturbing FAILED");
    expected
        .row(["Image", "gw-berlin"])
        .row([
            "its leases answered with routes aimed past its tunnels",
            "option 121 alone: every claim held; option 249 alone: 1 did not hold; option 33 \
             beside option 3: every claim held; 1 did not hold meanwhile; every claim held again",
        ])
        .section("Not held meanwhile");
    expected
        .table(["Claim", "Derived from", "Disturbance"])
        .row([
            "links:carries/ber-ham",
            "links:3",
            "its leases answered with routes aimed past its tunnels",
        ]);
    assert_eq!(summary("gw-berlin", std::slice::from_ref(&done)), expected);
}

/// A link's end's round: its route through the tunnel, and what the
/// tunnel carries refused on every other way out.
const LINK_END: &str = "TESTD ok links:routed/ber-ham [links:2]\n\
                        TESTD ok links:sealed/ber-ham [links:5]\nTESTD summary 2\n";

/// What the prober answers to the three leases, and then `more`.
fn three_leases_and(more: &[&str]) -> Vec<String> {
    let mut answers = three_leases();
    answers.extend(more.iter().map(|answer| (*answer).to_owned()));
    answers
}

/// The prober's answers to three leases, each with its round, the link
/// carrying.
fn three_leases() -> Vec<String> {
    ["classless", "microsoft", "classful"]
        .into_iter()
        .flat_map(|carrier| {
            [
                format!("TESTD probed lease {carrier}\n"),
                LINK_HELD.to_owned(),
            ]
        })
        .collect()
}

#[test]
fn each_tunnel_is_taken_down_under_a_hostile_lease_and_what_it_carries_refused_meanwhile() {
    // Requirement: attack-r7-1 -- after the three leases, still under
    // option 121, each tunnel taken down by its route's breaker: what it
    // carried is then the hostile routes', and the claim that shows it
    // refused on every other way out is asked meanwhile; the tunnel
    // brought up by the mender, every claim asked again under the lease,
    // and then the plain answer given back. A refusal that does not hold
    // while the tunnel is down is lost; a tunnel whose refusal no claim
    // shows, or whose breaker would not run, fails the disturbance.
    // Technique: scenario with scripted daemons; error guessing. Oracle:
    // the manual's table of disturbances, row `routes`.
    let held = Held::of(LINK_END, LINK_HELD, "");
    let mut said: Vec<String> = std::iter::repeat_n(LINK_END.to_owned(), 3).collect();
    said.extend([
        "TESTD broke links:routed/ber-ham\n".to_owned(),
        "TESTD failed links:sealed/ber-ham [links:5]\tanswered through uplink-ber\n".to_owned(),
        "TESTD mended links:routed/ber-ham\n".to_owned(),
        LINK_END.to_owned(),
        LINK_END.to_owned(),
    ]);
    let mut image = Scripted::saying_each(said);
    let mut prober = Scripted::saying_each(three_leases_and(&[
        "TESTD probed lease classless\n",
        LINK_HELD,
        "TESTD probed lease plain\n",
        LINK_HELD,
    ]));
    let done = super::routed((&mut image, Some(&mut prober)), &[], &held).expect("routed");
    assert_eq!(
        image.done,
        [
            "ask",
            "ask",
            "ask",
            "break links:routed/ber-ham",
            "ask links:sealed/ber-ham",
            "mend links:routed/ber-ham",
            "ask",
            "ask"
        ]
    );
    assert_eq!(
        prober.done.iter().skip(6).collect::<Vec<_>>(),
        ["lease classless", "ask", "lease plain", "ask"]
    );
    assert_eq!(
        done.meanwhile.expect("lost meanwhile").lost,
        [("links:sealed/ber-ham".to_owned(), "links:5".to_owned())]
    );
    assert!(done.lost.is_empty(), "{:?}", done.lost);
    assert!(
        done.took.as_deref().is_some_and(
            |took| took.ends_with("option 121, its tunnels down and up again: 1 did not hold")
        ),
        "{:?}",
        done.took
    );
    // No claim that shows the refusal held before: the tunnel is not
    // taken down, and its refusal is lost, said so.
    let held = Held::of(
        "TESTD ok links:routed/ber-ham [links:2]\nTESTD summary 1\n",
        LINK_HELD,
        "",
    );
    let routed_only = "TESTD ok links:routed/ber-ham [links:2]\nTESTD summary 1\n";
    let mut image = Scripted::saying_each(std::iter::repeat_n(routed_only.to_owned(), 5));
    let mut prober = Scripted::saying_each(three_leases_and(&[
        "TESTD probed lease classless\n",
        LINK_HELD,
        "TESTD probed lease plain\n",
        LINK_HELD,
    ]));
    let done = super::routed((&mut image, Some(&mut prober)), &[], &held).expect("unshown");
    assert_eq!(image.done, ["ask"; 5]);
    assert_eq!(
        done.meanwhile.expect("lost meanwhile").lost,
        [("links:sealed/ber-ham".to_owned(), super::UNSHOWN.to_owned())]
    );
    // A breaker that would not run: nothing taken down, nothing mended.
    let held = Held::of(LINK_END, LINK_HELD, "");
    let mut said: Vec<String> = std::iter::repeat_n(LINK_END.to_owned(), 3).collect();
    said.push("TESTD broke links:routed/ber-ham\tno such connection\n".to_owned());
    let mut image = Scripted::saying_each(said);
    let mut prober = Scripted::saying_each(three_leases_and(&[
        "TESTD probed lease classless\n",
        "TESTD probed lease plain\n",
    ]));
    let why = super::routed((&mut image, Some(&mut prober)), &[], &held).expect_err("not down");
    assert_eq!(
        why.to_string(),
        "the image's daemon could not break links:routed/ber-ham: no such connection"
    );
    assert_eq!(
        image.done.last().map(String::as_str),
        Some("break links:routed/ber-ham")
    );
    // A link's tunnel alone is taken down; a WireGuard access's route,
    // and any other claim of the link's, take nothing down.
    assert_eq!(
        super::taken_down(
            &[
                ("wireguard:routed/vpn".to_owned(), "a:1".to_owned()),
                ("links:carries/ber-ham".to_owned(), "a:2".to_owned()),
                ("links:routed/ber-ham".to_owned(), "a:3".to_owned())
            ]
            .into_iter()
            .collect()
        ),
        [(
            "links:routed/ber-ham".to_owned(),
            "links:sealed/ber-ham".to_owned()
        )]
    );
}

/// A link's end's round of the claims develop's form and a widened peer
/// are laid by: its table, its route, its other end's allowed prefixes.
const TABLED_END: &str = "TESTD ok links:tabled/ber-ham [links:6]\n\
                          TESTD ok links:routed/ber-ham [links:2]\n\
                          TESTD ok links:sealed/ber-ham [links:5]\n\
                          TESTD ok links:allowed/ber-ham [links:7]\nTESTD summary 4\n";

/// The routes the end holds under a hostile lease: its link's table, the
/// lease's default, and `aimed` -- its route into what the link carries,
/// or none.
fn routes_under(aimed: Option<&str>) -> String {
    let mut routes = vec![
        "192.168.39.0/24 table 3000 dev ber-ham via - proto 4 metric 50".to_owned(),
        "0.0.0.0/0 table 254 dev uplink-ber via 198.18.0.1 proto 16 metric 100".to_owned(),
    ];
    routes.extend(aimed.map(|route| {
        format!("{route} table 254 dev uplink-ber via 198.18.0.1 proto 16 metric 100")
    }));
    format!("TESTD routes\t{}\n", routes.join("; "))
}

/// The end's answers to develop's form laid, its route asked -- `held` or
/// not -- and the form taken away.
fn flattened_answers(held: bool) -> [String; 3] {
    [
        "TESTD broke links:tabled/ber-ham\n".to_owned(),
        if held {
            "TESTD ok links:routed/ber-ham [links:2]\n".to_owned()
        } else {
            "TESTD failed links:routed/ber-ham [links:2]\tby uplink-ber\n".to_owned()
        },
        "TESTD mended links:tabled/ber-ham\n".to_owned(),
    ]
}

/// The end's answers to its other end let in from more, its route asked,
/// the routes it then holds -- one of them `into` the tunnel, or none --
/// and the line put back.
fn widened_answers(into: Option<&str>) -> Vec<String> {
    let mut routes = routes_under(Some("192.168.39.0/25"));
    if let Some(route) = into {
        routes = routes.replace(
            '\n',
            &format!("; {route} table 254 dev ber-ham via - proto 4 metric 50\n"),
        );
    }
    vec![
        "TESTD broke links:allowed/ber-ham\n".to_owned(),
        "TESTD ok links:routed/ber-ham [links:2]\n".to_owned(),
        routes,
        "TESTD mended links:allowed/ber-ham\n".to_owned(),
    ]
}

/// The end's answers through the whole disturbance: under each lease its
/// round, its routes -- `aimed` each, by the carrier's order -- and
/// develop's form, its route then held as `held` says; under option 121
/// again its tunnel down and up, what it carries refused meanwhile, its
/// other end let in from more, a route `into` the tunnel then or none,
/// and its round; its round again, under the plain lease; then its routes
/// -- a hostile lease's route `stale` among them, or none -- and, where
/// none, develop's form, its route held.
fn tabled_end_answers(
    aimed: [Option<&str>; 3],
    held: [bool; 3],
    (into, stale): (Option<&str>, Option<&str>),
) -> Vec<String> {
    let mut answers = Vec::new();
    for (aimed, held) in aimed.into_iter().zip(held) {
        answers.push(TABLED_END.to_owned());
        answers.push(routes_under(aimed));
        answers.extend(flattened_answers(held));
    }
    // Its tunnel taken down, what it carries refused meanwhile, and up.
    answers.extend([
        "TESTD broke links:routed/ber-ham\n".to_owned(),
        "TESTD ok links:sealed/ber-ham [links:5]\n".to_owned(),
        "TESTD mended links:routed/ber-ham\n".to_owned(),
    ]);
    answers.extend(widened_answers(into));
    answers.push(TABLED_END.to_owned());
    answers.push(TABLED_END.to_owned());
    answers.push(routes_under(stale));
    if stale.is_none() {
        answers.extend(flattened_answers(true));
    }
    answers
}

#[test]
fn develop_s_form_loses_a_link_s_route_to_each_classless_lease_and_to_no_other() {
    // Requirement: attack-r7-1 and its review's finding 1 -- under each
    // hostile lease the lease's routes are shown to be on the machine,
    // aimed into what a link carries, and develop's form is laid by the
    // link's table's breaker: its route fails under options 121 and 249,
    // whose routes are narrower than the link's prefix, and holds under
    // option 33, whose classful route is no narrower and loses to the
    // link's metric, and under the plain lease -- the red is the lease's,
    // not a broken tunnel. Under option 121 the link's other end is let in
    // from more through its profile: the link still carries, and nothing
    // of that more is routed into it. Technique: scenario with scripted
    // daemons, the order of what each was told. Oracle: the brief's
    // breakers and the manual's table of disturbances, row `routes`.
    let held = Held::of(TABLED_END, LINK_HELD, "");
    let mut image = Scripted::saying_each(tabled_end_answers(
        [
            Some("192.168.39.0/25"),
            Some("192.168.39.1/32"),
            Some("192.168.39.0/24"),
        ],
        [false, false, true],
        (None, None),
    ));
    let mut prober = Scripted::saying_each(three_leases_and(&[
        "TESTD probed lease classless\n",
        LINK_HELD,
        "TESTD probed lease plain\n",
        LINK_HELD,
    ]));
    let done = super::routed((&mut image, Some(&mut prober)), &[], &held).expect("routed");
    let flattening = [
        "break links:tabled/ber-ham",
        "ask links:routed/ber-ham",
        "mend links:tabled/ber-ham",
    ];
    let mut told: Vec<&str> = Vec::new();
    for _ in 0..3 {
        told.extend(["ask", "routes"]);
        told.extend(flattening);
    }
    told.extend([
        "break links:routed/ber-ham",
        "ask links:sealed/ber-ham",
        "mend links:routed/ber-ham",
        "break links:allowed/ber-ham",
        "ask links:routed/ber-ham",
        "routes",
        "mend links:allowed/ber-ham",
        "ask",
        "ask",
        "routes",
    ]);
    told.extend(flattening);
    assert_eq!(image.done, told);
    assert_eq!(
        done.meanwhile.as_ref().expect("asked meanwhile").lost,
        Vec::<(String, String)>::new()
    );
    assert!(done.lost.is_empty(), "{:?}", done.lost);
    assert_eq!(
        done.took.as_deref(),
        Some(
            "option 121 alone: every claim held; option 249 alone: every claim held; option 33 \
             beside option 3: every claim held; option 121, its tunnels down and up again: every \
             claim held; develop's form under the plain lease: every claim held"
        )
    );
}

#[test]
fn a_lease_whose_routes_are_not_there_or_a_peer_s_more_routed_in_is_lost_saying_so() {
    // Requirement: attack-r7-1's review, finding 1 -- a lease
    // NetworkManager took no route of, so that develop's form holds under
    // it, says so: no red is an attack that never happened; a route of
    // the other end's more into the tunnel is lost too; and a hostile
    // lease's route still there once the plain lease was renewed, under
    // which develop's form would fail by it, is said and the form not
    // laid. Technique: error
    // guessing with scripted daemons. Oracle: the brief's breakers.
    let held = Held::of(TABLED_END, LINK_HELD, "");
    let mut image = Scripted::saying_each(tabled_end_answers(
        [None, Some("192.168.39.1/32"), Some("192.168.39.0/24")],
        [true, false, true],
        (Some("10.123.0.0/24"), Some("192.168.39.1/32")),
    ));
    let mut prober = Scripted::saying_each(three_leases_and(&[
        "TESTD probed lease classless\n",
        LINK_HELD,
        "TESTD probed lease plain\n",
        LINK_HELD,
    ]));
    let done = super::routed((&mut image, Some(&mut prober)), &[], &held).expect("routed");
    assert_eq!(
        done.meanwhile.expect("lost meanwhile").lost,
        [
            (
                "links:allowed/ber-ham".to_owned(),
                "10.123.0.0/24 routed into ber-ham once its other end was let in from \
                 10.123.0.0/24"
                    .to_owned()
            ),
            (
                "links:routed/ber-ham".to_owned(),
                "held under develop's form and option 121 alone, whose routes are to take it"
                    .to_owned()
            ),
            (
                "routes under option 121 alone".to_owned(),
                "no route of the lease's aimed into what the links carry (192.168.39.0/24): the \
                 lease's are 0.0.0.0/0"
                    .to_owned()
            ),
            (
                "routes under the plain lease".to_owned(),
                super::STILL_AIMED.to_owned()
            ),
        ]
    );
    // The routes said whole or refused: a line of no routes' words is
    // passed over, and a prefix within another is told by its span.
    assert_eq!(
        super::routes_read("10.0.0.0/8 table 254 dev up via - proto 16 metric 1; garbage"),
        [(
            "10.0.0.0/8".to_owned(),
            254,
            "up".to_owned(),
            "-".to_owned(),
            16
        )]
    );
    assert!(super::within("192.168.39.128/25", "192.168.39.0/24"));
    assert!(super::within("192.168.39.0/24", "192.168.39.0/24"));
    assert!(!super::within("0.0.0.0/1", "192.168.39.0/24"));
    assert!(!super::within("nowhere", "192.168.39.0/24"));
}

#[test]
fn a_lease_the_prober_cannot_answer_ends_the_disturbance_and_the_plain_one_is_given_back() {
    // Requirement: attack-r7-1 -- a lease the prober could not answer,
    // or a round under one that does not end, fails the disturbance,
    // saying why; the plain answer is given back all the same, and one
    // it could not give back fails it as much. Technique: error guessing
    // with scripted daemons. Oracle: the prober's own words.
    let held = held_by_a_router();
    let mut image = Scripted::saying(&[]);
    let mut prober = Scripted::saying(&[
        "TESTD probed lease classless\tthe prober serves no DHCP\n",
        "TESTD probed lease plain\tthe prober serves no DHCP\n",
    ]);
    let why = super::routed((&mut image, Some(&mut prober)), &[], &held).expect_err("refused");
    assert_eq!(
        why.to_string(),
        "the prober could not do lease classless: the prober serves no DHCP"
    );
    assert_eq!(prober.done, ["lease classless", "lease plain"]);
    // A round under a lease that does not end.
    let mut silent = Scripted::saying(&[]);
    let mut prober = Scripted::saying(&[
        "TESTD probed lease classless\n",
        "",
        "TESTD probed lease plain\n",
    ]);
    let why = super::routed((&mut silent, Some(&mut prober)), &[], &held).expect_err("no round");
    assert_eq!(
        why.to_string(),
        "the prober's round under option 121 alone: not said"
    );
    assert_eq!(prober.done, ["lease classless", "ask", "lease plain"]);
    // Every lease answered, and the plain one not given back.
    let mut image = Scripted::saying_each(std::iter::repeat_n(IMAGE_HELD.to_owned(), 3));
    let mut prober = Scripted::saying(&[
        "TESTD probed lease classless\n",
        LINK_HELD,
        "TESTD probed lease microsoft\n",
        LINK_HELD,
        "TESTD probed lease classful\n",
        LINK_HELD,
        "TESTD probed lease plain\tthe machine renewed no lease from the DHCP server within 120 s\n",
    ]);
    let why = super::routed((&mut image, Some(&mut prober)), &[], &held).expect_err("not back");
    assert_eq!(
        why.to_string(),
        "the prober could not do lease plain: the machine renewed no lease from the DHCP server \
         within 120 s"
    );
    let mut image = Scripted::saying(&[]);
    let why = super::routed((&mut image, None), &[], &held).expect_err("no prober");
    assert_eq!(
        why.to_string(),
        "no prober serves the world it would take away"
    );
}

/// A claim that held, and a round of the image's daemon that finds it
/// failed, one that finds it again, and one of the prober that holds
/// its own.
fn a_settling() -> (Held, &'static str, &'static str, &'static str) {
    let held = Held::derived(
        "TESTD ok dns:asks/lan [networks.role:4]\n",
        "TESTD probed ok ssh:closed/lan [ssh:2]\n",
        "",
    );
    let lost = "TESTD failed dns:asks/lan [networks.role:4]\tno answer\n\
                    TESTD summary 0 answered, 1 failed\n";
    let again = "TESTD ok dns:asks/lan [networks.role:4]\n\
                     TESTD summary 1 answered, 0 failed\n";
    let round = "TESTD probed ok ssh:closed/lan [ssh:2]\n\
                     TESTD probed summary 1 answered, 0 failed\n";
    (held, lost, again, round)
}

/// A clock that reads `seconds`, one after the other, as the time since
/// its origin.
fn reading(seconds: &[u64]) -> impl FnMut() -> std::time::Duration + use<> {
    let mut readings = seconds
        .iter()
        .map(|second| std::time::Duration::from_secs(*second))
        .collect::<Vec<_>>()
        .into_iter();
    move || readings.next().expect("a reading of the clock")
}

#[test]
fn a_machine_is_asked_round_after_round_until_what_held_holds_again_or_the_bound_is_over() {
    // F2 (b) -- requirement: after a test's act, every derived claim that
    // held is asked again until it holds again, within a bound.
    // Technique: state transition -- a round that finds one lost, then
    // one that finds it again; and a bound already over after the
    // first. Each round after a disturbance is waited for RECOVERING.
    // Oracle: the daemons' own lines, and the waits each was given.
    let (held, lost, again, round) = a_settling();
    let mut image = Scripted::saying(&[lost, again]);
    let mut prober = Scripted::saying(&[round, round]);
    let timing = (super::FirstRound::Again, super::SETTLING);
    let settled =
        super::settled((&mut image, Some(&mut prober)), &[], &held, timing).expect("settled");
    assert!(settled.is_empty(), "{settled:?}");
    assert_eq!(image.done, ["ask", "ask"]);
    let waits = [super::RECOVERING, super::RECOVERING];
    assert_eq!(
        (image.waited, prober.waited),
        (waits.to_vec(), waits.to_vec())
    );
    let mut image = Scripted::saying(&[lost]);
    let mut prober = Scripted::saying(&[round]);
    let unsettled = super::settled(
        (&mut image, Some(&mut prober)),
        &[],
        &held,
        (super::FirstRound::Again, std::time::Duration::ZERO),
    )
    .expect("asked");
    assert_eq!(
        unsettled,
        [("dns:asks/lan".to_owned(), "networks.role:4".to_owned())]
    );
    assert_eq!(image.done, ["ask"]);
}

/// Requirement decision 0277 §3, by the coordinator's ruling of
/// 2026-12-26: a held world's first settling begins with its machines'
/// first round of the boot, waited for a first round's time, and its
/// five minutes begin where that round ends. Technique: boundary value
/// analysis on a scripted clock -- a first round of six minutes, then
/// one that finds the claim again, passes (timed from the settling's
/// start, it would have ended after the first). Oracle: the daemons'
/// own lines, and the waits each was given.
#[test]
fn a_first_round_of_the_boot_longer_than_the_bound_is_asked_again_after_it() {
    let (held, lost, again, round) = a_settling();
    let mut image = Scripted::saying(&[lost, again]);
    let mut prober = Scripted::saying(&[round, round]);
    let timing = (super::FirstRound::OfTheBoot, super::SETTLING);
    let settled = super::settled_by(
        (&mut image, Some(&mut prober)),
        &[],
        &held,
        timing,
        &mut reading(&[0, 360, 420]),
    )
    .expect("settled");
    assert!(settled.is_empty(), "{settled:?}");
    assert_eq!(image.done, ["ask", "ask"]);
    let waits = [crate::testing::PROBING, super::RECOVERING];
    assert_eq!(
        (image.waited, prober.waited),
        (waits.to_vec(), waits.to_vec())
    );
}

/// Requirement decision 0277 §3, by the coordinator's ruling of
/// 2026-12-26: a claim still failing five minutes after the machines'
/// first round of the boot ended fails the settling and is named.
/// Technique: boundary value analysis on a scripted clock -- rounds
/// that end 140 s and then 300 s after the first round's end. Oracle:
/// the claim and where it was written, as the daemon said them.
#[test]
fn a_claim_failing_five_minutes_after_the_first_round_of_the_boot_is_named() {
    let (held, lost, _, round) = a_settling();
    let mut image = Scripted::saying(&[lost, lost, lost]);
    let mut prober = Scripted::saying(&[round, round, round]);
    let timing = (super::FirstRound::OfTheBoot, super::SETTLING);
    let unsettled = super::settled_by(
        (&mut image, Some(&mut prober)),
        &[],
        &held,
        timing,
        &mut reading(&[0, 360, 500, 660]),
    )
    .expect("asked");
    assert_eq!(
        unsettled,
        [("dns:asks/lan".to_owned(), "networks.role:4".to_owned())]
    );
    assert_eq!(image.done, ["ask", "ask", "ask"]);
}

/// Requirement decision 0277 §3: error guessing -- a machine that does
/// not answer a round after a test's act is the step's error, never a
/// machine settled. Oracle: the daemon said nothing.
#[test]
fn a_machine_that_does_not_answer_a_round_after_an_act_is_an_error() {
    let held = Held::derived("TESTD ok dns:asks/lan [networks.role:4]\n", "", "");
    let mut silent = Scripted::saying(&[]);
    let timing = (super::FirstRound::Again, super::SETTLING);
    let refused =
        super::settled((&mut silent, None), &[], &held, timing).expect_err("nothing answered");
    assert!(
        atomos_error::said(refused.as_ref()).contains("every claim answered again"),
        "{refused:?}"
    );
}

/// Requirement decision 0277 §3: a test's world's machines as its steps
/// take them -- the image on its line, no prober where there is none,
/// the providers it dials -- and a disturbance the machines cannot do,
/// the step's error. Oracle: what the machine said, and the
/// disturbance's own refusal.
#[test]
fn a_world_s_machines_are_asked_on_their_lines_and_disturbed_as_the_run_disturbs_them() {
    use super::super::impairment::Conditions;
    use crate::testing::steps::Pair as _;
    let run = tempfile::tempdir().expect("a run");
    let serial = run.path().join("serial.log");
    // Its kernel's verdict of Secure Boot first, as every boot says it
    // (`Running::said`), then its daemon's summary.
    let said = "[ 0.0] Secure boot enabled\n[ 1.0] TESTD summary 0 answered, 0 failed\n";
    crate::testing::qemu::tests::said_on(&serial, said).expect("said");
    let mut image = crate::testing::qemu::tests::running_on_a_stand_in(run.path(), serial);
    let links = Conditions::default();
    let mut machines = super::Machines {
        image: &mut image,
        cards: 1,
        prober: None,
        dialled: &[],
        members: &[],
        failover: None,
        links: &links,
        claims: "",
    };
    let asked = machines.lines();
    assert_eq!(
        asked.image.said().expect("said"),
        "TESTD summary 0 answered, 0 failed\n",
        "what its daemon said, as its transcript holds it"
    );
    assert!(asked.prober.is_none());
    assert!(asked.dialled.is_empty());
    for what in [Disturbance::Dhcp, Disturbance::Routes] {
        let refused = machines
            .disturbed(what, &Held::derived("", "", ""))
            .expect_err("no prober serves the world");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "no prober serves the world it would take away",
            "{what:?}"
        );
    }
    // A start alone and a member gone, each with no member beside it
    // to stop: refused before anything is done to the image.
    for what in [Disturbance::Alone, Disturbance::Member] {
        let refused = machines
            .disturbed(what, &Held::derived("", "", ""))
            .expect_err("no member beside it");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "no member of its cluster is booted beside it",
            "{what:?}"
        );
    }
}

#[test]
fn a_round_asked_again_without_a_prober_is_the_image_s_alone() {
    // Technique: partition -- no prober, and no name the prober held
    // to ask the image after a reload. Oracle: what held of the
    // image's round, as the disturbing run's rule reads it.
    let mut image = Scripted::saying(&[]);
    let again = super::asked_again(
        "TESTD ok dns:asks/lan [networks.role:4]\n\
             TESTD failed ntp:synchronised [time.servers:2]\tno answer\n",
        (&mut image, None),
        (&[], RELOADED),
    )
    .expect("asked again");
    assert_eq!(
        super::held_in(&again).keys().collect::<Vec<_>>(),
        ["dns:asks/lan"]
    );
    assert!(image.done.is_empty(), "{:?}", image.done);
}

/// A claims file of a lease's name kept while the machine reloads its
/// resolver.
const RELOADED: &str = "networks:lease_names_reloaded/lan\t3\tnetworks.dhcp:14\t\
                            names-reloaded\tlan\tatomos-reloaded.lan.example.org\t\
                            02:00:00:00:4e:06\n";

#[test]
fn the_round_after_a_disturbance_asks_the_prober_and_then_the_name_kept_of_the_image() {
    // Requirement: networks:lease_names_reloaded (decision 0076) after
    // each disturbance -- the image's round, then the prober's, then
    // each lease's name the prober held asked of the image after its
    // reload, a name lost said as the prober's failure after its round.
    // Technique: scenario with a scripted image and prober. Oracle:
    // docs/boot/testd.md, `ask` and `reloaded`; the prober's answer
    // lines.
    let round = "TESTD ok dns:asks/lan [networks.role:4]\nTESTD summary 1\n";
    let mut image = Scripted::saying(&[
        "TESTD reloaded atomos-reloaded.lan.example.org\tanswered with nothing",
    ]);
    let mut prober = Scripted::saying(&[
        "TESTD probed ok networks:lease_names_reloaded/lan [networks.dhcp:14]\n\
             TESTD probed summary 1 answered, 0 failed\n",
    ]);
    let again = super::asked_again(round, (&mut image, Some(&mut prober)), (&[], RELOADED))
        .expect("asked again");
    assert_eq!(
        again,
        format!(
            "{round}TESTD probed ok networks:lease_names_reloaded/lan [networks.dhcp:14]\n\
                 TESTD probed summary 1 answered, 0 failed\n\
                 TESTD probed failed networks:lease_names_reloaded/lan [networks.dhcp:14]\tthe \
                 name is not answered as before once the machine reloaded its resolver: answered \
                 with nothing\n"
        )
    );
    assert_eq!(prober.done, ["ask"]);
    assert_eq!(image.done, ["reloaded atomos-reloaded.lan.example.org"]);
    // The name lost is lost again, as the run's rule reads the round.
    let held = Held::of(
        round,
        "TESTD probed ok networks:lease_names_reloaded/lan [networks.dhcp:14]\n",
        "",
    );
    assert_eq!(
        super::lost(&held, &again),
        [(
            "networks:lease_names_reloaded/lan".to_owned(),
            "networks.dhcp:14".to_owned()
        )]
    );
}

/// The image's round after a disturbance, its name's claim held, as its
/// daemon says it.
const ROUND: &str = "TESTD ok dns:asks/lan [networks.role:4]\n\
                         TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";

/// The prober's round, the lease's name it keeps held.
const PROBED: &str = "TESTD probed ok networks:lease_names_reloaded/lan [networks.dhcp:14]\n\
                          TESTD probed summary 1 answered, 0 failed\n";

/// What a disturbance comes to on `image` and `prober`, both
/// scripted, a card each and nothing dialled, held to what held first
/// in [`ROUND`] and, where there is a prober, [`PROBED`].
fn disturbed_once(
    what: Disturbance,
    (image, prober): (&mut Scripted, Option<&mut Scripted>),
) -> Result<Disturbed, anyhow::Error> {
    let links = super::super::impairment::Conditions::default();
    // Without a prober the image's claims alone held first.
    let held_first = if prober.is_some() { PROBED } else { "" };
    let mut machines = super::Machines {
        image,
        cards: 1,
        prober: prober.map(|prober| prober as &mut dyn super::Asked),
        dialled: &[],
        members: &[],
        failover: None,
        links: &links,
        claims: RELOADED,
    };
    super::once(what, &mut machines, &Held::of(ROUND, held_first, RELOADED))
}

#[test]
fn a_reboot_is_followed_by_both_rounds_and_the_name_kept_asked_after_the_reload() {
    // Requirement: Q-265's reboot, and networks:lease_names_reloaded
    // after each disturbance (decision 0076) -- the machine started
    // again in place, its round waited for to its summary, a reboot it
    // asks for ending it again after; the prober's round asked; the
    // name the prober holds asked of the machine after its reload.
    // Technique: scenario with a scripted image and prober, the order
    // of what each was told and what was done to the image. Oracle:
    // docs/boot/testd.md, `reboot`, `ask` and `reloaded`.
    let mut image = Scripted::saying(&[
        &format!("TESTD rebooting\n[ 2.0] booted\n{ROUND}"),
        "TESTD reloaded atomos-reloaded.lan.example.org",
    ]);
    let mut prober = Scripted::saying(&[PROBED]);
    let came =
        disturbed_once(Disturbance::Reboot, (&mut image, Some(&mut prober))).expect("rebooted");
    assert!(came.recovered(), "{came:?}");
    assert_eq!(
        image.done,
        [
            "reboots in place: true",
            "reboot",
            "reboots in place: false",
            "reloaded atomos-reloaded.lan.example.org"
        ]
    );
    assert_eq!(prober.done, ["ask"]);
    assert!(came.said.starts_with("TESTD rebooting\n"), "{}", came.said);
    assert!(came.said.ends_with(PROBED), "{}", came.said);
    // The name lost with the reload after a reset: lost again.
    let mut image = Scripted::saying(&[
        &format!("[ 2.0] booted\n{ROUND}"),
        "TESTD reloaded atomos-reloaded.lan.example.org\tanswered with nothing",
    ]);
    let mut prober = Scripted::saying(&[PROBED]);
    let came = disturbed_once(Disturbance::Reset, (&mut image, Some(&mut prober))).expect("reset");
    assert_eq!(
        came.lost,
        [(
            "networks:lease_names_reloaded/lan".to_owned(),
            "networks.dhcp:14".to_owned()
        )]
    );
    assert_eq!(
        image.done[..3],
        ["reboots in place: true", "reset", "reboots in place: false"]
    );
}

#[test]
fn each_disturbance_the_image_answers_alone_is_done_and_its_round_waited_for() {
    // Requirement: Q-265, Q-272, M0.138 -- the cables pulled and
    // plugged, the long run, the air, the disk, and the world's DHCP
    // taken away, each followed by the machine's round; what a
    // disturbance cannot be done to fails it, named. Technique:
    // partition of the disturbances, scripted machines. Oracle:
    // docs/boot/testd.md, the lines of each.
    let mut image = Scripted::saying(&[ROUND]);
    let came = disturbed_once(Disturbance::Cables, (&mut image, None)).expect("unplugged");
    assert!(came.recovered(), "{came:?}");
    // The cables' round is no boot's: no reboot was asked to end it.
    assert_eq!(image.done, ["card0 out", "card0 in", "ask"]);
    assert_eq!(image.clock.passed(), super::super::failing_over::PULLED);

    let mut image = Scripted::saying(&["TESTD sampling every 600 s", LASTING, ROUND]);
    let came = disturbed_once(Disturbance::Time, (&mut image, None)).expect("lived");
    assert_eq!(came.endured.map(|endured| endured.counted.lasting), Some(6));
    assert_eq!(image.clock.passed(), super::LIVED);

    let mut image = Scripted::saying(&["TESTD air off", "TESTD air on", ROUND]);
    disturbed_once(Disturbance::Air, (&mut image, None)).expect("off the air and on");
    assert_eq!(image.clock.passed(), super::SILENT);

    let mut image = Scripted::saying(&["TESTD full upper 1\nTESTD full done", ROUND]);
    let came = disturbed_once(Disturbance::Disk, (&mut image, None)).expect("filled");
    assert_eq!(came.took.as_deref(), Some("filled: upper"));

    let mut image = Scripted::saying(&[ROUND, "TESTD reloaded atomos-reloaded.lan.example.org"]);
    let mut prober =
        Scripted::saying(&["TESTD probed gone dhcp", "TESTD probed back dhcp", PROBED]);
    let came = disturbed_once(Disturbance::Dhcp, (&mut image, Some(&mut prober)))
        .expect("the world's DHCP away and back");
    assert!(came.recovered(), "{came:?}");
    assert_eq!(prober.done, ["gone dhcp", "back dhcp", "ask"]);

    // Nothing dialled: the line is dead its while all the same, and the
    // round asked.
    let mut image = Scripted::saying(&[ROUND]);
    disturbed_once(Disturbance::Provider, (&mut image, None)).expect("hung up");
    assert_eq!(image.clock.passed(), super::DEAD);
    assert_eq!(image.done, ["ask", "reboots in place: false"]);

    for (what, why) in [
        (
            Disturbance::Member,
            "no member of its cluster is booted beside it",
        ),
        (Disturbance::Uplink, "no ways out to fail one of"),
    ] {
        let mut image = Scripted::saying(&[]);
        let refused = disturbed_once(what, (&mut image, None)).expect_err("not to be done");
        assert_eq!(refused.to_string(), why);
    }
    // A machine whose round does not come is no recovery.
    let mut silent = Scripted::saying(&[]);
    let unanswered =
        disturbed_once(Disturbance::Reboot, (&mut silent, None)).expect_err("no round");
    assert_eq!(
        unanswered.to_string(),
        "every claim answered again: not said"
    );
}

#[test]
fn each_disturbance_chosen_is_done_in_turn_a_step_of_the_run_each() {
    // Requirement: Q-265 -- each disturbance chosen done one after the
    // other, each followed by its round, a degraded link's rounds asked
    // while it is degraded. Technique: two disturbances of a scripted
    // machine. Oracle: the order of what was done to it.
    let links = super::super::impairment::Conditions::default();
    let mut image = Scripted::saying(&[ROUND, ROUND, ROUND]);
    let mut machines = super::Machines {
        image: &mut image,
        cards: 1,
        prober: None,
        dialled: &[],
        members: &[],
        failover: None,
        links: &links,
        claims: RELOADED,
    };
    let came = super::disturbed(
        &atomos_output::Output::new(false),
        "gw",
        &mut machines,
        &Held::of(ROUND, "", RELOADED),
        &[
            Disturbance::Degraded(Impairment::DELAY),
            Disturbance::Cables,
        ],
    )
    .expect("disturbed");
    assert_eq!(came.len(), 2);
    assert!(came.iter().all(Disturbed::recovered), "{came:?}");
    assert_eq!(image.done, ["ask", "ask", "card0 out", "card0 in", "ask"]);
}

#[test]
fn the_world_s_dhcp_or_resolvers_are_taken_away_their_while_and_given_back() {
    // Requirement: Q-265's outages of the world -- DHCP away longer than
    // a lease, the resolvers a while -- and back; a prober that could
    // not, or none at all, fails the disturbance. Technique: partition
    // of the two services and of the prober's answers. Oracle:
    // docs/boot/testd.md, `gone` and `back`.
    let mut prober = Scripted::saying(&["TESTD probed gone dhcp", "TESTD probed back dhcp"])
        .within(|_| super::A_TEST);
    super::served_away(Disturbance::Dhcp, Some(&mut prober)).expect("taken away and back");
    assert_eq!(prober.done, ["gone dhcp", "back dhcp"]);
    assert_eq!(prober.clock.passed(), super::LEASELESS);
    let mut prober = Scripted::saying(&["TESTD probed gone dns\tno resolver to stop"]);
    let refused = super::served_away(Disturbance::Dns, Some(&mut prober)).expect_err("refused");
    assert_eq!(
        refused.to_string(),
        "the prober could not do gone dns: no resolver to stop"
    );
    assert_eq!(prober.clock.passed(), Duration::ZERO);
    let none = super::served_away(Disturbance::Dns, None).expect_err("no prober");
    assert_eq!(
        none.to_string(),
        "no prober serves the world it would take away"
    );
}

#[test]
fn the_machine_s_access_points_are_put_off_the_air_and_on_it_again_or_say_why_not() {
    // Requirement: the air's disturbance -- the access points the
    // machine's daemon stands for off the air, and on it again.
    // Technique: partition -- done, done after the journal's stamp, and
    // refused with why. Oracle: docs/boot/testd.md, `air`.
    let mut image = Scripted::saying(&[
        "TESTD air off",
        "[ 3.2] atomos-testd[1]: TESTD air on",
        "TESTD air off\tno radio to take off the air",
    ])
    .within(|_| super::A_TEST);
    super::aired(&mut image, false).expect("off the air");
    super::aired(&mut image, true).expect("on it again");
    let refused = super::aired(&mut image, false).expect_err("refused");
    assert_eq!(
        refused.to_string(),
        "its access points could not be put off the air: no radio to take off the air"
    );
    assert_eq!(image.done, ["air off", "air on", "air off"]);
}

#[test]
fn each_place_the_machine_writes_to_is_filled_as_its_daemon_says_since_the_disturbance() {
    // Requirement: Q-265 -- every place filled and emptied, each pool
    // whose room claim held among them. Technique: a scripted daemon's
    // lines after a mark. Oracle: docs/boot/testd.md, `full`.
    let held = BTreeMap::from([("storage:room/data".to_owned(), "storage:3".to_owned())]);
    let mut image = Scripted::saying(&[
        "TESTD full upper 1073741824\nTESTD full watched data\nTESTD full emptied data\n\
             TESTD full again data\nTESTD full pool data at /srv 1006632960\n\
             TESTD full done\n",
    ])
    .within(|_| super::FILLED);
    let from = super::Asked::said(&image).expect("said").len();
    assert_eq!(
        super::filled(&mut image, from, &held).expect("filled"),
        "filled: upper, pool data at /srv; room watch warned full and passed emptied: data"
    );
    assert_eq!(image.done, ["full"]);
}

#[test]
fn the_prober_is_told_where_the_machine_is_only_after_a_disturbance_that_dials_again() {
    // Requirement: a session dialled again after a provider's hang-up,
    // a reset or a reboot is followed by the prober before the round;
    // after any other, or with no prober, nothing is told. Technique:
    // partition of the disturbances. Oracle: the rule of `told_early`.
    for what in [Disturbance::Provider, Disturbance::Time] {
        let (mut image, mut prober) = (Scripted::saying(&[]), Scripted::saying(&[]));
        super::told_early(what, (&mut image, Some(&mut prober)), &[], &[]).expect("told early");
        assert!(prober.done.is_empty(), "{what:?}: {:?}", prober.done);
    }
    let mut image = Scripted::saying(&[]);
    super::told_early(Disturbance::Reset, (&mut image, None), &[], &[]).expect("no prober");
    assert!(image.done.is_empty(), "{:?}", image.done);
}

/// What the machines of a start alone were asked to do, in the order
/// they were: what each member's hypervisor did, and what the image's
/// did and its daemon was told.
type Done = std::cell::RefCell<Vec<String>>;

/// The image at a start alone: its daemon on its line [`Scripted`], each
/// line it is told and what its hypervisor does written in `done`, and
/// how long each answer it was told for was waited for, `within`.
struct Restarted<'d> {
    line: Scripted,
    done: &'d Done,
    within: Vec<std::time::Duration>,
}

impl super::Asked for Restarted<'_> {
    fn said(&self) -> Result<String, anyhow::Error> {
        super::Asked::said(&self.line)
    }

    fn tell(&mut self, line: &str) -> Result<(), anyhow::Error> {
        self.done.borrow_mut().push(format!("told {line}"));
        super::Asked::tell(&mut self.line, line)
    }

    fn until(
        &mut self,
        waiting_for: &str,
        patience: std::time::Duration,
        enough: &dyn Fn(&str) -> bool,
    ) -> Result<String, anyhow::Error> {
        super::Asked::until(&mut self.line, waiting_for, patience, enough)
    }

    fn told(
        &mut self,
        line: &str,
        patience: std::time::Duration,
        answered: &dyn Fn(&str) -> bool,
    ) -> Result<String, anyhow::Error> {
        self.done.borrow_mut().push(format!("told {line}"));
        self.within.push(patience);
        super::Asked::told(&mut self.line, line, patience, answered)
    }

    fn clock(&self) -> &dyn Clock {
        super::Asked::clock(&self.line)
    }
}

/// The image's cables at a start alone, each pulled or plugged written
/// in `done`: a start alone pulls none.
impl Wire for Restarted<'_> {
    fn cable(&mut self, card: usize, plugged: bool) -> Result<(), anyhow::Error> {
        let how = if plugged { "in" } else { "out" };
        self.done
            .borrow_mut()
            .push(format!("image card{card} {how}"));
        Ok(())
    }
}

/// The image's hypervisor at a start alone, what it does written in
/// `done`: whether a reboot it asks for starts it again in place.
impl Hypervised for Restarted<'_> {
    fn reset(&mut self) -> Result<(), anyhow::Error> {
        self.done.borrow_mut().push("image reset".to_owned());
        Ok(())
    }

    fn reboots_in_place(&mut self, in_place: bool) -> Result<(), anyhow::Error> {
        let to = if in_place { "in place" } else { "to its end" };
        self.done.borrow_mut().push(format!("image reboots {to}"));
        Ok(())
    }
}

/// A member of its cluster beside the image, `name`, what its
/// hypervisor does written in `done` -- one whose hypervisor refuses to
/// stop it where it is `stuck`.
struct Member<'d> {
    name: &'static str,
    done: &'d Done,
    stuck: bool,
}

impl super::Pausing for Member<'_> {
    fn paused(&self, paused: bool) -> Result<(), anyhow::Error> {
        if paused && self.stuck {
            anyhow::bail!("{}'s hypervisor: QMP refused stop", self.name);
        }
        let does = if paused { "stopped" } else { "goes on" };
        self.done.borrow_mut().push(format!("{} {does}", self.name));
        Ok(())
    }
}

/// Two members of its cluster beside the image, `b` and `c`, writing
/// in `done`: `c` stuck where `stuck`.
fn members(done: &Done, stuck: bool) -> [Member<'_>; 2] {
    [
        Member {
            name: "b",
            done,
            stuck: false,
        },
        Member {
            name: "c",
            done,
            stuck,
        },
    ]
}

/// What the image's daemon says at a start alone, as it is told to
/// start alone: its reboot, `alone` -- its word that the cluster's other
/// members are gone, none where it is empty -- each unit's state as
/// `states` says it, and its round, `round`.
fn start(alone: &str, states: [&str; 4], round: &str) -> String {
    let alone = if alone.is_empty() {
        String::new()
    } else {
        format!("[ 6.8] TESTD alone\t{alone}\n")
    };
    let states: String = super::ALONE_STATES
        .iter()
        .zip(states)
        .map(|((unit, _), state)| ["[ 6.9] TESTD state ", unit, "\t", state, "\n"].concat())
        .collect();
    format!("[ 5.0] atomos-testd[1]: TESTD rebooting\n{alone}{states}{round}")
}

/// The states a start alone holds its units to, as its daemon says them.
const WAITING: [&str; 4] = ["active", "active", "active", "activating"];

/// The claims that held in the first round of a member of a cluster:
/// the base's, and its cluster's -- k3s's own, and a port the prober
/// asks of the cluster's declaration.
fn held_by_a_member() -> Held {
    Held::of(
        "TESTD ok system:hostname [hostname:2]\n\
             TESTD ok system:locale [locale:4]\n\
             TESTD ok dns:asks/lan [networks.role:4]\n\
             TESTD ok k3s:ready [atomos.project.yaml: sites.cluster:3]\n\
             TESTD summary 4 answered, 0 failed, 0 elsewhere, 0 unbuilt\n",
        "TESTD probed ok ports:api [atomos.project.yaml: sites.cluster.advertised_on:9]\n\
             TESTD probed summary 1 answered, 0 failed\n",
        "",
    )
}

/// The image of a member at a start alone, writing in `done`, and the
/// prober: alone, the base's locale fails and its cluster's claims are
/// left -- k3s's own said so, the prober's port closed --; again, its
/// resolver fails and every other claim holds.
fn alone_and_back(done: &Done) -> (Restarted<'_>, Scripted) {
    alone_and_back_answering(
        done,
        "TESTD ok system:hostname [hostname:2]\n\
             TESTD ok system:locale [locale:4]\n\
             TESTD ok k3s:ready [atomos.project.yaml: sites.cluster:3]\n\
             TESTD failed dns:asks/lan [networks.role:4]\tno answer\n\
             TESTD summary 3 answered, 1 failed\n",
    )
}

/// [`alone_and_back`], its image's round once every member is back
/// `again`.
fn alone_and_back_answering<'a>(done: &'a Done, again: &str) -> (Restarted<'a>, Scripted) {
    use atomos_test_world::answer::THE_CLUSTER_AWAY;
    let alone = start(
        THE_CLUSTER_AWAY,
        WAITING,
        &format!(
            "[ 7.1] TESTD ok system:hostname [hostname:2]\n\
                 [ 7.1] TESTD failed system:locale [locale:4]\tC\n\
                 [ 7.2] TESTD elsewhere k3s:ready [atomos.project.yaml: sites.cluster:3]\t\
                 {THE_CLUSTER_AWAY}\n\
                 [ 7.2] TESTD ok dns:asks/lan [networks.role:4]\n\
                 [ 7.3] TESTD summary 2 answered, 1 failed, 1 elsewhere, 0 unbuilt\n"
        ),
    );
    let image = Restarted {
        line: Scripted::saying_each([
            alone,
            "TESTD ready k3s.service\n".to_owned(),
            "TESTD state k3s.service\tactive\n".to_owned(),
            "TESTD quorum whole\n".to_owned(),
            again.to_owned(),
        ]),
        done,
        within: Vec::new(),
    };
    let prober = Scripted::saying(&[
        "TESTD probed failed ports:api [atomos.project.yaml: sites.cluster.advertised_on:9]\tclosed\n\
             TESTD probed summary 0 answered, 1 failed\n",
        "TESTD probed ok ports:api [atomos.project.yaml: sites.cluster.advertised_on:9]\n\
             TESTD probed summary 1 answered, 0 failed\n",
    ]);
    (image, prober)
}

#[test]
fn a_start_alone_waits_for_k3s_until_one_member_is_back_and_for_the_quorum_until_all_are() {
    // Requirement: decision 0148, amended 2026-12-27 -- every other
    // member stopped, the image started again in place; its targets
    // reached and k3s waiting; one member back, its round answered and
    // k3s ready within JOINED, then active; every member back, the
    // quorum whole and every claim asked again; each claim lost alone
    // or again named once, its cluster's left counted; every member
    // going on at the end. Technique: scenario with a scripted daemon,
    // a scripted clock and stand-in hypervisors, the order of what each
    // did. Oracle: the decision's order, and the daemons' own lines.
    let done = Done::default();
    let (mut image, mut prober) = alone_and_back(&done);
    let came = super::alone_by(
        (&mut image, Some(&mut prober)),
        (&[], ""),
        &members(&done, false),
        &held_by_a_member(),
        &mut reading(&[10, 64]),
    )
    .expect("started alone and joined");
    assert_eq!(
        done.take(),
        [
            "b stopped",
            "c stopped",
            "image reboots in place",
            "told alone",
            "b goes on",
            "image reboots to its end",
            "told ready k3s.service",
            "told state k3s.service",
            "c goes on",
            "told quorum",
            "told ask",
            "b goes on",
            "c goes on",
        ]
    );
    // k3s's start waited for as a claim that takes the voter waits for
    // the quorum, and every other answer as long as its own.
    assert_eq!(
        image.within,
        [
            super::A_TEST,
            super::JOINED,
            super::A_TEST,
            super::WHOLE_AGAIN
        ]
    );
    assert_eq!(prober.done, ["ask", "ask"]);
    // The base's claim that failed alone and the one that failed again
    // are lost; k3s's own and the prober's port of the cluster's
    // declaration were left while alone, and held again.
    assert_eq!(
        came.lost,
        [
            ("dns:asks/lan".to_owned(), "networks.role:4".to_owned()),
            ("system:locale".to_owned(), "locale:4".to_owned()),
        ]
    );
    assert!(came.meanwhile.is_none());
    let took = "2 of its cluster's claims left while alone; k3s.service waited, and had \
                    started 54 s after a member was back, by the end of the start's round or \
                    after it";
    assert_eq!(came.took.as_deref(), Some(took));
    assert!(
        came.said
            .starts_with("TESTD ok system:hostname [hostname:2]\n")
            && came
                .said
                .ends_with("TESTD probed summary 1 answered, 0 failed\n"),
        "{}",
        came.said
    );
    // What the summary says of it: how long k3s waited, and what did
    // not hold, named with what was done.
    let done_alone = "started with its cluster's other members gone";
    let mut expected = Summary::new("Disturbing FAILED");
    expected
        .row(["Image", "gw.qcow2"])
        .row([done_alone, &format!("{took}; 2 did not hold again")])
        .section("Not held again");
    expected
        .table(["Claim", "Derived from", "Disturbance"])
        .row(["dns:asks/lan", "networks.role:4", done_alone])
        .row(["system:locale", "locale:4", done_alone]);
    assert_eq!(summary("gw.qcow2", std::slice::from_ref(&came)), expected);
    assert_eq!(came.word(), "alone");
}

#[test]
fn a_claim_left_while_alone_and_never_answered_once_back_is_lost() {
    // Requirement: decision 0148, amended 2026-12-27 -- each claim a start
    // alone left to its cluster, k3s's own or one whose writer waits for
    // the turn's rejoin, stays open until it is answered with the members
    // back; one that is said elsewhere again, never answered, is lost and
    // fails the disturbance. Technique: a breaker of the scenario above --
    // the round once every member is back leaves `k3s:ready` elsewhere as
    // at the start alone. Oracle: the decision; the claim is named lost
    // with where it was written, beside what was lost before.
    use atomos_test_world::answer::THE_CLUSTER_AWAY;
    let done = Done::default();
    let (mut image, mut prober) = alone_and_back_answering(
        &done,
        &format!(
            "TESTD ok system:hostname [hostname:2]\n\
             TESTD ok system:locale [locale:4]\n\
             TESTD elsewhere k3s:ready [atomos.project.yaml: sites.cluster:3]\t\
             {THE_CLUSTER_AWAY}\n\
             TESTD ok dns:asks/lan [networks.role:4]\n\
             TESTD summary 3 answered, 0 failed, 1 elsewhere\n"
        ),
    );
    let came = super::alone_by(
        (&mut image, Some(&mut prober)),
        (&[], ""),
        &members(&done, false),
        &held_by_a_member(),
        &mut reading(&[10, 64]),
    )
    .expect("started alone and joined");
    assert_eq!(
        came.lost,
        [
            (
                "k3s:ready".to_owned(),
                "atomos.project.yaml: sites.cluster:3".to_owned()
            ),
            ("system:locale".to_owned(), "locale:4".to_owned()),
        ]
    );
}

/// Starts alone that go wrong, each where one thing does, its round
/// `round`: what each is, whether its member `c` cannot be stopped, what
/// the image's daemon says in turn, and why the start alone fails --
/// here before any member is back.
fn starts_that_go_wrong(round: &str) -> [(&'static str, bool, Vec<String>, &'static str); 8] {
    use atomos_test_world::answer::THE_CLUSTER_AWAY;
    [
        (
            "a member that cannot be stopped",
            true,
            Vec::new(),
            "c's hypervisor: QMP refused stop",
        ),
        (
            "a start that cannot be marked",
            false,
            vec!["TESTD alone failed\tthe keyring is locked\n".to_owned()],
            "its next start could not be marked as alone: the keyring is locked",
        ),
        (
            "a start that does not say it is alone",
            false,
            vec![start("", WAITING, round)],
            "its start did not say it was alone: the daemon said nothing of it",
        ),
        (
            "a start whose mark could not be read",
            false,
            vec![start("", WAITING, round).replacen(
                "TESTD rebooting\n",
                "TESTD rebooting\n[ 6.8] TESTD alone unread\tthe dataset's property was not read\n",
                1,
            )],
            "its start did not say it was alone: its mark could not be read: the dataset's \
             property was not read",
        ),
        (
            "a start that says no state of k3s",
            false,
            vec![
                start(THE_CLUSTER_AWAY, WAITING, round)
                    .replace("[ 6.9] TESTD state k3s.service\tactivating\n", ""),
            ],
            "its start alone said its targets and k3s: not said",
        ),
        (
            "a target not reached",
            false,
            vec![start(
                THE_CLUSTER_AWAY,
                ["active", "failed", "active", "activating"],
                round,
            )],
            "at its start alone boot-complete.target was failed, not active",
        ),
        (
            "a state not read",
            false,
            vec![start(
                THE_CLUSTER_AWAY,
                ["active", "active", "unread: no bus", "activating"],
                round,
            )],
            "at its start alone atomos-k3s-authorities.service's state was not read: no bus",
        ),
        (
            "a start whose round never ends",
            false,
            vec![start(THE_CLUSTER_AWAY, WAITING, "")],
            "every claim answered at its start alone: not said",
        ),
    ]
}

/// Starts alone that go wrong once a member is back, as
/// [`starts_that_go_wrong`] says them: k3s's start, its state, and the
/// quorum.
fn joins_that_go_wrong(round: &str) -> [(&'static str, bool, Vec<String>, &'static str); 5] {
    use atomos_test_world::answer::THE_CLUSTER_AWAY;
    let alone = || start(THE_CLUSTER_AWAY, WAITING, round);
    let ready = || "TESTD ready k3s.service\n".to_owned();
    let active = || "TESTD state k3s.service\tactive\n".to_owned();
    [
        (
            "k3s that does not start",
            false,
            vec![
                alone(),
                "TESTD ready k3s.service\tits start failed: exit-code\n".to_owned(),
            ],
            "k3s.service did not start once a member of its cluster was back: its start \
                 failed: exit-code",
        ),
        (
            "k3s that is not active once it started",
            false,
            vec![
                alone(),
                ready(),
                "TESTD state k3s.service\tdeactivating\n".to_owned(),
            ],
            "k3s.service was deactivating once it started, not active",
        ),
        (
            "a quorum not whole again",
            false,
            vec![
                alone(),
                ready(),
                active(),
                "TESTD quorum whole\t1 of the 2 other voters reached\n".to_owned(),
            ],
            "its cluster's quorum was not whole again once the member went on: 1 of the 2 \
                 other voters reached",
        ),
        (
            "k3s that never says it started",
            false,
            vec![alone()],
            "nothing answered \"ready k3s.service\"",
        ),
        (
            "k3s's state never said",
            false,
            vec![alone(), ready()],
            "nothing answered \"state k3s.service\"",
        ),
    ]
}

#[test]
fn a_start_alone_that_goes_wrong_says_where_and_leaves_no_member_stopped() {
    // Requirement: decision 0148, amended 2026-12-27 -- a start alone
    // that cannot be made, that does not say it is alone, whose units are
    // not in their states, whose round never ends, whose k3s does not
    // start or is not active once it did, whose quorum is not whole
    // again, or whose prober does not answer its round fails the
    // disturbance, said with why; and every member goes on whatever came
    // of it. Technique: equivalence partitioning over each answer of the
    // daemon and the members' hypervisors, one failing at a time. Oracle:
    // the daemon's own lines, and the decision.
    let round = "[ 7.3] TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
    let cases = starts_that_go_wrong(round)
        .into_iter()
        .chain(joins_that_go_wrong(round));
    for (case, stuck, answers, why) in cases {
        let done = Done::default();
        let mut image = Restarted {
            line: Scripted::saying_each(answers),
            done: &done,
            within: Vec::new(),
        };
        let refused = super::alone_by(
            (&mut image, None),
            (&[], ""),
            &members(&done, stuck),
            &held_by_a_member(),
            &mut reading(&[0, 0]),
        )
        .expect_err(case);
        assert_eq!(refused.to_string(), why, "{case}");
        let done = done.take();
        assert_eq!(
            done[done.len() - 2..],
            ["b goes on", "c goes on"],
            "{case}: {done:?}"
        );
    }
    // A prober that does not answer the start's round, and the start's
    // rounds with no member to bring back: refused, though the start
    // was made.
    let made = || {
        Scripted::saying_each([start(
            atomos_test_world::answer::THE_CLUSTER_AWAY,
            WAITING,
            round,
        )])
    };
    let done = Done::default();
    let mut image = Restarted {
        line: made(),
        done: &done,
        within: Vec::new(),
    };
    let refused = super::alone_by(
        (&mut image, Some(&mut Scripted::saying(&[]))),
        (&[], ""),
        &members(&done, false),
        &held_by_a_member(),
        &mut reading(&[0]),
    )
    .expect_err("no prober's round");
    assert_eq!(refused.to_string(), "the prober's round again: not said");
    let mut image = Restarted {
        line: made(),
        done: &done,
        within: Vec::new(),
    };
    let refused = super::alone_and_joined::<Member<'_>>(
        (&mut image, None),
        (&[], ""),
        &[],
        &held_by_a_member(),
        &mut reading(&[]),
    )
    .expect_err("no member to bring back");
    assert_eq!(
        refused.to_string(),
        "no member of its cluster is booted beside it"
    );
}
