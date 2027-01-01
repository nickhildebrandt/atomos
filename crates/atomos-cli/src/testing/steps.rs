// SPDX-License-Identifier: Apache-2.0

//! A test's steps (decision 0277 §3, roadmap M3.152): each test of steps
//! taken in a world of its own -- the image and the prober booted again from
//! their disks -- its steps one after the other. A check is asked once and
//! never again (Q-186). An act is done, and the machine settled after it:
//! every claim derived from the configuration that held is asked again,
//! round after round, until each holds again, within
//! [`disturbing::SETTLING`] (F2 (b)). A command, and a request of a method
//! that changes what it reaches, is a check and an act at once: asked, and
//! the machine settled after it. The first step that does not hold ends the
//! test; its outcome is the test's, and each step after it is not asked.
//!
//! What held is the main world's to say -- the run's first boot, which
//! asked every claim -- by its own record ([`Main`]): the machines it
//! started, each by the digest of the image it started from, and what both
//! machines said there. A world whose machines all started from those
//! images is not asked every claim again: it is waited for until both are
//! ready -- the image's daemon on its line, the prober standing on its
//! wires, each saying it asked nothing -- and held to what held in the main
//! world, read from that record ([`held_to`]). A world of any other machine
//! -- an image of another digest, or a machine the main world did not run
//! -- is waited for until both have answered every claim, as the main world
//! was, and held to what held then. Each round after an act asks as it
//! always does: what an act disturbs, nobody knows beforehand.
//!
//! Each world is the test's alone, booted for it and gone after it, so no
//! test of steps sees what another did, and the order they are taken in
//! never matters: the worlds boot beside each other, as many at once as the
//! host has room for ([`admission`]), each next one as soon as one ends.
//! What the worlds share is read and never written: the main world's record,
//! there before the first starts, and the image made for a test, which the
//! main world's boot made and every world takes, the same bytes
//! ([`kept::MadeOnce`](super::kept::MadeOnce)). Each world boots from disks of its own, laid in
//! its own directory, and shares no running machine's disk. What came of
//! them is said in the order of the tests, whichever world ended first, with
//! each world's own time beside it -- when it began and how long it took --
//! so that a world its neighbours slowed is seen.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use atomos_error::{Context as _, Error};
use atomos_output::{Outcome, Output, Route};
use atomos_provider_simulator::Concentrator;
use atomos_test_world::answer::{Answer as Line, Speaker, Verdict};
use atomos_test_world::steps::{Act, Step, Steps};

use super::admission::{self, Need, Room};
use super::breaking::{self, A_TEST};
use super::disturbing::{self, Disturbance, Held};
use super::qemu::Asked;
use super::report::{self, Answer, Broken, BrokenClaim};
use super::telling::{Counting, told_broken};
use super::{BROKEN, OPERATOR_TESTS, plan};

/// The directory in a run each test of steps keeps its world's files in,
/// one of its own by the test's name: its machines' disks and consoles.
pub(crate) const WORLDS: &str = "steps";

/// How long the image's daemon has to mark its journal.
const MARKING: Duration = Duration::from_mins(1);

/// How long the image's daemon has to restart a unit and say so: its own
/// patience with `systemctl`, the one bound both sides keep
/// ([`atomos_test_world::steps::RESTARTING`]), and the line it answers on,
/// as long as a mark's.
const RESTARTING: Duration = atomos_test_world::steps::RESTARTING.saturating_add(MARKING);

/// An act a world does, as a step names it: the acts not built yet are the
/// run's to say, and never done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Doing<'a> {
    /// The unit restarted.
    Restart(&'a str),
    /// The disturbance of this `--leave-out` word done once.
    Disturb(&'a str),
}

/// What came of an act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Done {
    /// Done: and whether every derived claim held again in the round the
    /// act asked itself, after which the machine is settled.
    Acted { settled: bool },
    /// The machine would not do it, or there is nothing on it to do, and
    /// why: the step fails, and each after it is not asked because of it.
    Refused(String),
}

/// The world a test's steps are taken in: its machines as they run.
pub(super) trait World {
    /// The claim `id` asked once, and the line that answers it: the
    /// machine's, or the prober's where the machine says it is asked
    /// elsewhere.
    ///
    /// # Errors
    ///
    /// Where it is not answered in time.
    fn ask(&mut self, id: &str) -> Result<String, Error>;

    /// The machine's journal marked, where a later step's `journal` reads it
    /// from.
    ///
    /// # Errors
    ///
    /// Where it could not be.
    fn mark(&mut self) -> Result<(), Error>;

    /// `acting` done.
    ///
    /// # Errors
    ///
    /// Where the machines do not answer in time.
    fn act(&mut self, acting: Doing<'_>) -> Result<Done, Error>;

    /// Every derived claim that held asked again, until each holds again or
    /// [`disturbing::SETTLING`] is over.
    ///
    /// # Errors
    ///
    /// Where the machines do not answer a round in time.
    fn settle(&mut self) -> Result<Settled, Error>;
}

/// What came of a settling ([`World::settle`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Settled {
    /// Its first round, and so how long that was waited for.
    pub(super) first: disturbing::FirstRound,
    /// Each derived claim that did not hold again, with where it was
    /// written: none where the machine settled.
    pub(super) lost: Vec<(String, String)>,
}

/// What came of one test of steps -- or of every one, taken together.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Ran {
    /// Each line that answered a check, as the machine or the prober said
    /// it: what the run's answers read with the rest.
    pub(super) said: String,
    /// What the run answers itself: each test, each act, each step not
    /// asked, and each check the machine did not settle after.
    pub(super) here: BTreeMap<String, Answer>,
    /// The test's last check, and who answered it, where every step held:
    /// what a breaking run breaks.
    pub(super) last: Option<(String, Speaker)>,
    /// Each step of the test the machine was settled after, by its id,
    /// with the settling's first round: what the run notes in the test's
    /// world of how long that was waited for -- none of every test taken
    /// together, whose notes were each world's.
    pub(super) settled: BTreeMap<String, disturbing::FirstRound>,
}

/// One step taken: its answer, the line that answered it where a check's
/// did, whether its answer is the run's own, and the first round of the
/// settling after it, where the machine was settled after it.
struct Taken {
    answer: Answer,
    line: Option<String>,
    here: bool,
    settled: Option<disturbing::FirstRound>,
}

/// The steps of `test` taken in `world`, one after the other, until one does
/// not hold.
pub(super) fn run(test: &Steps, world: &mut dyn World) -> Ran {
    let mut ran = Ran::default();
    // The first step that did not hold, by its number, and the test's
    // answer it makes.
    let mut ended: Option<(usize, Answer)> = None;
    let mut last = None;
    for (index, step) in test.steps.iter().enumerate() {
        let number = index + 1;
        let id = step.id();
        if let Some((at, _)) = &ended {
            ran.here.insert(
                id.to_owned(),
                Answer::Unasked(format!("step {at} before it did not hold")),
            );
            continue;
        }
        let taken = taken(step, world).unwrap_or_else(|error| Taken {
            answer: Answer::Failed(format!(
                "it was not answered: {}",
                atomos_error::said(error.as_ref())
            )),
            line: None,
            here: true,
            settled: None,
        });
        if let Some(line) = &taken.line {
            ran.said.push_str(line);
            ran.said.push('\n');
            last = Line::read(line).map(|said| (id.to_owned(), said.speaker));
        }
        if taken.here {
            ran.here.insert(id.to_owned(), taken.answer.clone());
        }
        if let Some(first) = taken.settled {
            ran.settled.insert(id.to_owned(), first);
        }
        let first = |why: &str| format!("step {number}, {id}: {why}");
        ended = match &taken.answer {
            Answer::Held => None,
            Answer::Failed(why) => Some(Answer::Failed(first(why))),
            Answer::Unbuilt(why) => Some(Answer::Unbuilt(first(why))),
            Answer::Unasked(why) => Some(Answer::Unasked(first(why))),
            Answer::Unjudged(why) => Some(Answer::Unjudged(first(why))),
        }
        .map(|answer| (number, answer));
    }
    let answer = match ended {
        None => {
            ran.last = last;
            Answer::Held
        }
        Some((_, answer)) => answer,
    };
    ran.here.insert(test.id.clone(), answer);
    ran
}

/// One step taken in `world`.
fn taken(step: &Step, world: &mut dyn World) -> Result<Taken, Error> {
    Ok(match step {
        Step::Check(id) => {
            let line = world.ask(id)?;
            Taken {
                answer: answer_of(&line),
                line: Some(line),
                here: false,
                settled: None,
            }
        }
        Step::CheckedAct(id) => {
            world.mark()?;
            let line = world.ask(id)?;
            let answer = answer_of(&line);
            let (answer, here, settled) = if answer == Answer::Held {
                let settled = world.settle()?;
                let here = !settled.lost.is_empty();
                (held_unless_lost(&settled), here, Some(settled.first))
            } else {
                (answer, false, None)
            };
            Taken {
                answer,
                line: Some(line),
                here,
                settled,
            }
        }
        Step::Act(_, act) => {
            let acting = match act {
                Act::Restart(unit) => Doing::Restart(unit),
                Act::Disturb(disturbance) => Doing::Disturb(disturbance),
                Act::Unbuilt(why) => {
                    return Ok(Taken {
                        answer: Answer::Unbuilt(why.clone()),
                        line: None,
                        here: true,
                        settled: None,
                    });
                }
            };
            world.mark()?;
            let (answer, settled) = match world.act(acting)? {
                Done::Acted { settled: true } => (Answer::Held, None),
                Done::Acted { settled: false } => {
                    let settled = world.settle()?;
                    (held_unless_lost(&settled), Some(settled.first))
                }
                Done::Refused(why) => (Answer::Failed(why), None),
            };
            Taken {
                answer,
                line: None,
                here: true,
                settled,
            }
        }
    })
}

/// The answer of a step the machine was `settled` after: held where it
/// settled, else failed, naming each claim that did not hold again.
fn held_unless_lost(settled: &Settled) -> Answer {
    if settled.lost.is_empty() {
        Answer::Held
    } else {
        Answer::Failed(unsettled(&settled.lost))
    }
}

/// The answer a daemon's `line` gives its claim.
fn answer_of(line: &str) -> Answer {
    match Line::read(line) {
        Some(said) => match said.verdict {
            Verdict::Ok => Answer::Held,
            Verdict::Failed => Answer::Failed(said.reason),
            Verdict::Unbuilt => Answer::Unbuilt(said.reason),
            Verdict::Unjudged => Answer::Unjudged(said.reason),
            Verdict::Elsewhere => {
                Answer::Unasked(format!("{}, and the prober did not ask it", said.reason))
            }
        },
        None => Answer::Failed(format!("the machines said {line:?}")),
    }
}

/// Why a step fails whose machine did not settle after it: each derived
/// claim of `lost` that did not hold again, with where it was written.
fn unsettled(lost: &[(String, String)]) -> String {
    let claims: Vec<String> = lost
        .iter()
        .map(|(id, origin)| format!("{id} [{origin}]"))
        .collect();
    format!(
        "the machine did not settle after it within {} minutes: {} did not hold again",
        disturbing::SETTLING.as_secs() / 60,
        claims.join(", ")
    )
}

/// When a world began, from when the first began, and how long it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Span {
    pub(super) began: Duration,
    pub(super) took: Duration,
}

/// `work` done for each of `items`, `at_once` of them beside each other,
/// each next one begun as soon as one ends, in their order: what came of
/// each, in `items`' order whichever ended first, with its [`Span`].
pub(super) fn beside_each_other<I: Sync, R: Send>(
    items: &[I],
    at_once: NonZeroUsize,
    work: impl Fn(&I) -> R + Sync,
) -> Vec<(R, Span)> {
    let first = Instant::now();
    let next = AtomicUsize::new(0);
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        for _ in 0..at_once.get().min(items.len()) {
            let (sent, next, work) = (sent.clone(), &next, &work);
            scope.spawn(move || {
                loop {
                    // Ordering: Relaxed -- each item is taken once, by the
                    // read-modify-write alone; its result goes back by the channel.
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(index) else {
                        break;
                    };
                    let began = first.elapsed();
                    let came = work(item);
                    let took = first.elapsed().saturating_sub(began);
                    // The receiver is this function's, alive until every
                    // worker is joined: the send cannot fail.
                    let _ = sent.send((index, came, Span { began, took }));
                }
            });
        }
    });
    drop(sent);
    let mut came: Vec<(usize, R, Span)> = received.into_iter().collect();
    came.sort_by_key(|(index, _, _)| *index);
    came.into_iter()
        .map(|(_, came, span)| (came, span))
        .collect()
}

/// Every test of `tests`, each taken by `world_of` -- in a world of its own,
/// `at_once` of them beside each other -- and what came of all of them,
/// together, in the order of the tests, with each world's [`Span`]. A test
/// whose world could not be made or taken fails, saying why, each of its
/// steps not asked, and the other tests are taken: one world's failure is
/// its test's, never every other test's.
pub(super) fn each(
    tests: &[Steps],
    at_once: NonZeroUsize,
    world_of: impl Fn(&Steps) -> Result<(Ran, Option<BrokenClaim>), Error> + Sync,
) -> (Stepped, Vec<Span>) {
    let mut all = Stepped::default();
    let mut spans = Vec::with_capacity(tests.len());
    for (test, (came, span)) in tests
        .iter()
        .zip(beside_each_other(tests, at_once, world_of))
    {
        spans.push(span);
        match came {
            Ok((ran, broken)) => {
                all.ran.said.push_str(&ran.said);
                all.ran.here.extend(ran.here);
                all.broken.extend(broken);
            }
            Err(error) => {
                let why = format!(
                    "its world could not be taken: {}",
                    atomos_error::said(error.as_ref())
                );
                for step in &test.steps {
                    all.ran
                        .here
                        .insert(step.id().to_owned(), Answer::Unasked(why.clone()));
                }
                all.ran.here.insert(test.id.clone(), Answer::Failed(why));
            }
        }
    }
    (all, spans)
}

/// What the run says of each world's time, a line each in the order of
/// `tests`: when it began, from when the first began, and how long it took.
pub(super) fn timed(tests: &[Steps], spans: &[Span]) -> Vec<String> {
    tests
        .iter()
        .zip(spans)
        .map(|(test, span)| {
            format!(
                "{}'s world began {} after the first and took {}",
                test.id,
                atomos_output::duration(span.began),
                atomos_output::duration(span.took)
            )
        })
        .collect()
}

/// What came of every test of steps of an image: their answers, and each
/// test's outcome of the breaking run where it broke them.
#[derive(Debug, Default)]
pub(super) struct Stepped {
    /// Every test's lines and the run's own answers.
    pub(super) ran: Ran,
    /// How each test came out of its last check being broken.
    pub(super) broken: Vec<BrokenClaim>,
}

impl Stepped {
    /// Every claim of `claims` -- the image's claims file -- with its
    /// answer ([`report::answers`]): from what the image and the prober
    /// said in the first boot, `said`, and each test of steps' lines read
    /// with them; the claims `left` out, and those the run answered itself,
    /// `here`, with every test's and step's of its own.
    pub(super) fn answers(
        &self,
        claims: &str,
        (image, prober): (&str, &str),
        (left, mut here): (&BTreeMap<String, String>, BTreeMap<String, Answer>),
    ) -> Vec<report::Claim> {
        let said = &self.ran.said;
        here.extend(self.ran.here.clone());
        report::answers(
            claims,
            (&format!("{image}{said}"), &format!("{prober}{said}")),
            (left, &here),
        )
    }
}

/// The machines of a test's world as its steps ask them, on their lines:
/// the image, the prober where there is one, and the providers the image
/// dials, each with the network it is in front of.
pub(super) struct Lines<'m> {
    pub(super) image: &'m mut dyn Asked,
    pub(super) prober: Option<&'m mut dyn Asked>,
    pub(super) dialled: &'m [(&'m str, &'m Concentrator)],
}

/// The machines of a test's world as they run: asked on their lines, and
/// disturbed.
pub(super) trait Pair {
    /// Both, as they are asked.
    fn lines(&mut self) -> Lines<'_>;

    /// `what` done once, and its round -- the first of it waited for as
    /// what the machines' next round was, `next`, and `what` make it
    /// ([`disturbing::FirstRound::after`]): whether every claim of `held`
    /// held again in it.
    ///
    /// # Errors
    ///
    /// Where the machines cannot be disturbed, or do not answer in time.
    fn disturbed(
        &mut self,
        what: Disturbance,
        held: &Held,
        next: disturbing::FirstRound,
    ) -> Result<bool, Error>;
}

/// A test's world as its machines run: what held of the claims derived from
/// the configuration -- in the main world, by its record, where the world's
/// machines are the main world's, else once both had answered them in the
/// world itself -- and what of the world the image depends on.
pub(super) struct Booted<'p> {
    machines: &'p mut dyn Pair,
    held: Held,
    world: plan::World,
    /// Whether it is held to the main world's record: its machines' daemons
    /// are handed the credential to ask no round of their own as they
    /// start, which every start of theirs reads, a restart's too.
    by_the_record: bool,
    /// Whether its machines have asked no round of their own since they
    /// last started: its next settling is then their first round of the
    /// boot.
    unasked: bool,
}

impl<'p> Booted<'p> {
    /// The world of `machines`, held to `held`, its image depending on
    /// `world`, and held to the main world's record or not, `by_the_record`
    /// -- its machines then asked no round as they started.
    pub(super) fn new(
        machines: &'p mut dyn Pair,
        held: Held,
        world: plan::World,
        by_the_record: bool,
    ) -> Self {
        Self {
            machines,
            held,
            world,
            by_the_record,
            unasked: by_the_record,
        }
    }
}

/// The machines' next round, about to be asked -- a settling's first, or
/// a disturbance's own: their first round of the boot where they asked
/// none since they last started -- `unasked`, which it then clears -- else
/// a round after a disturbance ([`disturbing::FirstRound`]).
fn next_round(unasked: &mut bool) -> disturbing::FirstRound {
    if std::mem::take(unasked) {
        disturbing::FirstRound::OfTheBoot
    } else {
        disturbing::FirstRound::Again
    }
}

/// The SHA-256 of the image a machine started from: its UKI as it was
/// started, which names its system by its root hash.
pub(super) type Digest = [u8; 32];

/// The project's machines started beside the image, each by its name and
/// the digest of the image it started from, in the order they were started.
pub(super) type Beside = Vec<(String, Digest)>;

/// The machines a world started, each by the digest of the image it
/// started from: the image under test, the prober where there is one, and
/// each of the project's machines beside them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Images {
    pub(super) image: Digest,
    pub(super) prober: Option<Digest>,
    pub(super) beside: Beside,
}

/// The main world's own record (decision 0277 §3): the machines the run's
/// first boot started, by their images, and what both machines said there
/// -- which claims held, as the run's answers read them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Main {
    images: Images,
    image: String,
    prober: String,
}

impl Main {
    /// The record of a main world whose machines started from `images`, and
    /// in which the image's daemon said `image` and the prober `prober`.
    pub(super) fn new(images: Images, (image, prober): (&str, &str)) -> Self {
        Self {
            images,
            image: image.to_owned(),
            prober: prober.to_owned(),
        }
    }
}

/// What a test's world whose machines started from `images` -- its image
/// carrying `claims` -- is held to by the main world's record, `main`: what
/// held there of the claims derived from the configuration, read from what
/// both machines said there ([`Held::derived`]), where every machine of the
/// world started from the image the main world's did. None where there is
/// no record, or any machine differs -- an image of another digest, a
/// machine the main world did not run, or one it ran that the world does
/// not: that world asks every claim itself.
pub(super) fn held_to(main: Option<&Main>, images: &Images, claims: &str) -> Option<Held> {
    main.filter(|main| main.images == *images)
        .map(|main| Held::derived(&main.image, &main.prober, claims))
}

/// What boots a test's world (decision 0277 §3): the image's own boot --
/// from its disks, beside the prober, the providers and its neighbours --
/// or a stand-in.
pub(super) trait Boots {
    /// Its steps on a route, planned before the test's own.
    type Planned;

    /// The image's claims file, as the build wrote it.
    fn claims(&self) -> &str;

    /// The image's name, as the run says it.
    fn display(&self) -> &str;

    /// The claims the breaking run leaves unbroken, each with the
    /// `--unbroken` that said it.
    fn unbroken(&self) -> &BTreeMap<String, String>;

    /// The room of the host its worlds boot on, now.
    ///
    /// # Errors
    ///
    /// Where the host's room cannot be measured.
    fn room(&self) -> Result<Room, Error>;

    /// What one of its worlds needs of the host: the memory and the
    /// processors of every machine it boots.
    fn need(&self) -> Need;

    /// Its steps, added to `route` before the test's own.
    fn planned(&self, route: &Route) -> Self::Planned;

    /// A world booted, its files in `at`, its steps planned run on their
    /// route, both of `planned`; and `taken` in it once both machines are
    /// ready and held to what held in the main world, by its record -- the
    /// last of `planned` ([`held_to`]) -- or, where its machines are not the
    /// main world's, once both have answered every claim.
    ///
    /// # Errors
    ///
    /// Where the world could not be booted, or `taken` failed.
    fn taken<T>(
        &self,
        at: &Path,
        planned: ((&Route, Self::Planned), &Main),
        taken: impl FnOnce(&mut Booted<'_>) -> Result<T, Error>,
    ) -> Result<T, Error>;
}

/// Every test of steps the image `boots` boots claims -- but those `left`
/// out -- each taken in a world of its own, booted in `run`'s
/// [`WORLDS`] and held to the main world's record, `main`, where its
/// machines are the main world's; and, `breaking`, each that held broken
/// by breaking its last check there -- unless the run leaves it unbroken.
/// The worlds boot beside each other, as many at once as the host's room
/// -- measured where there is a test of steps to take, before its world
/// starts -- holds of what one needs ([`admission::at_once`]); the run says
/// how many, and each world's time.
///
/// # Errors
///
/// Where the claims file's steps do not read as the build writes them, or
/// the host's room cannot be measured. A world that could not be booted
/// fails its test alone ([`each`]).
pub(super) fn asked(
    output: &Output,
    (boots, main): (&(impl Boots + Sync), &Main),
    run: &Path,
    (left, breaking): (&BTreeMap<String, String>, bool),
) -> Result<Stepped, Error> {
    let tests = tests_of(boots.claims(), boots.display(), left)?;
    if tests.is_empty() {
        return Ok(Stepped::default());
    }
    let (room, need) = (boots.room()?, boots.need());
    let at_once = admission::at_once(room, need, tests.len());
    output.note(&admission::said(room, need, (at_once, tests.len())));
    let (stepped, spans) = each(&tests, at_once, |test| {
        let name = test
            .id
            .strip_prefix(atomos_config::expectations::OPERATORS_TEST)
            .unwrap_or(&test.id);
        let at = run.join(WORLDS).join(name);
        std::fs::create_dir_all(&at).with_context(|| format!("creating {}", at.display()))?;
        let breaks = breaking && !boots.unbroken().contains_key(&test.id);
        in_its_world(output, (boots, main, test, &at), breaks)
    });
    for line in timed(&tests, &spans) {
        output.note(&line);
    }
    Ok(stepped)
}

/// `left` made whole for the tests of steps `claims` holds -- `display`'s
/// claims file: a test of steps is taken whole or not at all, so where the
/// test or any of its steps is left out, the test and every step of it are,
/// each the others' because named for the one left -- never a test asked
/// with a step the machines were told not to ask, nor steps reported
/// unanswered of a test nobody took.
///
/// # Errors
///
/// Where the claims file's steps do not read as the build writes them.
pub(super) fn whole(
    left: &mut BTreeMap<String, String>,
    claims: &str,
    display: &str,
) -> Result<(), Error> {
    for test in read(claims, display)? {
        let ids: Vec<&str> = std::iter::once(test.id.as_str())
            .chain(test.steps.iter().map(Step::id))
            .collect();
        let Some(named) = ids.iter().find(|id| left.contains_key(**id)) else {
            continue;
        };
        let why = format!("left out with {named}: a test of steps is taken whole");
        for id in ids {
            left.entry(id.to_owned()).or_insert_with(|| why.clone());
        }
    }
    Ok(())
}

/// The tests of steps `claims` holds -- `display`'s claims file -- but those
/// `left` out, which nobody asks.
fn tests_of(
    claims: &str,
    display: &str,
    left: &BTreeMap<String, String>,
) -> Result<Vec<Steps>, Error> {
    Ok(read(claims, display)?
        .into_iter()
        .filter(|test| !left.contains_key(&test.id))
        .collect())
}

/// The tests of steps `claims` holds -- `display`'s claims file -- as the
/// one reader of them reads them.
fn read(claims: &str, display: &str) -> Result<Vec<Steps>, Error> {
    atomos_test_world::steps::read(claims).map_err(|refused| {
        Error::message(format!(
            "{display}: its claims file's steps: {}",
            atomos_error::said(&refused)
        ))
    })
}

/// Where the claim `id` of `claims` was written, `-` for none.
fn origin_of(claims: &str, id: &str) -> String {
    claims
        .lines()
        .find_map(|line| {
            let mut fields = line.split('\t');
            (fields.next() == Some(id)).then(|| fields.nth(1))?
        })
        .unwrap_or("-")
        .to_owned()
}

/// One test's world, booted by `boots` in `at`: both machines started,
/// waited for until each is ready and held to the main world's record,
/// `main` -- or until each has answered every claim, where they are not
/// the main world's machines -- the test's steps taken, and -- `breaking`,
/// where every step held -- its last check broken, asked, mended and asked
/// again: how the test came out of it, told.
fn in_its_world(
    output: &Output,
    (boots, main, test, at): (&impl Boots, &Main, &Steps, &Path),
    breaking: bool,
) -> Result<(Ran, Option<BrokenClaim>), Error> {
    let claims = boots.claims();
    let route = output.route(format!("Take {} in a world of its own", test.id));
    let planned = boots.planned(&route);
    let stepping = route.add_timed(
        format!("Take its {} steps, one after the other", test.steps.len()),
        OPERATOR_TESTS,
    );
    let broken = breaking.then(|| {
        route.add_timed(
            "Break its last check, ask it, mend it and ask it again",
            BROKEN,
        )
    });
    route.plan();

    boots.taken(at, ((&route, planned), main), |world| {
        let ran = route.run(stepping, || {
            let ran = run(test, world);
            told(output, test, &ran, claims);
            Ok::<_, Error>(ran)
        })?;
        let came = match (broken, &ran.last) {
            (Some(step), Some((id, speaker))) => {
                let (broken, taken) = route.run(step, || {
                    world
                        .broken(id, *speaker)
                        .map(|(came, taken)| (last_check(id, came, taken), taken))
                })?;
                Some(BrokenClaim {
                    id: test.id.clone(),
                    origin: origin_of(claims, &test.id),
                    broken,
                    taken,
                    at: None,
                })
            }
            _ => None,
        };
        if let Some(came) = &came {
            // Told as the breaking run tells each claim, counted.
            let counting = Counting::saying(output, 1, "broken");
            let told = told_broken(came.clone());
            output.outcome(told.outcome, &counting.next(&told.what), &told.why);
        }
        Ok((ran, came))
    })
}

/// What came of each step of `test` and of the test, told on `output` as
/// every claim of a boot is, counted -- each with where `claims` says it
/// was written -- and how each settling's first round was waited for, a
/// note each ([`settlings`]).
fn told(output: &Output, test: &Steps, ran: &Ran, claims: &str) {
    let counting = Counting::said(output, test.steps.len() + 1);
    for (outcome, what, why) in tellings(test, ran, claims) {
        output.outcome(outcome, &counting.next(&what), &why);
    }
    for settling in settlings(test, ran) {
        output.note(&settling);
    }
}

/// What [`told`] tells of `test`: each step that was answered and then the
/// test, each as it came out, `id [origin]` and why.
fn tellings(test: &Steps, ran: &Ran, claims: &str) -> Vec<(Outcome, String, String)> {
    let ids = test.steps.iter().map(Step::id).chain([test.id.as_str()]);
    ids.filter_map(|id| Some((id, answered(ran, id)?)))
        .map(|(id, answer)| {
            let (outcome, why) = answer.told();
            (
                outcome,
                format!("{id} [{}]", origin_of(claims, id)),
                why.to_owned(),
            )
        })
        .collect()
}

/// What [`told`] notes of each step of `test` the machine was settled
/// after, in their order: how the settling's first round was waited for.
fn settlings(test: &Steps, ran: &Ran) -> Vec<String> {
    test.steps
        .iter()
        .filter_map(|step| {
            let first = ran.settled.get(step.id())?;
            Some(format!(
                "{}: the settling after it began with {first}",
                step.id()
            ))
        })
        .collect()
}

/// What `ran` answers the claim `id`: the run's own answer, or the line
/// that answered it.
fn answered(ran: &Ran, id: &str) -> Option<Answer> {
    ran.here.get(id).cloned().or_else(|| {
        ran.said
            .lines()
            .rfind(|line| Line::read(line).is_some_and(|said| said.id == id))
            .map(answer_of)
    })
}

/// How a test came out of its last check, `id`, being broken: as the check
/// came out, said of the check -- after what the machine's host took, where
/// `taken` says it and why begins with it ([`breaking::host_first`]).
fn last_check(id: &str, came: Broken, taken: Option<atomos_test_world::answer::Taken>) -> Broken {
    let of = |why: String| breaking::host_first(taken, &format!("its last check, {id}: "), &why);
    match came {
        Broken::Failed(why) => Broken::Failed(of(why)),
        Broken::Held(why) => Broken::Held(of(why)),
        Broken::Unproven(why) => Broken::Unproven(of(why)),
        Broken::Unmended(why) => Broken::Unmended(of(why)),
        Broken::Unheld(why) => Broken::Unheld(of(why)),
        Broken::Unjudged(why) => Broken::Unjudged(of(why)),
        Broken::None(why) => Broken::None(of(why)),
    }
}

impl Booted<'_> {
    /// The check `id`, which `speaker` answered, broken by the image, asked
    /// -- it must fail -- mended, and asked again -- it must hold.
    fn broken(&mut self, id: &str, speaker: Speaker) -> Result<breaking::Came, Error> {
        let Lines { image, prober, .. } = self.machines.lines();
        let prober = prober.filter(|_| speaker == Speaker::Prober);
        breaking::broken_and_mended(image, prober.map(|prober| (prober, None)), id)
    }
}

impl World for Booted<'_> {
    fn ask(&mut self, id: &str) -> Result<String, Error> {
        let Lines { image, prober, .. } = self.machines.lines();
        asked_of(image, prober, id)
    }

    fn mark(&mut self) -> Result<(), Error> {
        marked_by(self.machines.lines().image)
    }

    fn act(&mut self, acting: Doing<'_>) -> Result<Done, Error> {
        match acting {
            Doing::Restart(unit) => restarted_by(self.machines.lines().image, unit),
            Doing::Disturb(word) => disturbed_by(word, self.world, |what| {
                // Every disturbance asks a round of its own; one that starts
                // the machines again leaves them as every start of theirs
                // does: unasked where the world is held to the main world's
                // record, else asked by their daemons as they started, in
                // the round the disturbance waited for itself.
                let next = next_round(&mut self.unasked);
                let settled = self.machines.disturbed(what, &self.held, next)?;
                if what.restarts() {
                    self.unasked = self.by_the_record;
                }
                Ok(settled)
            }),
        }
    }

    fn settle(&mut self) -> Result<Settled, Error> {
        let Lines {
            image,
            prober,
            dialled,
        } = self.machines.lines();
        let first = next_round(&mut self.unasked);
        let timing = (first, disturbing::SETTLING);
        let lost = disturbing::settled((image, prober), dialled, &self.held, timing)?;
        Ok(Settled { first, lost })
    }
}

/// The claim `id` asked once of `image`'s daemon, and of the prober's --
/// where there is one -- where the image's says it is asked elsewhere: the
/// line that answers it.
fn asked_of(
    image: &mut dyn Asked,
    prober: Option<&mut dyn Asked>,
    id: &str,
) -> Result<String, Error> {
    let asked = format!("ask {id}");
    let line = image.told(&asked, A_TEST, &|line| said_of(line, Speaker::Machine, id))?;
    let elsewhere = Line::read(&line).is_some_and(|said| said.verdict == Verdict::Elsewhere);
    match (elsewhere, prober) {
        (true, Some(prober)) => {
            prober.told(&asked, A_TEST, &|line| said_of(line, Speaker::Prober, id))
        }
        _ => Ok(line),
    }
}

/// Whether `line` is `speaker`'s answer to the claim `id`.
fn said_of(line: &str, speaker: Speaker, id: &str) -> bool {
    Line::read(line).is_some_and(|said| said.speaker == speaker && said.id == id)
}

/// The journal of `image` marked by its daemon.
fn marked_by(image: &mut dyn Asked) -> Result<(), Error> {
    let line = image.told("mark", MARKING, &|line| marked(line).is_some())?;
    match marked(&line) {
        Some(Err(why)) => Err(Error::message(format!(
            "its journal could not be marked: {why}"
        ))),
        _ => Ok(()),
    }
}

/// The unit `unit` restarted by `image`'s daemon: done, the machine yet to
/// settle; or refused, and why.
fn restarted_by(image: &mut dyn Asked, unit: &str) -> Result<Done, Error> {
    let line = image.told(&format!("restart {unit}"), RESTARTING, &|line| {
        report::done(line, "restarted", unit).is_some()
    })?;
    Ok(match report::done(&line, "restarted", unit) {
        Some(Err(why)) => Done::Refused(format!("{unit} was not restarted: {why}")),
        _ => Done::Acted { settled: false },
    })
}

/// The disturbance `word` names, done once by `done` -- which says whether
/// every claim held again in its round -- where the machine depends on
/// what it takes away, by `depends`.
fn disturbed_by(
    word: &str,
    depends: plan::World,
    done: impl FnOnce(Disturbance) -> Result<bool, Error>,
) -> Result<Done, Error> {
    let Some(what) = Disturbance::named(word) else {
        return Ok(Done::Refused(format!("{word:?} names no disturbance")));
    };
    if !what.applies(depends) {
        return Ok(Done::Refused(format!(
            "the machine does not depend on what `disturb: {word}` takes away here, so there is \
             nothing to do: take the step out, or test a machine that depends on it"
        )));
    }
    Ok(Done::Acted {
        settled: done(what)?,
    })
}

/// What the image's daemon said of marking its journal, where `line` is
/// its answer, a line it said on its own line: `TESTD marked`, and after a
/// tab why not.
fn marked(line: &str) -> Option<Result<(), String>> {
    let rest = line.strip_prefix("TESTD marked")?;
    if rest.is_empty() {
        return Some(Ok(()));
    }
    rest.strip_prefix('\t').map(|why| Err(why.to_owned()))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::num::{NonZeroU32, NonZeroUsize};
    use std::path::{Path, PathBuf};
    use std::sync::{Condvar, Mutex, PoisonError};
    use std::time::Duration;

    use atomos_error::Error;
    use atomos_monotonic::{Clock, Moved};
    use atomos_output::{Outcome, Route};
    use atomos_test_world::answer::Speaker;
    use atomos_test_world::steps::{Act, Step, Steps};
    use proptest::prelude::*;

    use super::{Booted, Boots, Doing, Done, Lines, Pair, Ran, Span, World};
    use crate::testing::admission::{Need, Room, Spent};
    use crate::testing::disturbing::{Disturbance, Held};
    use crate::testing::plan::World as Depends;
    use crate::testing::qemu::Asked;
    use crate::testing::report::{Answer, Broken};

    /// A machine as a test's steps find it: a unit's state, the files it
    /// keeps, and what the stand-in is told -- each answer read from it.
    #[derive(Debug, Default)]
    struct Machine {
        /// Each claim's answer, by its id: `ok` or `failed`, or `elsewhere`
        /// where the prober answers it, or an error where none comes.
        answers: BTreeMap<String, &'static str>,
        /// What an act does to the answers.
        acts: BTreeMap<String, Vec<(String, &'static str)>>,
        /// What each act comes to.
        done: BTreeMap<String, Done>,
        /// The derived claims that do not hold again, as each round after an
        /// act finds them, the last again and again.
        rounds: Vec<Vec<(String, String)>>,
        /// What it was told, in order.
        told: Vec<String>,
    }

    impl Machine {
        fn answering(answers: &[(&str, &'static str)]) -> Self {
            Self {
                answers: answers
                    .iter()
                    .map(|(id, verdict)| ((*id).to_owned(), *verdict))
                    .collect(),
                ..Self::default()
            }
        }

        fn line(id: &str, verdict: &str, speaker: Speaker) -> String {
            let who = match speaker {
                Speaker::Machine => "TESTD",
                Speaker::Prober => "TESTD probed",
                Speaker::Run => "TESTD run",
            };
            format!("{who} {verdict} {id} [tests.steps:1]\twhy {verdict}")
        }
    }

    impl World for Machine {
        fn ask(&mut self, id: &str) -> Result<String, Error> {
            self.told.push(format!("ask {id}"));
            match self.answers.get(id).copied() {
                Some("elsewhere") => Ok(Self::line(id, "ok", Speaker::Prober)),
                Some(
                    verdict @ ("ok" | "failed" | "unbuilt" | "unjudged" | "elsewhere-unasked"),
                ) => Ok(Self::line(
                    id,
                    verdict.trim_end_matches("-unasked"),
                    Speaker::Machine,
                )),
                _ => Err(Error::message(format!(
                    "nothing answered {id} within 11 minutes"
                ))),
            }
        }

        fn mark(&mut self) -> Result<(), Error> {
            self.told.push("mark".to_owned());
            Ok(())
        }

        fn act(&mut self, acting: Doing<'_>) -> Result<Done, Error> {
            let word = match acting {
                Doing::Restart(unit) => format!("restart {unit}"),
                Doing::Disturb(word) => format!("disturb {word}"),
            };
            self.told.push(word.clone());
            for (id, verdict) in self.acts.get(&word).cloned().unwrap_or_default() {
                self.answers.insert(id, verdict);
            }
            Ok(self
                .done
                .get(&word)
                .cloned()
                .unwrap_or(Done::Acted { settled: false }))
        }

        fn settle(&mut self) -> Result<super::Settled, Error> {
            self.told.push("settle".to_owned());
            let lost = if self.rounds.len() > 1 {
                self.rounds.remove(0)
            } else {
                self.rounds.first().cloned().unwrap_or_default()
            };
            Ok(super::Settled {
                first: crate::testing::disturbing::FirstRound::Again,
                lost,
            })
        }
    }

    fn check(n: usize) -> Step {
        Step::Check(format!("tests:t/{n}"))
    }

    fn steps(steps: Vec<Step>) -> Steps {
        Steps {
            id: "tests:t".to_owned(),
            steps,
        }
    }

    /// Requirement decision 0277 §3 with Q-186 (a check asked once): state transition, every step
    /// a check that holds. Oracle: the steps' order (docs/schema/README.md).
    #[test]
    fn a_check_is_asked_once_and_its_line_answers_it_and_a_test_that_held_is_held() {
        let test = steps(vec![check(1), check(2)]);
        let mut machine = Machine::answering(&[("tests:t/1", "ok"), ("tests:t/2", "elsewhere")]);
        let ran = super::run(&test, &mut machine);
        assert_eq!(machine.told, ["ask tests:t/1", "ask tests:t/2"]);
        assert_eq!(
            ran.said,
            "TESTD ok tests:t/1 [tests.steps:1]\twhy ok\n\
             TESTD probed ok tests:t/2 [tests.steps:1]\twhy ok\n"
        );
        // The checks are their lines' to answer; the test is the run's.
        assert_eq!(
            ran.here,
            BTreeMap::from([("tests:t".to_owned(), Answer::Held)])
        );
        // Its last check, and who answered it: the prober.
        assert_eq!(ran.last, Some(("tests:t/2".to_owned(), Speaker::Prober)));
    }

    /// Requirement decision 0277 §3 and F2 (b): state transition through an act -- marked,
    /// done, settled, then the next check. Oracle: the order
    /// docs/schema/README.md gives.
    #[test]
    fn an_act_is_done_after_a_mark_and_holds_once_the_machine_settled_after_it() {
        let act = Step::Act(
            "tests:t/1".to_owned(),
            Act::Restart("readings.service".to_owned()),
        );
        let test = steps(vec![act, check(2)]);
        let mut machine = Machine::answering(&[("tests:t/2", "failed")]);
        machine.acts.insert(
            "restart readings.service".to_owned(),
            vec![("tests:t/2".to_owned(), "ok")],
        );
        let ran = super::run(&test, &mut machine);
        // Marked, done, settled -- and only then asked.
        assert_eq!(
            machine.told,
            [
                "mark",
                "restart readings.service",
                "settle",
                "ask tests:t/2"
            ]
        );
        assert_eq!(ran.here.get("tests:t/1"), Some(&Answer::Held));
        assert_eq!(ran.here.get("tests:t"), Some(&Answer::Held));
        // The run notes how the settling's first round was waited for.
        assert_eq!(
            ran.settled,
            BTreeMap::from([(
                "tests:t/1".to_owned(),
                crate::testing::disturbing::FirstRound::Again
            )])
        );
    }

    /// Requirement decision 0277 §3 and F2 (b): state transition, a disturbance whose own round
    /// asked every claim again. Oracle: the disturbances of the manual's "How a machine is tested".
    #[test]
    fn a_disturbance_that_came_back_whole_in_its_own_round_is_settled_without_another() {
        let act = Step::Act("tests:t/1".to_owned(), Act::Disturb("dhcp".to_owned()));
        let test = steps(vec![act, check(2)]);
        let mut machine = Machine::answering(&[("tests:t/2", "ok")]);
        machine
            .done
            .insert("disturb dhcp".to_owned(), Done::Acted { settled: true });
        let ran = super::run(&test, &mut machine);
        assert_eq!(machine.told, ["mark", "disturb dhcp", "ask tests:t/2"]);
        assert_eq!(ran.here.get("tests:t"), Some(&Answer::Held));
        assert!(ran.settled.is_empty(), "{:?}", ran.settled);
    }

    /// Requirement decision 0277 §3 and F2 (b): boundary of the settling, five minutes passed.
    /// Oracle: the failure docs/schema/README.md says, each claim named.
    #[test]
    fn a_machine_that_does_not_settle_within_the_bound_fails_its_act_naming_what_did_not_hold() {
        let act = Step::Act(
            "tests:t/1".to_owned(),
            Act::Restart("readings.service".to_owned()),
        );
        let test = steps(vec![act, check(2)]);
        let mut machine = Machine::answering(&[("tests:t/2", "ok")]);
        machine.rounds = vec![vec![(
            "services:readings/health".to_owned(),
            "services.readings:4".to_owned(),
        )]];
        let ran = super::run(&test, &mut machine);
        let why = "the machine did not settle after it within 5 minutes: \
                   services:readings/health [services.readings:4] did not hold again";
        assert_eq!(
            ran.here.get("tests:t/1"),
            Some(&Answer::Failed(why.to_owned()))
        );
        // The check after it is never asked, and the test is its first
        // failing step's.
        assert!(!machine.told.contains(&"ask tests:t/2".to_owned()));
        assert_eq!(
            ran.here.get("tests:t/2"),
            Some(&Answer::Unasked("step 1 before it did not hold".to_owned()))
        );
        assert_eq!(
            ran.here.get("tests:t"),
            Some(&Answer::Failed(format!("step 1, tests:t/1: {why}")))
        );
        assert_eq!(ran.last, None);
    }

    /// Requirement decision 0277 §3: state transition through a check that is an act too.
    /// Oracle: the order docs/schema/README.md gives.
    #[test]
    fn a_command_is_asked_after_a_mark_and_the_machine_settled_after_it_where_it_held() {
        let test = steps(vec![
            Step::CheckedAct("tests:t/1".to_owned()),
            Step::CheckedAct("tests:t/2".to_owned()),
            check(3),
        ]);
        let mut machine = Machine::answering(&[("tests:t/1", "ok"), ("tests:t/2", "ok")]);
        machine.rounds = vec![
            Vec::new(),
            vec![("dns:resolves/x".to_owned(), "dns.upstream:3".to_owned())],
        ];
        let ran = super::run(&test, &mut machine);
        assert_eq!(
            machine.told,
            [
                "mark",
                "ask tests:t/1",
                "settle",
                "mark",
                "ask tests:t/2",
                "settle"
            ]
        );
        // Its line held, but the machine did not settle after it: the run's
        // own answer says so over the line's.
        assert!(matches!(
            ran.here.get("tests:t/2"),
            Some(Answer::Failed(why)) if why.contains("dns:resolves/x [dns.upstream:3]")
        ));
        assert!(ran.said.contains("TESTD ok tests:t/2"));
        assert_eq!(
            ran.settled.keys().collect::<Vec<_>>(),
            ["tests:t/1", "tests:t/2"]
        );
    }

    /// Requirement decision 0277 §3 and M3.149 (the test's outcome its
    /// first step's that did not hold): partition of how a step does not
    /// hold -- a command that failed, which is not settled after, and a
    /// check nobody asked, which the machine said was the prober's where
    /// there is none. Oracle: the record's outcomes.
    #[test]
    fn a_command_that_failed_and_a_check_nobody_asked_each_end_the_test_as_they_came_out() {
        let test = steps(vec![Step::CheckedAct("tests:t/1".to_owned()), check(2)]);
        let mut machine = Machine::answering(&[("tests:t/1", "failed"), ("tests:t/2", "ok")]);
        let ran = super::run(&test, &mut machine);
        assert_eq!(machine.told, ["mark", "ask tests:t/1"]);
        assert_eq!(
            ran.here.get("tests:t"),
            Some(&Answer::Failed("step 1, tests:t/1: why failed".to_owned()))
        );
        assert!(ran.settled.is_empty(), "{:?}", ran.settled);
        let test = steps(vec![check(1), check(2)]);
        let mut machine =
            Machine::answering(&[("tests:t/1", "elsewhere-unasked"), ("tests:t/2", "ok")]);
        let ran = super::run(&test, &mut machine);
        assert_eq!(
            ran.here.get("tests:t"),
            Some(&Answer::Unasked(
                "step 1, tests:t/1: why elsewhere, and the prober did not ask it".to_owned()
            ))
        );
        assert_eq!(
            ran.here.get("tests:t/2"),
            Some(&Answer::Unasked("step 1 before it did not hold".to_owned()))
        );
    }

    /// Requirement decision 0277 §3 and M3.149 (the test's outcome its first failing step's):
    /// state transition into the ended state. Oracle: the record's outcomes.
    #[test]
    fn a_failing_check_ends_the_test_and_every_step_after_it_is_not_asked() {
        let test = steps(vec![check(1), check(2), check(3)]);
        let mut machine = Machine::answering(&[
            ("tests:t/1", "ok"),
            ("tests:t/2", "failed"),
            ("tests:t/3", "ok"),
        ]);
        let ran = super::run(&test, &mut machine);
        assert_eq!(machine.told, ["ask tests:t/1", "ask tests:t/2"]);
        assert_eq!(
            ran.here.get("tests:t"),
            Some(&Answer::Failed("step 2, tests:t/2: why failed".to_owned()))
        );
        assert_eq!(
            ran.here.get("tests:t/3"),
            Some(&Answer::Unasked("step 2 before it did not hold".to_owned()))
        );
    }

    /// Requirement decision 0277 §3, with the daemon's verdict for a claim
    /// it could not judge, which is no pass (docs/boot/testd.md): a check
    /// its daemon could not judge ends the test as not judged, every step
    /// after it not asked, and each is told as a failure that says so.
    /// Technique: error guessing, the fourth verdict of a check's line.
    /// Oracle: the daemons' line format (`atomos_test_world::answer`) and
    /// the record's outcomes (M3.149).
    #[test]
    fn a_check_its_daemon_could_not_judge_ends_the_test_not_judged() {
        let test = steps(vec![check(1), check(2), check(3)]);
        let mut machine = Machine::answering(&[
            ("tests:t/1", "ok"),
            ("tests:t/2", "unjudged"),
            ("tests:t/3", "ok"),
        ]);
        let ran = super::run(&test, &mut machine);
        assert_eq!(machine.told, ["ask tests:t/1", "ask tests:t/2"]);
        assert_eq!(
            ran.here.get("tests:t"),
            Some(&Answer::Unjudged(
                "step 2, tests:t/2: why unjudged".to_owned()
            ))
        );
        assert_eq!(
            ran.here.get("tests:t/3"),
            Some(&Answer::Unasked("step 2 before it did not hold".to_owned()))
        );
        assert_eq!(
            super::tellings(&test, &ran, ""),
            [
                (Outcome::Held, "tests:t/1 [-]".to_owned(), String::new()),
                (
                    Outcome::NotJudged,
                    "tests:t/2 [-]".to_owned(),
                    "why unjudged".to_owned()
                ),
                (
                    Outcome::NotAsked,
                    "tests:t/3 [-]".to_owned(),
                    "step 2 before it did not hold".to_owned()
                ),
                (
                    Outcome::NotJudged,
                    "tests:t [-]".to_owned(),
                    "step 2, tests:t/2: why unjudged".to_owned()
                ),
            ]
        );
    }

    /// Requirement decision 0277 §3: error guessing, a check its machine did not answer in
    /// time. Oracle: the record's outcomes (M3.149).
    #[test]
    fn a_check_not_answered_in_time_fails_its_step_and_ends_the_test() {
        let test = steps(vec![check(1), check(2)]);
        let mut machine = Machine::answering(&[("tests:t/2", "ok")]);
        let ran = super::run(&test, &mut machine);
        assert_eq!(
            ran.here.get("tests:t/1"),
            Some(&Answer::Failed(
                "it was not answered: nothing answered tests:t/1 within 11 minutes".to_owned()
            ))
        );
        assert!(matches!(ran.here.get("tests:t"), Some(Answer::Failed(_))));
        assert_eq!(machine.told, ["ask tests:t/1"]);
    }

    /// Requirement decision 0277 §3 and the coordinator's ruling on a
    /// disturbance with nothing to do: partition of an act's ends --
    /// refused, with nothing to do, not built (M3.158) -- each refused one
    /// failing its step and the test, each step after it not asked because
    /// of it. Oracle: the record's outcomes (M3.149).
    #[test]
    fn an_act_refused_or_with_nothing_to_do_fails_and_one_not_built_is_unbuilt() {
        for why in [
            "readings.service was not restarted: no such unit",
            "the machine does not depend on what `disturb: dns` takes away here, so there is \
             nothing to do",
        ] {
            let (done, answer) = (
                Done::Refused(why.to_owned()),
                Answer::Failed(why.to_owned()),
            );
            let act = Step::Act(
                "tests:t/1".to_owned(),
                Act::Restart("readings.service".to_owned()),
            );
            let mut machine = Machine::default();
            machine
                .done
                .insert("restart readings.service".to_owned(), done);
            let ran = super::run(&steps(vec![act, check(2)]), &mut machine);
            assert_eq!(ran.here.get("tests:t/1"), Some(&answer));
            assert_eq!(
                ran.here.get("tests:t/2"),
                Some(&Answer::Unasked("step 1 before it did not hold".to_owned()))
            );
            assert_eq!(
                ran.here.get("tests:t"),
                Some(&Answer::Failed(format!("step 1, tests:t/1: {why}")))
            );
            assert_eq!(machine.told, ["mark", "restart readings.service"]);
        }
        let unbuilt = Step::Act(
            "tests:t/1".to_owned(),
            Act::Unbuilt("roadmap M3.158".to_owned()),
        );
        let mut machine = Machine::default();
        let ran = super::run(&steps(vec![unbuilt, check(2)]), &mut machine);
        assert_eq!(
            ran.here.get("tests:t"),
            Some(&Answer::Unbuilt(
                "step 1, tests:t/1: roadmap M3.158".to_owned()
            ))
        );
        // Nothing is done of an act not built.
        assert_eq!(machine.told, Vec::<String>::new());
    }

    /// Requirement decision 0277 §3 and M3.149: partition of who answers a
    /// claim of a boot with tests of steps -- a claim the first boot's
    /// image answered, a step's check its prober answered in the test's
    /// world, a step and a test the run answered itself, one left out --
    /// every one in the record. Oracle: the record's outcomes.
    #[test]
    fn a_boot_s_claims_are_answered_with_the_steps_lines_and_the_run_s_own_answers_beside_them() {
        let stepped = super::Stepped {
            ran: Ran {
                said: "TESTD probed failed tests:t/1 [o]\tclosed\n".to_owned(),
                here: BTreeMap::from([("tests:t".to_owned(), Answer::Failed("step 1".to_owned()))]),
                ..Ran::default()
            },
            broken: Vec::new(),
        };
        let claims = "a:one\t3\to\tfile-exists\t/x\ntests:t\t3\to\tsteps\tcheck\n\
                      tests:t/1\t3\to\tport\ttcp/22\nb:two\t3\to\tfile-exists\t/y\n\
                      c:three\t3\to\tfile-exists\t/z\n";
        let left = BTreeMap::from([("b:two".to_owned(), "--leave-out b:two".to_owned())]);
        let here = BTreeMap::from([("c:three".to_owned(), Answer::Held)]);
        let answers: Vec<(String, Answer)> = stepped
            .answers(claims, ("TESTD ok a:one [o]\n", ""), (&left, here))
            .into_iter()
            .map(|claim| (claim.id, claim.answer))
            .collect();
        assert_eq!(
            answers,
            [
                ("a:one".to_owned(), Answer::Held),
                ("tests:t".to_owned(), Answer::Failed("step 1".to_owned())),
                ("tests:t/1".to_owned(), Answer::Failed("closed".to_owned())),
                (
                    "b:two".to_owned(),
                    Answer::Unasked("--leave-out b:two".to_owned())
                ),
                ("c:three".to_owned(), Answer::Held),
            ]
        );
    }

    /// Requirement decision 0277 §3: partition of the verdicts of a daemon's line. Oracle:
    /// the line format of docs/boot/testd.md.
    #[test]
    fn a_line_answers_as_its_verdict_says() {
        for (line, answer) in [
            ("TESTD ok tests:t/1 [o]", Answer::Held),
            (
                "TESTD failed tests:t/1 [o]\tno",
                Answer::Failed("no".to_owned()),
            ),
            (
                "TESTD unbuilt tests:t/1 [o]\tlater",
                Answer::Unbuilt("later".to_owned()),
            ),
            (
                "TESTD elsewhere tests:t/1 [o]\tfrom lan",
                Answer::Unasked("from lan, and the prober did not ask it".to_owned()),
            ),
            (
                "garbled",
                Answer::Failed("the machines said \"garbled\"".to_owned()),
            ),
        ] {
            assert_eq!(super::answer_of(line), answer, "{line}");
        }
    }

    /// Requirement decision 0277 §3: syntax of the `mark` verb's answer. Oracle: the line
    /// format of docs/boot/testd.md.
    #[test]
    fn the_journal_s_mark_is_read_from_its_line() {
        assert_eq!(super::marked("TESTD marked"), Some(Ok(())));
        assert_eq!(
            super::marked("TESTD marked\tjournalctl said no"),
            Some(Err("journalctl said no".to_owned()))
        );
        assert_eq!(super::marked("TESTD marked later"), None);
        assert_eq!(super::marked("TESTD ok x [o]"), None);
    }

    /// Requirement decision 0277 §3 and M3.149: partition, a step answered by its line and by
    /// the run's own answer. Oracle: the record's outcomes.
    #[test]
    fn each_step_is_answered_by_the_run_s_own_answer_over_its_line() {
        let ran = Ran {
            said: "TESTD ok tests:t/1 [o]\nTESTD failed tests:t/2 [o]\tno\n".to_owned(),
            here: BTreeMap::from([("tests:t/2".to_owned(), Answer::Held)]),
            ..Ran::default()
        };
        assert_eq!(super::answered(&ran, "tests:t/1"), Some(Answer::Held));
        assert_eq!(super::answered(&ran, "tests:t/2"), Some(Answer::Held));
        assert_eq!(super::answered(&ran, "tests:t/3"), None);
        // Told: each step answered, then the test, as each came out, with
        // where it was written -- a step nothing answered is not told.
        let ran = Ran {
            here: BTreeMap::from([
                ("tests:t/2".to_owned(), Answer::Held),
                (
                    "tests:t/3".to_owned(),
                    Answer::Unasked("not asked".to_owned()),
                ),
                ("tests:t".to_owned(), Answer::Unbuilt("no".to_owned())),
            ]),
            ..ran
        };
        let test = steps(vec![check(1), check(2), check(3), check(4)]);
        let claims = "tests:t/1\t3\ttests.steps.file:5\tfile-exists\t/x\n";
        assert_eq!(
            super::tellings(&test, &ran, claims),
            [
                (
                    Outcome::Held,
                    "tests:t/1 [tests.steps.file:5]".to_owned(),
                    String::new()
                ),
                (Outcome::Held, "tests:t/2 [-]".to_owned(), String::new()),
                (
                    Outcome::NotAsked,
                    "tests:t/3 [-]".to_owned(),
                    "not asked".to_owned()
                ),
                (Outcome::NotBuilt, "tests:t [-]".to_owned(), "no".to_owned()),
            ]
        );
    }

    /// Requirement decision 0277 §3 with the coordinator's ruling of
    /// 2026-12-26, for every boot (rebootsettles): the run notes how each
    /// settling's first round was waited for -- a step the machine was not
    /// settled after noted not at all -- in the order of the steps.
    /// Technique: partition of the settlings' first rounds. Oracle: the
    /// bounds' values, fifteen minutes for a first round of the boot, five
    /// after a disturbance.
    #[test]
    fn the_run_notes_how_each_settling_s_first_round_was_waited_for() {
        use crate::testing::disturbing::FirstRound;
        let test = steps(vec![check(1), check(2), check(3)]);
        let ran = Ran {
            settled: BTreeMap::from([
                ("tests:t/3".to_owned(), FirstRound::Again),
                ("tests:t/2".to_owned(), FirstRound::OfTheBoot),
            ]),
            ..Ran::default()
        };
        assert_eq!(
            super::settlings(&test, &ran),
            [
                "tests:t/2: the settling after it began with the machines' first round of the \
                 boot, waited for up to 15 min 00 s",
                "tests:t/3: the settling after it began with a round after a disturbance, waited \
                 for up to 5 min 00 s",
            ]
        );
    }

    /// Requirement decision 0277 §3: partition of who answers a check --
    /// the machine, the prober where the machine says elsewhere, nobody
    /// where there is no prober. Oracle: the daemons' lines.
    #[test]
    fn a_check_is_asked_of_the_machine_and_of_the_prober_where_the_machine_says_elsewhere() {
        use crate::testing::tests::scripted::Scripted;
        let mut image = Scripted::saying(&["TESTD ok tests:t/1 [o]\n"]);
        let line = super::asked_of(&mut image, None, "tests:t/1").expect("answered");
        assert_eq!(line, "TESTD ok tests:t/1 [o]");
        assert_eq!(image.done, ["ask tests:t/1"]);
        let elsewhere = "TESTD elsewhere tests:t/2 [o]\tasked from a network\n";
        let mut image = Scripted::saying(&[elsewhere]);
        let mut prober = Scripted::saying(&["TESTD probed failed tests:t/2 [o]\tclosed\n"]);
        let line = super::asked_of(&mut image, Some(&mut prober), "tests:t/2").expect("answered");
        assert_eq!(line, "TESTD probed failed tests:t/2 [o]\tclosed");
        assert_eq!(prober.done, ["ask tests:t/2"]);
        let mut image = Scripted::saying(&[elsewhere]);
        let line = super::asked_of(&mut image, None, "tests:t/2").expect("answered");
        assert!(line.starts_with("TESTD elsewhere"), "{line}");
        // Nothing answered in time.
        let mut silent = Scripted::saying(&[]);
        assert!(super::asked_of(&mut silent, None, "tests:t/3").is_err());
    }

    /// Requirement decision 0277 §3: partition of the daemon's answers to `mark` and
    /// `restart`. Oracle: the line format of docs/boot/testd.md.
    #[test]
    fn the_journal_is_marked_and_a_unit_restarted_by_the_machine_s_daemon_or_why_not_is_said() {
        use crate::testing::tests::scripted::Scripted;
        let mut image = Scripted::saying(&["TESTD marked\n"]);
        super::marked_by(&mut image).expect("marked");
        assert_eq!(image.done, ["mark"]);
        let mut image = Scripted::saying(&["TESTD marked\tno journal\n"]);
        let refused = super::marked_by(&mut image).expect_err("not marked");
        let refused = atomos_error::said(refused.as_ref());
        assert!(refused.contains("no journal"), "{refused}");
        let mut image = Scripted::saying(&["TESTD restarted readings.service\n"]);
        assert_eq!(
            super::restarted_by(&mut image, "readings.service").expect("restarted"),
            Done::Acted { settled: false }
        );
        assert_eq!(image.done, ["restart readings.service"]);
        let mut image = Scripted::saying(&["TESTD restarted readings.service\tno such unit\n"]);
        assert_eq!(
            super::restarted_by(&mut image, "readings.service").expect("said"),
            Done::Refused("readings.service was not restarted: no such unit".to_owned())
        );
    }

    /// Requirement decision 0277 §3: partition -- a word of none, a
    /// disturbance with nothing to do, one done that came back whole and one
    /// that did not. Oracle: the disturbances of the manual's "How a machine is tested".
    #[test]
    fn a_disturbance_is_done_where_the_machine_depends_on_what_it_takes_away() {
        let leased = Depends {
            leases: true,
            ..Depends::default()
        };
        let never = |_| -> Result<bool, Error> { panic!("nothing is done") };
        assert!(matches!(
            super::disturbed_by("lightning", leased, never),
            Ok(Done::Refused(why)) if why.contains("lightning")
        ));
        assert!(matches!(
            super::disturbed_by("dns", leased, never),
            Ok(Done::Refused(why)) if why.contains("disturb: dns") && why.contains("nothing to do")
        ));
        for came_back in [true, false] {
            assert_eq!(
                super::disturbed_by("dhcp", leased, |what| {
                    assert_eq!(what, crate::testing::disturbing::Disturbance::Dhcp);
                    Ok(came_back)
                })
                .expect("done"),
                Done::Acted { settled: came_back }
            );
        }
    }

    /// Requirement decision 0277 §3: boundary of the run's wait for a
    /// restart -- past the daemon's own bound by the line's, never short of
    /// it, so the run never gives up on a restart the daemon still does.
    /// Oracle: the one bound in `atomos_test_world::steps`.
    #[test]
    fn the_run_waits_for_a_restart_past_the_daemon_s_own_bound() {
        assert_eq!(
            super::RESTARTING,
            atomos_test_world::steps::RESTARTING + super::MARKING
        );
    }

    /// Requirement decision 0277 §3 with Q-187 (a claim left out is asked by
    /// nobody): partition of what is left out -- a step alone, the test
    /// alone, nothing of a test -- each test taken whole or not at all.
    /// Oracle: the claims file's form (docs/boot/testd.md).
    #[test]
    fn a_test_of_steps_is_left_out_whole_where_it_or_any_step_of_it_is() {
        let claims = "tests:a\t3\to\tsteps\tcheck\tact\ntests:a/1\t3\to\tfile-exists\t/x\n\
                      tests:a/2\t3\to\trestart\tx.service\n\
                      tests:b\t3\to\tsteps\tcheck\ntests:b/1\t3\to\tfile-exists\t/y\n\
                      tests:c\t3\to\tsteps\tcheck\ntests:c/1\t3\to\tfile-exists\t/z\n";
        let mut left = BTreeMap::from([
            (
                "tests:a/2".to_owned(),
                "left out: --leave-out tests:a/2".to_owned(),
            ),
            (
                "tests:b".to_owned(),
                "left out: --leave-out tests:b".to_owned(),
            ),
        ]);
        super::whole(&mut left, claims, "gw").expect("read");
        assert_eq!(
            left,
            BTreeMap::from([
                (
                    "tests:a".to_owned(),
                    "left out with tests:a/2: a test of steps is taken whole".to_owned()
                ),
                (
                    "tests:a/1".to_owned(),
                    "left out with tests:a/2: a test of steps is taken whole".to_owned()
                ),
                (
                    "tests:a/2".to_owned(),
                    "left out: --leave-out tests:a/2".to_owned()
                ),
                (
                    "tests:b".to_owned(),
                    "left out: --leave-out tests:b".to_owned()
                ),
                (
                    "tests:b/1".to_owned(),
                    "left out with tests:b: a test of steps is taken whole".to_owned()
                ),
            ])
        );
        let refused = super::whole(&mut left, "tests:a\t3\to\tsteps\tcheck\n", "gw")
            .expect_err("a step with no line");
        let refused = atomos_error::said(refused.as_ref());
        assert!(
            refused.starts_with("gw: its claims file's steps: "),
            "{refused}"
        );
    }

    /// Requirement decision 0277 §3 with Q-187: partition, a test asked,
    /// one left out, a file whose steps disagree. Oracle: the claims file's
    /// form.
    #[test]
    fn the_tests_of_steps_are_read_from_the_claims_file_but_those_left_out() {
        let claims = "tests:a\t3\to\tsteps\tcheck\ntests:a/1\t3\to\tfile-exists\t/x\n\
                      tests:b\t3\to\tsteps\tcheck\ntests:b/1\t3\to\tfile-exists\t/y\n";
        let left = BTreeMap::from([("tests:b".to_owned(), "--leave-out tests:b".to_owned())]);
        let tests = super::tests_of(claims, "gw", &left).expect("read");
        assert_eq!(
            tests
                .iter()
                .map(|test| test.id.as_str())
                .collect::<Vec<_>>(),
            ["tests:a"]
        );
        let refused = super::tests_of("tests:a\t3\to\tsteps\tcheck\n", "gw", &left)
            .expect_err("a step with no line");
        let refused = atomos_error::said(refused.as_ref());
        assert!(
            refused.starts_with("gw: its claims file's steps: "),
            "{refused}"
        );
    }

    /// Requirement decision 0277 §3: partition, a claim written and one not. Oracle: the
    /// claims file's form (docs/boot/testd.md).
    #[test]
    fn a_claim_s_origin_is_its_third_field() {
        let claims = "tests:t\t3\ttests.steps:4\tsteps\tcheck\ntests:t/1\t3\ttests.steps.file:5\t\
                      file-exists\t/x\n";
        assert_eq!(super::origin_of(claims, "tests:t"), "tests.steps:4");
        assert_eq!(super::origin_of(claims, "tests:u"), "-");
    }

    /// Requirement decision 0277 §3 (a test of steps broken by its last check): partition of
    /// how the breaking came out. Oracle: the breaking run's words
    /// (the manual's "How a machine is tested").
    #[test]
    fn a_broken_last_check_is_said_of_the_test() {
        let of = "its last check, tests:t/2: gone".to_owned();
        for (came, said) in [
            (
                Broken::Failed("gone".to_owned()),
                Broken::Failed(of.clone()),
            ),
            (Broken::Held("gone".to_owned()), Broken::Held(of.clone())),
            (
                Broken::Unmended("gone".to_owned()),
                Broken::Unmended(of.clone()),
            ),
            (
                Broken::Unheld("gone".to_owned()),
                Broken::Unheld(of.clone()),
            ),
            (
                Broken::Unjudged("gone".to_owned()),
                Broken::Unjudged(of.clone()),
            ),
            (Broken::None("gone".to_owned()), Broken::None(of.clone())),
        ] {
            assert_eq!(super::last_check("tests:t/2", came, None), said);
        }
        // What the host took stays first.
        let taken = atomos_test_world::answer::Taken {
            steal: 1,
            unaccounted: 0,
        };
        assert_eq!(
            super::last_check(
                "tests:t/2",
                Broken::Unmended(taken.before("gone")),
                Some(taken)
            ),
            Broken::Unmended(taken.before(&of))
        );
    }

    /// A machine of a world booted from a disk: its daemon on its line,
    /// keeping the file each restart writes -- the restarted unit's name, a
    /// line each -- on the disk the world started from, where a world booted
    /// again from that disk would find it; each check holding only where
    /// nothing but its own test's unit was written, and while it is not
    /// broken.
    struct Disk {
        at: PathBuf,
        said: String,
        broken: bool,
        /// Its time: the disk answers at once, so nothing moves it.
        clock: Moved,
        /// Each disturbance done to it, with what its next round was then.
        disturbed: Vec<(Disturbance, crate::testing::disturbing::FirstRound)>,
    }

    impl Disk {
        /// Every unit restarted on its disk so far.
        fn written(&self) -> String {
            std::fs::read_to_string(self.at.join("written")).unwrap_or_default()
        }

        /// Its daemon's answer to `line`.
        fn answer(&mut self, line: &str) -> String {
            let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
            match word {
                "mark" => "TESTD marked".to_owned(),
                "restart" => {
                    let written = format!("{}{rest}\n", self.written());
                    std::fs::write(self.at.join("written"), written).expect("written");
                    format!("TESTD restarted {rest}")
                }
                "ask" if rest.is_empty() => "TESTD summary 0 answered, 0 failed".to_owned(),
                "ask" => {
                    let own = |unit: &str| {
                        rest.starts_with(&format!("tests:{}/", unit.trim_end_matches(".service")))
                    };
                    let ok = !self.broken && self.written().lines().all(own);
                    let (verdict, outcome) = if ok {
                        ("ok", "")
                    } else {
                        ("failed", "\toutcome=otherwise")
                    };
                    format!(
                        "TESTD {verdict} {rest} [o]\twritten: {:?}{outcome}",
                        self.written()
                    )
                }
                "break" => {
                    self.broken = true;
                    format!("TESTD broke {rest} otherwise")
                }
                _ => {
                    self.broken = false;
                    format!("TESTD mended {rest}")
                }
            }
        }
    }

    impl Asked for Disk {
        fn said(&self) -> Result<String, Error> {
            Ok(self.said.clone())
        }

        fn tell(&mut self, line: &str) -> Result<(), Error> {
            let answer = self.answer(line);
            self.said.push_str(&answer);
            self.said.push('\n');
            Ok(())
        }

        fn until(
            &mut self,
            waiting_for: &str,
            _: Duration,
            enough: &dyn Fn(&str) -> bool,
        ) -> Result<String, Error> {
            if enough(&self.said) {
                Ok(self.said.clone())
            } else {
                Err(Error::message(format!("{waiting_for}: not said")))
            }
        }

        fn told(
            &mut self,
            line: &str,
            _: Duration,
            answered: &dyn Fn(&str) -> bool,
        ) -> Result<String, Error> {
            let from = self.said.len();
            self.tell(line)?;
            self.said[from..]
                .lines()
                .find(|line| answered(line))
                .map(str::to_owned)
                .ok_or_else(|| Error::message(format!("{line}: not answered")))
        }

        fn clock(&self) -> &dyn Clock {
            &self.clock
        }
    }

    impl Pair for Disk {
        fn lines(&mut self) -> Lines<'_> {
            Lines {
                image: self,
                prober: None,
                dialled: &[],
            }
        }

        fn disturbed(
            &mut self,
            what: Disturbance,
            _: &Held,
            next: crate::testing::disturbing::FirstRound,
        ) -> Result<bool, Error> {
            self.disturbed.push((what, next));
            Ok(true)
        }
    }

    /// What boots worlds from disks: each from the directory the run gives
    /// it -- or, `one`, every world from the same disk, as the run never
    /// does -- remembering each directory a world was booted in; the world
    /// whose directory is named `failing` never boots. Each world is one
    /// machine of a gibibyte and a processor, on a host with room for
    /// `at_once` of them -- for one where it says none.
    #[derive(Default)]
    struct Disks {
        claims: String,
        unbroken: BTreeMap<String, String>,
        one: Option<PathBuf>,
        failing: Option<&'static str>,
        at_once: usize,
        /// Whether its host's room cannot be read.
        unmeasured: bool,
        booted: Mutex<Vec<PathBuf>>,
    }

    impl Disks {
        /// Each directory a world was booted in, in the order they were.
        fn booted(&self) -> Vec<PathBuf> {
            self.booted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl Boots for Disks {
        type Planned = ();

        fn claims(&self) -> &str {
            &self.claims
        }

        fn display(&self) -> &'static str {
            "gw"
        }

        fn unbroken(&self) -> &BTreeMap<String, String> {
            &self.unbroken
        }

        fn room(&self) -> Result<Room, Error> {
            if self.unmeasured {
                return Err(Error::message("the host's room could not be read"));
            }
            let idle = Spent {
                host: atomos_syscall_process::processor_ticks::Ticks {
                    busy: 0,
                    all: 1,
                    processors: 1,
                },
                own: 0,
            };
            Ok(Room::of(
                Some(1 << 40),
                (Spent::default(), idle),
                self.at_once.max(1),
            ))
        }

        fn need(&self) -> Need {
            Need::of([(1024, NonZeroU32::MIN)])
        }

        fn planned(&self, _: &Route) {}

        fn taken<T>(
            &self,
            at: &Path,
            _: ((&Route, ()), &super::Main),
            taken: impl FnOnce(&mut Booted<'_>) -> Result<T, Error>,
        ) -> Result<T, Error> {
            if self.failing.is_some_and(|name| at.ends_with(name)) {
                return Err(Error::message("the machine did not start"));
            }
            self.booted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(at.to_owned());
            let mut disk = Disk {
                at: self.one.clone().unwrap_or_else(|| at.to_owned()),
                said: String::new(),
                broken: false,
                clock: Moved::new(),
                disturbed: Vec::new(),
            };
            taken(&mut Booted::new(
                &mut disk,
                Held::derived("", "", ""),
                Depends::default(),
                false,
            ))
        }
    }

    /// The claims file of tests of steps, of those `order` names of
    /// `count`: each its own unit restarted -- which writes the machine's
    /// file -- and a check that reads it, before the restart where `before`
    /// says so, else after.
    fn claims_of(count: usize, before: &[bool], order: &[usize]) -> String {
        use std::fmt::Write as _;
        let mut claims = String::new();
        for index in order.iter().filter(|index| **index < count) {
            let id = format!("tests:t{index}");
            let (check, act) = (
                "file-exists\t/x".to_owned(),
                format!("restart\tt{index}.service"),
            );
            let (one, two, roles) = if before.get(*index).copied().unwrap_or_default() {
                (check, act, "check\tact")
            } else {
                (act, check, "act\tcheck")
            };
            write!(
                claims,
                "{id}\t3\to\tsteps\t{roles}\n{id}/1\t3\to\t{one}\n{id}/2\t3\to\t{two}\n"
            )
            .expect("written");
        }
        claims
    }

    /// Every test of steps of `disks` taken, each in its world, in `run`:
    /// what came of them.
    fn taken_in(disks: &Disks, run: &Path, breaking: bool) -> super::Stepped {
        let output = atomos_output::Output::new(false);
        let main = super::Main::new(images(1, Some(2), &[]), ("", ""));
        super::asked(&output, (disks, &main), run, (&BTreeMap::new(), breaking)).expect("read")
    }

    /// The machines of a world, each image's digest every byte `image`,
    /// `prober` and each of `beside`'s, by its name.
    fn images(image: u8, prober: Option<u8>, beside: &[(&str, u8)]) -> super::Images {
        super::Images {
            image: [image; 32],
            prober: prober.map(|prober| [prober; 32]),
            beside: beside
                .iter()
                .map(|(name, digest)| ((*name).to_owned(), [*digest; 32]))
                .collect(),
        }
    }

    /// What the main world's record holds a world to, `held` -- as what a
    /// round that finds nothing held again loses of it, each claim with
    /// where it was written.
    fn holds(held: &Held) -> Vec<(String, String)> {
        use crate::testing::tests::scripted::Scripted;
        let mut image = Scripted::saying(&["TESTD summary 0 answered, 0 failed\n"]);
        let timing = (
            crate::testing::disturbing::FirstRound::Again,
            Duration::ZERO,
        );
        crate::testing::disturbing::settled((&mut image, None), &[], held, timing).expect("asked")
    }

    /// Requirement decision 0277 §3 with the coordinator's rulings of
    /// 2026-12-26, for every boot (rebootsettles): a world held to the
    /// main world's record asked no round as it started, so the machines'
    /// next round -- its first settling's first, or the first act's own --
    /// is their first round of the boot; so is the next after an act that
    /// starts them again -- `reboot`, `reset` -- whose start asks none
    /// either; every other one, and every one of a world that asked its
    /// own round -- after a restart, in the act's own round --, is a round
    /// after a disturbance. Technique: scenario through a world's acts and
    /// settlings: a held world settling first, one whose first act is
    /// `dns`, and one that asked. Oracle: the QEMU runs of 2026-12-26 --
    /// five held worlds' probers did not end that round in five minutes,
    /// their voice floods answered one by one after the rest -- and
    /// realuse-r11 story 7's: a held world's start after `disturb: reboot`
    /// said `TESTD summary 0 answered` at once, and its first round on the
    /// line waited for `time-sync.target` as its first boot's had.
    #[test]
    fn a_held_world_settles_from_its_machines_first_round_of_each_boot() {
        use crate::testing::disturbing::FirstRound::{self, Again, OfTheBoot};
        /// Each of `acts` done in a world on `disk` -- a disturbance by
        /// its word, or a settling where there is none -- held to the
        /// record where `by_the_record`: each settling's first round, and
        /// each disturbance with the machines' next round as it was done.
        fn acted(
            disk: &mut Disk,
            by_the_record: bool,
            acts: &[Option<&str>],
        ) -> (Vec<FirstRound>, Vec<(Disturbance, FirstRound)>) {
            let depends = Depends {
                resolves: true,
                ..Depends::default()
            };
            let held = Held::derived("", "", "");
            let mut booted = Booted::new(&mut *disk, held, depends, by_the_record);
            let mut firsts = Vec::new();
            for act in acts {
                match act {
                    Some(word) => assert_eq!(
                        booted.act(Doing::Disturb(word)).expect(word),
                        Done::Acted { settled: true }
                    ),
                    None => firsts.push(booted.settle().expect("settled").first),
                }
            }
            (firsts, std::mem::take(&mut disk.disturbed))
        }
        let at = tempfile::tempdir().expect("a disk");
        let mut disk = Disk {
            at: at.path().to_owned(),
            said: String::new(),
            broken: false,
            clock: Moved::new(),
            disturbed: Vec::new(),
        };
        let (cables, reboot, reset, dns) = (
            Disturbance::Cables,
            Disturbance::Reboot,
            Disturbance::Reset,
            Disturbance::Dns,
        );
        // Held, its first settling before any act.
        let acts = [
            None,
            Some("cables"),
            None,
            Some("reboot"),
            None,
            None,
            Some("reset"),
            None,
        ];
        assert_eq!(
            acted(&mut disk, true, &acts),
            (
                vec![OfTheBoot, Again, OfTheBoot, Again, OfTheBoot],
                vec![(cables, Again), (reboot, Again), (reset, Again)]
            )
        );
        // Held, `dns` its first act: the act's own round is the first of
        // the boot, and the settling after it a round after a disturbance;
        // after a reboot, the next act's round is the first of the boot.
        let acts = [Some("dns"), None, Some("reboot"), Some("dns"), None];
        assert_eq!(
            acted(&mut disk, true, &acts),
            (
                vec![Again, Again],
                vec![(dns, OfTheBoot), (reboot, Again), (dns, OfTheBoot)]
            )
        );
        // A world that asked its own round as it started, and its round of
        // the boot after a restart in the act's own wait.
        let acts = [Some("dns"), None, Some("reboot"), None];
        assert_eq!(
            acted(&mut disk, false, &acts),
            (vec![Again, Again], vec![(dns, Again), (reboot, Again)])
        );
    }

    /// Requirement decision 0277 §3 with the coordinator's ruling of
    /// 2026-12-26 (a step's world held to the main world's record):
    /// decision table over the record and the world's machines -- the
    /// main world's, an image of another digest, another prober, a prober
    /// the main world did not run, a machine beside it the main world did
    /// not run, and no record at all. Oracle: the ruling -- only the main
    /// world's machines, each by its image's digest, are held to its
    /// record; any other asks every claim itself.
    #[test]
    fn a_world_is_held_to_the_main_world_s_record_only_where_every_machine_is_the_main_world_s() {
        let beside = [("files", 3)];
        let main = super::Main::new(
            images(1, Some(2), &beside),
            ("TESTD ok dns:asks/lan [networks.role:4]\n", ""),
        );
        let claims = "dns:asks/lan\t4\tnetworks.role:4\tresolves\tlan\n";
        let same = super::held_to(Some(&main), &images(1, Some(2), &beside), claims);
        assert_eq!(
            holds(&same.expect("the main world's machines")),
            [("dns:asks/lan".to_owned(), "networks.role:4".to_owned())]
        );
        for (other, what) in [
            (images(9, Some(2), &beside), "an image of another digest"),
            (images(1, Some(9), &beside), "another prober"),
            (images(1, None, &beside), "no prober"),
            (images(1, Some(2), &[]), "nothing beside it"),
            (
                images(1, Some(2), &[("files", 3), ("desk", 4)]),
                "a machine the main world did not run",
            ),
            (
                images(1, Some(2), &[("files", 9)]),
                "another machine beside",
            ),
        ] {
            assert!(
                super::held_to(Some(&main), &other, claims).is_none(),
                "{what}"
            );
        }
        assert!(
            super::held_to(None, &images(1, Some(2), &beside), claims).is_none(),
            "no record"
        );
    }

    /// Requirement decision 0277 §3 and F2 (b): what a world held to the
    /// main world's record settles on is read from what both machines said
    /// there -- every claim derived from the configuration that held, the
    /// image's and what the prober probed of it; never one that failed or
    /// was asked elsewhere, an operator's own test, or what the prober's
    /// own daemon said of the prober. Technique: partition of a record's
    /// lines. Oracle: the daemons' line format (docs/boot/testd.md).
    #[test]
    fn the_main_world_s_record_holds_a_world_to_every_derived_claim_that_held_there() {
        let image = "TESTD ok dns:asks/lan [networks.role:4]\n\
                     TESTD failed time:synchronised [time.servers:2]\tno answer\n\
                     TESTD elsewhere ssh:closed/lan [ssh:2]\tasked from a network\n\
                     TESTD ok tests:reach [tests.reach:7:3]\n\
                     TESTD summary 2 answered, 1 failed, 1 elsewhere, 0 unbuilt\n";
        let prober = "TESTD ok identity:image_id [identity:1]\n\
                      TESTD probed ok ssh:closed/lan [ssh:2]\n\
                      TESTD probed ok tests:from-lan [tests.from:9:3]\n\
                      TESTD probed summary 2 answered, 0 failed\n";
        let main = super::Main::new(images(1, None, &[]), (image, prober));
        let held = super::held_to(Some(&main), &images(1, None, &[]), "").expect("held");
        assert_eq!(
            holds(&held),
            [
                ("dns:asks/lan".to_owned(), "networks.role:4".to_owned()),
                ("ssh:closed/lan".to_owned(), "ssh:2".to_owned()),
            ]
        );
    }

    /// Requirement decision 0277 §3 (order between tests never matters):
    /// the property's oracle is not vacuous -- the same two tests taken in
    /// worlds booted from one disk give other verdicts in the other order,
    /// each failing where it read the other's write; booted as the run
    /// boots them, each from a disk of its own, both hold in either.
    /// Technique: state transition over the disks.
    #[test]
    fn worlds_booted_from_one_disk_make_the_order_matter_and_their_own_disks_do_not() {
        let (claims, reversed) = (
            claims_of(2, &[false, true], &[0, 1]),
            claims_of(2, &[false, true], &[1, 0]),
        );
        let one = |claims: &str| {
            let run = tempfile::tempdir().expect("a run");
            let disks = Disks {
                claims: claims.to_owned(),
                one: Some(run.path().to_owned()),
                at_once: 1,
                ..Disks::default()
            };
            taken_in(&disks, run.path(), false).ran.here
        };
        let (first, again) = (one(&claims), one(&reversed));
        assert!(matches!(first.get("tests:t1"), Some(Answer::Failed(_))));
        assert_eq!(first.get("tests:t0"), Some(&Answer::Held));
        assert!(matches!(again.get("tests:t0"), Some(Answer::Failed(_))));
        assert_eq!(again.get("tests:t1"), Some(&Answer::Held));
        let own = |claims: &str| {
            let run = tempfile::tempdir().expect("a run");
            let disks = Disks {
                claims: claims.to_owned(),
                at_once: 2,
                ..Disks::default()
            };
            taken_in(&disks, run.path(), false).ran.here
        };
        assert_eq!(own(&claims), own(&reversed));
    }

    /// Requirement decision 0277 §3: a world that could not be taken fails
    /// its test alone, each of its steps not asked, and the other tests are
    /// still taken -- one after the other, and beside each other. Technique:
    /// error guessing, the failing world first and in the middle; oracle:
    /// the test's outcome as the record reads it (M3.149).
    #[test]
    fn a_world_that_could_not_be_taken_fails_its_test_and_the_others_are_taken() {
        for (failing, at_once) in [("t0", 1), ("t0", 3), ("t1", 3)] {
            let run = tempfile::tempdir().expect("a run");
            let disks = Disks {
                claims: claims_of(3, &[], &[0, 1, 2]),
                failing: Some(failing),
                at_once,
                ..Disks::default()
            };
            let ran = taken_in(&disks, run.path(), false).ran;
            let why = "its world could not be taken: the machine did not start".to_owned();
            let test = format!("tests:{failing}");
            assert_eq!(ran.here.get(&test), Some(&Answer::Failed(why.clone())));
            for step in 1..=2 {
                assert_eq!(
                    ran.here.get(&format!("{test}/{step}")),
                    Some(&Answer::Unasked(why.clone()))
                );
            }
            let others: Vec<&str> = ["t0", "t1", "t2"]
                .into_iter()
                .filter(|name| *name != failing)
                .collect();
            for other in &others {
                assert_eq!(ran.here.get(&format!("tests:{other}")), Some(&Answer::Held));
                assert!(
                    ran.said.contains(&format!("TESTD ok tests:{other}/2")),
                    "{}",
                    ran.said
                );
            }
            // Only the worlds that booted were booted, each in its test's
            // own directory.
            let booted: BTreeSet<PathBuf> = disks.booted().into_iter().collect();
            assert_eq!(
                booted,
                others
                    .iter()
                    .map(|other| run.path().join(super::WORLDS).join(other))
                    .collect()
            );
        }
    }

    /// Verifies: REQ-TEST-876. Technique: partition -- no test of steps,
    /// and tests on a host whose room cannot be read. Oracle:
    /// specification: the host's room is measured where there is a test of
    /// steps to take, and a room that cannot be measured is the run's
    /// fault, said, before any world boots -- by the error the room says,
    /// and the worlds booted.
    #[test]
    fn the_room_is_measured_only_for_tests_of_steps_and_a_room_unread_is_said() {
        let run = tempfile::tempdir().expect("a run");
        let none = Disks {
            unmeasured: true,
            ..Disks::default()
        };
        let output = atomos_output::Output::new(false);
        let main = super::Main::new(images(1, Some(2), &[]), ("", ""));
        let left = BTreeMap::new();
        let stepped = super::asked(&output, (&none, &main), run.path(), (&left, false));
        let stepped = stepped.expect("nothing to measure the room for");
        assert_eq!(stepped.ran, Ran::default());
        let unread = Disks {
            claims: claims_of(2, &[], &[0, 1]),
            unmeasured: true,
            ..Disks::default()
        };
        let refused = super::asked(&output, (&unread, &main), run.path(), (&left, false))
            .map(|_| ())
            .map_err(|error| atomos_error::said(error.as_ref()));
        assert_eq!(refused, Err("the host's room could not be read".to_owned()));
        assert_eq!(unread.booted(), Vec::<PathBuf>::new());
    }

    /// What [`beside_each_other`] was seen doing: how many items ran at
    /// once, the most of that, how many began and how many ended.
    #[derive(Debug, Default)]
    struct Seen {
        running: usize,
        most: usize,
        began: usize,
        ended: usize,
    }

    /// Verifies: REQ-TEST-876 (rule 3.3, decision 0277 §3): as many worlds
    /// at once as admitted, never more, each next one as soon as one
    /// ends, and what came of them in their order whichever ended first.
    /// Technique: decision table over the items and the count at once --
    /// fewer items, as many, more -- each item held until the first wave
    /// has begun, so that the most at once is what the admission allowed,
    /// and the first item held until every other ended, so that it ends
    /// last. Oracle: the items' own order and the count admitted.
    #[test]
    fn work_runs_as_many_at_once_as_admitted_and_comes_back_in_its_order() {
        let patience = atomos_testkit::timeout::Timeout::Answer.duration();
        for (count, at_once) in [(5, 1), (5, 2), (5, 5), (3, 8)] {
            let seen = Mutex::new(Seen::default());
            let changed = Condvar::new();
            let wave = usize::min(count, at_once);
            let wait_until = |done: &dyn Fn(&Seen) -> bool| {
                let guard = seen.lock().unwrap_or_else(PoisonError::into_inner);
                let (guard, waited) = changed
                    .wait_timeout_while(guard, patience, |seen| !done(seen))
                    .unwrap_or_else(PoisonError::into_inner);
                assert!(!waited.timed_out(), "{guard:?} after {patience:?}");
            };
            let items: Vec<usize> = (0..count).collect();
            let came = super::beside_each_other(
                &items,
                NonZeroUsize::new(at_once).expect("one at least"),
                |item| {
                    {
                        let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
                        seen.running += 1;
                        seen.began += 1;
                        seen.most = seen.most.max(seen.running);
                        changed.notify_all();
                    }
                    wait_until(&|seen| seen.began >= wave);
                    if *item == 0 && at_once > 1 {
                        wait_until(&|seen| seen.ended == count - 1);
                    }
                    let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
                    seen.running -= 1;
                    seen.ended += 1;
                    changed.notify_all();
                    item * 10
                },
            );
            let seen = seen.into_inner().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(seen.most, wave, "{count} items, {at_once} at once");
            assert_eq!(
                came.iter().map(|(came, _)| *came).collect::<Vec<_>>(),
                items.iter().map(|item| item * 10).collect::<Vec<_>>()
            );
        }
        // Nothing to do, nothing done.
        assert_eq!(
            super::beside_each_other(&[] as &[usize], NonZeroUsize::MIN, |_| ()),
            []
        );
    }

    /// Requirement decision 0277 §3 with the brief worldsbeside: each
    /// world's own time is said beside it, in the order of the tests, so
    /// that a world its neighbours slowed is seen. Technique: the one form.
    /// Oracle: the sentence.
    #[test]
    fn each_world_s_time_is_said_in_the_order_of_the_tests() {
        let tests = [steps(vec![check(1)]), {
            let mut second = steps(vec![check(1)]);
            second.id = "tests:u".to_owned();
            second
        }];
        let spans = [
            Span {
                began: Duration::ZERO,
                took: Duration::from_secs(425),
            },
            Span {
                began: Duration::from_millis(1500),
                took: Duration::from_secs(12),
            },
        ];
        assert_eq!(
            super::timed(&tests, &spans),
            [
                "tests:t's world began 0.0 s after the first and took 7 min 05 s",
                "tests:u's world began 1.5 s after the first and took 12.0 s",
            ]
        );
    }

    /// Requirement decision 0277 §3 (a test of steps broken by its last
    /// check, in its own world) with Q-230: partition -- a test the run
    /// breaks, and one it leaves unbroken. Oracle: the breaking run's
    /// outcomes (the manual's "How a machine is tested").
    #[test]
    fn a_test_that_held_is_broken_by_its_last_check_in_its_world_unless_left_unbroken() {
        let run = tempfile::tempdir().expect("a run");
        let disks = Disks {
            claims: claims_of(2, &[], &[0, 1]),
            unbroken: BTreeMap::from([("tests:t1".to_owned(), "tests:t1".to_owned())]),
            at_once: 2,
            ..Disks::default()
        };
        let stepped = taken_in(&disks, run.path(), true);
        assert_eq!(stepped.ran.here.get("tests:t0"), Some(&Answer::Held));
        assert_eq!(stepped.broken.len(), 1, "{:?}", stepped.broken);
        let broken = &stepped.broken[0];
        assert_eq!(
            (broken.id.as_str(), broken.origin.as_str()),
            ("tests:t0", "o")
        );
        assert!(
            matches!(&broken.broken, Broken::Failed(why) if why.starts_with("its last check, tests:t0/2: ")),
            "{broken:?}"
        );
    }

    /// Requirement decision 0277 §3 and F2 (b), with the coordinator's
    /// ruling on a disturbance with nothing to do: a world's own acts on
    /// its machines -- a restart done by the image's daemon and the machine
    /// settled after it, a disturbance done by the machines, one with
    /// nothing to do on this machine failing its step -- each step
    /// answered. Technique: state transition through the world; oracle: the
    /// daemon's lines (docs/boot/testd.md).
    #[test]
    fn a_world_restarts_disturbs_and_settles_its_machines_on_their_lines() {
        let run = tempfile::tempdir().expect("a run");
        let disks = Disks {
            claims: "tests:w\t3\to\tsteps\tact\tact\tact\tcheck\n\
                     tests:w/1\t3\to\trestart\tw.service\n\
                     tests:w/2\t3\to\tdisturb\treboot\n\
                     tests:w/3\t3\to\tdisturb\tdns\n\
                     tests:w/4\t3\to\tfile-exists\t/x\n"
                .to_owned(),
            ..Disks::default()
        };
        let ran = taken_in(&disks, run.path(), false).ran;
        assert_eq!(ran.here.get("tests:w/1"), Some(&Answer::Held));
        assert_eq!(ran.here.get("tests:w/2"), Some(&Answer::Held));
        // The world gives the machine no resolver to take away.
        assert!(
            matches!(ran.here.get("tests:w/3"), Some(Answer::Failed(why)) if why.contains("nothing to do")),
            "{ran:?}"
        );
        assert_eq!(
            ran.here.get("tests:w/4"),
            Some(&Answer::Unasked("step 3 before it did not hold".to_owned()))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Isolation by construction (decision 0277 §3): every test of
        /// steps the run takes -- each booted by it in a directory of its
        /// own -- gives the same verdicts in any order and with any number
        /// of worlds beside each other, and holds: no test sees another's
        /// write. Where every world were booted from one disk, it would not
        /// ([`worlds_booted_from_one_disk_make_the_order_matter_and_their_own_disks_do_not`]).
        #[test]
        fn any_order_of_the_tests_and_any_number_at_once_gives_the_same_verdicts(
            count in 1_usize..6,
            before in prop::collection::vec(any::<bool>(), 6),
            order in Just((0_usize..6).collect::<Vec<_>>()).prop_shuffle(),
            at_once in 1_usize..8,
        ) {
            let taken = |order: &[usize], at_once: usize| {
                let run = tempfile::tempdir().expect("a run");
                let disks = Disks {
                    claims: claims_of(count, &before, order),
                    at_once,
                    ..Disks::default()
                };
                let here = taken_in(&disks, run.path(), false).ran.here;
                let booted: BTreeSet<PathBuf> = disks
                    .booted()
                    .iter()
                    .filter_map(|at| at.strip_prefix(run.path()).ok().map(Path::to_owned))
                    .collect();
                (here, booted)
            };
            let in_order: Vec<usize> = (0..6).collect();
            let ((first, booted), (again, _)) = (taken(&in_order, 1), taken(&order, at_once));
            prop_assert_eq!(&first, &again);
            // Each world booted in its own test's directory.
            prop_assert_eq!(
                booted,
                (0..count)
                    .map(|index| Path::new(super::WORLDS).join(format!("t{index}")))
                    .collect::<BTreeSet<_>>()
            );
            // Every test held: no test saw another's write.
            prop_assert!(first
                .iter()
                .filter(|(id, _)| !id.contains('/'))
                .all(|(_, answer)| *answer == Answer::Held));
        }
    }

    /// A disk's machine that has not said what is waited for, or told a
    /// line it answers otherwise, refuses the wait, naming it. Oracle: the
    /// refusals' words.
    #[test]
    fn a_disk_s_machine_refuses_a_wait_it_cannot_meet() {
        let mut disk = Disk {
            at: PathBuf::from("/nonexistent"),
            said: String::new(),
            broken: false,
            clock: Moved::new(),
            disturbed: Vec::new(),
        };
        let unsaid = disk
            .until("the summary", Duration::ZERO, &|_| false)
            .expect_err("nothing said");
        assert_eq!(unsaid.to_string(), "the summary: not said");
        let unanswered = disk
            .told("mend tests:t/1", Duration::ZERO, &|_| false)
            .expect_err("no line answers");
        assert_eq!(unanswered.to_string(), "mend tests:t/1: not answered");
        assert_eq!(disk.said, "TESTD mended tests:t/1\n");
    }
}
