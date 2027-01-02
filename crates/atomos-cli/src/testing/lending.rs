// SPDX-License-Identifier: Apache-2.0

//! A machine's line to its daemon as everything that asks the machine
//! shares it (Q-454): the run, and -- where the machine under test is the
//! backup hub of machines booted beside it -- the hub's pulls
//! ([`super::pulling`]), from a thread of their own. The daemon is asked on
//! the machine's one line to it, the launch's ([`Launched::tell`]), and
//! what it says is read on its transcript alone (docs/boot/testd.md, "Its
//! transcript"), by the one reader the run reads it by
//! ([`super::qemu::transcribed`]), whoever asks. The machine itself is the
//! run's launch, shared ([`Taken`]): the run that started it stops it, once.
//!
//! Whose turn it is on the line ([`Turn`]): the run's, until it lends the
//! line to the hub's pulls once it has read the machine's round
//! ([`super::qemu::Running::lend`]), and the run's again, for good, once
//! the prober has asked what it asks and each machine beside it that the
//! machine pulls has said its own round
//! ([`super::qemu::Running::pulls_served`]), or at the run's next word or
//! act on the machine, whichever is first
//! ([`super::qemu::Running::take_back`]) -- the one ask under way answered
//! before the run goes on, by the ask's own deadline: the time its telling
//! is given and its answer's ([`DaemonLine::ask`]). Nothing the run asks waits
//! behind more than the one pull under way, no pull's answer stands in what
//! the run reads of the machine, and nothing is asked of a machine the run
//! disturbs.
//!
//! What the pulls wait for they wait for by the launch's one watch, as the
//! run does ([`Launched::watch`]; [`Launched::watch_over`] for the rounds
//! of several machines at once): each machine's console and transcript as
//! QEMU writes them, its QEMU's end, and the run's word that the turn
//! changed and the test's that it is over, by counters (`eventfd(2)`) the
//! watch is told to listen to -- never a look again after a pause, and no
//! wait of their own. The run's take-back waits for the ask under way by
//! the same watch, of no machine, told by the pulls' word that it is
//! answered.

use std::fs::File;
use std::io::Write as _;
use std::ops::ControlFlow;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use atomos_error::{Context as _, Error};
use atomos_qemu::launch::{Launched, Patience, Unsaid, Waiting, Wall, Watching, said_last};
use atomos_qemu::serial::Log;
use atomos_syscall::event::{EventfdFlags, eventfd};

use super::qemu::{Clock, Watched, followed, gone, transcribed};
use super::report;

/// A machine's line to its daemon (docs/boot/testd.md, "Asked on its
/// line"), shared by everything that asks the machine -- the run, and the
/// hub's pulls beside it -- each line said whole before the next. Nothing
/// until the machine starts and takes it up ([`Self::taken_by`]).
#[derive(Debug, Default)]
pub(crate) struct DaemonLine {
    taken: Mutex<Option<Arc<Taken>>>,
    turn: Mutex<Turn>,
    /// When the ask under way was asked, and the time it is given: the
    /// time its telling is given and its answer's ([`Self::ask`]) -- what
    /// the run's take-back waits for it by at the most.
    asked: Mutex<Option<(Instant, Duration)>>,
    /// The run's word that the turn changed, or that the machine started,
    /// to a watch of the pulls': a counter, made by the first such watch.
    word: Mutex<Option<File>>,
    /// The pulls' word that the ask under way is answered, or given up, to
    /// the run's take-back: a counter of its own, made by the first
    /// take-back that waits, so that no watch of the pulls' reads it.
    answer: Mutex<Option<File>>,
    /// The machines beside it that it pulls, by their lines: the line is
    /// the pulls' until each has said its round ([`Self::served`]).
    beside: Mutex<Vec<Arc<DaemonLine>>>,
}

/// Whose turn it is on a line to a daemon ([`DaemonLine`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Turn {
    /// The run's, before it lent the line.
    #[default]
    TheRun,
    /// The hub's pulls', lent by the run, no ask under way.
    Lent,
    /// The hub's pulls', an ask under way.
    Asking,
    /// The run's again, once the ask under way is answered.
    TakingBack,
    /// The run's again, for good.
    TakenBack,
}

/// A line to a daemon as its machine started: the machine's name, the
/// machine as the run launched it -- shared, and stopped by the run alone
/// ([`super::qemu::Running`]) -- its daemon's transcript and where this
/// start of QEMU began in it, and how much slower than the host's its clock
/// runs.
#[derive(Debug)]
pub(crate) struct Taken {
    name: String,
    launched: Arc<Launched>,
    transcript: (PathBuf, u64),
    slower: u32,
}

impl Taken {
    /// Say `line` to its daemon, whole, on the machine's one line to it,
    /// within the time an ask is given on its clock
    /// ([`super::pulling::UNANSWERED`], [`Launched::tell_within`]): a
    /// daemon that does not read its line holds no one who says on it
    /// longer.
    ///
    /// # Errors
    ///
    /// The line could not be connected, or was not said whole in that time.
    pub(crate) fn tell(&self, line: &str) -> Result<(), Error> {
        self.launched
            .tell_within(line, self.asked_within())
            .with_context(|| format!("saying {line:?} to {}'s daemon", self.name))
    }

    /// The time an ask is given on its clock
    /// ([`super::pulling::UNANSWERED`]): its telling's, and its answer's.
    fn asked_within(&self) -> Duration {
        super::pulling::UNANSWERED.saturating_mul(self.slower)
    }

    /// The machine as the run launched it, which the line holds and never
    /// stops.
    #[cfg(test)]
    pub(in crate::testing) fn launched(&self) -> &Launched {
        &self.launched
    }

    /// Whether its QEMU has ended.
    ///
    /// # Errors
    ///
    /// What the kernel answered to `waitid(2)`.
    fn ended(&self) -> Result<bool, Error> {
        Ok(self
            .launched
            .ended()
            .with_context(|| format!("asking after the end of the QEMU of {}", self.name))?
            .is_some())
    }

    /// Everything its daemon has said on its transcript since this start of
    /// QEMU, read as the run reads it ([`transcribed`]): where its QEMU has
    /// ended, every record, none cut.
    ///
    /// # Errors
    ///
    /// As [`transcribed`]; or as [`Self::ended`].
    fn said(&self) -> Result<String, Error> {
        let ended = self.ended()?;
        transcribed(&self.name, &self.transcript, ended)
    }

    /// Its console and its daemon's transcript, followed from now
    /// ([`followed`]).
    ///
    /// # Errors
    ///
    /// As [`followed`].
    fn followed(&self) -> Result<(Log, Log), Error> {
        followed(&self.name, &self.launched, &self.transcript.0)
    }

    /// What it said last on its console and its daemon on its transcript,
    /// and where all of each is, for why a wait ended without what it
    /// waited for.
    fn last_words(&self) -> String {
        // Its whole records where they read: a torn transcript is said by
        // the reading that met it, as its own error.
        let daemon = transcribed(&self.name, &self.transcript, false).unwrap_or_default();
        format!(
            "{}{}\nall its console said is in {}\nall its daemon said is in {}",
            said_last(&self.launched.said(), "its console said last"),
            said_last(&daemon, "its daemon said last"),
            self.launched.serial().display(),
            self.transcript.0.display()
        )
    }

    /// Why a wait for `waiting_for`, given `patience` on its clock, ended
    /// without it: it, the time it was given -- `patience` times its clock
    /// factor, each said -- and its last words.
    fn waited_out(&self, waiting_for: &str, patience: Duration) -> String {
        format!(
            "{} did not get as far as {waiting_for} in {} (its patience {} times its clock \
             factor {}){}",
            self.name,
            atomos_output::duration(patience.saturating_mul(self.slower)),
            atomos_output::duration(patience),
            self.slower,
            self.last_words()
        )
    }
}

/// A round's time on the clock each machine beside a hub keeps
/// ([`DaemonLine::served`]), each by how much slower than the host's its
/// clock runs: by the clock, as the run's own watch of each is
/// ([`super::qemu::Running::watch`]). No processor time of a machine's own
/// is counted outside the tests' kit (`atomos_testkit::run::Bound`),
/// which `atomos test` does not carry (a development dependency only, §5d
/// rule 3).
struct OnItsClock<'t> {
    patience: Duration,
    machines: &'t [Arc<Taken>],
}

impl Patience for OnItsClock<'_> {
    fn begun(&self, process: u32) -> Box<dyn Waiting> {
        let slower = self
            .machines
            .iter()
            .find(|taken| taken.launched.pid() == process)
            .map_or(1, |taken| taken.slower);
        Wall(self.patience.saturating_mul(slower)).begun(process)
    }
}

/// How a watch of the pulls' begun before its machine started ended before
/// it did ([`DaemonLine::watch`]).
enum Before {
    /// The machine started: the watch follows it from now on.
    Started(Arc<Taken>),
    /// What it waited for was enough with nothing said.
    Enough,
    /// Its patience was over first.
    Waited,
}

impl DaemonLine {
    /// The line `asked`, where the machine has one, taken up by the machine
    /// `name` as it started, on `clock`: `launched`, its daemon's
    /// `transcript` read from where this start began. The line, shared with
    /// what asks on it; none where the machine has no line.
    pub(super) fn taken_by(
        asked: Option<&Arc<Self>>,
        (name, clock): (&str, Clock),
        launched: &Arc<Launched>,
        transcript: &(PathBuf, u64),
    ) -> Option<Arc<Self>> {
        let asked = asked?;
        asked.taken_up(Taken {
            name: name.to_owned(),
            launched: Arc::clone(launched),
            transcript: transcript.clone(),
            slower: clock.slower(),
        });
        Some(Arc::clone(asked))
    }

    /// The line, taken up by its machine as it started: a watch of the
    /// pulls' begun before then told, so that it follows the machine.
    pub(crate) fn taken_up(&self, taken: Taken) {
        *lock(&self.taken) = Some(Arc::new(taken));
        self.word_said();
    }

    /// The line as its machine took it up: none before it started.
    pub(crate) fn taken(&self) -> Option<Arc<Taken>> {
        lock(&self.taken).clone()
    }

    /// Whether it pulls a machine beside it whose round its pulls serve
    /// ([`Self::served`]).
    pub(super) fn serves(&self) -> bool {
        !lock(&self.beside).is_empty()
    }

    /// The machines beside it that it pulls, `beside`, by their lines: the
    /// line is the pulls' until each has said its round ([`Self::served`]).
    pub(super) fn pulls(&self, beside: Vec<Arc<Self>>) {
        *lock(&self.beside) = beside;
    }

    /// Wait until each machine beside it that it pulls has said its round's
    /// summary on its transcript -- each a round of claims, its `backup:`
    /// claims among them, which wait for what the pulls bring -- or
    /// `patience`, a round's time, is over on that machine's clock
    /// ([`OnItsClock`]): one watch of them all ([`Launched::watch_over`]),
    /// woken by what each says on its console and its transcript, and by
    /// its QEMU's end. A machine not started has no round to wait for; one
    /// that said its summary is waited for no more, whatever it does after.
    ///
    /// # Errors
    ///
    /// A machine beside it stopped or halted -- the first, at once, a
    /// record its stop cut said as its stop's -- or its `patience` was over
    /// first: each that has not said its summary, with what it said last.
    /// Or what one's daemon said cannot be read ([`transcribed`]), or the
    /// watch could not wait.
    pub(super) fn served(&self, patience: Duration) -> Result<(), Error> {
        let beside: Vec<Arc<Taken>> = lock(&self.beside)
            .iter()
            .filter_map(|line| line.taken())
            .collect();
        let hub = self
            .taken()
            .map_or_else(|| String::from("its hub"), |taken| taken.name.clone());
        let waiting_for = format!("the summary of its round, pulled by {hub} meanwhile");
        let mut logs = beside
            .iter()
            .map(|taken| taken.followed())
            .collect::<Result<Vec<_>, Error>>()?;
        let mut machines: Vec<Watching<'_>> = beside
            .iter()
            .zip(logs.iter_mut())
            .map(|(taken, (console, transcript))| {
                Watching::new(&taken.launched, console, vec![transcript])
            })
            .collect();
        let on_its_clock = OnItsClock {
            patience,
            machines: &beside,
        };
        let watched = Launched::watch_over(&mut machines, &on_its_clock, &[], |machines, _| {
            for (machine, taken) in machines.iter_mut().zip(&beside) {
                if machine.is_heard() {
                    continue;
                }
                let said = match taken.said() {
                    Ok(said) => said,
                    // A machine that stopped or halted is said so, by the
                    // watch's own end naming it, before what its stop cut.
                    Err(_) if machine.log().halted() || taken.ended()? => continue,
                    Err(torn) => return Err(torn),
                };
                if report::summed_up(&said, "TESTD ") {
                    machine.heard();
                }
            }
            Ok::<_, Error>(if machines.iter().all(Watching::is_heard) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(None)
            })
        })?;
        let Err(unsaid) = watched else {
            return Ok(());
        };
        let named: Vec<usize> = match &unsaid {
            Unsaid::Ended { machine, .. } | Unsaid::Halted { machine } => vec![*machine],
            Unsaid::Spent { machines, .. } => machines.iter().map(|(place, _)| *place).collect(),
        };
        let why: Vec<String> = named
            .iter()
            .filter_map(|place| beside.get(*place))
            .map(|taken| {
                gone(
                    (&taken.name, &waiting_for),
                    (&taken.launched, &taken.transcript),
                    &unsaid,
                )
                .map_or_else(
                    || taken.waited_out(&waiting_for, patience),
                    |gone| gone.to_string(),
                )
            })
            .collect();
        Err(Error::message(why.join("\nand ")))
    }

    /// Whose turn it is: a holder that panicked left a turn whole, which
    /// the next goes on from.
    fn turn(&self) -> MutexGuard<'_, Turn> {
        lock(&self.turn)
    }

    /// The turn `to`, the run's word for a watch of the pulls' said with it.
    fn turned_to(&self, turn: &mut MutexGuard<'_, Turn>, to: Turn) {
        **turn = to;
        self.word_said();
    }

    /// The run's word said to a watch of the pulls', where one listens.
    fn word_said(&self) {
        said_to(&self.word);
    }

    /// The run's word that the turn changed, or that the machine started,
    /// as a watch of the pulls' listens to it: made by the first.
    ///
    /// # Errors
    ///
    /// The counter cannot be made or held twice.
    fn word(&self) -> Result<OwnedFd, Error> {
        listened(&self.word, "the run's word that the turn changed")
    }

    /// Whether the run waits for the ask under way to take the line back.
    #[cfg(test)]
    pub(super) fn taking_back(&self) -> bool {
        *self.turn() == Turn::TakingBack
    }

    /// The line lent to the hub's pulls, where the run has not lent it
    /// before.
    pub(crate) fn lend(&self) {
        let mut turn = self.turn();
        if *turn == Turn::TheRun {
            self.turned_to(&mut turn, Turn::Lent);
        }
    }

    /// The line the run's again, for good, where it lent it: once the ask
    /// under way, where there is one, is answered or given up, or by its
    /// deadline -- the time its telling is given and its answer's, from
    /// when it was asked ([`Self::ask`]) -- whichever is first: the
    /// launch's watch of no machine ([`Launched::watch_over`]), woken by
    /// the pulls' word that it is answered, no wait of its own. A line
    /// never lent is the run's already, and is lent all the same once the
    /// run has read the round: a word the run says to the machine before
    /// then takes nothing from the pulls.
    ///
    /// # Errors
    ///
    /// The pulls' word cannot be made, or the watch could not wait: the
    /// line is the run's for good all the same.
    pub(crate) fn take_back(&self) -> Result<(), Error> {
        {
            let mut turn = self.turn();
            let now = *turn;
            match now {
                Turn::TheRun => return Ok(()),
                Turn::Asking | Turn::TakingBack => *turn = Turn::TakingBack,
                Turn::Lent | Turn::TakenBack => {
                    self.for_good(turn);
                    return Ok(());
                }
            }
        }
        let waited = self.answer_waited();
        self.for_good(self.turn());
        waited
    }

    /// [`Self::take_back`]'s wait for the ask under way: until it is
    /// answered or given up, or its deadline -- none where no ask was said,
    /// which nothing answers.
    ///
    /// # Errors
    ///
    /// As [`Self::take_back`].
    fn answer_waited(&self) -> Result<(), Error> {
        let left = self.ask_left().unwrap_or(Duration::ZERO);
        let answer = listened(&self.answer, "the pulls' word that the ask is answered")?;
        // Answered, or its deadline passed unanswered -- the ask given up,
        // the line the run's all the same.
        let _answered_or_given_up: Result<(), Unsaid> =
            Launched::watch_over(&mut [], &Wall(left), &[answer.as_fd()], |_, _| {
                Ok::<_, Error>(if *self.turn() == Turn::TakingBack {
                    ControlFlow::Continue(None)
                } else {
                    ControlFlow::Break(())
                })
            })?;
        Ok(())
    }

    /// What is left of the time of the ask under way, from the one instant
    /// it was asked at ([`Self::ask`]): what the run's take-back waits for
    /// it at the most, and the pulls' wait for its answer too, so that
    /// neither outlasts the other. None where no ask is under way, or none
    /// was said.
    fn ask_left(&self) -> Option<Duration> {
        let turn = self.turn();
        if !matches!(*turn, Turn::Asking | Turn::TakingBack) {
            return None;
        }
        let asked = *lock(&self.asked);
        drop(turn);
        asked.map(|(asked, within)| within.saturating_sub(asked.elapsed()))
    }

    /// The line the run's again, for good, at once: the ask under way,
    /// where there is one, given up unanswered -- as its machine is
    /// stopped, which no ask outlives, and no pull's watch of it then fails
    /// for its stop.
    pub(crate) fn let_go(&self) {
        self.for_good(self.turn());
    }

    /// The line the run's for good from `turn` on, the pulls' watches told.
    fn for_good(&self, mut turn: MutexGuard<'_, Turn>) {
        if *turn != Turn::TakenBack {
            self.turned_to(&mut turn, Turn::TakenBack);
        }
    }

    /// Whether the run has lent the line to the hub's pulls, and not taken
    /// it back.
    pub(crate) fn lent(&self) -> bool {
        matches!(*self.turn(), Turn::Lent | Turn::Asking | Turn::TakingBack)
    }

    /// Whether the run has taken the line back for good.
    pub(crate) fn taken_back(&self) -> bool {
        *self.turn() == Turn::TakenBack
    }

    /// Ask `line` of the daemon, as the hub's pulls do: only while the line
    /// is lent and no ask is under way, which it then is until
    /// [`Self::answered`].
    ///
    /// # Errors
    ///
    /// The line is not lent, an ask is under way, its machine has not
    /// started, or as [`Taken::tell`].
    pub(crate) fn ask(&self, line: &str) -> Result<(), Error> {
        let taken = {
            let mut turn = self.turn();
            if *turn != Turn::Lent {
                return Err(Error::message(format!(
                    "{line:?} is not the pulls' to ask now: the line is the run's, or an ask is \
                     under way"
                )));
            }
            // An ask not said is no ask under way.
            let Some(taken) = self.taken() else {
                return Err(Error::message(
                    "no line to its daemon yet: its machine has not started",
                ));
            };
            *turn = Turn::Asking;
            *lock(&self.asked) = Some((Instant::now(), taken.asked_within().saturating_mul(2)));
            taken
        };
        // Said with the turn free, so that the run's take-back waits for
        // this ask by its deadline however long the saying takes.
        taken.tell(line).inspect_err(|_| self.answered())
    }

    /// The ask under way answered, or given up: the line the pulls' again,
    /// or the run's where it is taking it back, which the pulls' word tells.
    pub(crate) fn answered(&self) {
        let mut turn = self.turn();
        *turn = match *turn {
            Turn::Asking => Turn::Lent,
            Turn::TakingBack => Turn::TakenBack,
            other => other,
        };
        said_to(&self.answer);
    }

    /// Everything its machine's daemon said on its transcript so far, read
    /// as the run reads it: nothing before the machine started.
    ///
    /// # Errors
    ///
    /// As [`Taken::said`].
    pub(crate) fn said(&self) -> Result<String, Error> {
        self.taken()
            .map_or_else(|| Ok(String::new()), |taken| taken.said())
    }

    /// Wait until `enough` is true of what its machine's daemon said, or
    /// `patience` is over on its clock: everything it said, however the
    /// wait ended. Looked at again each time its console or its daemon's
    /// transcript is written, its QEMU ends, the run says the turn changed,
    /// or one of `told` -- counters, set not to block -- says something:
    /// the launch's one watch of the machine ([`Launched::watch`]). Before
    /// its machine starts, which the hub's pulls may wait from -- they
    /// begin with the test, the machine under test starting within it --
    /// the same watch of no machine yet ([`Launched::watch_over`]), its
    /// daemon having said nothing, woken by the run's word -- that the
    /// machine started, or that it lent the line -- or by one of `told`.
    ///
    /// # Errors
    ///
    /// It stopped, or halted -- a failed unit's `FailureAction=halt` --
    /// before `waiting_for`, as the run's own watch of it says it
    /// ([`gone`]); or as [`Self::said`]; or the watch could not wait.
    pub(crate) fn watch(
        &self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        mut enough: impl FnMut(&str) -> bool,
    ) -> Result<Watched, Error> {
        let word = self.word()?;
        let told: Vec<BorrowedFd<'_>> = told.iter().copied().chain([word.as_fd()]).collect();
        let began = Instant::now();
        let taken = match self.taken() {
            Some(taken) => taken,
            None => match self.before_its_start(patience, &told, &mut enough)? {
                Before::Started(taken) => taken,
                Before::Enough => return Ok(Watched::Enough(String::new())),
                Before::Waited => return Ok(Watched::Waited(String::new())),
            },
        };
        let rest = patience.saturating_sub(began.elapsed());
        self.watched(&taken, (waiting_for, rest), &told, enough)
    }

    /// [`Self::watch`] before its machine started, within `patience`: until
    /// `enough` is true of nothing said, or the machine started -- looked
    /// at again at each word of `told`.
    ///
    /// # Errors
    ///
    /// The watch could not wait.
    fn before_its_start(
        &self,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: &mut impl FnMut(&str) -> bool,
    ) -> Result<Before, Error> {
        let waited = Launched::watch_over(&mut [], &Wall(patience), told, |_, _| {
            Ok::<_, Error>(if enough("") {
                ControlFlow::Break(Before::Enough)
            } else if let Some(taken) = self.taken() {
                ControlFlow::Break(Before::Started(taken))
            } else {
                ControlFlow::Continue(None)
            })
        })?;
        Ok(waited.unwrap_or(Before::Waited))
    }

    /// [`Self::watch`] of the machine started, `taken`, until `enough` is
    /// true of what its daemon said or `patience` is over on its clock --
    /// while an ask is under way, by its deadline at the latest
    /// ([`Self::ask_left`]).
    ///
    /// # Errors
    ///
    /// As [`Self::watch`].
    fn watched(
        &self,
        taken: &Taken,
        (waiting_for, patience): (&str, Duration),
        told: &[BorrowedFd<'_>],
        mut enough: impl FnMut(&str) -> bool,
    ) -> Result<Watched, Error> {
        // The wait for the answer to the ask under way ends by the ask's own
        // deadline, the one the run's take-back waits by.
        let patience = patience.saturating_mul(taken.slower);
        let patience = self.ask_left().map_or(patience, |left| left.min(patience));
        let (mut console, mut transcript) = taken.followed()?;
        let mut said = String::new();
        let watched = taken.launched.watch(
            (&mut console, &mut [&mut transcript]),
            &Wall(patience),
            told,
            |console, _| {
                said = match taken.said() {
                    Ok(said) => said,
                    // A line the run took back for good is the pulls' no
                    // more: what it reads of a machine it let go -- a record
                    // its stop cut -- is the run's to say, not the pulls'.
                    Err(_) if self.taken_back() => return Ok(ControlFlow::Break(String::new())),
                    // A machine that stopped or halted is said so, by the
                    // watch's own end, before what its stop cut.
                    Err(_) if console.halted() || taken.ended()? => {
                        return Ok(ControlFlow::Continue(None));
                    }
                    Err(torn) => return Err(torn),
                };
                Ok::<_, Error>(if enough(&said) {
                    ControlFlow::Break(said.clone())
                } else {
                    ControlFlow::Continue(None)
                })
            },
        )?;
        match watched {
            Ok(said) => Ok(Watched::Enough(said)),
            Err(unsaid) => gone(
                (&taken.name, waiting_for),
                (&taken.launched, &taken.transcript),
                &unsaid,
            )
            .map_or(Ok(Watched::Waited(said)), Err),
        }
    }

    /// [`Self::watch`], `waiting_for` said where `patience` is over first.
    ///
    /// # Errors
    ///
    /// As [`Self::watch`], or `patience` was over first: what its machine
    /// said last.
    pub(crate) fn until(
        &self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: impl FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        match self.watch(waiting_for, patience, told, enough)? {
            Watched::Enough(said) => Ok(said),
            Watched::Waited(_) => {
                let taken = self.taken().ok_or_else(|| {
                    Error::message(format!("its machine did not start before {waiting_for}"))
                })?;
                Err(Error::message(taken.waited_out(waiting_for, patience)))
            }
        }
    }
}

/// A word said on the counter `held`, where one listens.
fn said_to(held: &Mutex<Option<File>>) {
    if let Some(word) = lock(held).as_ref() {
        // A counter's word is lost only where it is past its bound, which
        // one more is not.
        let _ = (&*word).write_all(&1_u64.to_ne_bytes());
    }
}

/// The counter `held`, `what` it says, as one listens to it: made by the
/// first.
///
/// # Errors
///
/// The counter cannot be made or held twice.
fn listened(held: &Mutex<Option<File>>, what: &str) -> Result<OwnedFd, Error> {
    let mut word = lock(held);
    let made = match word.take() {
        Some(made) => made,
        None => File::from(
            eventfd(0, EventfdFlags::NONBLOCK).with_context(|| format!("making {what}"))?,
        ),
    };
    let listening = made.as_fd().try_clone_to_owned();
    *word = Some(made);
    listening.with_context(|| format!("holding {what}"))
}

/// What `mutex` holds: a holder that panicked left it whole, which the next
/// goes on from.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
pub(super) mod tests {
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::os::fd::AsFd as _;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use atomos_testkit::timeout::Timeout;

    use super::super::qemu::Clock;
    use super::super::qemu::tests::{accepted, appended as console_log, launched_beside, said_in};
    use super::{DaemonLine, Turn};

    /// A moment of a patience under test -- an ask's deadline, a round's
    /// time, twice it a line's bound -- handed to the code under test and
    /// waited out: short beside every timeout category, long beside a look.
    const A_MOMENT: Duration = Duration::from_millis(100);

    /// What stands for a machine's QEMU in a test of its line: a process of
    /// the test's own, which runs until its machine is stopped, or which
    /// ends at once, as a QEMU that stopped.
    #[derive(Debug, Clone, Copy)]
    pub(in crate::testing) enum StandIn {
        Running,
        Ended,
        Busy,
    }

    impl StandIn {
        /// One that runs until its machine is stopped.
        pub(in crate::testing) fn running() -> Self {
            Self::Running
        }

        /// One that ends at once, with the exit status `true` ends with.
        pub(in crate::testing) fn ended() -> Self {
            Self::Ended
        }

        /// Its process, started, for a machine whose console is `console`:
        /// a busy one says a line on it a hundred times a second, working
        /// between, until its machine is stopped.
        fn spawned(self, console: &Path) -> std::process::Child {
            match self {
                Self::Running => atomos_testkit::run::command("sleep").arg("60").spawn(),
                Self::Ended => atomos_testkit::run::command("true").spawn(),
                Self::Busy => atomos_testkit::run::command("sh")
                    .args([
                        "-c",
                        "while :; do echo '[ 1.0] working' >> \"$0\"; sleep 0.01; done",
                    ])
                    .arg(console)
                    .spawn(),
            }
            .expect("it runs")
        }
    }

    /// The transcript of the machine `name` in `at`, as the harness keeps
    /// it beside its console.
    pub(in crate::testing) fn transcript_of(at: &Path, name: &str) -> PathBuf {
        at.join(format!("{name}.transcript"))
    }

    /// Each of `lines` said by the daemon whose transcript is `transcript`
    /// ([`said_in`]).
    pub(in crate::testing) fn say(transcript: &Path, lines: &[&str]) {
        said_in(transcript, lines);
    }

    /// `said` appended to the log at `path`, as QEMU appends what the
    /// machine says.
    fn appended(path: &Path, said: &str) {
        console_log(path)
            .and_then(|mut log| log.write_all(said.as_bytes()))
            .expect("said");
    }

    /// `line`, taken up by the machine `name` in `at` as its start takes it
    /// up ([`launched_beside`]): its console `<name>.serial.log` saying
    /// `console`, its line's socket `<name>.asked.sock`, its transcript
    /// ([`transcript_of`]) read from its start, and `qemu` standing for its
    /// QEMU.
    fn taken_up(line: &Arc<DaemonLine>, at: &Path, name: &str, console: &str, qemu: StandIn) {
        taken_up_on(line, (at, name), console, (qemu, Clock::Real));
    }

    /// [`taken_up`], the machine keeping `clock`.
    fn taken_up_on(
        line: &Arc<DaemonLine>,
        (at, name): (&Path, &str),
        console: &str,
        (qemu, clock): (StandIn, Clock),
    ) {
        let log = at.join(format!("{name}.serial.log"));
        std::fs::write(&log, console).expect("its console");
        let launched = Arc::new(launched_beside(at, name, qemu.spawned(&log)));
        DaemonLine::taken_by(
            Some(line),
            (name, clock),
            &launched,
            &(transcript_of(at, name), 0),
        )
        .expect("a line");
    }

    /// The line of the machine `name` in `at`, as [`taken_up`] takes it up,
    /// its console saying `console`, never told -- nothing listens on its
    /// socket: the line, and its transcript.
    pub(in crate::testing) fn heard(
        at: &Path,
        name: &str,
        console: &str,
        qemu: StandIn,
    ) -> (Arc<DaemonLine>, PathBuf) {
        let line = Arc::new(DaemonLine::default());
        taken_up(&line, at, name, console, qemu);
        (line, transcript_of(at, name))
    }

    /// A directory of the test's own, for `what`.
    fn directory(what: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-line-{what}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (one ask under way at a time, only while lent; the run's take-back waits for it).
    #[test]
    fn the_line_is_the_pulls_only_while_the_run_lends_it_and_one_ask_at_a_time() {
        // State transition of a line made before its machine starts --
        // what the hub's pulls hold of the machine under test -- taken up
        // by it, lent by the run, an ask under way and answered, and taken
        // back while one is under way. Oracle: the module's contract --
        // nothing asked before the line is lent, while an ask is under way,
        // or once it is the run's for good; nothing told before the start;
        // each ask said whole on the machine's one line; the take-back
        // waiting for the answer to the ask under way.
        let temporary = directory("turns");
        let at = temporary.path();
        let line = Arc::new(DaemonLine::default());
        assert_eq!(line.said().expect("nothing said"), "");
        assert_eq!(
            line.ask("ask").expect_err("not lent").to_string(),
            "\"ask\" is not the pulls' to ask now: the line is the run's, or an ask is under way"
        );
        // Lent before its machine started: an ask not said is no ask under
        // way, and the next may be; a wait for it has nothing to wake it.
        line.lend();
        assert_eq!(
            line.ask("ask").expect_err("not started").to_string(),
            "no line to its daemon yet: its machine has not started"
        );
        assert!(line.lent() && *line.turn() == Turn::Lent);
        assert_eq!(
            line.until("an answer", Duration::ZERO, &[], |_| false)
                .expect_err("not started")
                .to_string(),
            "its machine did not start before an answer"
        );
        // Started: its daemon's socket listening, its line taken up.
        let listener =
            std::os::unix::net::UnixListener::bind(at.join("gw.asked.sock")).expect("the line");
        taken_up(&line, at, "gw", "", StandIn::running());
        // Lent once: lending again changes nothing.
        line.lend();
        assert!(line.lent() && *line.turn() == Turn::Lent);
        line.ask("ask a:b").expect("told");
        assert!(line.ask("ask c:d").is_err(), "an ask under way");
        line.answered();
        line.ask("ask c:d").expect("told on the same line");
        let stream = accepted(&listener).expect("connected once");
        let heard: Vec<String> = std::io::BufReader::new(stream)
            .lines()
            .take(2)
            .map(|line| line.expect("a line"))
            .collect();
        assert_eq!(heard, ["ask a:b", "ask c:d"]);
        say(&transcript_of(at, "gw"), &["TESTD ok a:b [x]"]);
        assert_eq!(line.said().expect("read whole"), "TESTD ok a:b [x]\n");
        // The run takes the line back while "ask c:d" is under way: it waits
        // for its answer, and nothing is asked after.
        std::thread::scope(|scope| {
            let taking = scope.spawn(|| line.take_back());
            let until = Instant::now() + Timeout::Answer.duration();
            while !line.taking_back() {
                assert!(Instant::now() < until, "never taking it back");
                std::thread::yield_now();
            }
            assert!(line.lent() && !line.taken_back());
            line.answered();
            taking.join().expect("taken back").expect("waited");
        });
        assert!(line.taken_back() && !line.lent());
        assert!(line.ask("ask e:f").is_err(), "the run's for good");
        // Taken back for good: lent no more, and taken back again as it is.
        line.lend();
        line.take_back().expect("the run's");
        assert!(line.taken_back());
    }

    /// Verifies: REQ-TEST-851. Technique: boundary. Oracle: specification (an ask unanswered given up at its deadline; an answer with none under way changes no turn).
    #[test]
    fn an_ask_unanswered_is_given_up_by_the_run_once_an_ask_s_time_is_over() {
        // Boundary: the run takes the line back while an ask is under way,
        // unanswered, its deadline a moment away; an answer where no ask is
        // under way; and the line taken back before it was ever lent.
        // Oracle: the turn the line says after each, and the clock -- the
        // take-back waits for the ask's deadline, and no longer.
        let line = DaemonLine::default();
        line.answered();
        assert!(!line.lent() && !line.taken_back());
        line.lend();
        line.answered();
        assert!(line.lent());
        *line.turn() = Turn::Asking;
        let (moment, began) = (A_MOMENT, Instant::now());
        *super::lock(&line.asked) = Some((began, moment));
        line.take_back().expect("given up");
        assert!(line.taken_back());
        let took = began.elapsed();
        assert!(
            took >= moment && took < Timeout::Answer.duration(),
            "{took:?}"
        );
        line.answered();
        assert!(line.taken_back());
        // Taken back before it was ever lent: the run's already, and lent
        // all the same once the run has read the round.
        let never = DaemonLine::default();
        never.take_back().expect("the run's already");
        assert!(!never.taken_back() && !never.lent());
        never.lend();
        assert!(never.lent());
        // A second take-back while the first waits waits as well, by the
        // same deadline: none, where no ask was said, at once.
        let twice = DaemonLine::default();
        *twice.turn() = Turn::TakingBack;
        twice.take_back().expect("nothing to wait for");
        assert!(twice.taken_back());
    }

    /// Verifies: REQ-TEST-851. Technique: boundary. Oracle: specification (a pull's wait for the answer to the ask under way ends by the ask's own deadline, the one the run's take-back waits by, never after it).
    #[test]
    fn a_pull_s_wait_for_its_answer_ends_by_the_ask_s_own_deadline() {
        // Boundary: an ask under way whose deadline is a moment away, and a
        // pull's wait for its answer given far longer. Oracle: the wait
        // over unanswered at the ask's deadline, measured from the instant
        // it was asked at, and no longer.
        let temporary = directory("deadline");
        let (line, _) = heard(temporary.path(), "gw", "", StandIn::running());
        line.lend();
        *line.turn() = Turn::Asking;
        let (moment, began) = (A_MOMENT, Instant::now());
        *super::lock(&line.asked) = Some((began, moment));
        let watched = line
            .watch("an answer", Timeout::Answer.duration(), &[], |_| false)
            .expect("watched");
        let took = began.elapsed();
        assert_eq!(watched, super::Watched::Waited(String::new()));
        assert!(
            took >= moment && took < Timeout::Answer.duration(),
            "{took:?}"
        );
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (a line let go is the run's for good at once, an ask under way given up, the pulls' waits told).
    #[test]
    fn a_line_let_go_as_its_machine_stops_is_the_run_s_at_once() {
        // State transition: the line let go from each turn -- the run's,
        // lent, an ask under way. Oracle: the run's for good at once, never
        // waiting for an answer, and a wait of the pulls' told, so that it
        // ends on its own test rather than on the machine's stop.
        for turn in [Turn::TheRun, Turn::Lent, Turn::Asking, Turn::TakenBack] {
            let line = DaemonLine::default();
            *line.turn() = turn;
            let word = line.word().expect("the run's word");
            line.let_go();
            assert!(line.taken_back() && !line.lent(), "from {turn:?}");
            let mut told = [0_u8; 8];
            let heard = std::fs::File::from(word).read(&mut told);
            if turn == Turn::TakenBack {
                assert_eq!(
                    heard.map_err(|refused| refused.kind()).err(),
                    Some(std::io::ErrorKind::WouldBlock),
                    "nothing changed, nothing told"
                );
            } else {
                assert_eq!(heard.expect("told"), 8, "from {turn:?}");
                assert_eq!(u64::from_ne_bytes(told), 1);
            }
        }
    }

    /// Verifies: REQ-TEST-851. Technique: fault-injection. Oracle: specification (an ask its line refuses is no ask under way).
    #[test]
    fn an_ask_its_line_refuses_is_no_ask_under_way() {
        // Fault injection: a line never connected -- nothing listens at its
        // socket. Oracle: the ask refused, saying why, and the line the
        // pulls' to ask on again.
        let temporary = directory("refused");
        let at = temporary.path();
        let line = Arc::new(DaemonLine::default());
        taken_up(&line, at, "gw", "", StandIn::running());
        line.lend();
        let refused = format!("{:#}", line.ask("ask a:b").expect_err("never connected"));
        assert!(
            refused.starts_with("saying \"ask a:b\" to gw's daemon: "),
            "{refused}"
        );
        assert!(line.lent() && *line.turn() == Turn::Lent);
    }

    /// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (a watch ends on what it waits for, its patience, or at once on a stop or a halt, said as the run's own watch says it).
    #[test]
    fn a_watch_ends_on_its_answer_or_its_patience_and_at_once_on_a_stop_or_a_halt() {
        // Partition of how the pulls' watch of a machine ends: what its
        // daemon said enough, its patience over, its QEMU ended, its kernel
        // halted -- the last two with a patience no test waits out. Oracle:
        // what it said, and the error naming the machine, what it waited
        // for, what it said last and where all of it is -- a stop and a
        // halt in the words of the run's own watch.
        let temporary = directory("watched");
        let at = temporary.path();
        let (line, transcript) = heard(at, "gw", "[ 1.0] booted\n", StandIn::running());
        say(&transcript, &["TESTD ok a:one [a:1]"]);
        let watched = line
            .watch("its answer", Timeout::Answer.duration(), &[], |said| {
                said.contains("TESTD ok a:one")
            })
            .expect("watched");
        assert_eq!(watched.said(), "TESTD ok a:one [a:1]\n");
        assert_eq!(
            line.watch("a summary", Duration::ZERO, &[], |_| false)
                .expect("watched"),
            super::Watched::Waited("TESTD ok a:one [a:1]\n".to_owned())
        );
        let serial = at.join("gw.serial.log");
        let last = format!(
            "\nits console said last:\n  [ 1.0] booted\nits daemon said last:\n  TESTD ok a:one \
             [a:1]\nall its console said is in {}\nall its daemon said is in {}",
            serial.display(),
            transcript.display()
        );
        assert_eq!(
            line.until("a summary", Duration::ZERO, &[], |_| false)
                .expect_err("not said")
                .to_string(),
            format!(
                "gw did not get as far as a summary in 0.0 s (its patience 0.0 s times its clock \
                 factor 1){last}"
            )
        );
        // Its QEMU ended: given up at once, how it ended said.
        let (stopped, _) = heard(at, "files", "", StandIn::ended());
        let began = Instant::now();
        let why = stopped
            .until("an answer", Timeout::Boot.duration(), &[], |_| false)
            .expect_err("stopped")
            .to_string();
        assert!(began.elapsed() < Timeout::Boot.duration());
        assert!(
            why.starts_with("files stopped (exit status: 0) before an answer"),
            "{why}"
        );
        // Its kernel halted -- what it waited for, said before, is enough
        // all the same -- given up at once.
        appended(&serial, "[ 9.0] reboot: System halted\n");
        assert!(
            line.until("its answer", Timeout::Boot.duration(), &[], |said| said
                .contains("TESTD ok a:one"))
                .is_ok()
        );
        let began = Instant::now();
        let halted = line
            .until("an answer", Timeout::Boot.duration(), &[], |_| false)
            .expect_err("halted")
            .to_string();
        assert!(began.elapsed() < Timeout::Boot.duration());
        assert_eq!(
            halted,
            format!(
                "gw halted before an answer\nit said last:\n  [ 1.0] booted\n  [ 9.0] reboot: \
                 System halted\nall it said is in {}",
                serial.display()
            )
        );
    }

    /// Verifies: REQ-TEST-851. Technique: fault-injection. Oracle: specification (a torn transcript fails the pulls' reading as it fails the run's, naming the machine, the file and the tear).
    #[test]
    fn a_torn_transcript_fails_the_pulls_reading_as_the_run_s() {
        // Fault injection: a transcript whose first record is no record.
        // Oracle: the one reader's refusal, said with the machine and the
        // file, as the run's own reading says it.
        let temporary = directory("torn");
        let at = temporary.path();
        let (line, transcript) = heard(at, "gw", "", StandIn::running());
        std::fs::write(&transcript, "no record\n").expect("written");
        let torn = line.said().expect_err("torn").to_string();
        assert!(
            torn.starts_with(&format!(
                "gw: {}, its test daemon's transcript from byte 0: ",
                transcript.display()
            )),
            "{torn}"
        );
        let waited = line
            .until("an answer", Duration::ZERO, &[], |_| false)
            .expect_err("torn")
            .to_string();
        assert_eq!(waited, torn);
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: observation (woken long before its patience by its daemon's record, the run's word, a told counter and its console's halt cut across two writes).
    #[test]
    fn a_watch_is_woken_by_what_it_waits_for_long_before_its_patience() {
        // State transition: each event said at the watch's own first look,
        // which finds it not yet -- so that only the kernel's word that it
        // came can end the watch before its patience: its daemon's record,
        // the run lending the line, a counter it was told to listen to, and
        // a halt its console says in two writes, each made at a look and
        // waking the next. Oracle: each watch ends long before its
        // patience, on that event.
        let temporary = directory("woken");
        let at = temporary.path();
        let (line, transcript) = heard(at, "gw", "", StandIn::running());
        let patience = Timeout::Boot.duration();
        let mut looks = 0;
        let began = Instant::now();
        line.until("its answer", patience, &[], |said| {
            looks += 1;
            if looks == 1 {
                say(&transcript, &["TESTD ok a:b [x]"]);
            }
            said.contains("a:b")
        })
        .expect("its answer");
        assert!(began.elapsed() < patience && looks == 2, "{looks}");
        let (mut looks, began) = (0, Instant::now());
        line.until("its lending", patience, &[], |_| {
            looks += 1;
            let lent = line.lent();
            line.lend();
            lent
        })
        .expect("lent");
        assert!(began.elapsed() < patience && looks == 2, "{looks}");
        let word = std::fs::File::from(
            atomos_syscall::event::eventfd(0, atomos_syscall::event::EventfdFlags::NONBLOCK)
                .expect("a counter"),
        );
        let (mut looks, began) = (0, Instant::now());
        line.until("the test's end", patience, &[word.as_fd()], |_| {
            looks += 1;
            (&word).write_all(&1_u64.to_ne_bytes()).expect("told");
            looks == 2
        })
        .expect("over");
        assert!(began.elapsed() < patience && looks == 2, "{looks}");
        let serial = at.join("gw.serial.log");
        let pieces = ["[ 9.0] reboot: Sys", "tem halted\n"];
        let (mut looks, began) = (0, Instant::now());
        let why = line
            .until("an answer", patience, &[], |_| {
                looks += 1;
                if let Some(piece) = pieces.get(looks - 1) {
                    appended(&serial, piece);
                }
                false
            })
            .expect_err("halted")
            .to_string();
        // The halt is one once its line ends: the write that ends it, made
        // at the second look, wakes the watch, which reads it at the third.
        assert!(began.elapsed() < patience && looks == 3, "{looks}");
        assert!(why.starts_with("gw halted before an answer"), "{why}");
    }

    /// Verifies: REQ-TEST-851. Technique: boundary. Oracle: specification (a line its daemon does not read holds the one who says it no longer than its bound; a line cut there is said on no more).
    #[test]
    fn a_line_its_daemon_does_not_read_is_given_up_at_its_bound() {
        // Boundary of what a line takes before its reader reads, as the
        // pulls tell it ([`atomos_qemu::launch::Launched::tell_within`]): a
        // socket listened at and never read, told a line it has room for
        // with no time at all, then more than it buffers within a moment.
        // Oracle: the line that has room said whole without a wait; the
        // one cut at its bound said, and no line said after it, which its
        // daemon would read as the cut one's rest.
        let temporary = directory("unread");
        let at = temporary.path();
        let listener =
            std::os::unix::net::UnixListener::bind(at.join("gw.asked.sock")).expect("the line");
        let (line, _) = heard(at, "gw", "", StandIn::running());
        let taken = line.taken().expect("taken up");
        taken
            .launched()
            .tell_within("ask a:b", Duration::ZERO)
            .expect("room for it");
        taken.tell("ask c:d").expect("said whole");
        let cut = atomos_error::said(
            &taken
                .launched()
                .tell_within(&"x".repeat(1 << 23), A_MOMENT.saturating_mul(2))
                .expect_err("never read"),
        );
        assert!(
            cut.contains("its daemon did not read it within 0.2 s"),
            "{cut}"
        );
        let after = format!("{:#}", taken.tell("ask e:f").expect_err("cut before"));
        assert!(
            after.contains("a line said on it before was cut short at its bound"),
            "{after}"
        );
        let stream = accepted(&listener).expect("connected once");
        let heard: Vec<String> = std::io::BufReader::new(stream)
            .lines()
            .take(2)
            .map(|line| line.expect("a line"))
            .collect();
        assert_eq!(heard, ["ask a:b", "ask c:d"]);
    }

    /// Verifies: REQ-TEST-851. Technique: fault-injection. Oracle: specification (what the run reads of a machine it let go is the run's to say, not a failure of the pulls').
    #[test]
    fn a_torn_transcript_of_a_line_taken_back_ends_the_pulls_wait_quietly() {
        // Fault injection: the run let the line go -- its machine stopped,
        // its transcript torn -- while a pull's watch reads it. Oracle: the
        // watch ends as one whose wait is over; before the run let it go,
        // the same transcript fails it.
        let temporary = directory("letgo");
        let at = temporary.path();
        let (line, transcript) = heard(at, "gw", "", StandIn::running());
        std::fs::write(&transcript, "no record\n").expect("a record torn");
        line.lend();
        assert!(
            line.watch("an answer", Duration::ZERO, &[], |_| false)
                .is_err(),
            "torn while lent"
        );
        line.let_go();
        assert_eq!(
            line.watch("an answer", Duration::ZERO, &[], |_| false)
                .expect("over")
                .said(),
            ""
        );
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (a wait of the pulls' begun before the machine started is woken by the run's word that it lent the line, and follows the machine from then on).
    #[test]
    fn a_watch_begun_before_its_machine_started_is_woken_as_the_run_lends_the_line() {
        // State transition: the hub's pulls begin with the test, the
        // machine under test starting within it. The first look finds no
        // machine; the machine then starts and the run lends its line.
        // Oracle: the wait ends at the next look, long before its patience,
        // and a record said after it is read.
        let temporary = directory("unstarted");
        let at = temporary.path();
        let line = Arc::new(DaemonLine::default());
        let patience = Timeout::Boot.duration();
        let (mut looks, began) = (0, Instant::now());
        line.until("the reading of its line", patience, &[], |said| {
            looks += 1;
            if looks == 1 {
                assert_eq!(said, "", "nothing said before its start");
                taken_up(&line, at, "gw", "", StandIn::running());
                line.lend();
                return false;
            }
            line.lent()
        })
        .expect("lent");
        assert!(began.elapsed() < patience && looks == 2, "{looks}");
        let transcript = transcript_of(at, "gw");
        let said = line
            .until("its answer", patience, &[], |said| {
                if said.is_empty() {
                    say(&transcript, &["TESTD ok a:b [x]"]);
                }
                said.contains("a:b")
            })
            .expect("its answer");
        assert_eq!(said, "TESTD ok a:b [x]\n");
    }

    /// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (the rounds its pulls serve waited for within a round's time, each machine that did not say its round named, a stop or halt at once).
    #[test]
    fn the_rounds_the_pulls_serve_are_waited_for_within_a_round_s_time() {
        // Partition of the machines beside the hub that it pulls (the
        // coordinator's ruling on pullasks' finding 2): none, each said its
        // summary, one that did not within the time, two that did not, one
        // that halted, one whose QEMU ended, one that halted or stopped
        // after it said its summary -- alone, or beside one still in its
        // round -- one not started, and a hub whose own machine has not
        // started. Oracle: the wait's end, and which machine an error
        // names.
        let temporary = directory("served");
        let at = temporary.path();
        let qemu = StandIn::running();
        let gone = StandIn::ended();
        let (keeper, _) = heard(at, "keeper", "", qemu);
        keeper.served(Duration::ZERO).expect("none beside");
        let (files, files_said) = heard(at, "files", "", qemu);
        say(&files_said, &["TESTD summary 9 answered, 0 failed"]);
        let (desk, _) = heard(at, "desk", "[ 20.0] booted\n", qemu);
        // One not started: none of its round to wait for.
        keeper.pulls(vec![Arc::clone(&files), Arc::default()]);
        keeper
            .served(Timeout::Answer.duration())
            .expect("said its round");
        keeper.pulls(vec![Arc::clone(&files), Arc::clone(&desk)]);
        let unsaid = keeper
            .served(Duration::ZERO)
            .expect_err("desk did not say it")
            .to_string();
        assert!(
            unsaid.starts_with(
                "desk did not get as far as the summary of its round, pulled by keeper \
                 meanwhile in 0.0 s (its patience 0.0 s times its clock factor 1)\nits console \
                 said last:\n  [ 20.0] booted\n"
            ) && !unsaid.contains("\nand "),
            "{unsaid}"
        );
        let (router, _) = heard(at, "router", "[ 5.0] reboot: System halted\n", qemu);
        keeper.pulls(vec![Arc::clone(&desk), router]);
        let began = Instant::now();
        let halted = keeper
            .served(Timeout::Boot.duration())
            .expect_err("router halted")
            .to_string();
        assert!(began.elapsed() < Timeout::Boot.duration());
        assert!(
            halted.starts_with(
                "router halted before the summary of its round, pulled by keeper meanwhile"
            ),
            "{halted}"
        );
        let (stopped, _) = heard(at, "printer", "", gone);
        keeper.pulls(vec![stopped]);
        let stop = keeper
            .served(Timeout::Boot.duration())
            .expect_err("its QEMU ended")
            .to_string();
        assert!(
            stop.starts_with("printer stopped (exit status: 0) before the summary of its round"),
            "{stop}"
        );
        // Its summary said, then halted or stopped: the round it served is
        // said, whatever came after.
        let (nas, nas_said) = heard(at, "nas", "[ 5.0] reboot: System halted\n", qemu);
        say(&nas_said, &["TESTD summary 9 answered, 0 failed"]);
        let (printed, printed_said) = heard(at, "printed", "", gone);
        say(&printed_said, &["TESTD summary 3 answered, 0 failed"]);
        keeper.pulls(vec![nas, printed]);
        keeper
            .served(Duration::ZERO)
            .expect("each said its summary before it halted or stopped");
        // Its summary said, then halted or stopped, beside one still in its
        // round: only that one is waited for, and named, and none of the
        // others' ends ends the wait.
        let (halting, halting_said) = heard(at, "halting", "", qemu);
        say(&halting_said, &["TESTD summary 9 answered, 0 failed"]);
        appended(
            &at.join("halting.serial.log"),
            "[ 9.0] reboot: System halted\n",
        );
        let (stopping, stopping_said) = heard(at, "stopping", "", gone);
        say(&stopping_said, &["TESTD summary 3 answered, 0 failed"]);
        let (late, late_said) = heard(at, "late", "", qemu);
        keeper.pulls(vec![halting, stopping, Arc::clone(&late)]);
        let waited = keeper
            .served(Duration::ZERO)
            .expect_err("late has not said it")
            .to_string();
        assert!(
            waited.starts_with(
                "late did not get as far as the summary of its round, pulled by keeper meanwhile"
            ) && !waited.contains("halting")
                && !waited.contains("stopping"),
            "{waited}"
        );
        say(&late_said, &["TESTD summary 1 answered, 0 failed"]);
        keeper
            .served(Timeout::Answer.duration())
            .expect("late said its summary at last");
        // Two that did not say it, each named; and a hub of no machine yet.
        let (other, _) = heard(at, "other", "", qemu);
        let unstarted = DaemonLine::default();
        unstarted.pulls(vec![desk, other]);
        let both = unstarted
            .served(Duration::ZERO)
            .expect_err("neither said it")
            .to_string();
        assert!(
            both.starts_with(
                "desk did not get as far as the summary of its round, pulled by its hub meanwhile"
            ) && both.contains("\nand other did not get as far"),
            "{both}"
        );
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (of two machines beside the hub, one silent and one busy -- its round said, saying lines and working on -- the wait ends at the silent one's own patience, its clock factor times a round's time, neither the busy one's nor the least of both, and names it with its patience and its factor).
    #[test]
    fn the_silent_one_beside_a_busy_one_is_waited_for_by_its_own_clock() {
        // State transition: a machine that said its round and works on,
        // saying a line a hundred times a second, beside a silent one --
        // each on the real clock and the virtual one in turn. Oracle: the
        // clock -- the wait no shorter than the silent one's own factor
        // times the patience, and, where the busy one's factor is the
        // larger, shorter than the busy one's -- and the message naming the
        // silent one alone, with its patience and its factor.
        let patience = A_MOMENT;
        for (silent_on, busy_on) in [(Clock::Real, Clock::Virtual), (Clock::Virtual, Clock::Real)] {
            let temporary = directory("ownclock");
            let at = temporary.path();
            let (busy, silent) = (
                Arc::new(DaemonLine::default()),
                Arc::new(DaemonLine::default()),
            );
            taken_up_on(&busy, (at, "busy"), "", (StandIn::Busy, busy_on));
            say(
                &transcript_of(at, "busy"),
                &["TESTD summary 9 answered, 0 failed"],
            );
            taken_up_on(
                &silent,
                (at, "silent"),
                "[ 1.0] booting\n",
                (StandIn::running(), silent_on),
            );
            let keeper = DaemonLine::default();
            keeper.pulls(vec![busy, silent]);
            let began = Instant::now();
            let unsaid = keeper
                .served(patience)
                .expect_err("the silent one did not say its round")
                .to_string();
            let took = began.elapsed();
            let own = patience.saturating_mul(silent_on.slower());
            assert!(
                took >= own && took < Timeout::Answer.duration(),
                "silent on {silent_on:?}: {took:?}"
            );
            if busy_on.slower() > silent_on.slower() {
                assert!(
                    took < patience.saturating_mul(busy_on.slower()),
                    "the busy one's patience waited: {took:?}"
                );
            }
            assert!(
                unsaid.starts_with(&format!(
                    "silent did not get as far as the summary of its round, pulled by its hub \
                     meanwhile in {} (its patience 0.1 s times its clock factor {})\nits \
                     console said last:\n  [ 1.0] booting\n",
                    atomos_output::duration(own),
                    silent_on.slower()
                )) && !unsaid.contains("busy did not"),
                "{unsaid}"
            );
        }
    }

    /// Verifies: REQ-TEST-851. Technique: fault-injection. Oracle: specification (a machine beside the hub whose QEMU ended is said as the run's own watch says it: how it ended and what QEMU said).
    #[test]
    fn a_stop_beside_the_hub_is_said_with_how_its_qemu_ended_and_what_qemu_said() {
        // Fault injection: the QEMU of a machine the hub pulls ends before
        // it said its round. Oracle: the error the run's own watch gives
        // (`qemu::gone`): its exit status, and QEMU's last words from its
        // log.
        let temporary = directory("stop");
        let at = temporary.path();
        std::fs::write(
            at.join("files.qemu.log"),
            "qemu: terminating on signal 15\n",
        )
        .expect("QEMU's log");
        let (files, _) = heard(at, "files", "", StandIn::ended());
        let keeper = DaemonLine::default();
        keeper.pulls(vec![files]);
        let stopped = keeper
            .served(Timeout::Answer.duration())
            .expect_err("its QEMU ended")
            .to_string();
        assert!(
            stopped.starts_with(
                "files stopped (exit status: 0) before the summary of its round, pulled by its \
                 hub meanwhile\nQEMU said:\n  qemu: terminating on signal 15\n"
            ),
            "{stopped}"
        );
    }

    /// Verifies: REQ-TEST-851. Technique: fault-injection. Oracle: specification (a machine beside the hub that stops mid-record is named by its stop, the record its stop cut said with it, never a torn transcript of the pulls').
    #[test]
    fn a_stop_beside_the_hub_mid_record_is_said_as_its_stop() {
        // Fault injection: the QEMU of a machine the hub pulls ends in the
        // middle of a record of its daemon's, beside a machine still in its
        // round. Oracle: the watch ends at once, naming the one that
        // stopped as the run's own watch names it, the record cut said
        // with it -- not as a transcript the pulls could not read.
        let temporary = directory("midrecord");
        let at = temporary.path();
        let (files, transcript) = heard(at, "files", "", StandIn::ended());
        std::fs::write(
            &transcript,
            atomos_test_world::transcript::record(1, "TESTD booted") + "2 13 TESTD summ",
        )
        .expect("a record cut");
        let (late, _) = heard(at, "late", "", StandIn::running());
        let keeper = DaemonLine::default();
        keeper.pulls(vec![late, files]);
        let began = Instant::now();
        let stopped = keeper
            .served(Timeout::Boot.duration())
            .expect_err("its QEMU ended")
            .to_string();
        assert!(began.elapsed() < Timeout::Boot.duration());
        assert!(
            stopped.starts_with(
                "files stopped (exit status: 0) before the summary of its round, pulled by its \
                 hub meanwhile"
            ) && stopped.contains(&transcript.display().to_string())
                && !stopped.contains("late"),
            "{stopped}"
        );
    }

    /// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (a line taken up where the machine has one, shared, on the machine the run launched; none otherwise).
    #[test]
    fn a_line_is_taken_up_as_its_machine_starts_where_it_has_one() {
        // Partition of a machine started: no line, and a line. Oracle: the
        // same line taken up -- reading what the machine's daemon says on
        // its transcript, from where this start began -- or none; and the
        // machine shared with the run that launched it, never another's.
        let temporary = directory("taken");
        let at = temporary.path();
        let transcript = transcript_of(at, "keeper");
        // An earlier start's record, then this start's, each numbered from
        // the first, as the daemon numbers each start's.
        let earlier = atomos_test_world::transcript::record(1, "TESTD booted 1");
        std::fs::write(
            &transcript,
            earlier.clone() + &atomos_test_world::transcript::record(1, "TESTD booted 2"),
        )
        .expect("written");
        let from = u64::try_from(earlier.len()).expect("a length");
        let launched = Arc::new(launched_beside(
            at,
            "keeper",
            StandIn::running().spawned(&at.join("keeper.serial.log")),
        ));
        let started = |asked| {
            DaemonLine::taken_by(
                asked,
                ("keeper", Clock::Real),
                &launched,
                &(transcript.clone(), from),
            )
        };
        let line = Arc::new(DaemonLine::default());
        assert!(started(None).is_none());
        assert!(line.taken().is_none());
        let up = started(Some(&line)).expect("a line");
        assert!(Arc::ptr_eq(&up, &line));
        assert_eq!(line.said().expect("read whole"), "TESTD booted 2\n");
        assert_eq!(Arc::strong_count(&launched), 2, "the run's machine, shared");
    }
}
