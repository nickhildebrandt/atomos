// SPDX-License-Identifier: Apache-2.0

//! A machine's line to its daemon as everything that asks the machine
//! shares it (Q-454): the run, and -- where the machine under test is the
//! backup hub of machines booted beside it -- the hub's pulls
//! ([`super::pulling`]), from a thread of their own. QEMU's port takes one
//! connection, [`Line`]'s, and what the daemon says is read on that line's
//! log alone, by that line, whoever asks.
//!
//! Whose turn it is on the line ([`Turn`]): the run's, until it lends the
//! line to the hub's pulls once it has read the machine's round
//! ([`super::qemu::Running::lend`]), and the run's again, for good, once
//! the prober has asked what it asks and each machine beside it that the
//! machine pulls has said its own round
//! ([`super::qemu::Running::pulls_served`]), or at the run's next word or
//! act on the machine, whichever is first
//! ([`super::qemu::Running::take_back`]) -- the one ask under way answered
//! before the run goes on, within an ask's time. Nothing the run asks waits
//! behind more than the one pull under way, no pull's answer stands in what
//! the run reads of the machine, and nothing is asked of a machine the run
//! disturbs.
//!
//! What the pulls wait for they wait for on the kernel's word, as the run
//! does ([`super::qemu`]): every console and daemon's line of the machines
//! followed watched by one inotify descriptor, each one's QEMU by a
//! duplicate of its pidfd, and the run's word that the turn changed, and
//! the test's that it is over, by counters (`eventfd(2)`) -- never by a
//! look again after a pause.

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Error, anyhow, bail};
use atomos_qemu::machine::Port;
use atomos_qemu::serial::{Log, read_away};
use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll_until};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::process::waitid_pidfd;
use atomos_syscall_process::process::WaitIdOptions;

use super::daemon_line::Line;
use super::qemu::{Clock, HALTED, Qemu, Watched, gone, last_words};
use super::report;

/// A machine's line to its daemon (docs/boot/testd.md, "Asked on its
/// line"), shared by everything that asks the machine -- the run, and the
/// hub's pulls beside it -- each line said whole before the next. Nothing
/// until the machine starts and takes it up ([`Self::taken_up`]).
#[derive(Debug, Default)]
pub(crate) struct DaemonLine {
    taken: Mutex<Option<Arc<Taken>>>,
    turn: Mutex<Turn>,
    turned: Condvar,
    /// The run's word that the turn changed, to a wait of the pulls': a
    /// counter, made by the first such wait.
    word: Mutex<Option<File>>,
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
/// line, its log, the machine's console's log, QEMU's own log, its QEMU,
/// and how much slower than the host's its clock runs.
#[derive(Debug)]
pub(crate) struct Taken {
    name: String,
    line: Mutex<Line>,
    log: PathBuf,
    serial: PathBuf,
    /// QEMU's own log of what it said.
    errors: PathBuf,
    /// A duplicate of its QEMU's pidfd, readable once QEMU has ended.
    qemu: OwnedFd,
    slower: u32,
}

impl Taken {
    /// The line `line` of the machine `name`, its console's log `serial`,
    /// QEMU's own log `errors`, its QEMU `qemu`'s pidfd, held by a
    /// duplicate, on `clock`.
    ///
    /// # Errors
    ///
    /// The pidfd cannot be duplicated.
    pub(crate) fn new(
        (name, clock): (&str, Clock),
        line: Line,
        (serial, errors): (&Path, &Path),
        qemu: BorrowedFd<'_>,
    ) -> Result<Self, Error> {
        Ok(Self {
            name: name.to_owned(),
            log: line.log().to_owned(),
            line: Mutex::new(line),
            serial: serial.to_owned(),
            errors: errors.to_owned(),
            qemu: qemu
                .try_clone_to_owned()
                .map_err(failed("holding the QEMU of", name))?,
            slower: clock.slower(),
        })
    }

    /// The line: a holder that panicked held a line said whole or not at
    /// all, which the next says on.
    pub(crate) fn line(&self) -> MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether its QEMU has ended.
    ///
    /// # Errors
    ///
    /// What the kernel answered to `poll(2)`.
    fn ended(&self) -> Result<bool, Error> {
        let mut asked = [PollFd::new(&self.qemu, PollFlags::IN)];
        let ready = poll_until(&mut asked, Some(Instant::now()))
            .map_err(failed("asking after the end of the QEMU of", &self.name))?;
        Ok(ready > 0)
    }

    /// Its QEMU as a watch finds it: going on, or ended -- how, where the
    /// run has not reaped it yet, as the wait leaves it for the run to reap
    /// (`WNOWAIT`).
    ///
    /// # Errors
    ///
    /// As [`Self::ended`].
    fn qemu(&self) -> Result<Qemu, Error> {
        if !self.ended()? {
            return Ok(Qemu::Runs);
        }
        let how = waitid_pidfd(
            &self.qemu,
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        );
        // Reaped by the run already: how it ended is the run's to say.
        Ok(Qemu::Ended(how.ok().flatten()))
    }

    /// Everything its daemon has said so far, read as the run reads it
    /// ([`Line::said`]).
    ///
    /// # Errors
    ///
    /// As [`Line::said`].
    fn said(&self) -> Result<String, Error> {
        let ended = self.ended()?;
        self.line().said(&self.name, ended)
    }

    /// What it said last on its console and its daemon on its line, and
    /// where all of each is, for why a wait ended without what it waited
    /// for.
    fn last_words(&self) -> String {
        let console =
            String::from_utf8_lossy(&std::fs::read(&self.serial).unwrap_or_default()).into_owned();
        last_words(
            (&console, &self.serial),
            Some((&self.line().whole(), &self.log)),
        )
    }
}

impl DaemonLine {
    /// The line `asked`, where the machine has one, taken up by the machine
    /// `name` as it started in `directory`, the run's, where its QEMU was
    /// given `port` for it: connected at once, by a thread of its own
    /// ([`Line::connected`]) -- its socket listens from before QEMU starts,
    /// and the daemon's first word waits for it -- beside its console's
    /// log `serial`, QEMU's own log `errors` and its QEMU `qemu`, on
    /// `clock`. The line, shared with
    /// what asks on it; none where the machine has no line or no port for
    /// it.
    ///
    /// # Errors
    ///
    /// As [`Line::connected`] and [`Taken::new`].
    pub(super) fn taken_by(
        asked: Option<&Arc<Self>>,
        (name, clock): (&str, Clock),
        (directory, port): (&Path, Option<&Port>),
        (serial, errors, qemu): (&Path, &Path, BorrowedFd<'_>),
    ) -> Result<Option<Arc<Self>>, Error> {
        let Some((asked, (socket, log))) =
            asked.zip(port.and_then(|port| Some((port.socket()?.to_owned(), port.log.clone()?))))
        else {
            return Ok(None);
        };
        let line = Line::connected(directory, socket, log)?;
        asked.taken_up(Taken::new((name, clock), line, (serial, errors), qemu)?);
        Ok(Some(Arc::clone(asked)))
    }

    /// The line, taken up by its machine as it started.
    pub(crate) fn taken_up(&self, taken: Taken) {
        *lock(&self.taken) = Some(Arc::new(taken));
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
    /// summary on its line -- each a round of claims, its `backup:` claims
    /// among them, which wait for what the pulls bring -- or `patience`, a
    /// round's time, is over on its clock: woken by what each says, on its
    /// console and its line, and by its QEMU's end.
    ///
    /// # Errors
    ///
    /// A machine beside it stopped or halted, or `patience` was over first:
    /// each that has not said its summary, with what it said last. Or what
    /// one's daemon said cannot be read ([`Line::said`]), or the kernel
    /// refused the wait.
    pub(super) fn served(&self, patience: Duration) -> Result<(), Error> {
        let beside: Vec<Arc<Taken>> = lock(&self.beside)
            .iter()
            .filter_map(|line| line.taken())
            .collect();
        let (hub, slower) = self.taken().map_or_else(
            || (String::from("its hub"), 1),
            |taken| (taken.name.clone(), taken.slower),
        );
        let waiting_for = format!("the summary of its round, pulled by {hub} meanwhile");
        let waited = patience.saturating_mul(slower);
        let deadline = Instant::now().checked_add(waited);
        let mut followed = Followed::of(&beside)?;
        loop {
            // What each said first: a summary said is the round served,
            // whatever came after it.
            let mut unsaid = Vec::new();
            for taken in &beside {
                if !report::summed_up(&taken.said()?, "TESTD ") {
                    unsaid.push(taken);
                }
            }
            if unsaid.is_empty() {
                return Ok(());
            }
            followed.going_on(&waiting_for)?;
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                let unsaid: Vec<String> = unsaid
                    .iter()
                    .map(|taken| {
                        format!(
                            "{} did not get as far as {waiting_for} in {}{}",
                            taken.name,
                            atomos_output::duration(waited),
                            taken.last_words()
                        )
                    })
                    .collect();
                return Err(anyhow!("{}", unsaid.join("\nand ")));
            }
            followed.wait(&[], deadline)?;
        }
    }

    /// Whose turn it is: a holder that panicked left a turn whole, which
    /// the next goes on from.
    fn turn(&self) -> MutexGuard<'_, Turn> {
        lock(&self.turn)
    }

    /// The turn `to`, the run's word for a wait of the pulls' said with it.
    fn turned_to(&self, turn: &mut MutexGuard<'_, Turn>, to: Turn) {
        **turn = to;
        if let Some(word) = lock(&self.word).as_ref() {
            // A counter's word is lost only where it is past its bound,
            // which one more is not.
            let _ = (&*word).write_all(&1_u64.to_ne_bytes());
        }
    }

    /// The run's word that the turn changed, as a wait of the pulls' listens
    /// to it: made by the first.
    ///
    /// # Errors
    ///
    /// The counter cannot be made or held twice.
    fn word(&self) -> Result<OwnedFd, Error> {
        let mut word = lock(&self.word);
        let made = match word.take() {
            Some(made) => made,
            None => File::from(
                eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
                    .context("making the run's word that the turn changed")?,
            ),
        };
        let held = made.as_fd().try_clone_to_owned();
        *word = Some(made);
        held.context("holding the run's word that the turn changed")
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
    /// under way, where there is one, is answered, or `patience` -- the time
    /// an ask is given -- is over. A line never lent is the run's already,
    /// and is lent all the same once the run has read the round: a word the
    /// run says to the machine before then takes nothing from the pulls.
    #[expect(
        clippy::disallowed_methods,
        reason = "the product's own bound: the run waits for the ask under way to be answered within the patience its caller gives an ask, UNANSWERED on the machine's clock, or for a change before it"
    )]
    pub(crate) fn take_back(&self, patience: Duration) {
        let mut turn = self.turn();
        if *turn == Turn::TheRun {
            return;
        }
        if matches!(*turn, Turn::Asking | Turn::TakingBack) {
            *turn = Turn::TakingBack;
            turn = self
                .turned
                .wait_timeout_while(turn, patience, |turn| *turn == Turn::TakingBack)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        self.for_good(turn);
    }

    /// The line the run's again, for good, at once: the ask under way,
    /// where there is one, given up unanswered -- as its machine is
    /// stopped, which no ask outlives, and no pull's watch of it then fails
    /// for its stop.
    pub(crate) fn let_go(&self) {
        self.for_good(self.turn());
    }

    /// The line the run's for good from `turn` on, the pulls' waits told.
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
    /// started, or as [`Line::tell`].
    pub(crate) fn ask(&self, line: &str) -> Result<(), Error> {
        {
            let mut turn = self.turn();
            if *turn != Turn::Lent {
                bail!(
                    "{line:?} is not the pulls' to ask now: the line is the run's, or an ask is \
                     under way"
                );
            }
            *turn = Turn::Asking;
        }
        // Said with the turn free, so that the run's take-back waits for
        // this ask within its patience however long the saying takes; an
        // ask not said is no ask under way.
        let Some(taken) = self.taken() else {
            self.answered();
            bail!("no line to its daemon yet: its machine has not started");
        };
        let said = taken.line().tell(&taken.name, line);
        said.inspect_err(|_| self.answered())
    }

    /// The ask under way answered, or given up: the line the pulls' again,
    /// or the run's where it is taking it back.
    pub(crate) fn answered(&self) {
        let mut turn = self.turn();
        *turn = match *turn {
            Turn::Asking => Turn::Lent,
            Turn::TakingBack => Turn::TakenBack,
            other => other,
        };
        self.turned.notify_all();
    }

    /// Everything its machine's daemon said on it so far, read as the run
    /// reads it: nothing before the machine started.
    ///
    /// # Errors
    ///
    /// As [`Line::said`].
    pub(crate) fn said(&self) -> Result<String, Error> {
        self.taken()
            .map_or_else(|| Ok(String::new()), |taken| taken.said())
    }

    /// Wait until `enough` is true of what its machine's daemon said, or
    /// `patience` is over on its clock: everything it said, however the
    /// wait ended. Looked at again each time its console or its daemon's
    /// line is written, its QEMU ends, the run says the turn changed, or
    /// one of `told` -- counters, set not to block -- says something.
    ///
    /// # Errors
    ///
    /// Its machine stopped, or halted -- a failed unit's
    /// `FailureAction=halt` -- before `waiting_for`, as the run's own watch
    /// of it ends; or as [`Self::said`]; or the kernel refused the wait.
    pub(crate) fn watch(
        &self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        mut enough: impl FnMut(&str) -> bool,
    ) -> Result<Watched, Error> {
        let word = self.word()?;
        let taken = self.taken();
        let slower = taken.as_ref().map_or(1, |taken| taken.slower);
        let deadline = Instant::now().checked_add(patience.saturating_mul(slower));
        let mut followed = Followed::of(taken.as_slice())?;
        let told: Vec<BorrowedFd<'_>> = told.iter().copied().chain([word.as_fd()]).collect();
        loop {
            let said = self.said()?;
            if enough(&said) {
                return Ok(Watched::Enough(said));
            }
            followed.going_on(waiting_for)?;
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Ok(Watched::Waited(said));
            }
            followed.wait(&told, deadline)?;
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
                let Some(taken) = self.taken() else {
                    bail!("its machine did not start before {waiting_for}");
                };
                bail!(
                    "{} did not get as far as {waiting_for} in {}{}",
                    taken.name,
                    atomos_output::duration(patience.saturating_mul(taken.slower)),
                    taken.last_words()
                )
            }
        }
    }
}

/// What `mutex` holds: a holder that panicked left it whole, which the next
/// goes on from.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The error of `doing` what is said of `what`, its cause beneath it: made
/// only where the call failed, and named before it is made, so that naming it
/// costs nothing where it did not.
fn failed<'a, E: Into<Error>>(
    doing: &'a str,
    what: impl std::fmt::Display + 'a,
) -> impl FnOnce(E) -> Error + 'a {
    move |error| error.into().context(format!("{doing} {what}"))
}

/// Machines followed from outside the run that started them: one watch of
/// every one's console and daemon's line, made before the first look, and
/// each one's console, read on from where it was.
struct Followed {
    watch: OwnedFd,
    machines: Vec<(Arc<Taken>, Log)>,
}

impl Followed {
    /// `machines`, followed from now on.
    ///
    /// # Errors
    ///
    /// The kernel refused the watch, or a console's log cannot be read.
    fn of(machines: &[Arc<Taken>]) -> Result<Self, Error> {
        let watch = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .context("watching the machines' lines")?;
        let mut followed = Vec::with_capacity(machines.len());
        for taken in machines {
            for log in [&taken.serial, &taken.log] {
                // Made before QEMU starts; where it is not -- a stand-in's
                // -- made empty, as QEMU appends to it.
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(log)
                    .and_then(|_| Ok(inotify::add_watch(&watch, log, WatchFlags::MODIFY)?))
                    .map_err(failed("watching", log.display()))?;
            }
            let console = Log::followed(&taken.serial)
                .map_err(failed("following", taken.serial.display()))?;
            followed.push((Arc::clone(taken), console));
        }
        Ok(Self {
            watch,
            machines: followed,
        })
    }

    /// That every machine followed goes on, as the run's own watch of a
    /// machine judges it ([`gone`]): none's QEMU ended, and none's kernel
    /// said it halted.
    ///
    /// # Errors
    ///
    /// One stopped or halted before `waiting_for`, with how and what it said
    /// last; or a console's log cannot be read.
    fn going_on(&mut self, waiting_for: &str) -> Result<(), Error> {
        for (taken, console) in &mut self.machines {
            console
                .read()
                .map_err(failed("reading", taken.serial.display()))?;
            gone(
                (&taken.name, waiting_for),
                (taken.qemu()?, &taken.errors),
                console.text().contains(HALTED),
                || taken.last_words(),
            )?;
        }
        Ok(())
    }

    /// Until one of the machines' consoles or daemons' lines is written,
    /// one's QEMU ends, one of `told` says something, or `deadline` comes
    /// -- never, for none -- blocked in one `poll(2)` on them all: what was
    /// said read away.
    ///
    /// # Errors
    ///
    /// What the kernel answered to `poll(2)` or to a read.
    fn wait(&mut self, told: &[BorrowedFd<'_>], deadline: Option<Instant>) -> Result<(), Error> {
        let mut asked: Vec<PollFd<'_>> = std::iter::once(PollFd::new(&self.watch, PollFlags::IN))
            .chain(told.iter().map(|told| PollFd::new(told, PollFlags::IN)))
            .chain(
                self.machines
                    .iter()
                    .map(|(taken, _)| PollFd::new(&taken.qemu, PollFlags::IN)),
            )
            .collect();
        poll_until(&mut asked, deadline).context("waiting for the machines' lines")?;
        let ready: Vec<bool> = asked
            .iter()
            .map(|asked| !asked.revents().is_empty())
            .collect();
        drop(asked);
        for (ready, said) in ready
            .iter()
            .zip(std::iter::once(self.watch.as_fd()).chain(told.iter().copied()))
        {
            if *ready {
                read_away(said).context("reading away what the machines said")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::os::fd::AsFd as _;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use atomos_qemu::machine::Hypervisor;
    use atomos_testkit::timeout::Timeout;

    use super::super::daemon_line::Line;
    use super::super::daemon_line::tests::{say, unconnected};
    use super::super::qemu::Clock;
    use super::super::qemu::tests::stand_in_qemu;
    use super::{DaemonLine, Taken, Turn};

    /// `line`, taken up by the machine `name` in `at` as its start takes it
    /// up: beside its console `<name>.serial.log`, which says `console`, and
    /// its QEMU `qemu`.
    fn taken_up(
        line: &DaemonLine,
        at: &Path,
        (name, said): (&str, Line),
        console: &str,
        qemu: &Hypervisor,
    ) {
        let serial = at.join(format!("{name}.serial.log"));
        std::fs::write(&serial, console).expect("its console");
        let errors = at.join(format!("{name}.qemu.log"));
        line.taken_up(
            Taken::new((name, Clock::Real), said, (&serial, &errors), qemu.as_fd()).expect("held"),
        );
    }

    /// The line of the machine `name` in `at`, as [`taken_up`] takes it up,
    /// `line`, its console saying `console`.
    pub(in crate::testing) fn taken(
        at: &Path,
        name: &str,
        (line, console): (Line, &str),
        qemu: &Hypervisor,
    ) -> Arc<DaemonLine> {
        let taken = Arc::new(DaemonLine::default());
        taken_up(&taken, at, (name, line), console, qemu);
        taken
    }

    /// The line of the machine `name` in `at`, as [`taken`] takes it up,
    /// read from its log `<name>.testd.log` and never told: the line, and
    /// its log.
    pub(in crate::testing) fn heard(
        at: &Path,
        name: &str,
        console: &str,
        qemu: &Hypervisor,
    ) -> (Arc<DaemonLine>, PathBuf) {
        let log = at.join(format!("{name}.testd.log"));
        (
            taken(at, name, (unconnected(log.clone()), console), qemu),
            log,
        )
    }

    /// `said` appended to the log at `path`, as QEMU appends what the
    /// machine says.
    fn appended(path: &Path, said: &str) {
        std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .and_then(|mut log| log.write_all(said.as_bytes()))
            .expect("said");
    }

    /// A QEMU that has ended, held by its pidfd as one that runs is.
    fn ended_qemu() -> Hypervisor {
        let mut qemu = stand_in_qemu();
        qemu.stopped();
        qemu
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
        // each ask said whole on the one connection; the take-back waiting
        // for the answer to the ask under way.
        let temporary = directory("turns");
        let at = temporary.path();
        let line = DaemonLine::default();
        assert_eq!(line.said().expect("nothing said"), "");
        assert_eq!(
            line.ask("ask").expect_err("not lent").to_string(),
            "\"ask\" is not the pulls' to ask now: the line is the run's, or an ask is under way"
        );
        // Lent before its machine started: an ask not said is no ask under
        // way, and the next may be.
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
        let socket = at.join("gw.asked.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
        let qemu = stand_in_qemu();
        let log = at.join("gw.testd.log");
        let line = Arc::new(line);
        taken_up(
            &line,
            at,
            (
                "gw",
                Line::connected(at, socket, log.clone()).expect("connecting"),
            ),
            "",
            &qemu,
        );
        // Lent once: lending again changes nothing.
        line.lend();
        assert!(line.lent() && *line.turn() == Turn::Lent);
        line.ask("ask a:b").expect("told");
        assert!(line.ask("ask c:d").is_err(), "an ask under way");
        line.answered();
        line.ask("ask c:d").expect("told on the same line");
        let (stream, _) = listener.accept().expect("connected once");
        let heard: Vec<String> = std::io::BufReader::new(stream)
            .lines()
            .take(2)
            .map(|line| line.expect("a line"))
            .collect();
        assert_eq!(heard, ["ask a:b", "ask c:d"]);
        say(&log, &["TESTD ok a:b [x]"]);
        assert_eq!(line.said().expect("read whole"), "TESTD ok a:b [x]\n");
        // The run takes the line back while "ask c:d" is under way: it waits
        // for its answer, and nothing is asked after.
        std::thread::scope(|scope| {
            let taking = scope.spawn(|| line.take_back(Timeout::Answer.duration()));
            let until = Instant::now() + Timeout::Answer.duration();
            while !line.taking_back() {
                assert!(Instant::now() < until, "never taking it back");
                std::thread::yield_now();
            }
            assert!(line.lent() && !line.taken_back());
            line.answered();
            taking.join().expect("taken back");
        });
        assert!(line.taken_back() && !line.lent());
        assert!(line.ask("ask e:f").is_err(), "the run's for good");
        // Taken back for good: lent no more, and taken back again as it is.
        line.lend();
        line.take_back(Duration::ZERO);
        assert!(line.taken_back());
    }

    /// Verifies: REQ-TEST-851. Technique: boundary. Oracle: specification (an ask unanswered given up after an ask's time; an answer with none under way changes no turn).
    #[test]
    fn an_ask_unanswered_is_given_up_by_the_run_once_an_ask_s_time_is_over() {
        // Boundary: the run takes the line back while an ask is under way
        // and its patience is over at once; an answer where no ask is under
        // way; and the line taken back before it was ever lent. Oracle: the
        // turn the line says after each.
        let line = DaemonLine::default();
        line.answered();
        assert!(!line.lent() && !line.taken_back());
        line.lend();
        line.answered();
        assert!(line.lent());
        *line.turn() = Turn::Asking;
        line.take_back(Duration::ZERO);
        assert!(line.taken_back());
        line.answered();
        assert!(line.taken_back());
        // Taken back before it was ever lent: the run's already, and lent
        // all the same once the run has read the round.
        let never = DaemonLine::default();
        never.take_back(Duration::ZERO);
        assert!(!never.taken_back() && !never.lent());
        never.lend();
        assert!(never.lent());
        // A second take-back while the first waits waits as well, and is
        // over with its own patience.
        let twice = DaemonLine::default();
        *twice.turn() = Turn::TakingBack;
        twice.take_back(Duration::ZERO);
        assert!(twice.taken_back());
    }

    /// Verifies: REQ-TEST-851. Technique: fault-injection. Oracle: specification (a failed call said by what it did, its cause beneath).
    #[test]
    fn a_failed_call_is_said_by_what_it_did_and_its_cause() {
        // Fault injection: a call's error, a kernel's and one said already.
        // Oracle: what was done and to what, then the cause.
        let refused = super::failed("reading", "/run/gw.serial.log")(std::io::Error::from(
            std::io::ErrorKind::NotFound,
        ));
        assert_eq!(
            format!("{refused:#}"),
            "reading /run/gw.serial.log: entity not found"
        );
        let said = super::failed("holding the QEMU of", "gw")(anyhow::anyhow!("no pidfd"));
        assert_eq!(format!("{said:#}"), "holding the QEMU of gw: no pidfd");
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
        // Fault injection: a line never connected -- its socket outside the
        // run's directory. Oracle: the ask refused, saying why, and the line
        // the pulls' to ask on again.
        let temporary = directory("refused");
        let at = temporary.path();
        let qemu = stand_in_qemu();
        let elsewhere = Line::connected(
            at,
            PathBuf::from("/elsewhere/asked.sock"),
            at.join("gw.testd.log"),
        )
        .expect("connecting");
        let line = taken(at, "gw", (elsewhere, ""), &qemu);
        line.lend();
        let refused = line
            .ask("ask a:b")
            .expect_err("never connected")
            .to_string();
        assert!(
            refused.starts_with("the line to gw's daemon at /elsewhere/asked.sock: "),
            "{refused}"
        );
        assert!(line.lent() && *line.turn() == Turn::Lent);
    }

    /// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (a watch ends on what it waits for, its patience, or at once on a stop or a halt, saying both lines).
    #[test]
    fn a_watch_ends_on_its_answer_or_its_patience_and_at_once_on_a_stop_or_a_halt() {
        // Partition of how the pulls' watch of a machine ends: what its
        // daemon said enough, its patience over, its QEMU ended, its kernel
        // halted -- the last two with a patience no test waits out. Oracle:
        // what it said, and the error naming the machine, what it waited
        // for, what each of its lines said last and where all of each is.
        let temporary = directory("watched");
        let at = temporary.path();
        let qemu = stand_in_qemu();
        let (line, log) = heard(at, "gw", "[ 1.0] booted\n", &qemu);
        say(&log, &["TESTD ok a:one [a:1]"]);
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
            log.display()
        );
        assert_eq!(
            line.until("a summary", Duration::ZERO, &[], |_| false)
                .expect_err("not said")
                .to_string(),
            format!("gw did not get as far as a summary in 0.0 s{last}")
        );
        // Its QEMU ended: given up at once.
        let gone = ended_qemu();
        let (stopped, _) = heard(at, "files", "", &gone);
        let began = Instant::now();
        let why = stopped
            .until("an answer", Timeout::Boot.duration(), &[], |_| false)
            .expect_err("stopped")
            .to_string();
        assert!(began.elapsed() < Timeout::Boot.duration());
        assert!(
            why.starts_with("files stopped before an answer\nall its console said is in "),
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
                "gw halted before an answer\nits console said last:\n  [ 1.0] booted\n  [ 9.0] \
                 reboot: System halted\nits daemon said last:\n  TESTD ok a:one [a:1]\nall its \
                 console said is in {}\nall its daemon said is in {}",
                serial.display(),
                log.display()
            )
        );
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: observation (woken long before its patience by its daemon's record, its console's halt cut across two writes, the run's word and a told counter).
    #[test]
    fn a_watch_is_woken_by_what_it_waits_for_long_before_its_patience() {
        // State transition: each event said by the watch's own first look,
        // which finds it not yet -- so that only the kernel's word that it
        // came can end the watch before its patience: its daemon's record,
        // the run lending the line, a counter it was told to listen to, and
        // a halt its console says in two writes, the second at the next
        // look. Oracle: each watch ends long before its patience, on that
        // event.
        let temporary = directory("woken");
        let at = temporary.path();
        let qemu = stand_in_qemu();
        let (line, log) = heard(at, "gw", "", &qemu);
        let patience = Timeout::Boot.duration();
        let mut looks = 0;
        let began = Instant::now();
        line.until("its answer", patience, &[], |said| {
            looks += 1;
            if looks == 1 {
                say(&log, &["TESTD ok a:b [x]"]);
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
            atomos_syscall::event::eventfd(
                0,
                atomos_syscall::event::EventfdFlags::CLOEXEC
                    | atomos_syscall::event::EventfdFlags::NONBLOCK,
            )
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
        let (mut looks, began) = (0, Instant::now());
        let why = line
            .until("an answer", patience, &[], |_| {
                looks += 1;
                appended(&serial, ["[ 9.0] reboot: Sys", "tem halted\n"][looks - 1]);
                false
            })
            .expect_err("halted");
        assert!(began.elapsed() < patience && looks == 2, "{looks}");
        assert!(why.to_string().starts_with("gw halted before an answer"));
    }

    /// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (the rounds its pulls serve waited for within a round's time, each machine that did not say its round named, a stop or halt at once).
    #[test]
    fn the_rounds_the_pulls_serve_are_waited_for_within_a_round_s_time() {
        // Partition of the machines beside the hub that it pulls (the
        // coordinator's ruling on pullasks' finding 2): none, each said its
        // summary, one that did not within the time, two that did not, one
        // that halted, one whose QEMU ended, one that halted or stopped
        // after it said its summary, one not started, and a hub whose own
        // machine has not started. Oracle: the wait's end, and which
        // machine an error names.
        let temporary = directory("served");
        let at = temporary.path();
        let qemu = stand_in_qemu();
        let (keeper, _) = heard(at, "keeper", "", &qemu);
        keeper.served(Duration::ZERO).expect("none beside");
        let (files, files_log) = heard(at, "files", "", &qemu);
        say(&files_log, &["TESTD summary 9 answered, 0 failed"]);
        let (desk, _) = heard(at, "desk", "[ 20.0] booted\n", &qemu);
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
                 meanwhile in 0.0 s\nits console said last:\n  [ 20.0] booted\n"
            ) && !unsaid.contains("\nand "),
            "{unsaid}"
        );
        let (router, _) = heard(at, "router", "[ 5.0] reboot: System halted\n", &qemu);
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
        let gone = ended_qemu();
        let (stopped, _) = heard(at, "printer", "", &gone);
        keeper.pulls(vec![stopped]);
        assert!(
            keeper
                .served(Timeout::Boot.duration())
                .expect_err("its QEMU ended")
                .to_string()
                .starts_with("printer stopped before the summary of its round")
        );
        // Its summary said, then halted or stopped: the round it served is
        // said, whatever came after.
        let (nas, nas_log) = heard(at, "nas", "[ 5.0] reboot: System halted\n", &qemu);
        say(&nas_log, &["TESTD summary 9 answered, 0 failed"]);
        let (printed, printed_log) = heard(at, "printed", "", &gone);
        say(&printed_log, &["TESTD summary 3 answered, 0 failed"]);
        keeper.pulls(vec![nas, printed]);
        keeper
            .served(Duration::ZERO)
            .expect("each said its summary before it halted or stopped");
        // Two that did not say it, each named; and a hub of no machine yet.
        let (other, _) = heard(at, "other", "", &qemu);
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

    /// Verifies: REQ-TEST-851. Technique: fault-injection. Oracle: specification (a machine beside the hub whose QEMU ended is said as the run's own watch says it: how it ended and what QEMU said).
    #[test]
    fn a_stop_beside_the_hub_is_said_with_how_its_qemu_ended_and_what_qemu_said() {
        // Fault injection: the QEMU of a machine the hub pulls ends before
        // it said its round, not reaped by the run yet. Oracle: the error
        // the run's own watch would give (`qemu::gone`): its exit status,
        // and QEMU's last words from its log.
        let temporary = directory("stop");
        let at = temporary.path();
        let exited = atomos_qemu::machine::Hypervisor::adopted(
            atomos_testkit::run::command("true")
                .spawn()
                .expect("true runs"),
        )
        .expect("held by its pidfd");
        assert!(
            atomos_syscall::process::pidfd_ended_by(
                exited.as_fd(),
                Instant::now() + Timeout::Answer.duration()
            )
            .expect("waited"),
            "true ended"
        );
        std::fs::write(
            at.join("files.qemu.log"),
            "qemu: terminating on signal 15\n",
        )
        .expect("QEMU's log");
        let (files, _) = heard(at, "files", "", &exited);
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

    /// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (a line taken up where the machine has one and a port with a log, connected and shared; none otherwise).
    #[test]
    fn a_line_is_taken_up_as_its_machine_starts_where_it_has_one_and_a_port() {
        // Partition of a machine started: no line, a line and no port for
        // it, a line and a port that logs nothing, a line and its port, and
        // a run's directory that cannot be opened. Oracle: the same line
        // taken up -- connected to its port's socket, reading what the
        // machine's daemon says -- or none, and the directory said.
        let temporary = directory("taken");
        let at = temporary.path();
        let qemu = stand_in_qemu();
        let serial = at.join("keeper.serial.log");
        let log = at.join("keeper.testd.log");
        say(&log, &["TESTD booted 1"]);
        let socket = at.join("keeper.asked.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
        let port = |log: Option<PathBuf>| atomos_qemu::machine::Port {
            name: "de.ts13.atomos.testd".to_owned(),
            end: atomos_qemu::machine::End::Socket(socket.clone()),
            log,
        };
        let line = Arc::new(DaemonLine::default());
        let started = |asked, (directory, port): (&Path, Option<&atomos_qemu::machine::Port>)| {
            DaemonLine::taken_by(
                asked,
                ("keeper", Clock::Real),
                (directory, port),
                (&serial, &at.join("keeper.qemu.log"), qemu.as_fd()),
            )
        };
        let logged = port(Some(log.clone()));
        assert!(started(None, (at, Some(&logged))).expect("none").is_none());
        assert!(started(Some(&line), (at, None)).expect("none").is_none());
        assert!(
            started(Some(&line), (at, Some(&port(None))))
                .expect("none")
                .is_none()
        );
        assert!(line.taken().is_none());
        let up = started(Some(&line), (at, Some(&logged)))
            .expect("taken up")
            .expect("a line");
        assert!(Arc::ptr_eq(&up, &line));
        assert_eq!(line.said().expect("read whole"), "TESTD booted 1\n");
        let (stream, _) = listener.accept().expect("connected at once");
        drop(stream);
        let gone = at.join("gone");
        let refused = started(Some(&line), (&gone, Some(&logged))).expect_err("no directory");
        assert!(
            refused
                .to_string()
                .starts_with(&format!("opening {}", gone.display())),
            "{refused:?}"
        );
    }
}
