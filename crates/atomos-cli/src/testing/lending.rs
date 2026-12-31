// SPDX-License-Identifier: Apache-2.0

//! A machine's line to its daemon as everything that asks the machine
//! shares it (Q-454): the run, and -- where the machine under test is the
//! backup hub of machines booted beside it -- the hub's pulls
//! ([`super::pulling`]), from a thread of their own. The daemon is asked on
//! its line's socket, on one connection, [`Taken`]'s, and what it says is
//! read on its transcript alone (docs/boot/testd.md, "Its transcript"), by
//! the one reader the run reads it by ([`super::qemu::transcribed`]),
//! whoever asks.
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
//! does ([`super::qemu`]): every console and transcript of the machines
//! followed ([`atomos_qemu::serial::Log`], on the one watch of the file
//! system), each one's QEMU by its pidfd, and the run's word that the turn
//! changed, and the test's that it is over, by counters (`eventfd(2)`) --
//! all in one wait ([`atomos_qemu::serial::Log::until`]), never a look
//! again after a pause.

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Error, anyhow, bail};
use atomos_qemu::directory::Directory;
use atomos_qemu::serial::Log;
use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
use atomos_syscall::process::{pidfd_ended, waitid_pidfd};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::WaitIdOptions;

use super::qemu::{Clock, HALTED, Qemu, Watched, ended_as, gone, said_last, transcribed};
use super::report;

/// How long one wait of the pulls' that has no deadline of its own blocks
/// before it looks again: a day -- its events end it, and the asking ends
/// with the test, whose end is one of them.
const NO_DEADLINE: Duration = Duration::from_hours(24);

/// A machine's line to its daemon (docs/boot/testd.md, "Asked on its
/// line"), shared by everything that asks the machine -- the run, and the
/// hub's pulls beside it -- each line said whole before the next. Nothing
/// until the machine starts and takes it up ([`Self::taken_by`]).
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

/// Where a machine's daemon is reached and heard, as its start makes them
/// ([`DaemonLine::taken_by`]): the run's directory and the line's socket
/// below it, where it has one; its transcript and where this start of QEMU
/// began in it; its console's log and QEMU's own log.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ends<'a> {
    pub(crate) directory: &'a Path,
    pub(crate) socket: Option<&'a Path>,
    pub(crate) transcript: (&'a Path, u64),
    pub(crate) serial: &'a Path,
    pub(crate) errors: &'a Path,
}

/// A line to a daemon as its machine started: the machine's name, the
/// run's directory its socket is reached through, the socket and its one
/// connection -- made the first time something is said on it -- the
/// daemon's transcript and where this start of QEMU began in it, the
/// machine's console's log, QEMU's own log, its QEMU, and how much slower
/// than the host's its clock runs.
#[derive(Debug)]
pub(crate) struct Taken {
    name: String,
    directory: Directory,
    socket: PathBuf,
    stream: Mutex<Option<UnixStream>>,
    transcript: (PathBuf, u64),
    serial: PathBuf,
    /// QEMU's own log of what it said.
    errors: PathBuf,
    /// Its QEMU's pidfd, readable once QEMU has ended.
    qemu: OwnedFd,
    slower: u32,
}

impl Taken {
    /// The line of the machine `name` on `clock`, on its `socket`, reached
    /// and heard at `ends`, its QEMU held by `qemu`, its pidfd.
    ///
    /// # Errors
    ///
    /// The run's directory cannot be opened.
    fn new(
        (name, clock): (&str, Clock),
        ends: &Ends<'_>,
        socket: &Path,
        qemu: OwnedFd,
    ) -> Result<Self, Error> {
        let directory =
            Directory::open(ends.directory).map_err(failed("opening", ends.directory.display()))?;
        Ok(Self {
            name: name.to_owned(),
            directory,
            socket: socket.to_owned(),
            stream: Mutex::new(None),
            transcript: (ends.transcript.0.to_owned(), ends.transcript.1),
            serial: ends.serial.to_owned(),
            errors: ends.errors.to_owned(),
            qemu,
            slower: clock.slower(),
        })
    }

    /// Say `line` to its daemon, whole, on the line's one connection, made
    /// the first time something is said on it, within the time an ask is
    /// given on its clock ([`super::pulling::UNANSWERED`]): a daemon that
    /// does not read its line holds no one who says on it longer.
    ///
    /// # Errors
    ///
    /// The line could not be connected, or cannot be written in that time.
    pub(crate) fn tell(&self, line: &str) -> Result<(), Error> {
        self.tell_within(line, super::pulling::UNANSWERED.saturating_mul(self.slower))
    }

    /// [`Self::tell`], said within `within`: the connection, set not to
    /// block, written to as its daemon reads it, waited on by `poll(2)`
    /// until `within` is over. A line not said whole leaves no connection
    /// behind -- the next is said on a new one -- and a holder that
    /// panicked held a line said whole or not at all.
    ///
    /// # Errors
    ///
    /// The line could not be connected, or cannot be written within
    /// `within`.
    fn tell_within(&self, line: &str, within: Duration) -> Result<(), Error> {
        let mut stream = lock(&self.stream);
        let connected = match stream.take() {
            Some(connected) => connected,
            None => self
                .directory
                .address(&self.socket)
                .map_err(std::io::Error::from)
                .and_then(UnixStream::connect)
                .and_then(|connected| connected.set_nonblocking(true).map(|()| connected))
                .map_err(failed("connecting the line at", self.socket.display()))?,
        };
        written(&connected, format!("{line}\n").as_bytes(), within)
            .map_err(failed("saying a line on", self.socket.display()))?;
        *stream = Some(connected);
        Ok(())
    }

    /// Whether its QEMU has ended.
    ///
    /// # Errors
    ///
    /// What the kernel answered to `ppoll(2)`.
    fn ended(&self) -> Result<bool, Error> {
        pidfd_ended(&self.qemu).map_err(failed("asking after the end of the QEMU of", &self.name))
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
        Ok(Qemu::Ended(how.ok().flatten().map(ended_as)))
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
        transcribed(&self.name, (&self.transcript.0, self.transcript.1), ended)
    }

    /// What it said last on its console and its daemon on its transcript,
    /// and where all of each is, for why a wait ended without what it
    /// waited for.
    fn last_words(&self) -> String {
        let console =
            String::from_utf8_lossy(&std::fs::read(&self.serial).unwrap_or_default()).into_owned();
        // Its whole records where they read: a torn transcript is said by
        // the reading that met it, as its own error.
        let daemon = transcribed(&self.name, (&self.transcript.0, self.transcript.1), false)
            .unwrap_or_default();
        format!(
            "{}{}\nall its console said is in {}\nall its daemon said is in {}",
            said_last(&console, "its console said last"),
            said_last(&daemon, "its daemon said last"),
            self.serial.display(),
            self.transcript.0.display()
        )
    }
}

impl DaemonLine {
    /// The line `asked`, where the machine has one and its QEMU was given a
    /// socket for it -- `ends.socket` -- taken up by the machine `name` as
    /// it started, on `clock`, reached and heard at `ends`, its QEMU held
    /// by the pidfd `qemu` makes. The line, shared with what asks on it;
    /// none where the machine has no line or no socket for it.
    ///
    /// # Errors
    ///
    /// The run's directory cannot be opened, or `qemu` failed.
    pub(super) fn taken_by(
        asked: Option<&Arc<Self>>,
        (name, clock): (&str, Clock),
        ends: &Ends<'_>,
        qemu: impl FnOnce() -> Result<OwnedFd, Error>,
    ) -> Result<Option<Arc<Self>>, Error> {
        let Some((asked, socket)) = asked.zip(ends.socket) else {
            return Ok(None);
        };
        asked.taken_up(Taken::new((name, clock), ends, socket, qemu()?)?);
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
    /// summary on its transcript -- each a round of claims, its `backup:`
    /// claims among them, which wait for what the pulls bring -- or
    /// `patience`, a round's time, is over on its clock: woken by what each
    /// says, on its console and its transcript, and by its QEMU's end. A
    /// machine not started has no round to wait for.
    ///
    /// # Errors
    ///
    /// A machine beside it stopped or halted, or `patience` was over first:
    /// each that has not said its summary, with what it said last. Or what
    /// one's daemon said cannot be read ([`transcribed`]), or the kernel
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
        // Only those yet to say it are read, followed and judged: a summary
        // said is the round served, whatever the machine does after it --
        // halts, or its QEMU ends, whose pidfd would wake every wait after.
        let mut unsaid = beside;
        let mut followed = Followed::of(&unsaid)?;
        loop {
            let mut still = Vec::with_capacity(unsaid.len());
            for taken in unsaid {
                if !report::summed_up(&taken.said()?, "TESTD ") {
                    still.push(taken);
                }
            }
            if still.is_empty() {
                return Ok(());
            }
            if still.len() < followed.machines.len() {
                followed = Followed::of(&still)?;
            }
            unsaid = still;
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
                eventfd(0, EventfdFlags::NONBLOCK)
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
    /// started, or as [`Taken::tell`].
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
        taken.tell(line).inspect_err(|_| self.answered())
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
    /// or one of `told` -- counters, set not to block -- says something.
    /// Before its machine starts, which the hub's pulls may wait from --
    /// they begin with the test, the machine under test starting within it
    /// -- nothing of it is followed and its daemon has said nothing: the
    /// run's word that it lent the line, which it says once the machine
    /// has started and its round is read, or one of `told` wakes the wait,
    /// and the machine is followed from its start on.
    ///
    /// # Errors
    ///
    /// It stopped, or halted -- a failed unit's `FailureAction=halt` --
    /// before `waiting_for`, as the run's own watch of it ends; or as
    /// [`Self::said`]; or the kernel refused the wait.
    pub(crate) fn watch(
        &self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        mut enough: impl FnMut(&str) -> bool,
    ) -> Result<Watched, Error> {
        let word = self.word()?;
        let mut taken = self.taken();
        let slower = taken.as_ref().map_or(1, |taken| taken.slower);
        let deadline = Instant::now().checked_add(patience.saturating_mul(slower));
        let mut followed = Followed::of(taken.as_slice())?;
        let told: Vec<BorrowedFd<'_>> = told.iter().copied().chain([word.as_fd()]).collect();
        loop {
            if taken.is_none() {
                taken = self.taken();
                if let Some(started) = &taken {
                    followed = Followed::of(std::slice::from_ref(started))?;
                }
            }
            let said = match self.said() {
                Ok(said) => said,
                // A line the run took back for good is the pulls' no more:
                // what it reads of a machine it let go -- a record its stop
                // cut -- is the run's to say, not the pulls'.
                Err(_) if self.taken_back() => return Ok(Watched::Enough(String::new())),
                // A machine that stopped or halted is said so, before what
                // its stop cut.
                Err(torn) => {
                    followed.going_on(waiting_for)?;
                    return Err(torn);
                }
            };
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
                let taken = self
                    .taken()
                    .ok_or_else(|| anyhow!("its machine did not start before {waiting_for}"))?;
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

/// Machines followed from outside the run that started them: each one's
/// console and its daemon's transcript followed from before the first look
/// ([`Log::followed`]), each made where QEMU has not made it yet, as QEMU
/// writes on in what is there.
struct Followed {
    machines: Vec<(Arc<Taken>, Log, Log)>,
}

impl Followed {
    /// `machines`, followed from now on.
    ///
    /// # Errors
    ///
    /// A log cannot be made or followed.
    fn of(machines: &[Arc<Taken>]) -> Result<Self, Error> {
        let followed = |log: &Path| {
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(log)
                .and_then(|_| Log::followed(log))
                .map_err(failed("following", log.display()))
        };
        let machines = machines
            .iter()
            .map(|taken| {
                Ok((
                    Arc::clone(taken),
                    followed(&taken.serial)?,
                    followed(&taken.transcript.0)?,
                ))
            })
            .collect::<Result<_, Error>>()?;
        Ok(Self { machines })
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
        for (taken, console, _) in &mut self.machines {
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

    /// Until one of the machines' consoles or transcripts is written, one's
    /// QEMU ends, one of `told` says something, or `deadline` comes -- for
    /// none, [`NO_DEADLINE`] from now -- blocked in one wait on them all
    /// ([`Log::until`]): what was written read. With no machine followed,
    /// until one of `told` says something or `deadline` comes, what it said
    /// read away ([`heard`]).
    ///
    /// # Errors
    ///
    /// What the kernel answered to the wait or to a read.
    fn wait(&mut self, told: &[BorrowedFd<'_>], deadline: Option<Instant>) -> Result<(), Error> {
        let held: Vec<Arc<Taken>> = self
            .machines
            .iter()
            .map(|(taken, _, _)| Arc::clone(taken))
            .collect();
        let qemus: Vec<BorrowedFd<'_>> = held.iter().map(|taken| taken.qemu.as_fd()).collect();
        let mut logs = self
            .machines
            .iter_mut()
            .flat_map(|(_, console, transcript)| [console, transcript]);
        let deadline = deadline.unwrap_or_else(|| Instant::now() + NO_DEADLINE);
        let Some(first) = logs.next() else {
            return heard(told, deadline);
        };
        let mut beside: Vec<&mut Log> = logs.collect();
        first
            .until(&mut beside, &qemus, told, deadline)
            .context("waiting for the machines' lines")?;
        Ok(())
    }
}

/// `bytes` written whole to `stream`, set not to block, as its reader takes
/// them: each time it cannot take more, waited on until it can or `within`
/// is over.
///
/// # Errors
///
/// What the kernel answered, or `within` was over first.
fn written(stream: &UnixStream, bytes: &[u8], within: Duration) -> Result<(), std::io::Error> {
    use std::io::ErrorKind;

    let deadline = Instant::now()
        .checked_add(within)
        .unwrap_or_else(|| Instant::now() + NO_DEADLINE);
    let mut left = bytes;
    while !left.is_empty() {
        match (&*stream).write(left) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(taken) => left = left.get(taken..).unwrap_or_default(),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(std::io::Error::new(
                        ErrorKind::TimedOut,
                        format!(
                            "its daemon did not read it within {}",
                            atomos_output::duration(within)
                        ),
                    ));
                }
                let mut writable = [PollFd::new(stream, PollFlags::OUT)];
                poll(&mut writable, Some(&Timespec::from(remaining)))
                    .map_err(std::io::Error::from)?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Until one of `told` -- counters, set not to block -- says something, or
/// `deadline` comes: what each said read away, so that it says it once.
///
/// # Errors
///
/// What the kernel answered to the wait or to a read.
fn heard(told: &[BorrowedFd<'_>], deadline: Instant) -> Result<(), Error> {
    let left = Timespec::from(deadline.saturating_duration_since(Instant::now()));
    let mut waited: Vec<PollFd<'_>> = told
        .iter()
        .map(|said| PollFd::new(said, PollFlags::IN))
        .collect();
    poll(&mut waited, Some(&left)).map_err(failed("waiting for", "the run's word"))?;
    for said in told {
        let mut word = [0_u8; 8];
        loop {
            match atomos_syscall::io::read(said, &mut word) {
                Ok(_) => {}
                Err(Errno::AGAIN) => break,
                Err(errno) => return Err(failed("reading", "the run's word")(errno)),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::process::Child;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use atomos_syscall::process::{PidfdFlags, pidfd_open, waitid_pidfd};
    use atomos_syscall_process::process::{Pid, WaitIdOptions};
    use atomos_testkit::timeout::Timeout;

    use super::super::qemu::Clock;
    use super::super::qemu::tests::{accepted, appended as console_log, said_in};
    use super::{DaemonLine, Ends, Turn, lock};

    /// A process to stand for a machine's QEMU, held by its pidfd as the
    /// run holds QEMU's, and ended when dropped.
    pub(in crate::testing) struct StandIn {
        process: Child,
        pidfd: OwnedFd,
    }

    impl StandIn {
        /// One that runs until it is dropped.
        pub(in crate::testing) fn running() -> Self {
            Self::of(atomos_testkit::run::command("sleep").arg("60"))
        }

        /// One that has ended, left unreaped -- as the run leaves QEMU until
        /// its own watch reaps it -- with the exit status `true` ends with.
        pub(in crate::testing) fn ended() -> Self {
            let stand_in = Self::of(&mut atomos_testkit::run::command("true"));
            waitid_pidfd(
                &stand_in.pidfd,
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
            )
            .expect("waited for its end");
            stand_in
        }

        /// One that has ended, reaped: how it ended no longer asked.
        pub(in crate::testing) fn reaped() -> Self {
            let mut stand_in = Self::of(&mut atomos_testkit::run::command("true"));
            stand_in.process.wait().expect("reaped");
            stand_in
        }

        fn of(command: &mut std::process::Command) -> Self {
            let process = command.spawn().expect("it runs");
            let pid = Pid::from_child(process.id()).expect("a process's ID");
            let pidfd = pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd");
            Self { process, pidfd }
        }

        /// Its pidfd, held once more, as a line takes it up.
        pub(in crate::testing) fn pidfd(&self) -> Result<OwnedFd, anyhow::Error> {
            Ok(self.pidfd.as_fd().try_clone_to_owned()?)
        }
    }

    impl Drop for StandIn {
        fn drop(&mut self) {
            let _ = self.process.kill();
            let _ = self.process.wait();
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
    /// up, on its socket `socket`: beside its console `<name>.serial.log`,
    /// which says `console`, its transcript ([`transcript_of`]), read from
    /// its start, and its QEMU `qemu`.
    fn taken_up(
        line: &Arc<DaemonLine>,
        at: &Path,
        (name, socket): (&str, &Path),
        console: &str,
        qemu: &StandIn,
    ) {
        let serial = at.join(format!("{name}.serial.log"));
        std::fs::write(&serial, console).expect("its console");
        let transcript = transcript_of(at, name);
        let ends = Ends {
            directory: at,
            socket: Some(socket),
            transcript: (&transcript, 0),
            serial: &serial,
            errors: &at.join(format!("{name}.qemu.log")),
        };
        DaemonLine::taken_by(Some(line), (name, Clock::Real), &ends, || qemu.pidfd())
            .expect("taken up")
            .expect("a line");
    }

    /// The line of the machine `name` in `at`, as [`taken_up`] takes it up,
    /// its console saying `console`, never told -- nothing listens on its
    /// socket: the line, and its transcript.
    pub(in crate::testing) fn heard(
        at: &Path,
        name: &str,
        console: &str,
        qemu: &StandIn,
    ) -> (Arc<DaemonLine>, PathBuf) {
        let line = Arc::new(DaemonLine::default());
        taken_up(
            &line,
            at,
            (name, &at.join(format!("{name}.asked.sock"))),
            console,
            qemu,
        );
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
        // each ask said whole on the one connection; the take-back waiting
        // for the answer to the ask under way.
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
        let socket = at.join("gw.asked.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
        let qemu = StandIn::running();
        taken_up(&line, at, ("gw", &socket), "", &qemu);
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
        // run's directory, which it is reached through. Oracle: the ask
        // refused, saying why, and the line the pulls' to ask on again.
        let temporary = directory("refused");
        let at = temporary.path();
        let qemu = StandIn::running();
        let line = Arc::new(DaemonLine::default());
        taken_up(
            &line,
            at,
            ("gw", Path::new("/elsewhere/asked.sock")),
            "",
            &qemu,
        );
        line.lend();
        let refused = format!("{:#}", line.ask("ask a:b").expect_err("never connected"));
        assert!(
            refused.starts_with("connecting the line at /elsewhere/asked.sock: "),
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
        // for, what its console and its daemon said last and where all of
        // each is.
        let temporary = directory("watched");
        let at = temporary.path();
        let qemu = StandIn::running();
        let (line, transcript) = heard(at, "gw", "[ 1.0] booted\n", &qemu);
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
            format!("gw did not get as far as a summary in 0.0 s{last}")
        );
        // Its QEMU ended, reaped by the run: given up at once, how it ended
        // the run's to say.
        let gone = StandIn::reaped();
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
                transcript.display()
            )
        );
    }

    /// Verifies: REQ-TEST-851. Technique: fault-injection. Oracle: specification (a torn transcript fails the pulls' reading as it fails the run's, naming the machine, the file and the tear).
    #[test]
    fn a_torn_transcript_fails_the_pulls_reading_as_the_run_s() {
        // Fault injection: a transcript whose first record is no record.
        // Oracle: the one reader's refusal, said with the machine and the
        // file, as the run's own reading says it -- and no last words of
        // the daemon's, which a torn transcript has none of.
        let temporary = directory("torn");
        let at = temporary.path();
        let qemu = StandIn::running();
        let (line, transcript) = heard(at, "gw", "", &qemu);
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

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: observation (woken long before its patience by its daemon's record, its console's halt cut across two writes, the run's word and a told counter).
    #[test]
    fn a_watch_is_woken_by_what_it_waits_for_long_before_its_patience() {
        // State transition: each event said by the watch's own first look,
        // which finds it not yet -- so that only the kernel's word that it
        // came can end the watch before its patience: its daemon's record,
        // the run lending the line, a counter it was told to listen to, and
        // a halt its console says in two writes, the second at the next
        // look, which a record of the daemon's wakes. Oracle: each watch
        // ends long before its patience, on that event.
        let temporary = directory("woken");
        let at = temporary.path();
        let qemu = StandIn::running();
        let (line, transcript) = heard(at, "gw", "", &qemu);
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
        let (mut looks, began) = (0, Instant::now());
        let why = line
            .until("an answer", patience, &[], |_| {
                looks += 1;
                appended(&serial, ["[ 9.0] reboot: Sys", "tem halted\n"][looks - 1]);
                // The watch's own look reads the console before it waits, so
                // that a write made at a look wakes no wait: the daemon's
                // record said with it does.
                if looks == 1 {
                    say(&transcript, &["TESTD ok c:d [x]"]);
                }
                false
            })
            .expect_err("halted")
            .to_string();
        assert!(began.elapsed() < patience && looks == 2, "{looks}");
        assert!(why.starts_with("gw halted before an answer"), "{why}");
    }

    /// Verifies: REQ-TEST-851. Technique: boundary. Oracle: specification (a line its daemon does not read holds the one who says it no longer than its bound, and leaves no connection behind).
    #[test]
    fn a_line_its_daemon_does_not_read_is_given_up_at_its_bound() {
        // Boundary of what a line takes before its reader reads: a socket
        // that is listened at and never read, told more than it buffers,
        // within no time. Oracle: the saying ends with its bound, said; the
        // next is said on a new connection, which the listener holds unread
        // too.
        let temporary = directory("unread");
        let at = temporary.path();
        let socket = at.join("gw.asked.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
        let qemu = StandIn::running();
        let line = Arc::new(DaemonLine::default());
        taken_up(&line, at, ("gw", &socket), "", &qemu);
        let taken = line.taken().expect("taken up");
        // No time at all: what the socket buffers is said, the rest waits
        // for a reader that never comes.
        let refused = format!(
            "{:#}",
            taken
                .tell_within(&"x".repeat(1 << 23), Duration::ZERO)
                .expect_err("never read")
        );
        assert!(
            refused.starts_with("saying a line on ")
                && refused.contains("its daemon did not read it within "),
            "{refused}"
        );
        assert!(lock(&taken.stream).is_none(), "no connection left behind");
        taken.tell("ask").expect("said on a new connection");
        drop(listener);
    }

    /// Verifies: REQ-TEST-851. Technique: fault-injection. Oracle: specification (what the run reads of a machine it let go is the run's to say, not a failure of the pulls').
    #[test]
    fn a_torn_transcript_of_a_line_taken_back_ends_the_pulls_wait_quietly() {
        // Fault injection: the run let the line go -- its machine stopped,
        // its transcript torn -- while a pull's watch reads it. Oracle: the watch
        // ends as one whose wait is over; before the run let it go, the
        // same transcript fails it.
        let temporary = directory("letgo");
        let at = temporary.path();
        let qemu = StandIn::running();
        let (line, transcript) = heard(at, "gw", "", &qemu);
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
        // machine under test starting within it -- the QEMU test of the
        // backup hub met a wait that refused a machine not yet started.
        // The first look finds no machine; the machine then starts and the
        // run lends its line. Oracle: the wait ends at the next look, long
        // before its patience, and a record said after it is read.
        let temporary = directory("unstarted");
        let at = temporary.path();
        let qemu = StandIn::running();
        let line = Arc::new(DaemonLine::default());
        let patience = Timeout::Boot.duration();
        let (mut looks, began) = (0, Instant::now());
        line.until("the reading of its line", patience, &[], |said| {
            looks += 1;
            if looks == 1 {
                assert_eq!(said, "", "nothing said before its start");
                taken_up(&line, at, ("gw", &at.join("gw.asked.sock")), "", &qemu);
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
        // round -- one not started, and a hub whose own
        // machine has not started. Oracle: the wait's end, and which
        // machine an error names.
        let temporary = directory("served");
        let at = temporary.path();
        let qemu = StandIn::running();
        let (keeper, _) = heard(at, "keeper", "", &qemu);
        keeper.served(Duration::ZERO).expect("none beside");
        let (files, files_said) = heard(at, "files", "", &qemu);
        say(&files_said, &["TESTD summary 9 answered, 0 failed"]);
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
        let gone = StandIn::reaped();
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
        let (nas, nas_said) = heard(at, "nas", "[ 5.0] reboot: System halted\n", &qemu);
        say(&nas_said, &["TESTD summary 9 answered, 0 failed"]);
        let (printed, printed_said) = heard(at, "printed", "", &gone);
        say(&printed_said, &["TESTD summary 3 answered, 0 failed"]);
        keeper.pulls(vec![nas, printed]);
        keeper
            .served(Duration::ZERO)
            .expect("each said its summary before it halted or stopped");
        // Its summary said, then halted or stopped, beside one still in its
        // round: only that one is waited for, and named, and none of the
        // others' ends wakes the wait.
        let (halting, halting_said) = heard(at, "halting", "", &qemu);
        say(&halting_said, &["TESTD summary 9 answered, 0 failed"]);
        appended(
            &at.join("halting.serial.log"),
            "[ 9.0] reboot: System halted\n",
        );
        let (stopping, stopping_said) = heard(at, "stopping", "", &gone);
        say(&stopping_said, &["TESTD summary 3 answered, 0 failed"]);
        let (late, late_said) = heard(at, "late", "", &qemu);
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
        let exited = StandIn::ended();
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

    /// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (a line taken up where the machine has one and a socket for it, shared, its QEMU held; none otherwise).
    #[test]
    fn a_line_is_taken_up_as_its_machine_starts_where_it_has_one_and_a_socket() {
        // Partition of a machine started: no line, a line and no socket for
        // it, a line and its socket, a run's directory that cannot be
        // opened, and a QEMU that cannot be held. Oracle: the same line
        // taken up -- reading what the machine's daemon says on its
        // transcript, from where this start began -- or none, its QEMU not
        // asked for, and what failed said.
        let temporary = directory("taken");
        let at = temporary.path();
        let qemu = StandIn::running();
        let serial = at.join("keeper.serial.log");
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
        let socket = at.join("keeper.asked.sock");
        let line = Arc::new(DaemonLine::default());
        let errors = at.join("keeper.qemu.log");
        let ends = |directory, socket| Ends {
            directory,
            socket,
            transcript: (&transcript, from),
            serial: &serial,
            errors: &errors,
        };
        let unasked = || -> Result<OwnedFd, anyhow::Error> { panic!("QEMU held for no line") };
        let started =
            |asked, ends: &Ends<'_>, held: &dyn Fn() -> Result<OwnedFd, anyhow::Error>| {
                DaemonLine::taken_by(asked, ("keeper", Clock::Real), ends, held)
            };
        assert!(
            started(None, &ends(at, Some(&socket)), &unasked)
                .expect("none")
                .is_none()
        );
        assert!(
            started(Some(&line), &ends(at, None), &unasked)
                .expect("none")
                .is_none()
        );
        assert!(line.taken().is_none());
        let up = started(Some(&line), &ends(at, Some(&socket)), &|| qemu.pidfd())
            .expect("taken up")
            .expect("a line");
        assert!(Arc::ptr_eq(&up, &line));
        assert_eq!(line.said().expect("read whole"), "TESTD booted 2\n");
        let gone = at.join("gone");
        let refused = format!(
            "{:#}",
            started(Some(&line), &ends(&gone, Some(&socket)), &|| qemu.pidfd())
                .expect_err("no directory")
        );
        assert!(
            refused.starts_with(&format!("opening {}: ", gone.display())),
            "{refused}"
        );
        let unheld = format!(
            "{:#}",
            started(Some(&line), &ends(at, Some(&socket)), &|| Err(
                anyhow::anyhow!("no pidfd")
            ))
            .expect_err("no QEMU")
        );
        assert_eq!(unheld, "no pidfd");
    }
}
