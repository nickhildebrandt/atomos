// SPDX-License-Identifier: Apache-2.0

//! The backup hub of the machine under test (Q-454) -- a machine of its
//! project booted beside it, or the machine itself -- pulling as the test
//! goes on.
//!
//! A hub pulls on its own clock -- once a day, by its timer -- and a
//! machine's claims of its backups ask what the hub holds of the moment
//! they just snapshotted. A test does not wait a day: the hub is asked on
//! the line to its daemon its claim that it pulled the machine -- or, where
//! the machine under test is the hub, each machine booted beside it that it
//! pulls -- which starts its own unit to pull it, again and again while the
//! machine is tested.
//!
//! One ask is under way at a time, and only while the hub's daemon reads
//! its line: a neighbour's once it has said its own round's summary, the
//! machine under test's while the run has lent its line to the pulls --
//! from the run's reading of its round until the prober's asking is over
//! and each machine beside it that it pulls has said its round, or the
//! run's own next word or act on it, which takes the line back once the ask
//! under way is answered ([`DaemonLine`]). The next ask is told [`PAUSE`]
//! after the last was answered, never before: asks told while the daemon
//! answers its own claims would queue up on the line and start the pull
//! back to back once it reads them, into systemd's start limit. Every wait
//! of the asking ends on the event it waits for -- what the hub says on its
//! transcript or its console, its QEMU's end, the run's word that the turn on the
//! machine's line changed, the test's end -- or on its bound. Nothing
//! stands for the hub: its pull, its receiving account, its holds and its
//! endpoint are the ones it ships with, on its own ZFS.

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_config::expectations::wire::Pulling;
use atomos_config::schema::backup::pulled_claim;
use atomos_error::{Context as _, Error};
use atomos_syscall::event::{EventfdFlags, eventfd};

use super::lending::DaemonLine;
use super::qemu;
use super::{ANSWERING, SERVED, report};

/// The pause between the answer to one ask and the next: a few seconds, so
/// that a moment the machine snapshotted is pulled within a few asks, and
/// short of the start limit the hub's pull is under. The pull sets none, so
/// systemd's own holds for it ([`START_LIMIT`]): an ask at a time, each told
/// this pause after the last was answered, starts the pull at most once a
/// pause -- three times in any ten seconds, short of the five the limit lets
/// through. The asking starts once the hub's daemon has said its round, in
/// which the daemon asks the claim itself, settling it a second apart while
/// it fails (docs/boot/testd.md): that is the daemon's own, and over by
/// then.
pub(super) const PAUSE: Duration = Duration::from_secs(5);

/// systemd's start limit for a unit that sets none (systemd-system.conf(5),
/// `DefaultStartLimitIntervalSec=10s`, `DefaultStartLimitBurst=5`): the
/// interval, and how many starts in it.
const START_LIMIT: (Duration, u64) = (Duration::from_secs(10), 5);

/// The starts the asking makes in an interval of [`START_LIMIT`]'s, short
/// of its burst.
const _: () = assert!(
    START_LIMIT.0.as_secs() / PAUSE.as_secs() + 1 < START_LIMIT.1,
    "the asks would start the hub's pull into systemd's start limit"
);

/// How long an ask may go unanswered before the hub is said not to answer:
/// it is told while the hub's daemon reads its line, which answers it as it
/// answers any claim asked on its line, within an answer's patience -- the
/// run's for a claim it asks so ([`super::booting::refusals`]).
pub(super) const UNANSWERED: Duration = ANSWERING;

/// The step that waits for the rounds the machine under test's pulls serve.
const SERVING: &str = "Wait for the rounds of the machines it pulls";

/// The step on `route` that waits for the rounds the machine under test's
/// pulls serve, where it is the hub of a machine beside it on its `line`
/// ([`DaemonLine::serves`]): none where it pulls none, as its line is then
/// taken back at once.
pub(super) fn serving_step(
    route: &atomos_output::Route,
    line: Option<&Arc<DaemonLine>>,
) -> Option<usize> {
    serving_planned(route, line.is_some_and(|line| line.serves()))
}

/// The step on `route` that waits for the rounds the machine under test's
/// pulls serve, where it `serves` any -- as who pulls whom says it before
/// its neighbours start ([`Pulls::serves`]) -- for a run whose route is
/// planned then.
pub(super) fn serving_planned(route: &atomos_output::Route, serves: bool) -> Option<usize> {
    serves.then(|| route.add_timed(SERVING, SERVED))
}

/// The rounds the machine under test's pulls serve waited for, in `step` of
/// `route` where it has one ([`serving_step`]), and its line the run's
/// again, for good ([`qemu::Running::pulls_served`]).
///
/// # Errors
///
/// As [`qemu::Running::pulls_served`].
pub(super) fn served(
    route: &atomos_output::Route,
    step: Option<usize>,
    running: &qemu::Running,
) -> Result<(), Error> {
    match step {
        Some(step) => route.run(step, || running.pulls_served()),
        None => running.pulls_served(),
    }
}

/// Who pulls whom of the machines a test boots, where the machine under
/// test is one of the two (Q-454): the hub, where it is booted and by its
/// name, the machines booted that it pulls -- each named by the world of
/// the machine pulled -- and, where the hub is the machine under test, the
/// neighbours it pulls, each by its place among them: those whose rounds
/// its pulls serve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Pulls {
    hub: Booted,
    name: String,
    pulled: Vec<String>,
    beside: Vec<usize>,
}

impl Pulls {
    /// The hub's name, where it is a neighbour, which its pulls hold on
    /// its line: none where it is the machine under test.
    pub(super) fn neighbour(&self) -> Option<&str> {
        matches!(self.hub, Booted::Neighbour(_)).then_some(self.name.as_str())
    }

    /// Whether the machine under test is the hub and pulls a machine
    /// beside it whose round its pulls serve.
    pub(super) fn serves(&self) -> bool {
        self.hub == Booted::Image && !self.beside.is_empty()
    }
}

/// Where a machine is booted in a test: the machine under test, or one of
/// its neighbours, by its place among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Booted {
    Image,
    Neighbour(usize),
}

impl Booted {
    /// How long the asking of a hub booted here waits for its daemon to read
    /// its line: a neighbour's round, which a run gives a machine
    /// ([`ANSWERING`]); the machine under test's without a bound of its own
    /// -- the run lends its line once it has read the round, within its own
    /// bounds, and the asking ends with the test.
    const fn reading(self) -> Duration {
        match self {
            Self::Image => Duration::MAX,
            Self::Neighbour(_) => ANSWERING,
        }
    }
}

/// The hub of the machine under test, called `image`, among it and its
/// `neighbours`, by their names, from what each machine's world says pulls
/// it, `pullings` -- each with the place of the neighbour whose world says
/// it, none for the image's own: a neighbour that pulls it, or the machine
/// itself with the neighbours it pulls -- none where neither is booted, nor
/// a hub that pulls only other neighbours, whose tests are their own.
pub(super) fn pulls<'p>(
    (image, neighbours): (Option<&str>, &[&str]),
    pullings: impl IntoIterator<Item = (Option<usize>, &'p Pulling)>,
) -> Vec<Pulls> {
    let mut found: Vec<Pulls> = Vec::new();
    for (said_by, pulling) in pullings {
        let of_the_image = [&pulling.name, &pulling.pulled]
            .iter()
            .any(|machine| image == Some(machine.as_str()));
        let Some(hub) = booted((image, neighbours), &pulling.name).filter(|_| of_the_image) else {
            continue;
        };
        if !found.iter().any(|pulls| pulls.hub == hub) {
            found.push(Pulls {
                hub,
                name: pulling.name.clone(),
                pulled: Vec::new(),
                beside: Vec::new(),
            });
        }
        for pulls in found.iter_mut().filter(|pulls| pulls.hub == hub) {
            if !pulls.pulled.contains(&pulling.pulled) {
                pulls.pulled.push(pulling.pulled.clone());
            }
            let serves = said_by
                .filter(|neighbour| hub == Booted::Image && !pulls.beside.contains(neighbour));
            pulls.beside.extend(serves);
        }
    }
    found
}

/// Where the machine `name` is booted, of the image, called `image`, and
/// its `neighbours`: nowhere where it is neither.
fn booted((image, neighbours): (Option<&str>, &[&str]), name: &str) -> Option<Booted> {
    if image == Some(name) {
        return Some(Booted::Image);
    }
    neighbours
        .iter()
        .position(|neighbour| *neighbour == name)
        .map(Booted::Neighbour)
}

/// The lines of the neighbour at `neighbour` among those booted: one to its
/// daemon where it is a hub of `pulls`, which is asked on it to pull, or
/// one the machine under test pulls, whose round -- said on its
/// transcript, which the line reads (docs/boot/testd.md, "Its transcript")
/// -- its pulls serve.
pub(super) fn lines(pulls: &[Pulls], neighbour: usize) -> qemu::Lines {
    qemu::Lines {
        asked: pulls
            .iter()
            .any(|pulls| match pulls.hub {
                Booted::Neighbour(hub) => hub == neighbour,
                Booted::Image => pulls.beside.contains(&neighbour),
            })
            .then(Arc::default),
        timekeeping: None,
    }
}

/// A hub's line to its daemon, and what it says, as its pulls are asked on
/// it: a neighbour, which nothing but the asking watches -- a passphrase it
/// asks for typed, its stop or halt an end -- or the line of the machine
/// under test, which the run lends it ([`DaemonLine`]).
pub(super) trait Line: Send {
    /// Everything its daemon said so far.
    ///
    /// # Errors
    ///
    /// When what it said cannot be read whole.
    fn said(&mut self) -> Result<String, Error>;

    /// Say `line` to its daemon.
    ///
    /// # Errors
    ///
    /// When it cannot be said.
    fn tell(&mut self, line: &str) -> Result<(), Error>;

    /// Wait until `enough` is true of what its daemon said or `patience` is
    /// over, looked at again also each time one of `told` says something:
    /// everything it said, however the wait ended.
    ///
    /// # Errors
    ///
    /// It stopped or halted.
    fn watch(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: &mut dyn FnMut(&str) -> bool,
    ) -> Result<String, Error>;

    /// [`Self::watch`], `waiting_for` said where `patience` is over first.
    ///
    /// # Errors
    ///
    /// As [`Self::watch`], and `patience` over first.
    fn until(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: &mut dyn FnMut(&str) -> bool,
    ) -> Result<String, Error>;

    /// The ask told last answered, or given up: on the machine under test's
    /// line, the line the pulls' to ask on again, or the run's where it is
    /// taking it back. A neighbour's line is the asking's alone.
    fn answered(&self) {}
}

/// A neighbour, watched as the machine under test is.
impl Line for qemu::Running {
    fn said(&mut self) -> Result<String, Error> {
        qemu::Running::said(self)
    }

    /// Said within the time an ask is given on its clock ([`UNANSWERED`]):
    /// a neighbour's daemon that does not read its line holds the pulls no
    /// longer.
    fn tell(&mut self, line: &str) -> Result<(), Error> {
        let within = UNANSWERED.saturating_mul(self.slower());
        qemu::Running::tell_within(self, line, within)
    }

    fn watch(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: &mut dyn FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        qemu::Running::watch(self, waiting_for, patience, told, enough)
    }

    fn until(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: &mut dyn FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        qemu::Running::until_told(self, waiting_for, patience, told, enough)
    }
}

/// The machine under test's line, beside the run that watches it.
impl Line for Arc<DaemonLine> {
    fn said(&mut self) -> Result<String, Error> {
        DaemonLine::said(self)
    }

    fn tell(&mut self, line: &str) -> Result<(), Error> {
        DaemonLine::ask(self, line)
    }

    fn watch(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: &mut dyn FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        DaemonLine::watch(self, waiting_for, patience, told, enough).map(qemu::Watched::said)
    }

    fn until(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: &mut dyn FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        DaemonLine::until(self, waiting_for, patience, told, enough)
    }

    fn answered(&self) {
        DaemonLine::answered(self);
    }
}

/// A line held for the asking, as the line itself.
impl<L: Line + ?Sized> Line for &mut L {
    fn said(&mut self) -> Result<String, Error> {
        (**self).said()
    }

    fn tell(&mut self, line: &str) -> Result<(), Error> {
        (**self).tell(line)
    }

    fn watch(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: &mut dyn FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        (**self).watch(waiting_for, patience, told, enough)
    }

    fn until(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: &mut dyn FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        (**self).until(waiting_for, patience, told, enough)
    }

    fn answered(&self) {
        (**self).answered();
    }
}

/// A machine booted beside the machine under test, as a hub that it is
/// waits for its round: its line to its daemon, where it has one.
pub(super) trait Beside {
    /// Its line to its daemon, shared, where it has one.
    fn daemon(&self) -> Option<Arc<DaemonLine>>;
}

impl Beside for qemu::Running {
    fn daemon(&self) -> Option<Arc<DaemonLine>> {
        qemu::Running::daemon(self)
    }
}

/// A hub as it is asked: its name, its line, the claims it is asked -- that
/// it pulled each machine it pulls -- the pause after each answer, how long
/// its daemon may take to read its line and an ask may go unanswered, and,
/// where it is the machine under test, the run that lends it its line.
pub(super) struct Hub<'a> {
    name: String,
    line: Box<dyn Line + 'a>,
    claims: Vec<String>,
    pause: Duration,
    reading: Duration,
    unanswered: Duration,
    lent_by: Option<Arc<DaemonLine>>,
}

/// The hubs of `pulls` on their lines: the machine under test's, `image` --
/// the pulls' until each neighbour it pulls has said its round on its line,
/// of `lines`, each neighbour's in its place ([`DaemonLine::pulls`]) -- and
/// each neighbour's of `neighbours`, in their places -- none for a
/// neighbour named and not started, or one held apart.
pub(super) fn hubs<'a, N: Line + 'a>(
    pulls: Vec<Pulls>,
    image: Option<&Arc<DaemonLine>>,
    mut neighbours: Vec<Option<&'a mut N>>,
    lines: &[Option<Arc<DaemonLine>>],
) -> Vec<Hub<'a>> {
    pulls
        .into_iter()
        .filter_map(|pulls| {
            let (line, lent_by): (Box<dyn Line + 'a>, _) = match pulls.hub {
                Booted::Image => {
                    let line = image?;
                    line.pulls(
                        pulls
                            .beside
                            .iter()
                            .filter_map(|&neighbour| lines.get(neighbour).cloned().flatten())
                            .collect(),
                    );
                    (Box::new(Arc::clone(line)), Some(Arc::clone(line)))
                }
                Booted::Neighbour(index) => (Box::new(neighbours.get_mut(index)?.take()?), None),
            };
            Some(Hub {
                name: pulls.name,
                line,
                claims: pulls
                    .pulled
                    .iter()
                    .map(|machine| pulled_claim(machine))
                    .collect(),
                pause: PAUSE,
                reading: pulls.hub.reading(),
                unanswered: UNANSWERED,
                lent_by,
            })
        })
        .collect()
}

/// Whether `said`, what the hub's daemon said since it was asked, answers
/// the ask of `claim`: the claim held, or did not -- why is the hub's own to
/// say.
fn answered(said: &str, claim: &str) -> bool {
    said.lines().any(|line| {
        ["ok", "failed"]
            .iter()
            .any(|verdict| line.starts_with(&format!("TESTD {verdict} {claim} ")))
    })
}

/// `during` run while each of `hubs` is asked on its line to pull, an ask
/// at a time: what `during` came to, and how the asking ended -- an error
/// where a hub stopped, halted or did not answer. Once `during` has ended
/// -- or panicked -- nothing more is asked, and no answer is waited for.
pub(super) fn meanwhile<R>(
    hubs: Vec<Hub<'_>>,
    during: impl FnOnce() -> R,
) -> (R, Result<(), Error>) {
    let ending = Ending::default();
    std::thread::scope(|scope| {
        let asking: Vec<_> = hubs
            .into_iter()
            .map(|hub| {
                let ending = &ending;
                scope.spawn(move || asking(hub, ending))
            })
            .collect();
        let came = {
            let _over = Over(&ending);
            during()
        };
        let asked = asking
            .into_iter()
            .map(|asking| {
                asking
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .fold(Ok(()), together);
        (came, asked)
    })
}

/// [`meanwhile`], for a test that comes to a result: what it came to and how
/// the asking ended, as one ([`together`]).
pub(super) fn pulled<T>(
    hubs: Vec<Hub<'_>>,
    during: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    let (came, asked) = meanwhile(hubs, during);
    together(came, asked)
}

/// What a test of the machine came to, `came`, and how the asking of a hub
/// ended, `asked`, as one: a hub's stop, halt or silence is the run's
/// failure too -- a machine whose hub went away cannot have its backups
/// fetched -- said after the machine's own, where it has one.
fn together<T>(came: Result<T, Error>, asked: Result<(), Error>) -> Result<T, Error> {
    match (came, asked) {
        (came, Ok(())) => came,
        (Ok(_), Err(hub)) => Err(hub),
        (Err(machine), Err(hub)) => Err(Error::message(format!(
            "{}\nand {}",
            atomos_error::said(machine.as_ref()),
            atomos_error::said(hub.as_ref())
        ))),
    }
}

/// The test's end, as the asking hears it: whether it is over, and the word
/// each hub's waits listen to for it -- a counter of each hub's own, as a
/// wait reads its word away.
#[derive(Default)]
struct Ending {
    over: AtomicBool,
    words: Mutex<Vec<File>>,
}

impl Ending {
    /// Whether the test is over.
    fn is(&self) -> bool {
        // Ordering: Acquire -- pairs with the Release store in `end`; the flag publishes no
        // data -- on seeing it the asking only stops.
        self.over.load(Ordering::Acquire)
    }

    /// A word of its own for a hub's waits, said once the test is over.
    ///
    /// # Errors
    ///
    /// The counter cannot be made or held twice.
    fn heard(&self) -> Result<OwnedFd, Error> {
        let word = File::from(
            eventfd(0, EventfdFlags::NONBLOCK).context("making the word of the test's end")?,
        );
        let heard = word
            .as_fd()
            .try_clone_to_owned()
            .context("holding the word of the test's end")?;
        self.words
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(word);
        Ok(heard)
    }

    /// The test over, and each hub's waits told.
    fn end(&self) {
        // Ordering: Release -- pairs with the Acquire load in `is`; the flag publishes no data
        // -- on seeing it the asking thread only stops, and its result returns through `join`.
        self.over.store(true, Ordering::Release);
        for word in self
            .words
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            // A counter's word is lost only where it is past its bound,
            // which one more is not.
            let _ = (&*word).write_all(&1_u64.to_ne_bytes());
        }
    }
}

/// Ends the test once dropped, however `during` ended.
struct Over<'a>(&'a Ending);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        self.0.end();
    }
}

/// `hub` asked each of its claims in turn on its line, an ask at a time,
/// once its daemon reads its line ([`asked_once`]), until the test is over
/// ([`Ending`]) or, on the machine under test, the run has taken its line
/// back: what it says watched all along, its stop, halt or silence the end
/// of the asking, said as the hub's.
fn asking(hub: Hub<'_>, ending: &Ending) -> Result<(), Error> {
    let Hub {
        name,
        mut line,
        claims,
        pause,
        reading,
        unanswered,
        lent_by,
    } = hub;
    let word = ending.heard().with_context(|| format!("the hub {name}"))?;
    let told = [word.as_fd()];
    let ended = || ending.is() || lent_by.as_deref().is_some_and(DaemonLine::taken_back);
    let reads = |said: &str| {
        lent_by
            .as_deref()
            .map_or_else(|| report::summed_up(said, "TESTD "), DaemonLine::lent)
    };
    line.until("the reading of its line", reading, &told, &mut |said| {
        ended() || reads(said)
    })
    .with_context(|| format!("the hub {name}"))?;
    for claim in claims.iter().cycle() {
        if ended() {
            break;
        }
        asked_once(&mut *line, claim, (pause, unanswered), (&told, &ended))
            .with_context(|| format!("the hub {name}"))?;
    }
    Ok(())
}

/// `claim` asked once on `line`: told, its answer waited for -- the one ask
/// under way, until the hub answers it or `unanswered` is over -- and
/// `pause` after it, each wait cut short once the asking has `ended`, which
/// one of `told` says. The answer is looked for in what the daemon said
/// after the ask.
///
/// # Errors
///
/// The ask cannot be said -- its line never connected or broke, each for
/// good -- unless the asking has ended, the run's line taken back from it
/// meanwhile; or as the line's waits.
fn asked_once(
    line: &mut dyn Line,
    claim: &str,
    (pause, unanswered): (Duration, Duration),
    (told, ended): (&[BorrowedFd<'_>], &dyn Fn() -> bool),
) -> Result<(), Error> {
    let ask = format!("ask {claim}");
    let from = match line.said() {
        Ok(said) => said.len(),
        // Over, the run's line taken back or the test ended: what the
        // machine said since is no pull's to read.
        Err(_) if ended() => return Ok(()),
        Err(torn) => return Err(torn),
    };
    match line.tell(&ask) {
        Err(_) if ended() => return Ok(()),
        refused => refused?,
    }
    let waited = line.until(
        &format!("an answer to {ask:?}"),
        unanswered,
        told,
        &mut |said| ended() || said.get(from..).is_some_and(|since| answered(since, claim)),
    );
    line.answered();
    waited?;
    line.watch("its next ask", pause, told, &mut |_| ended())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::BufRead as _;
    use std::os::fd::BorrowedFd;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use atomos_config::expectations::wire::Pulling;
    use atomos_error::Error;
    use atomos_testkit::timeout::Timeout;

    use super::super::lending::tests::{StandIn as StandInQemu, heard, say};
    use super::super::qemu::tests::accepted;
    use super::{
        Booted, DaemonLine, Ending, Hub, Line, Pulls, answered, asking, hubs, lines, meanwhile,
        pulled, pulls, together,
    };

    fn pulling(hub: &str, pulled: &str) -> Pulling {
        Pulling {
            name: hub.to_owned(),
            pulled: pulled.to_owned(),
        }
    }

    /// What the test's daemon says once it has answered its own round.
    const SUMMED_UP: &str = "TESTD summary 9 answered, 0 failed\n";

    /// A hub's daemon as a test stands for it: what it was told, what it
    /// said, how many tells its line refuses first, whether it halted or
    /// its line breaks under the asking -- and whether it answers, how many
    /// of its watches it takes to read an ask, as a daemon busy with a pull
    /// takes, and the most asks it held unread at once, which the test
    /// follows while the asking goes on.
    #[derive(Default)]
    struct Daemon {
        told: Vec<String>,
        said: String,
        answers: bool,
        reads_after: usize,
        unread: Vec<(String, usize)>,
        most_unread: usize,
        refuses: usize,
        halted: bool,
        breaks: bool,
        torn: Option<&'static str>,
        asked: Arc<AtomicUsize>,
        watched: Arc<AtomicUsize>,
    }

    impl Daemon {
        /// A daemon past its round that answers each ask once it has been
        /// watched `reads_after` times since it was told.
        fn answering(reads_after: usize) -> Self {
            Self {
                said: SUMMED_UP.to_owned(),
                answers: true,
                reads_after,
                ..Self::default()
            }
        }

        /// Each ask whose time has come read and answered, as the daemon
        /// says one on its transcript.
        fn read(&mut self) {
            for (ask, waited) in &mut self.unread {
                *waited += 1;
                if self.answers && *waited > self.reads_after {
                    let claim = ask.trim_start_matches("ask ");
                    self.said
                        .push_str(&["TESTD ok ", claim, " [pools.holds:20]\n"].concat());
                }
            }
            let (answers, reads_after) = (self.answers, self.reads_after);
            self.unread
                .retain(|(_, waited)| !answers || *waited <= reads_after);
        }

        /// Watched as [`crate::testing::qemu::Running::watch`] watches --
        /// until the test is true or the patience over, a halted hub an
        /// error -- looked at again and again, as a machine's line is each
        /// time something is said.
        fn watching(
            &mut self,
            waiting_for: &str,
            patience: Duration,
            enough: &mut dyn FnMut(&str) -> bool,
        ) -> Result<Option<String>, Error> {
            // No end where the patience is longer than the clock reaches.
            let until = Instant::now().checked_add(patience);
            loop {
                self.watched.fetch_add(1, Ordering::SeqCst);
                if self.halted {
                    return Err(Error::message(format!(
                        "keeper halted before {waiting_for}"
                    )));
                }
                self.read();
                if enough(&self.said) {
                    return Ok(Some(self.said.clone()));
                }
                if until.is_some_and(|until| Instant::now() >= until) {
                    return Ok(None);
                }
                std::thread::yield_now();
            }
        }
    }

    /// A neighbour as the test stands for it: one of no line to wait on.
    impl super::Beside for Daemon {
        fn daemon(&self) -> Option<Arc<DaemonLine>> {
            None
        }
    }

    impl Line for Daemon {
        fn said(&mut self) -> Result<String, Error> {
            if let Some(torn) = self.torn {
                return Err(Error::message(torn.to_string()));
            }
            Ok(self.said.clone())
        }

        fn tell(&mut self, line: &str) -> Result<(), Error> {
            if self.refuses > 0 {
                self.refuses -= 1;
                return Err(Error::message("no line to its daemon yet"));
            }
            self.asked.fetch_add(1, Ordering::SeqCst);
            assert!(!self.breaks, "the hub's line broke");
            self.told.push(line.to_owned());
            self.unread.push((line.to_owned(), 0));
            self.most_unread = self.most_unread.max(self.unread.len());
            Ok(())
        }

        fn watch(
            &mut self,
            waiting_for: &str,
            patience: Duration,
            _: &[BorrowedFd<'_>],
            enough: &mut dyn FnMut(&str) -> bool,
        ) -> Result<String, Error> {
            Ok(self
                .watching(waiting_for, patience, enough)?
                .unwrap_or_else(|| self.said.clone()))
        }

        fn until(
            &mut self,
            waiting_for: &str,
            patience: Duration,
            _: &[BorrowedFd<'_>],
            enough: &mut dyn FnMut(&str) -> bool,
        ) -> Result<String, Error> {
            self.watching(waiting_for, patience, enough)?
                .ok_or_else(|| {
                    Error::message(format!("keeper did not get as far as {waiting_for}"))
                })
        }
    }

    /// Waits, within a bound of the tests' own, until `counted` has
    /// counted `times`.
    fn until_counted(counted: &AtomicUsize, times: usize) {
        let until = Instant::now() + Timeout::Answer.duration();
        while counted.load(Ordering::SeqCst) < times {
            assert!(Instant::now() < until, "counted {counted:?}");
            std::thread::yield_now();
        }
    }

    /// The test's hub `keeper`, beside the machine: `daemon`'s line, asked
    /// its pull of `files`, after `pause`, its line read and an ask answered
    /// within `patience`.
    fn on(daemon: &mut Daemon, (pause, patience): (Duration, Duration)) -> Hub<'_> {
        Hub {
            name: "keeper".to_owned(),
            line: Box::new(daemon),
            claims: vec!["backup:pulled/files".to_owned()],
            pause,
            reading: patience,
            unanswered: patience,
            lent_by: None,
        }
    }

    /// A hub's pause and patience in a test: no pause, and a line read and
    /// an ask answered whenever the test runs to.
    const AT_ONCE: (Duration, Duration) = (Duration::ZERO, Duration::MAX);

    /// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (Q-454: the image's hub, each machine booted it pulls asked once, by the claim `pulled_claim` names).
    #[test]
    fn the_hub_of_the_machine_under_test_is_found_with_the_machines_it_pulls() {
        // Partition of where the hub is: a neighbour that pulls the image,
        // the image that pulls its neighbours, a hub that is not booted, a
        // hub that pulls only other neighbours, and nothing pulled. Oracle:
        // Q-454 as this module states it -- the image's hub, each machine
        // booted it pulls asked once, by the claim `pulled_claim` names.
        let keeper_beside = |pulled: &[&str]| Pulls {
            hub: Booted::Neighbour(1),
            name: "keeper".to_owned(),
            pulled: pulled.iter().map(|&machine| machine.to_owned()).collect(),
            beside: Vec::new(),
        };
        // The image pulled by a neighbour -- as the image's own world says
        // -- and the neighbour beside it -- another device of its class,
        // whose world names the class's name -- pulled by the same hub:
        // once, and no round of a neighbour's served.
        let (files, sample) = (pulling("keeper", "files"), pulling("keeper", "files"));
        let found = pulls(
            (Some("files"), &["router", "keeper", "files-another"]),
            [(None, &files), (Some(2), &sample)],
        );
        assert_eq!(found, [keeper_beside(&["files"])]);
        assert_eq!(found[0].neighbour(), Some("keeper"));
        assert!(!found[0].serves(), "a neighbour's pulls serve no round");
        // A neighbour the same hub pulls is the test of its own.
        let desk = pulling("keeper", "desk");
        assert_eq!(
            pulls(
                (Some("files"), &["router", "keeper", "desk"]),
                [(None, &files), (Some(2), &desk)]
            ),
            [keeper_beside(&["files"])]
        );
        assert_eq!(
            pulls((Some("router"), &["files", "keeper"]), [(Some(0), &files)]),
            []
        );
        // The image the hub of its neighbours: each neighbour whose world
        // names it, by its place -- the rounds its pulls serve -- once.
        let found = pulls(
            (Some("keeper"), &["files", "desk"]),
            [(Some(0), &files), (Some(0), &files), (Some(1), &desk)],
        );
        assert_eq!(
            found,
            [Pulls {
                hub: Booted::Image,
                name: "keeper".to_owned(),
                pulled: vec!["files".to_owned(), "desk".to_owned()],
                beside: vec![0, 1],
            }]
        );
        assert_eq!(found[0].neighbour(), None);
        assert!(found[0].serves(), "the image's pulls serve their rounds");
        // A hub booted nowhere, an image of no project, and nothing pulled.
        assert_eq!(pulls((Some("files"), &["router"]), [(None, &files)]), []);
        assert_eq!(pulls((None, &["router"]), [(None, &files)]), []);
        assert_eq!(pulls((Some("files"), &["keeper"]), []), []);
    }

    /// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (a line where a neighbour is a hub, or the image pulls it, and no time kept).
    #[test]
    fn a_neighbour_has_a_line_to_its_daemon_where_it_is_a_hub_or_pulled_by_the_image() {
        // Partition: the neighbour that is a hub, another, a neighbour the
        // machine under test pulls -- whose round its line reads on its
        // transcript -- and one it does not. Oracle: Q-454 as this module
        // states it -- only a hub is asked on a line, the machines the
        // image pulls have one its pulls read their rounds by, and none
        // keeps time for the world.
        let neighbour = [Pulls {
            hub: Booted::Neighbour(1),
            name: "keeper".to_owned(),
            pulled: vec!["files".to_owned()],
            beside: Vec::new(),
        }];
        assert!(lines(&neighbour, 1).asked.is_some());
        assert!(lines(&neighbour, 0).asked.is_none());
        assert_eq!(lines(&neighbour, 1).timekeeping, None);
        let image = [Pulls {
            hub: Booted::Image,
            beside: vec![1],
            ..neighbour[0].clone()
        }];
        assert!(lines(&image, 1).asked.is_some());
        assert!(lines(&image, 0).asked.is_none());
        assert!(lines(&[], 0).asked.is_none());
    }

    /// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (each hub on its own line, the image's only while lent, the run's bounds).
    #[test]
    fn each_hub_is_asked_on_its_own_line_its_daemon_waited_for_as_the_run_waits() {
        // Partition: the hub a neighbour (the last), a neighbour held apart,
        // the image, a neighbour named and not started, and an image
        // without a line. Oracle: the line each hub was given, by what it
        // was told -- the image's only while the run lends it -- the time
        // each place's daemon is given to read its line, in the run's own
        // words -- a round's ten minutes, none of its own for the image's
        // -- and an ask's ten minutes; and the image's line the pulls'
        // until the neighbour it pulls has said its round.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let qemu = StandInQemu::running();
        let image = Arc::new(DaemonLine::default());
        let (files, _) = heard(temporary.path(), "files", "", qemu);
        let mut running = [Daemon::default(), Daemon::default(), Daemon::default()];
        let neighbour = |index| Pulls {
            hub: Booted::Neighbour(index),
            name: "keeper".to_owned(),
            pulled: vec!["files".to_owned()],
            beside: Vec::new(),
        };
        let image_hub = Pulls {
            hub: Booted::Image,
            name: "keeper".to_owned(),
            pulled: vec!["files".to_owned(), "desk".to_owned()],
            beside: vec![0, 5],
        };
        let said = |patience| atomos_output::duration(patience);
        let mut places: Vec<Option<&mut Daemon>> = running.iter_mut().map(Some).collect();
        // The third held apart, as the run holds a member of the cluster.
        places[2] = None;
        let found = hubs(
            vec![neighbour(1), neighbour(2), neighbour(3), image_hub.clone()],
            Some(&image),
            places,
            &[Some(Arc::clone(&files)), None, None],
        );
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].claims, ["backup:pulled/files"]);
        assert_eq!(
            (
                said(found[0].pause),
                said(found[0].reading),
                said(found[0].unanswered)
            ),
            (
                "5.0 s".to_owned(),
                "10 min 00 s".to_owned(),
                "10 min 00 s".to_owned()
            )
        );
        assert!(found[0].lent_by.is_none());
        assert_eq!(
            found[1].claims,
            ["backup:pulled/files", "backup:pulled/desk"]
        );
        assert_eq!(found[1].reading, Duration::MAX);
        assert!(
            found[1]
                .lent_by
                .as_ref()
                .is_some_and(|line| Arc::ptr_eq(line, &image))
        );
        let told: Vec<String> = found
            .into_iter()
            .map(|mut hub| match hub.line.tell("ask") {
                Ok(()) => "told".to_owned(),
                Err(why) => why.to_string(),
            })
            .collect();
        assert_eq!(
            told,
            [
                "told",
                "\"ask\" is not the pulls' to ask now: the line is the run's, or an ask is under way"
            ]
        );
        assert_eq!(running[1].told, ["ask"]);
        assert!(running[0].told.is_empty(), "{:?}", running[0].told);
        // The image's line the pulls' until the neighbour it pulls -- the
        // first; the sixth is not booted -- has said its round.
        let unsaid = image
            .served(Duration::ZERO)
            .expect_err("its round not said")
            .to_string();
        assert!(
            unsaid.starts_with(
                "files did not get as far as the summary of its round, pulled by its hub \
                 meanwhile in "
            ),
            "{unsaid}"
        );
        assert!(
            hubs(
                vec![image_hub],
                None,
                Vec::<Option<&mut Daemon>>::new(),
                &[]
            )
            .is_empty()
        );
    }

    /// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (docs/boot/testd.md, the daemon's line format `TESTD <verdict> <id> [<origin>]`).
    #[test]
    fn an_answer_is_the_hub_s_verdict_on_its_pull_of_this_machine_and_nothing_else() {
        // Partition of what the daemon says on its transcript (docs/boot/
        // testd.md, "Its transcript"): held, failed, a longer id, another
        // machine's pull, another claim, a summary, the id alone, and a
        // console's line, which is none of the daemon's. Oracle: the
        // daemon's line format, `TESTD <verdict> <id> [<origin>]`.
        let claim = "backup:pulled/files";
        assert!(answered(
            "TESTD summary 1 answered\nTESTD ok backup:pulled/files [pools.holds:20]\n",
            claim
        ));
        assert!(!answered(
            "[  101.97] atomos-testd[915]: TESTD ok backup:pulled/files [pools.holds:20]\n",
            claim
        ));
        assert!(answered(
            "TESTD failed backup:pulled/files [pools.holds:20]\tnothing to pull\n",
            claim
        ));
        assert!(!answered(
            "TESTD ok backup:pulled/files-and-more [pools.holds:20]\n",
            claim
        ));
        assert!(!answered(
            "TESTD ok backup:pulled/desk [pools.holds:20]\n",
            claim
        ));
        assert!(!answered("TESTD ok backup:current/files [x]\n", claim));
        assert!(!answered("TESTD summary 40 answered, 0 failed\n", claim));
        assert!(!answered("backup:pulled/files\n", claim));
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (asked again after each answer while the test goes on, and over once it ended).
    #[test]
    fn the_hub_is_asked_again_and_again_while_the_test_goes_on() {
        // State transition: asked while `during` runs, an ask after each
        // answer, and over once `during` ended. Oracle: what the hub was
        // told -- each the ask of its pull -- at least three times while
        // `during` waited for it, `during`'s result handed back, and the
        // asking ended well.
        let asked = Arc::new(AtomicUsize::new(0));
        let mut daemon = Daemon {
            asked: Arc::clone(&asked),
            ..Daemon::answering(0)
        };
        let (came, ended) = meanwhile(vec![on(&mut daemon, AT_ONCE)], || {
            until_counted(&asked, 3);
            "tested"
        });
        assert_eq!(came, "tested");
        ended.expect("the asking ended as the test did");
        assert!(daemon.told.len() >= 3, "{:?}", daemon.told);
        assert!(
            daemon
                .told
                .iter()
                .all(|line| line == "ask backup:pulled/files")
        );
    }

    /// Verifies: REQ-TEST-851. Technique: boundary. Oracle: specification (one ask under way at a time however late the hub answers).
    #[test]
    fn a_hub_that_answers_late_holds_one_ask_at_a_time() {
        // Boundary: a hub whose daemon reads each ask only after many of
        // its watches, as one busy with a long pull does, and no pause at
        // all after an answer. Oracle: the module's contract, one ask under
        // way at a time -- never more than one ask unread on the line
        // however late it answers -- and still asked again after each
        // answer.
        let asked = Arc::new(AtomicUsize::new(0));
        let mut daemon = Daemon {
            asked: Arc::clone(&asked),
            ..Daemon::answering(50)
        };
        let ((), ended) = meanwhile(vec![on(&mut daemon, AT_ONCE)], || {
            until_counted(&asked, 4);
        });
        ended.expect("the asking ended as the test did");
        assert_eq!(daemon.most_unread, 1, "{:?}", daemon.told);
        assert!(daemon.told.len() >= 4, "{:?}", daemon.told);
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (a neighbour asked only once it said its round's summary).
    #[test]
    fn a_hub_is_asked_only_once_its_daemon_has_said_its_round() {
        // State transition: a neighbour's daemon still answering its own
        // round -- it reads its line only after its summary -- then past it.
        // Oracle: nothing told while it answers its round, however often it
        // is watched, and its pull asked once it said its summary.
        let (asked, watched) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let mut daemon = Daemon {
            said: "TESTD ok identity:named [x]\n".to_owned(),
            answers: true,
            asked: Arc::clone(&asked),
            watched: Arc::clone(&watched),
            ..Daemon::default()
        };
        let ((), ended) = meanwhile(vec![on(&mut daemon, AT_ONCE)], || {
            until_counted(&watched, 3);
            assert_eq!(asked.load(Ordering::SeqCst), 0, "asked during its round");
        });
        ended.expect("the asking ended as the test did");
        assert!(daemon.told.is_empty(), "{:?}", daemon.told);
        let mut summed = Daemon {
            asked: Arc::clone(&asked),
            ..Daemon::answering(0)
        };
        summed.said.insert_str(0, "TESTD ok identity:named [x]\n");
        let ((), ended) = meanwhile(vec![on(&mut summed, AT_ONCE)], || {
            until_counted(&asked, 1);
        });
        ended.expect("the asking ended as the test did");
        assert_eq!(
            summed.told.first().map(String::as_str),
            Some("ask backup:pulled/files")
        );
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (a hub's claims asked one after the other, again).
    #[test]
    fn a_hub_that_pulls_two_machines_is_asked_each_in_turn() {
        // State transition: a hub's claims asked one after the other.
        // Oracle: what it was told, in the order of its claims, again.
        let asked = Arc::new(AtomicUsize::new(0));
        let mut daemon = Daemon {
            asked: Arc::clone(&asked),
            ..Daemon::answering(0)
        };
        let mut hub = on(&mut daemon, AT_ONCE);
        hub.claims.push("backup:pulled/desk".to_owned());
        let ((), ended) = meanwhile(vec![hub], || until_counted(&asked, 3));
        ended.expect("the asking ended as the test did");
        assert_eq!(
            daemon.told[..3],
            [
                "ask backup:pulled/files",
                "ask backup:pulled/desk",
                "ask backup:pulled/files"
            ]
        );
    }

    /// Verifies: REQ-TEST-851. Technique: boundary. Oracle: specification (a hub that never answers, or never reads its line, ends the asking named once its bound is over).
    #[test]
    fn a_hub_that_never_answers_or_never_reads_its_line_is_said_once_its_bound_is_over() {
        // Boundary: a hub whose daemon reads its line and never answers,
        // and one that never gets as far as reading it, each bound over at
        // once while the test goes on. Oracle: the asking ends with the hub
        // named and what it was waited for, the run fails with it, and it
        // was asked once, or not at all.
        let mut silent = Daemon {
            said: SUMMED_UP.to_owned(),
            ..Daemon::default()
        };
        let quick = (Duration::ZERO, Duration::ZERO);
        let ended = asking(on(&mut silent, quick), &Ending::default());
        let run = together(Ok("tested"), ended).expect_err("a run whose hub never answered fails");
        assert_eq!(
            atomos_error::said(run.as_ref()),
            "the hub keeper: keeper did not get as far as an answer to \"ask backup:pulled/files\""
        );
        assert_eq!(silent.told, ["ask backup:pulled/files"]);
        let mut busy = Daemon::default();
        let ended = asking(on(&mut busy, quick), &Ending::default());
        assert_eq!(
            atomos_error::said(ended.expect_err("never read").as_ref()),
            "the hub keeper: keeper did not get as far as the reading of its line"
        );
        assert!(busy.told.is_empty(), "{:?}", busy.told);
    }

    /// Verifies: REQ-TEST-851. Technique: boundary. Oracle: specification (an ask unanswered given up once the test is over, nothing said of it).
    #[test]
    fn an_ask_unanswered_is_given_up_once_the_test_is_over() {
        // Boundary: a hub that never answers, and the module's own pause
        // and bound. Oracle: `meanwhile` returns once `during` ended -- the
        // hub watched again and again while its answer was waited for, the
        // wait cut short -- having asked once, and nothing said of it.
        let (asked, watched) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let mut daemon = Daemon {
            said: SUMMED_UP.to_owned(),
            asked: Arc::clone(&asked),
            watched: Arc::clone(&watched),
            ..Daemon::default()
        };
        let hub = on(&mut daemon, (super::PAUSE, super::UNANSWERED));
        let ((), ended) = meanwhile(vec![hub], || {
            until_counted(&asked, 1);
            let seen = watched.load(Ordering::SeqCst);
            until_counted(&watched, seen + 3);
        });
        ended.expect("the asking ended as the test did");
        assert_eq!(daemon.told, ["ask backup:pulled/files"]);
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (a test that panics ends the asking; its panic is said).
    #[test]
    fn a_test_that_panics_ends_the_asking_and_its_panic_is_what_is_said() {
        // State transition: `during` panics. Oracle: the panic reaches the
        // test -- the asking over, not waited for without end.
        let asked = Arc::new(AtomicUsize::new(0));
        let mut daemon = Daemon {
            asked: Arc::clone(&asked),
            ..Daemon::answering(0)
        };
        let hub = on(&mut daemon, AT_ONCE);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            meanwhile(vec![hub], || {
                until_counted(&asked, 1);
                panic!("a claim the test waits for never came");
            })
        }))
        .expect_err("the panic, said");
        assert_eq!(
            panicked.downcast_ref::<&str>(),
            Some(&"a claim the test waits for never came")
        );
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (the asking's panic is the run's once the test ends).
    #[test]
    fn a_hub_s_line_that_panics_is_a_panic_of_the_run_once_the_test_ends() {
        // State transition: the asking panics -- the hub's line broke under
        // it. Oracle: the test goes on to its own end, and the asking's
        // panic is the run's, never a hub that seems to have been asked.
        let asked = Arc::new(AtomicUsize::new(0));
        let mut daemon = Daemon {
            breaks: true,
            asked: Arc::clone(&asked),
            ..Daemon::answering(0)
        };
        let hub = on(&mut daemon, AT_ONCE);
        let tested = std::sync::atomic::AtomicBool::new(false);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            meanwhile(vec![hub], || {
                // Told, and breaking: the panic follows, whenever the test
                // ends.
                until_counted(&asked, 1);
                tested.store(true, Ordering::SeqCst);
                Ok::<_, Error>(())
            })
        }))
        .expect_err("the asking's panic, said");
        assert!(tested.load(Ordering::SeqCst));
        assert_eq!(
            panicked.downcast_ref::<&str>(),
            Some(&"the hub's line broke")
        );
    }

    /// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (no hub, nothing asked).
    #[test]
    fn where_nothing_pulls_the_machine_nothing_is_asked() {
        // Partition: no hub. Oracle: `during`'s own result, handed back
        // with no line to ask on, and nothing that could have failed.
        let (came, ended) = meanwhile(Vec::new(), || 7);
        assert_eq!(came, 7);
        ended.expect("nothing was asked");
    }

    /// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (the rounds the machine's pulls serve are a step of their own only where it pulls a machine beside it; the line taken back either way).
    #[test]
    fn the_rounds_the_pulls_serve_are_a_step_of_their_own_where_it_pulls_any() {
        // Partition of the machine under test: no line, a line that pulls
        // nothing beside it, a line that pulls a machine beside it. Oracle:
        // the step added only for the last, the route's first; and the wait
        // run in it or without one, the line the run's after either.
        let output = atomos_output::Output::new(false);
        let route = output.route("Test gw");
        let pulls_nothing = Arc::new(DaemonLine::default());
        let pulls = Arc::new(DaemonLine::default());
        pulls.pulls(vec![Arc::default()]);
        assert_eq!(super::serving_step(&route, None), None);
        assert_eq!(super::serving_step(&route, Some(&pulls_nothing)), None);
        assert_eq!(super::serving_step(&route, Some(&pulls)), Some(0));
        route.plan();
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let (running, _hanging_up) = super::super::qemu::tests::unaskable(temporary.path(), 0);
        super::served(&route, Some(0), &running).expect("nothing to serve");
        super::served(&route, None, &running).expect("nothing to serve");
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (a line that refuses an ask fails the asking, said as the hub's).
    #[test]
    fn a_line_that_refuses_an_ask_ends_the_asking_and_is_said_with_the_run() {
        // State transition: the hub's line refuses the ask -- it never
        // connected, or broke, each for good -- while the test goes on.
        // Oracle: the asking ends at once with the refusal, said as the
        // hub's, and nothing told.
        let mut daemon = Daemon {
            refuses: usize::MAX,
            ..Daemon::answering(0)
        };
        let refused = asking(on(&mut daemon, AT_ONCE), &Ending::default())
            .expect_err("a hub whose line refuses an ask fails the asking");
        assert!(daemon.told.is_empty(), "{:?}", daemon.told);
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "the hub keeper: no line to its daemon yet"
        );
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (an ask refused once the asking ended -- the run's line taken back -- is no failure).
    #[test]
    fn an_ask_refused_once_the_asking_ended_is_no_failure() {
        // State transition: the ask refused, the asking ended meanwhile --
        // the run took its line back. Oracle: the ask is given up quietly,
        // no answer waited for and no pause watched.
        let watched = Arc::new(AtomicUsize::new(0));
        let mut daemon = Daemon {
            refuses: 1,
            watched: Arc::clone(&watched),
            ..Daemon::answering(0)
        };
        super::asked_once(&mut daemon, "backup:pulled/files", AT_ONCE, (&[], &|| true))
            .expect("an ask refused once the asking ended is no failure");
        assert_eq!(daemon.refuses, 0);
        assert!(daemon.told.is_empty(), "{:?}", daemon.told);
        assert_eq!(watched.load(Ordering::SeqCst), 0);
    }

    /// Verifies: REQ-TEST-851. Technique: fault-injection. Oracle: specification (what a hub's daemon said cannot be read: a failure while the asking goes on, nothing once it ended).
    #[test]
    fn a_transcript_unread_once_the_asking_ended_is_no_failure() {
        // Fault injection: the hub's transcript cannot be read as an ask is
        // about to be told -- the run let its machine go, a record torn.
        // Oracle: once the asking ended, the ask is given up quietly and
        // nothing told; while it goes on, the reading's failure is said.
        let mut daemon = Daemon {
            torn: Some("keeper: its test daemon's transcript is torn"),
            ..Daemon::answering(0)
        };
        super::asked_once(&mut daemon, "backup:pulled/files", AT_ONCE, (&[], &|| true))
            .expect("unread once the asking ended is no failure");
        let unread = super::asked_once(
            &mut daemon,
            "backup:pulled/files",
            AT_ONCE,
            (&[], &|| false),
        )
        .expect_err("unread while it goes on");
        assert_eq!(
            atomos_error::said(unread.as_ref()),
            "keeper: its test daemon's transcript is torn"
        );
        assert!(daemon.told.is_empty(), "{:?}", daemon.told);
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (a hub's halt ends the asking, said after the machine's own failure).
    #[test]
    fn a_hub_that_halted_ends_the_asking_and_is_said_with_the_run() {
        // State transition: the hub halts (a failed unit's
        // `FailureAction=halt`). Oracle: the asking ends with the hub's
        // halt, `during` goes on to its own end, and the two are said as one
        // -- the machine's own failure first where it has one.
        let watched = Arc::new(AtomicUsize::new(0));
        let mut daemon = Daemon {
            halted: true,
            watched: Arc::clone(&watched),
            ..Daemon::answering(0)
        };
        let halted = pulled(vec![on(&mut daemon, AT_ONCE)], || {
            until_counted(&watched, 1);
            Ok("tested")
        })
        .expect_err("a run whose hub halted fails");
        assert!(daemon.told.is_empty(), "{:?}", daemon.told);
        assert_eq!(
            atomos_error::said(halted.as_ref()),
            "the hub keeper: keeper halted before the reading of its line"
        );
        // Each said with the causes under it.
        assert_eq!(
            together(
                Err::<(), _>(Error::message("no answer in 30 s").context("files did not answer")),
                Err(Error::message("power off").context("the hub keeper"))
            )
            .expect_err("both")
            .to_string(),
            "files did not answer: no answer in 30 s\nand the hub keeper: power off"
        );
        assert_eq!(together(Ok(7), Ok(())).expect("held"), 7);
    }

    /// The line of the machine under test, `image`, taken up in `at` as its
    /// start takes it up -- its socket `image.asked.sock`, a listener's, and
    /// its daemon's transcript `image.transcript` -- on the stand-in QEMU
    /// `qemu`, and the hub it is, asked its pull of `files` with no pause:
    /// the line, its transcript, and the hub.
    fn image_hub(
        at: &Path,
        qemu: StandInQemu,
    ) -> (Arc<DaemonLine>, std::path::PathBuf, Hub<'static>) {
        let (line, log) = heard(at, "image", "", qemu);
        let mut found = hubs(
            vec![Pulls {
                hub: Booted::Image,
                name: "keeper".to_owned(),
                pulled: vec!["files".to_owned()],
                beside: Vec::new(),
            }],
            Some(&line),
            Vec::<Option<&mut Daemon>>::new(),
            &[],
        );
        let mut hub = found.pop().expect("the image, the hub");
        hub.pause = Duration::ZERO;
        (line, log, hub)
    }

    /// A stand-in for the image's daemon on `listener`: each ask it hears
    /// answered held on its transcript `log`, and sent to the test,
    /// until its line is shut down ([`shut`]); and its end of the line,
    /// handed to the test once connected.
    fn answering_on(
        listener: std::os::unix::net::UnixListener,
        log: std::path::PathBuf,
        heard: std::sync::mpsc::Sender<String>,
    ) -> StandIn {
        let (hand, handed) = std::sync::mpsc::channel();
        let daemon = std::thread::spawn(move || {
            let stream = accepted(&listener).expect("connected");
            hand.send(stream.try_clone().expect("its end, kept"))
                .expect("the test holds it");
            for asked in std::io::BufReader::new(stream)
                .lines()
                .map_while(Result::ok)
            {
                let claim = asked.trim_start_matches("ask ").to_owned();
                say(&log, &[&format!("TESTD ok {claim} [x]")]);
                // The test may have stopped listening; the stand-in goes on
                // answering until its line is shut down.
                let _ = heard.send(asked);
            }
        });
        (daemon, handed)
    }

    /// A stand-in daemon's thread, and its end of the line.
    type StandIn = (
        std::thread::JoinHandle<()>,
        std::sync::mpsc::Receiver<std::os::unix::net::UnixStream>,
    );

    /// The stand-in daemon's line shut down, as QEMU's end closes it, and
    /// the stand-in ended: it, and the line's own reader of what QEMU's end
    /// says, hear the line's end.
    fn shut((daemon, handed): StandIn) {
        handed
            .recv_timeout(Timeout::Answer.duration())
            .expect("connected")
            .shutdown(std::net::Shutdown::Both)
            .expect("shut down");
        daemon.join().expect("the stand-in daemon");
    }

    /// The test over and the line the run's again however the test's side
    /// ends, so that the asking ends and its scope with it.
    struct Closing<'a>(&'a Ending, &'a DaemonLine);

    impl Drop for Closing<'_> {
        fn drop(&mut self) {
            self.0.end();
            self.1.let_go();
        }
    }

    /// Verifies: REQ-TEST-851. Technique: scenario. Oracle: specification (the image asked on its own line only while lent, each ask answered before the run has its line back, none after).
    #[test]
    fn the_machine_under_test_is_asked_on_its_own_line_while_the_run_lends_it() {
        // Requirement: where the machine under test is the hub, its pulls
        // are asked on its own line -- one line, shared with the run -- an
        // ask at a time, from the run's lending it to the run's taking it
        // back. Technique: a stand-in daemon on a real socket that answers
        // each ask on the daemon's line, as testd does. Oracle: what the
        // daemon heard; every ask it heard answered by the time the run has
        // its line back, none told after; and the asking ending by itself
        // once the run took the line back, the test not over.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-hub-image-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let qemu = StandInQemu::running();
        let listener =
            std::os::unix::net::UnixListener::bind(at.join("image.asked.sock")).expect("the line");
        let (line, log, hub) = image_hub(at, qemu);
        let answers = || {
            DaemonLine::said(&line)
                .expect("read whole")
                .matches("TESTD ok backup:pulled/files ")
                .count()
        };
        let (heard, hearing) = std::sync::mpsc::channel();
        let daemon = answering_on(listener, log, heard);
        let ending = Ending::default();
        let (ended, answered) = std::thread::scope(|scope| {
            let (done, finished) = std::sync::mpsc::channel();
            let _closing = Closing(&ending, &line);
            let ending = &ending;
            scope.spawn(move || done.send(asking(hub, ending)));
            line.lend();
            let asks: Vec<String> = (0..2)
                .map(|_| {
                    hearing
                        .recv_timeout(Timeout::Answer.duration())
                        .expect("an ask heard")
                })
                .collect();
            assert_eq!(asks, ["ask backup:pulled/files", "ask backup:pulled/files"]);
            line.take_back().expect("taken back");
            let answered = answers();
            (finished.recv_timeout(Timeout::Answer.duration()), answered)
        });
        ended
            .expect("the asking ended once the run took its line back")
            .expect("and ended well");
        assert!(line.taken_back());
        drop(line);
        shut(daemon);
        let heard = 2 + hearing.try_iter().count();
        assert_eq!(
            answered, heard,
            "an ask told and not answered as the run took its line back"
        );
    }

    /// Verifies: REQ-TEST-851. Technique: scenario. Oracle: specification (the coordinator's ruling on pullasks' finding 2: the window the neighbour's need, not the prober's time).
    #[test]
    fn the_image_pulls_a_slow_neighbour_until_it_has_said_its_round_however_soon_the_prober_ends() {
        // Requirement (the coordinator's ruling on pullasks' finding 2):
        // where the machine under test is the hub, its line is the pulls'
        // until each machine beside it that it pulls has said its round --
        // the window what the neighbour needs, not how long the prober
        // takes. Technique: a prober that ends at once -- the run takes the
        // line back as soon as it lent it -- and a neighbour that says its
        // summary on its transcript only after three pulls; a stand-in
        // daemon on a real socket answers each ask. Oracle: the asks heard while the
        // neighbour had not said its round, the line still lent then, and
        // taken back once it had, the asking ending by itself.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-hub-window-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let qemu = StandInQemu::running();
        let listener =
            std::os::unix::net::UnixListener::bind(at.join("image.asked.sock")).expect("the line");
        let (line, log, hub) = image_hub(at, qemu);
        let (files, files_log) = heard(at, "files", "[ 30.0] booted\n", qemu);
        line.pulls(vec![files]);
        let (heard, hearing) = std::sync::mpsc::channel();
        let daemon = answering_on(listener, log, heard);
        let ending = Ending::default();
        let ended = std::thread::scope(|scope| {
            let (done, finished) = std::sync::mpsc::channel();
            let _closing = Closing(&ending, &line);
            let ending = &ending;
            scope.spawn(move || done.send(asking(hub, ending)));
            line.lend();
            // The prober done at once: the run takes its line back once
            // the round its pulls serve is said.
            let serving = scope.spawn(|| {
                let served = line.served(Timeout::Answer.duration());
                line.take_back().expect("taken back");
                served
            });
            for _ in 0..3 {
                hearing
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("a pull asked while files has not said its round");
            }
            assert!(
                line.lent(),
                "the line taken back before files said its round"
            );
            say(&files_log, &["TESTD summary 9 answered, 0 failed"]);
            serving
                .join()
                .expect("the run")
                .expect("files said its round");
            assert!(line.taken_back());
            finished.recv_timeout(Timeout::Answer.duration())
        });
        ended
            .expect("the asking ended once the run took its line back")
            .expect("and ended well");
        drop(line);
        shut(daemon);
    }

    /// Verifies: REQ-TEST-851. Technique: boundary. Oracle: specification (nothing asked of the image until the run lends its line).
    #[test]
    fn the_machine_under_test_is_asked_nothing_until_the_run_lends_its_line() {
        // Boundary: the run has not read the machine's round, and the time
        // the asking gives it is over at once. Oracle: the asking ends
        // saying so, with the machine named, and its line never connected:
        // nothing said on it.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-hub-unlent-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let qemu = StandInQemu::running();
        let listener =
            std::os::unix::net::UnixListener::bind(at.join("image.asked.sock")).expect("the line");
        let (_line, _, mut hub) = image_hub(at, qemu);
        hub.reading = Duration::ZERO;
        let unread = asking(hub, &Ending::default()).expect_err("never lent");
        assert!(
            atomos_error::said(unread.as_ref()).starts_with(
                "the hub keeper: image did not get as far as the reading of its line in "
            ),
            "{unread:?}"
        );
        listener.set_nonblocking(true).expect("nonblocking");
        assert_eq!(
            accepted(&listener)
                .map(|_| ())
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::WouldBlock),
            "nothing said on its line"
        );
    }

    /// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: observation (the test's end heard by a hub's waits on the kernel's word, long before their bound).
    #[test]
    fn the_end_of_the_test_ends_a_hub_s_wait_long_before_its_bound() {
        // State transition: the image the hub, its line never lent -- its
        // pulls waiting for their turn without a bound of their own -- and
        // the test ending meanwhile. Oracle: the asking ends well, woken by
        // the test's word, nothing asked.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-hub-over-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let qemu = StandInQemu::running();
        let _listener =
            std::os::unix::net::UnixListener::bind(at.join("image.asked.sock")).expect("the line");
        let (line, _, hub) = image_hub(at, qemu);
        let ((), ended) = meanwhile(vec![hub], || ());
        ended.expect("the asking ended as the test did");
        assert!(!line.lent() && !line.taken_back());
    }
}
