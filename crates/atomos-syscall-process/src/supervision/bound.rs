// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! How long a program is waited for -- its [`Bound`], held by a [`Clock`] --
//! and what else ends the wait: its caller's [`Stop`].

use std::os::fd::{AsFd as _, BorrowedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long a group asked to end has before it is ended (decision 0200).
pub const GRACE: Duration = Duration::from_secs(10);

/// How long a group asked to end on a signal this process noted has before
/// it is ended: less than the CI's run gives a job it asks to end
/// (`atomos_ci::run::ENDING`), so that a program the driver runs for itself
/// ends what it runs before it is ended itself.
pub const RELAYED: Duration = Duration::from_millis(500);

/// What holds a program to its bound: asked, before each wait, how long by
/// the clock the wait may go on before it is asked again.
///
/// A bound by the clock is a [`Deadline`]; a caller that counts its
/// program's time otherwise -- the test kit, by the program's own time, the
/// clock less what its threads waited for a processor -- holds it by a clock
/// of its own, and the runner waits by what that says.
pub trait Clock {
    /// How long the wait may go on by the clock before this is asked again;
    /// `None` once the bound is met.
    fn rest(&mut self) -> Option<Duration>;

    /// The bound itself, as a person is told it.
    fn within(&self) -> Duration;

    /// Whether a program that ran `ran` by the clock, to the time of its
    /// end, ran past the bound -- however late the wait learnt the end: a
    /// bound by the clock judges it so ([`Deadline`]); a clock that counts
    /// the program's time otherwise judges by its own count alone, and says
    /// no.
    fn overrun_by(&self, ran: Duration) -> bool {
        let _ = ran;
        false
    }
}

/// A bound by the clock: `within` of when it was set.
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    /// When it was set.
    began: Instant,
    /// How long from then.
    within: Duration,
}

impl Deadline {
    /// `within` from now.
    #[must_use]
    pub fn within(within: Duration) -> Self {
        Self::since(Instant::now(), within)
    }

    /// `within` from `began`: the bound of a program started then
    /// ([`Started::began`](super::Started::began)) whose wait begins later
    /// -- one of several started side by side and waited for in turn --,
    /// so that it is held, and judged, by the time it ran.
    #[must_use]
    pub fn since(began: Instant, within: Duration) -> Self {
        Self { began, within }
    }
}

impl Clock for Deadline {
    fn rest(&mut self) -> Option<Duration> {
        let rest = self.within.saturating_sub(self.began.elapsed());
        (!rest.is_zero()).then_some(rest)
    }

    fn within(&self) -> Duration {
        self.within
    }

    fn overrun_by(&self, ran: Duration) -> bool {
        ran > self.within
    }
}

/// How long a program may run, by the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    /// This long from its start.
    Within(Duration),
    /// For as long as it runs: only where its caller's own setting says so,
    /// as a variable's `timeout: unlimited` does (the engine's).
    Unlimited,
}

/// A clock that is never met: [`Bound::Unlimited`].
#[derive(Debug, Clone, Copy)]
struct Unlimited;

impl Clock for Unlimited {
    fn rest(&mut self) -> Option<Duration> {
        Some(Duration::MAX)
    }

    fn within(&self) -> Duration {
        Duration::MAX
    }
}

impl Bound {
    /// The clock that holds it, set now.
    #[must_use]
    pub fn clock(self) -> Box<dyn Clock> {
        match self {
            Self::Within(within) => Box::new(Deadline::within(within)),
            Self::Unlimited => Box::new(Unlimited),
        }
    }
}

/// What a wait says where no pipe could be made to hear a [`Stop`] on.
const UNMADE: &str = "no pipe could be made to hear a stop on";

/// What asks a program to end while it is waited for: set by another thread
/// of its caller's -- a job of the CI's own whose sibling failed -- and heard
/// by the wait as an event, the reading end of a pipe turned readable, never
/// by a look at it after a pause.
#[derive(Debug, Default)]
pub struct Stop {
    /// Whether it is set: under this lock the pipe is made and told, so that
    /// a stop set while a wait makes its pipe is never missed.
    set: Mutex<bool>,
    /// The pipe a wait hears it on, its reading and its writing end, made by
    /// the first wait that waits for it; none where none could be made.
    pipe: OnceLock<Option<(std::io::PipeReader, std::io::PipeWriter)>>,
    /// The same, as a flag, set with it: for a wait that is not a child
    /// program's -- the one HTTPS client's, which looks at its stop within
    /// each step it waits in ([`Stop::flag`]).
    flag: Arc<AtomicBool>,
}

impl Stop {
    /// Not set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set: every wait for it ends, and every wait after.
    pub fn set(&self) {
        use std::io::Write as _;
        let mut set = self
            .set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !*set {
            *set = true;
            self.flag.store(true, Ordering::SeqCst);
            if let Some(Some((_, writing))) = self.pipe.get() {
                // One byte into an empty pipe, which takes it at once.
                let mut writing: &std::io::PipeWriter = writing;
                let _ = writing.write_all(&[1]);
            }
        }
    }

    /// Whether it is set.
    #[must_use]
    pub fn is_set(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// It as a flag, set once it is set: what a wait that is not a child
    /// program's is handed -- the one HTTPS client's request
    /// (`atomos_http_agent::Request::until`), which looks at it within each
    /// step it waits in, so that a job asked to end ends its fetch as it
    /// ends its programs.
    #[must_use]
    pub fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.flag)
    }

    /// The descriptor a wait polls for it, readable once it is set; `None`
    /// where it is set already.
    ///
    /// # Errors
    ///
    /// Where no pipe could be made for it.
    pub(super) fn heard(&self) -> Result<Option<BorrowedFd<'_>>, std::io::Error> {
        let set = self
            .set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *set {
            return Ok(None);
        }
        let made = self.pipe.get_or_init(|| std::io::pipe().ok()).as_ref();
        let (reading, _) = made.ok_or_else(|| std::io::Error::other(UNMADE))?;
        Ok(Some(reading.as_fd()))
    }
}
