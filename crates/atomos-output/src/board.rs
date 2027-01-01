// SPDX-License-Identifier: Apache-2.0

//! The lines at the foot of the terminal that change while a command runs:
//! one for each running step -- its activity indicator, its place, its name,
//! the bytes it has moved and the time it has taken -- and under it, once it
//! has logged anything, what it is doing now. Everything else a command says
//! goes above them, once, as it is.
//!
//! Written here rather than taken from `indicatif` (Q-205): what is drawn is
//! a few lines put back in place ten times a second, which takes three of the
//! terminal's own controls (ECMA-48) -- the line's start, up a line, and
//! clear to the end of the screen -- and a clock. Every line is cut a column
//! short of the terminal's width, so that none of them wraps and the board
//! is always as many rows as it has lines.
//!
//! Where nothing is drawn, the same clock keeps the running steps' time for
//! a log: a step still running after thirty seconds is said there, its
//! place, its name and how long it has run, and again at each later bound
//! ([`bound`]), so that a log of a run that hangs names the step that hangs
//! (decision 0028, 2026-12-30; CLI-126). The clock runs only while the board
//! has a step to keep the time of: a display with none starts no thread and
//! wakes nobody.

use std::fmt::Write as _;
use std::io::Write;
use std::sync::mpsc::{RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_quantity_notation::{Notation, Stored};

use crate::look::{self, Look};

/// How often the indicator and the times move.
const TICK: Duration = Duration::from_millis(100);

/// The bounds a step that still runs is said at where nothing is drawn,
/// counted from its start: thirty seconds, a minute, two, four and eight.
const BOUNDS: [Duration; 5] = [
    Duration::from_secs(30),
    Duration::from_mins(1),
    Duration::from_mins(2),
    Duration::from_mins(4),
    LAST,
];

/// The last of [`BOUNDS`].
const LAST: Duration = Duration::from_mins(8);

/// How far apart the bounds after [`LAST`] are.
const LATER: Duration = Duration::from_mins(10);

/// The `passed`th bound of a running step, counting from nought: one of
/// [`BOUNDS`], and after the last of them every [`LATER`] -- 18 min, 28 min
/// -- so that a log of a healthy run stays as short as its finished steps,
/// and one of a run that hangs grows by a line every ten minutes.
fn bound(passed: usize) -> Duration {
    BOUNDS.get(passed).copied().unwrap_or_else(|| {
        // Past every one of them: the first after them is the first later.
        let after = u32::try_from(passed.saturating_sub(BOUNDS.len() - 1)).unwrap_or(u32::MAX);
        LAST.saturating_add(LATER.saturating_mul(after))
    })
}

/// The time the board keeps, and whether a thread of the board's own turns
/// it: the machine's monotonic clock, which it does ([`Clock::system`]); or,
/// in a test, the test's own, which the test sets, and turns itself or
/// leaves to the board's thread.
#[derive(Clone)]
pub(crate) struct Clock {
    read: Arc<dyn Fn() -> Instant + Send + Sync>,
    turns_itself: bool,
}

impl Clock {
    /// The machine's monotonic clock, turned by the board's own thread.
    pub(crate) fn system() -> Self {
        Self {
            read: Arc::new(Instant::now),
            turns_itself: true,
        }
    }

    /// A test's own clock: what `read` says, the board turned by its own
    /// thread where `turns_itself`, and by the test alone
    /// ([`Board::turn`]) where not.
    #[cfg(test)]
    pub(crate) fn of(
        read: impl Fn() -> Instant + Send + Sync + 'static,
        turns_itself: bool,
    ) -> Self {
        Self {
            read: Arc::new(read),
            turns_itself,
        }
    }

    /// What the clock reads now.
    pub(crate) fn now(&self) -> Instant {
        (self.read)()
    }
}

/// A line on the board, as [`Board::add`] answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Id(u64);

/// What a line on the board shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Line {
    /// A running step: its place, its name, since when, how many bytes of
    /// how many it has moved, if it moves bytes -- and, where nothing is
    /// drawn, how many of its bounds it has run past: each said, but those
    /// a late turn of the clock passed at once, which it said once.
    Step {
        place: String,
        name: String,
        since: Instant,
        bytes: Option<(u64, u64)>,
        passed: usize,
    },
    /// What the step above it is doing now.
    Doing(String),
}

/// The board, drawn on a terminal, or nothing at all where there is none.
pub(crate) struct Board {
    shared: Arc<Mutex<State>>,
    /// Whether it is drawn, and its clock: the state's, read without it.
    drawn: bool,
    clock: Clock,
    /// The ticker, while the board has a line to move or a step to keep the
    /// time of: started with the first and stopped with the last, so that a
    /// display with none -- a test program's, a command that says only what
    /// it found -- starts no thread and wakes nobody. Held while a line is
    /// added or taken off, so that whether one runs follows the lines; taken
    /// before the state, which the ticker takes alone.
    ticker: Mutex<Option<Ticker>>,
    /// What starts the ticker's thread, where the program handed one
    /// ([`Board::starting_by`]); the board starts it itself otherwise.
    starter: OnceLock<Starter>,
}

/// What starts the board's thread: handed what starts it, it calls that --
/// in a frame of the program's own, such as the terminal's signals blocked
/// around it, which the thread inherits -- or, where it cannot start it as
/// it must, does not, and the board goes on unturned.
pub(crate) type Starter = Box<dyn Fn(&mut dyn FnMut()) + Send + Sync>;

/// The one thread that turns the board's clock: drawn, the next frame each
/// [`TICK`]; where nothing is drawn, the line of each step that has run past
/// its next bound, at that bound.
struct Ticker {
    /// Sent when a step is added, whose first bound may come before the one
    /// waited for, and when a question gave the board back; dropped to stop
    /// the thread, whose wait ends at once.
    nudge: Sender<()>,
    thread: JoinHandle<()>,
}

impl Ticker {
    /// The thread started; none where the system gives none -- a limit of
    /// its tasks reached -- for a status line is no reason to stop a
    /// command: the board goes on unturned, and asks again with its next
    /// line.
    fn start(shared: Arc<Mutex<State>>) -> Option<Self> {
        let (nudge, nudged) = std::sync::mpsc::channel::<()>();
        std::thread::Builder::new()
            .name("output-clock".to_owned())
            .spawn(move || {
                // An animation's period, or the bound a step will run past
                // next: each a time that no event marks. Turned at it, or
                // when nudged, until the board is done with it, which ends
                // the wait at once.
                let mut wait = locked(&shared).wait();
                while nudged.recv_timeout(wait) != Err(RecvTimeoutError::Disconnected) {
                    wait = locked(&shared).turn();
                }
            })
            .ok()
            .map(|thread| Self { nudge, thread })
    }

    /// Turned now: a step was added, or the board given back. A thread that
    /// is gone has nothing to hear it.
    fn nudged(&self) {
        let _ = self.nudge.send(());
    }

    /// Stopped, and its thread ended: nothing of it writes after this.
    fn stop(self) {
        drop(self.nudge);
        // A ticker that panicked has nothing left to write either.
        let _ = self.thread.join();
    }
}

/// The board's state, taken: nothing that holds it can panic, and a
/// poisoned lock is still the state.
fn locked(shared: &Mutex<State>) -> MutexGuard<'_, State> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

impl std::fmt::Debug for Board {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Board")
            .field("lines", &self.state().lines.len())
            .finish_non_exhaustive()
    }
}

/// The board's lines, and where they are drawn.
struct State {
    lines: Vec<(Id, Line)>,
    next: u64,
    /// How many rows of it are on the screen now, the cursor at the end of
    /// the last.
    on_screen: usize,
    frame: usize,
    /// While something else has the terminal: drawn again when it is done.
    paused: bool,
    drawn: bool,
    look: Look,
    clock: Clock,
    out: Box<dyn Write + Send>,
    width: Box<dyn Fn() -> usize + Send>,
}

impl Board {
    /// A board on `out`, `width()` columns wide, keeping the time by `clock`
    /// -- drawn when `drawn`, and otherwise only ever the lines said above
    /// it and the running steps' bounds.
    pub(crate) fn new(
        drawn: bool,
        look: Look,
        clock: Clock,
        out: Box<dyn Write + Send>,
        width: Box<dyn Fn() -> usize + Send>,
    ) -> Self {
        let shared = Arc::new(Mutex::new(State {
            lines: Vec::new(),
            next: 0,
            on_screen: 0,
            frame: 0,
            paused: false,
            drawn,
            look,
            clock: clock.clone(),
            out,
            width,
        }));
        Self {
            shared,
            drawn,
            clock,
            ticker: Mutex::new(None),
            starter: OnceLock::new(),
        }
    }

    /// `start` made what starts the board's thread from now on, where
    /// nothing was handed before: the first holds, so that a thread is
    /// started one way for the board's whole life.
    pub(crate) fn starting_by(&self, start: Starter) {
        // A second is refused and dropped: the first holds.
        drop(self.starter.set(start));
    }

    fn ticker(&self) -> MutexGuard<'_, Option<Ticker>> {
        self.ticker.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a ticker runs now, for a test to read.
    #[cfg(test)]
    pub(crate) fn ticking(&self) -> bool {
        self.ticker().is_some()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        locked(&self.shared)
    }

    /// What the board's clock reads now: the time a step begins and ends by.
    pub(crate) fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Whether the board is drawn on a terminal.
    pub(crate) fn drawn(&self) -> bool {
        self.drawn
    }

    /// Put a line on the board: at its foot, or right under `after`.
    pub(crate) fn add(&self, line: Line, after: Option<Id>) -> Id {
        let mut ticker = self.ticker();
        // Drawn, every line moves; where not, a step's time is kept.
        let start = (self.drawn || matches!(line, Line::Step { .. })) && self.clock.turns_itself;
        let id = {
            let mut state = self.state();
            let id = Id(state.next);
            state.next += 1;
            let at = after
                .and_then(|after| state.lines.iter().position(|(id, _)| *id == after))
                .map_or(state.lines.len(), |at| at + 1);
            state.lines.insert(at, (id, line));
            state.draw();
            id
        };
        match ticker.as_ref() {
            None if start => {
                let mut turning = || *ticker = Ticker::start(Arc::clone(&self.shared));
                match self.starter.get() {
                    Some(starter) => starter(&mut turning),
                    None => turning(),
                }
            }
            // Its first bound may come before the one waited for.
            Some(running) if start && !self.drawn => running.nudged(),
            _ => {}
        }
        id
    }

    /// Change what a line shows.
    pub(crate) fn update(&self, id: Id, change: impl FnOnce(&mut Line)) {
        let mut state = self.state();
        if let Some((_, line)) = state.lines.iter_mut().find(|(line, _)| *line == id) {
            change(line);
            state.draw();
        }
    }

    /// What a line shows now, for a test to read.
    #[cfg(test)]
    pub(crate) fn line(&self, id: Id) -> Option<Line> {
        self.state()
            .lines
            .iter()
            .find(|(line, _)| *line == id)
            .map(|(_, line)| line.clone())
    }

    /// The clock turned by hand, as the ticker turns it: what a test with a
    /// clock of its own does after it set the time.
    #[cfg(test)]
    pub(crate) fn turn(&self) -> Duration {
        self.state().turn()
    }

    /// Take a line off the board.
    pub(crate) fn remove(&self, id: Id) {
        let mut ticker = self.ticker();
        let empty = {
            let mut state = self.state();
            state.lines.retain(|(line, _)| *line != id);
            state.draw();
            state.lines.is_empty()
        };
        if empty && let Some(running) = ticker.take() {
            running.stop();
        }
    }

    /// A line said above the board, once, as it is.
    pub(crate) fn above(&self, text: &str) {
        self.state().above(text);
    }

    /// Do something with the board off the screen -- ask a question -- and
    /// put it back afterwards: nothing is drawn or said while it is asked,
    /// and a step that ran past a bound meanwhile is said once it is back.
    pub(crate) fn suspended<R>(&self, work: impl FnOnce() -> R) -> R {
        {
            let mut state = self.state();
            let out = state.home();
            state.on_screen = 0;
            state.paused = true;
            state.write(&out);
        }
        let answer = work();
        let ticker = self.ticker();
        {
            let mut state = self.state();
            state.paused = false;
            state.draw();
        }
        if let Some(running) = ticker.as_ref() {
            running.nudged();
        }
        answer
    }
}

impl Drop for Board {
    /// The ticker stops, and nothing of the board is left on the screen.
    fn drop(&mut self) {
        let ticker = self.ticker().take();
        if let Some(ticker) = ticker {
            ticker.stop();
        }
        let mut state = self.state();
        let out = state.home();
        state.on_screen = 0;
        state.write(&out);
    }
}

impl State {
    /// Back to where the board starts, and everything from there cleared:
    /// the line's start, as many rows up as the board has below its first,
    /// and the screen cleared to its end.
    fn home(&self) -> String {
        if !self.drawn || self.on_screen == 0 {
            return String::new();
        }
        let mut out = String::from("\r");
        if self.on_screen > 1 {
            let _ = write!(out, "\u{1b}[{}A", self.on_screen - 1);
        }
        out.push_str("\u{1b}[J");
        out
    }

    /// A line said above the board, once, as it is, and the board drawn
    /// again under it.
    fn above(&mut self, text: &str) {
        let mut out = self.home();
        out.push_str(text);
        out.push('\n');
        self.on_screen = 0;
        self.write(&out);
        self.draw();
    }

    /// The clock's turn, at the time it reads: drawn, the indicator's next
    /// frame and the times; where nothing is drawn, the line of each step
    /// that has run past its next bound -- none while a question has the
    /// board. Answers how long until the next turn: [`State::wait`].
    fn turn(&mut self) -> Duration {
        let now = self.clock.now();
        if self.drawn {
            if !self.paused && !self.lines.is_empty() {
                self.frame = self.frame.wrapping_add(1);
                self.draw();
            }
            return self.wait();
        }
        if self.paused {
            return self.wait();
        }
        let width = (self.width)();
        let mut said = Vec::new();
        for (_, line) in &mut self.lines {
            let Line::Step {
                place,
                name,
                since,
                passed,
                ..
            } = line
            else {
                continue;
            };
            let ran = now.saturating_duration_since(*since);
            // Past it, not at it: a step that ends at a bound says its end
            // alone. A clock that turns late -- the process stopped, or
            // starved of the processor -- says the time it reads once, and
            // the bounds it missed not.
            if ran <= bound(*passed) {
                continue;
            }
            while ran > bound(*passed) {
                *passed += 1;
            }
            said.push(running(self.look, place, name, ran, width));
        }
        for line in said {
            self.above(&line);
        }
        self.wait()
    }

    /// How long until the clock's next turn, by the time it reads: drawn, a
    /// [`TICK`]; where nothing is drawn, until the soonest bound of a
    /// running step -- and while none runs, or a question has the board,
    /// until it is nudged: [`Duration::MAX`], which a wait takes for no end.
    fn wait(&self) -> Duration {
        if self.drawn {
            return TICK;
        }
        if self.paused {
            return Duration::MAX;
        }
        let now = self.clock.now();
        self.lines
            .iter()
            .filter_map(|(_, line)| match line {
                Line::Step { since, passed, .. } => Some(
                    since
                        .checked_add(bound(*passed))
                        .map_or(Duration::MAX, |at| at.saturating_duration_since(now)),
                ),
                Line::Doing(_) => None,
            })
            .min()
            .unwrap_or(Duration::MAX)
    }

    /// The board drawn again, as it is now.
    fn draw(&mut self) {
        if !self.drawn || self.paused {
            return;
        }
        // A column short, so that no line reaches the terminal's edge and
        // wraps.
        let width = (self.width)().saturating_sub(1);
        let spinner = look::SPINNER[self.frame % look::SPINNER.len()];
        let now = self.clock.now();
        let lines: Vec<String> = self
            .lines
            .iter()
            .map(|(_, line)| rendered(self.look, line, spinner, now, width))
            .collect();
        let mut out = self.home();
        out.push_str(&lines.join("\n"));
        self.on_screen = lines.len();
        self.write(&out);
    }

    fn write(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        // A standard error nobody reads is no reason to stop a command.
        let _ = self
            .out
            .write_all(text.as_bytes())
            .and_then(|()| self.out.flush());
    }
}

/// The line a log is told a step that still runs by, once it has `ran` past
/// a bound: its place, its name whole, and at the end of the line `still
/// running after` and how long it has run, `width` wide -- as a finished
/// step's line, with no mark, for it has not finished.
fn running(look: Look, place: &str, name: &str, ran: Duration, width: usize) -> String {
    look::spread(
        &format!("   {} {name}", look.dim(place)),
        &look.dim(&format!("still running after {}", look::duration(ran))),
        width,
    )
}

/// A line as the terminal shows it at `now`, `width` columns at most.
fn rendered(look: Look, line: &Line, spinner: &str, now: Instant, width: usize) -> String {
    match line {
        Line::Step {
            place,
            name,
            since,
            bytes,
            ..
        } => {
            let took = look::duration(now.saturating_duration_since(*since));
            let right = match bytes {
                Some((done, total)) => format!(
                    "{} of {}  {took}",
                    Stored(*done).written(&Notation::ENGLISH),
                    Stored(*total).written(&Notation::ENGLISH)
                ),
                None => took,
            };
            let start = format!(" {spinner} {place} ");
            let room = width
                .saturating_sub(look::width(&start))
                .saturating_sub(look::width(&right) + 1);
            let name = look::cut(name, room);
            let left = format!(" {} {} {name}", look.turning(spinner), look.dim(place));
            let gap = width
                .saturating_sub(look::width(&left) + look::width(&right))
                .max(1);
            format!("{left}{}{}", " ".repeat(gap), look.dim(&right))
        }
        Line::Doing(text) => {
            let start = format!("   {} ", look::ACTIVITY);
            let text = look::cut(text, width.saturating_sub(look::width(&start)));
            look.dim(&format!("{start}{text}"))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;
    use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::{Board, Clock, Id, Line, TICK};
    use crate::kept::Buffer;
    use crate::look::Look;

    /// A line's handle as the board gives one, for a test that makes a
    /// step's phase by hand.
    pub(crate) fn id(number: u64) -> Id {
        Id(number)
    }

    /// The `passed`th bound of a running step ([`super::bound`]), for a
    /// test of a route to set its clock by.
    pub(crate) fn bound(passed: usize) -> Duration {
        super::bound(passed)
    }

    /// The least a turn of a test's own clock moves it on, as a real turn
    /// takes time; and the moment past a bound a test sets its clock to.
    pub(crate) const MOMENT: Duration = Duration::from_millis(1);

    /// A clock of a test's own ([`Clock::of`]), and what sets it: by the
    /// time since it was made.
    pub(crate) struct Hand {
        start: Instant,
        at: Arc<Mutex<Instant>>,
    }

    impl Hand {
        /// The clock, at its start, and its hand: the board turned by the
        /// test alone.
        pub(crate) fn new() -> (Clock, Self) {
            Self::made(false, None)
        }

        /// [`Hand::new`], the board turned by its own thread, and each read
        /// of the clock told on the channel returned: the thread's turns.
        fn turned_by_the_board() -> (Clock, Self, Receiver<()>) {
            let (read, reads) = std::sync::mpsc::channel();
            let (clock, hand) = Self::made(true, Some(read));
            (clock, hand, reads)
        }

        fn made(turns_itself: bool, read: Option<Sender<()>>) -> (Clock, Self) {
            let start = Instant::now();
            let at = Arc::new(Mutex::new(start));
            let reading = Arc::clone(&at);
            let clock = Clock::of(
                move || {
                    let now = *reading.lock().expect("the clock");
                    // A test that no longer listens has its answer already.
                    let _ = read.as_ref().map(|read| read.send(()));
                    now
                },
                turns_itself,
            );
            (clock, Self { start, at })
        }

        /// The clock set to `after` its start.
        pub(crate) fn set(&self, after: Duration) {
            *self.at.lock().expect("the clock") = self.start + after;
        }

        /// What the clock reads now: where a step it keeps begins.
        fn now(&self) -> Instant {
            *self.at.lock().expect("the clock")
        }

        /// How long after its start the clock reads.
        fn read(&self) -> Duration {
            self.at
                .lock()
                .expect("the clock")
                .duration_since(self.start)
        }
    }

    /// The board turned by hand as its own thread turns it, until `until`
    /// after the clock's start: after each turn the clock set on by the
    /// wait the turn answered -- a millisecond at the least, the time a
    /// turn takes -- and at `until` turned once more.
    pub(crate) fn turned(board: &Board, hand: &Hand, until: Duration) {
        loop {
            let wait = board.turn().max(MOMENT);
            let next = hand.read().saturating_add(wait);
            if next >= until {
                hand.set(until);
                board.turn();
                return;
            }
            hand.set(next);
        }
    }

    /// The screen a terminal shows after `bytes`: what is on each row, the
    /// controls the board writes carried out and colour left out.
    pub(crate) fn screen(bytes: &[u8]) -> Vec<String> {
        let text = String::from_utf8_lossy(bytes);
        let mut rows: Vec<Vec<char>> = vec![Vec::new()];
        let (mut row, mut column) = (0usize, 0usize);
        let mut characters = text.chars().peekable();
        while let Some(character) = characters.next() {
            match character {
                '\r' => column = 0,
                '\n' => {
                    row += 1;
                    column = 0;
                    if rows.len() <= row {
                        rows.push(Vec::new());
                    }
                }
                '\u{1b}' => {
                    assert_eq!(characters.next(), Some('['), "a control sequence");
                    let mut parameter = String::new();
                    let end = loop {
                        let next = characters.next().expect("a control sequence's end");
                        if next.is_ascii_digit() || next == ';' {
                            parameter.push(next);
                        } else {
                            break next;
                        }
                    };
                    match end {
                        'A' => row = row.saturating_sub(parameter.parse().unwrap_or(1)),
                        'J' => {
                            rows.truncate(row + 1);
                            rows[row].truncate(column);
                        }
                        'm' => {}
                        other => panic!("a control the board does not write: {other}"),
                    }
                }
                other => {
                    let line = &mut rows[row];
                    if line.len() <= column {
                        line.resize(column + 1, ' ');
                    }
                    line[column] = other;
                    column += 1;
                }
            }
        }
        rows.into_iter()
            .map(|row| row.into_iter().collect::<String>().trim_end().to_owned())
            .collect()
    }

    fn board(width: usize) -> (Board, Buffer) {
        let kept = Buffer::default();
        let board = Board::new(
            true,
            Look::new(false),
            Clock::system(),
            Box::new(kept.clone()),
            Box::new(move || width),
        );
        (board, kept)
    }

    /// Bytes written, kept as [`Buffer`] keeps them, each write told on a
    /// channel: what a test waits on for the board to draw.
    struct Told {
        kept: Buffer,
        writes: Sender<()>,
    }

    impl Write for Told {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let written = self.kept.write(bytes)?;
            // A test that no longer listens has its answer already.
            let _ = self.writes.send(());
            Ok(written)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.kept.flush()
        }
    }

    /// [`board`], each of its writes told on the channel returned.
    fn told_board(width: usize) -> (Board, Buffer, Receiver<()>) {
        told(true, Clock::system(), width)
    }

    /// A board drawn or not, on `clock`, each of its writes told on the
    /// channel returned.
    fn told(drawn: bool, clock: Clock, width: usize) -> (Board, Buffer, Receiver<()>) {
        let kept = Buffer::default();
        let (writes, told) = std::sync::mpsc::channel();
        let board = Board::new(
            drawn,
            Look::new(false),
            clock,
            Box::new(Told {
                kept: kept.clone(),
                writes,
            }),
            Box::new(move || width),
        );
        (board, kept, told)
    }

    /// The last line `kept` holds.
    fn last(kept: &Buffer) -> String {
        let said = String::from_utf8(kept.bytes()).expect("text");
        said.lines().last().unwrap_or_default().to_owned()
    }

    fn step(name: &str) -> Line {
        step_since(name, Instant::now())
    }

    /// A running step's line, begun at `since`.
    fn step_since(name: &str, since: Instant) -> Line {
        Line::Step {
            place: "[3/9]".to_owned(),
            name: name.to_owned(),
            since,
            bytes: None,
            passed: 0,
        }
    }

    fn seen(kept: &Buffer) -> Vec<String> {
        screen(&kept.bytes())
    }

    #[test]
    fn a_running_step_is_one_line_and_what_it_does_is_one_under_it() {
        let (board, kept) = board(60);
        let installing = board.add(step("Install packages: chromium"), None);
        board.add(
            Line::Doing("Unpacking chromium ...".to_owned()),
            Some(installing),
        );
        let screen = seen(&kept);
        assert_eq!(screen.len(), 2, "{screen:?}");
        assert!(
            screen[0].contains("[3/9] Install packages: chromium"),
            "{screen:?}"
        );
        assert!(
            screen[0].ends_with("\u{a0}s"),
            "the time it has taken: {screen:?}"
        );
        assert!(screen[1].contains("Unpacking chromium ..."), "{screen:?}");
    }

    #[test]
    fn what_is_said_goes_above_and_the_board_comes_back_under_it() {
        let (board, kept) = board(60);
        let one = board.add(step("Lay the root filesystem"), None);
        board.above(" \u{2713} [1/9] Read configuration");
        board.above(" \u{2713} [2/9] Check schema");
        let screen = seen(&kept);
        assert_eq!(screen.len(), 3, "{screen:?}");
        assert!(screen[0].ends_with("Read configuration"), "{screen:?}");
        assert!(screen[1].ends_with("Check schema"), "{screen:?}");
        assert!(screen[2].contains("Lay the root filesystem"), "{screen:?}");
        // Taken off, it leaves nothing behind.
        board.remove(one);
        let screen = seen(&kept);
        assert_eq!(screen.len(), 3, "{screen:?}");
        assert_eq!(screen[2], "", "{screen:?}");
    }

    #[test]
    fn no_line_reaches_the_edge_of_the_terminal() {
        let (board, kept) = board(40);
        let long = "a step whose name is far longer than any terminal this narrow";
        let id = board.add(step(long), None);
        board.add(Line::Doing(long.to_owned()), Some(id));
        for row in seen(&kept) {
            assert!(crate::look::width(&row) < 40, "{row:?}");
        }
        assert!(seen(&kept)[0].contains('\u{2026}'), "cut, and says so");
    }

    #[test]
    fn a_step_that_moves_bytes_says_how_many_of_how_many() {
        let (board, kept) = board(80);
        let id = board.add(step("Lay the root filesystem"), None);
        board.update(id, |line| {
            if let Line::Step { bytes, .. } = line {
                *bytes = Some((12_900_000, 42_000_000));
            }
        });
        assert!(
            seen(&kept)[0].contains("12.9\u{a0}MB of 42\u{a0}MB"),
            "{:?}",
            seen(&kept)
        );
    }

    /// State transition of a line: added, then taken off, after which a
    /// change asked of it changes nothing and draws nothing. Oracle: the
    /// board's count of its lines, as its `Debug` says it.
    #[test]
    fn a_line_taken_off_is_changed_no_more_and_the_board_counts_what_it_holds() {
        let (board, kept) = board(80);
        let id = board.add(step("Lay the root filesystem"), None);
        assert_eq!(format!("{board:?}"), "Board { lines: 1, .. }");
        board.remove(id);
        let before = seen(&kept);
        let mut changed = false;
        board.update(id, |_| changed = true);
        assert!(!changed, "a line taken off is changed no more");
        assert_eq!(seen(&kept), before, "and nothing is drawn for it");
        assert_eq!(format!("{board:?}"), "Board { lines: 0, .. }");
    }

    #[test]
    fn the_indicator_and_the_time_move_on_their_own() {
        let (board, kept, told) = told_board(60);
        board.add(step("Squash the root filesystem"), None);
        // What the line's adding wrote is told already: the ticker alone
        // writes after it, and where it drew in between, it draws again.
        while told.try_recv().is_ok() {}
        // The ticker's drawing waited for, for a minute at most --
        // `Timeout::Start`'s, which this crate's tests do not reach -- never
        // a pause it must have drawn within, which a loaded machine's
        // scheduler outlasts.
        let drawn = told.recv_timeout(TICK * 600);
        assert_eq!(drawn, Ok(()), "drawn again without anything said");
        assert_eq!(seen(&kept).len(), 1, "and still one line");
    }

    #[test]
    fn a_question_has_the_terminal_to_itself() {
        let (board, kept, told) = told_board(60);
        board.add(step("Open the vault"), None);
        let asked = board.suspended(|| {
            let screen = seen(&kept);
            assert!(screen.iter().all(String::is_empty), "{screen:?}");
            // What was written to take the board away is told already;
            // nothing is written after it within two ticks and a half.
            while told.try_recv().is_ok() {}
            told.recv_timeout(Duration::from_millis(250))
        });
        assert_eq!(
            asked,
            Err(RecvTimeoutError::Timeout),
            "nothing drawn while it was asked"
        );
        assert!(seen(&kept)[0].contains("Open the vault"));
    }

    #[test]
    fn where_nothing_is_drawn_only_what_is_said_is_written() {
        let kept = Buffer::default();
        let board = Board::new(
            false,
            Look::new(false),
            Clock::system(),
            Box::new(kept.clone()),
            Box::new(|| 80),
        );
        board.add(step("Lay the root filesystem"), None);
        board.above("a line");
        drop(board);
        assert_eq!(String::from_utf8_lossy(&kept.bytes()), "a line\n");
    }

    /// Verifies: REQ-CLI-290. Technique: boundary. Oracle: specification
    /// (decision 0028, 2026-12-30).
    ///
    /// The bounds a running step is said at, from its start: thirty
    /// seconds, a minute, two, four and eight, then every ten minutes after
    /// the eighth; however many a step runs past, the next is later.
    #[test]
    fn a_step_is_said_at_thirty_seconds_one_two_four_eight_minutes_then_every_ten() {
        assert_eq!(
            (0..8).map(bound).collect::<Vec<_>>(),
            [
                Duration::from_secs(30),
                Duration::from_mins(1),
                Duration::from_mins(2),
                Duration::from_mins(4),
                Duration::from_mins(8),
                Duration::from_mins(18),
                Duration::from_mins(28),
                Duration::from_mins(38),
            ]
        );
        assert!(
            bound(usize::MAX) >= bound(1_000),
            "however many are passed, the next is no sooner, and nothing overflows"
        );
    }

    /// A board where nothing is drawn, on a clock of the test's own, its
    /// lines kept.
    fn logged(clock: Clock) -> (Board, Buffer) {
        let kept = Buffer::default();
        let board = Board::new(
            false,
            Look::new(false),
            clock,
            Box::new(kept.clone()),
            Box::new(|| crate::look::PLAIN_WIDTH),
        );
        (board, kept)
    }

    /// Verifies: REQ-CLI-290. Technique: boundary. Oracle: specification.
    ///
    /// A clock that turns late -- a process stopped through the bounds of
    /// 30 s, 1, 2 and 4 min -- says the time it reads once, at five minutes,
    /// and the bound after it next.
    #[test]
    fn a_clock_that_turns_late_says_the_time_it_reads_once() {
        let (clock, hand) = Hand::new();
        let (board, kept) = logged(clock);
        let id = board.add(step_since("Build OpenZFS 2.4.5", hand.now()), None);
        hand.set(bound(3) + bound(1));
        let wait = board.turn();
        let said = String::from_utf8(kept.bytes()).expect("text");
        assert_eq!(said.lines().count(), 1, "{said}");
        assert!(said.starts_with("   [3/9] Build OpenZFS 2.4.5 "), "{said}");
        assert!(
            said.ends_with(" still running after 5\u{a0}min\n"),
            "{said}"
        );
        assert!(
            matches!(board.line(id), Some(Line::Step { passed: 4, .. })),
            "its bounds up to four minutes passed"
        );
        assert_eq!(
            wait,
            bound(4).saturating_sub(bound(3) + bound(1)),
            "eight minutes next"
        );
    }

    /// Verifies: REQ-CLI-290. Technique: partition. Oracle: specification.
    ///
    /// Where nothing is drawn, the bounds are a step's own: a line under
    /// it, what it is doing now, has none and is never said, and the next
    /// turn is the step's next bound.
    #[test]
    fn what_a_step_does_now_has_no_bound_of_its_own() {
        let (clock, hand) = Hand::new();
        let (board, kept) = logged(clock);
        let id = board.add(step_since("Build OpenZFS 2.4.5", hand.now()), None);
        board.add(
            Line::Doing("checking for kernel interfaces".to_owned()),
            Some(id),
        );
        turned(&board, &hand, bound(0) + MOMENT);
        let said = String::from_utf8(kept.bytes()).expect("text");
        assert_eq!(said.lines().count(), 1, "{said}");
        assert!(
            said.ends_with(" still running after 30.0\u{a0}s\n"),
            "{said}"
        );
        assert_eq!(
            board.turn(),
            bound(1).saturating_sub(bound(0) + MOMENT),
            "a minute next"
        );
    }

    /// Verifies: REQ-CLI-16. Technique: partition. Oracle: specification.
    ///
    /// A drawn step's time is the board's clock's, as a log's bounds are.
    #[test]
    fn a_drawn_step_shows_the_time_of_the_board_s_clock() {
        let (clock, hand) = Hand::new();
        let kept = Buffer::default();
        let board = Board::new(
            true,
            Look::new(false),
            clock,
            Box::new(kept.clone()),
            Box::new(|| 60),
        );
        board.add(step_since("Squash the root filesystem", hand.now()), None);
        assert!(!board.ticking(), "a test's own clock is turned by the test");
        hand.set(bound(1) + bound(0));
        assert_eq!(board.turn(), TICK, "drawn, the next turn is a tick away");
        let screen = seen(&kept);
        assert!(screen[0].ends_with(" 1\u{a0}min 30\u{a0}s"), "{screen:?}");
    }

    /// Verifies: REQ-CLI-290. Technique: fault-injection. Oracle:
    /// specification.
    ///
    /// Standard error a pipe its reader closed -- `atomos build 2>&1 |
    /// head -3` -- refuses every line, the kernel's EPIPE: the step's time
    /// is still kept and each bound still turned, the four of five minutes,
    /// and the step ends as any does, with nothing to stop the command.
    #[test]
    fn a_pipe_its_reader_closed_stops_neither_the_clock_nor_the_step() {
        let (clock, hand) = Hand::new();
        let (reader, writer) = std::io::pipe().expect("a pipe");
        drop(reader);
        let board = Board::new(
            false,
            Look::new(false),
            clock,
            Box::new(writer),
            Box::new(|| crate::look::PLAIN_WIDTH),
        );
        let id = board.add(step_since("Build OpenZFS 2.4.5", hand.now()), None);
        turned(&board, &hand, bound(3) + bound(1));
        assert!(matches!(board.line(id), Some(Line::Step { passed: 4, .. })));
        board.remove(id);
        assert_eq!(board.line(id), None);
    }

    /// Verifies: REQ-CLI-290. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// Where nothing is drawn, the machine's clock is turned by a thread
    /// while a step runs and by none before or after, and a run whose steps
    /// end in time writes no line of its own.
    #[test]
    fn where_nothing_is_drawn_one_thread_keeps_the_time_while_a_step_runs() {
        let (board, kept) = logged(Clock::system());
        assert!(!board.ticking(), "no step, no thread");
        let first = board.add(step("Build OpenZFS 2.4.5"), None);
        assert!(board.ticking(), "started with the first step");
        let second = board.add(step("Build the kernel"), None);
        assert!(board.ticking(), "a thread keeps the second");
        board.remove(first);
        assert!(board.ticking(), "a step still runs");
        board.remove(second);
        assert!(!board.ticking(), "stopped with the last");
        drop(board);
        assert_eq!(kept.bytes(), b"", "every step ended in time");
    }

    /// Verifies: REQ-VAULT-370. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// A board handed what starts its thread starts it only through that:
    /// one that starts it, once, with the first step -- the second handed
    /// is not asked -- and one that declines, after which the board goes on
    /// unturned and asks again with its next step.
    #[test]
    fn a_board_starts_its_thread_through_what_it_was_handed_or_not_at_all() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (board, _kept) = logged(Clock::system());
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        board.starting_by(Box::new(move |start| {
            counted.fetch_add(1, Ordering::SeqCst);
            start();
        }));
        board.starting_by(Box::new(|_| panic!("the second is never asked")));
        let first = board.add(step("Build OpenZFS 2.4.5"), None);
        assert!(board.ticking(), "started through the first");
        let second = board.add(step("Build the kernel"), None);
        assert_eq!(asked.load(Ordering::SeqCst), 1, "a thread runs already");
        board.remove(first);
        board.remove(second);
        assert!(!board.ticking(), "stopped with the last");

        let (declined, _kept) = logged(Clock::system());
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        declined.starting_by(Box::new(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
        }));
        declined.add(step("Build OpenZFS 2.4.5"), None);
        assert!(!declined.ticking(), "declined, nothing started");
        declined.add(step("Build the kernel"), None);
        assert_eq!(asked.load(Ordering::SeqCst), 2, "asked again");
        assert!(!declined.ticking());
    }

    /// Verifies: REQ-CLI-290. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// While a question has the board, nothing is said of a step that runs
    /// past a bound, and the clock waits to be given the board back; once
    /// it is, the step is said by the time the clock reads then.
    #[test]
    fn a_step_that_runs_past_a_bound_while_a_question_is_asked_is_said_after_it() {
        let (clock, hand) = Hand::new();
        let (board, kept) = logged(clock);
        board.add(step_since("Open the vault", hand.now()), None);
        let waited = board.suspended(|| {
            hand.set(bound(0) + MOMENT);
            board.turn()
        });
        assert_eq!(waited, Duration::MAX, "until the board is given back");
        assert_eq!(kept.bytes(), b"", "nothing said while it was asked");
        hand.set(bound(0) + bound(0) / 2);
        board.turn();
        let said = String::from_utf8(kept.bytes()).expect("text");
        assert!(
            said.ends_with(" still running after 45.0\u{a0}s\n"),
            "{said}"
        );
    }

    /// Verifies: REQ-CLI-290. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// Where nothing is drawn, the board's own thread says a step at its
    /// bound; and a step added while the thread waits for another's later
    /// bound -- the first's eighteenth minute, nine away -- is said at its
    /// own first, the thread nudged by its adding, not when the first's
    /// bound wakes it.
    #[test]
    fn the_board_s_thread_says_a_step_added_at_its_own_bound() {
        let (clock, hand, _reads) = Hand::turned_by_the_board();
        let (board, kept, told) = told(false, clock, crate::look::PLAIN_WIDTH);
        let begun = hand.now();
        hand.set(bound(4) + bound(1));
        board.add(step_since("Build OpenZFS 2.4.5", begun), None);
        // A minute at most, `Timeout::Start`'s, for a thread to be
        // scheduled: never a bound the code under test answers within.
        assert_eq!(told.recv_timeout(TICK * 600), Ok(()), "said by the thread");
        assert!(
            last(&kept).ends_with(" still running after 9\u{a0}min"),
            "{:?}",
            last(&kept)
        );
        let past = hand
            .now()
            .checked_sub(bound(0) + MOMENT)
            .expect("nine minutes past the clock's start");
        board.add(step_since("Fetch the firmware", past), None);
        assert_eq!(
            told.recv_timeout(TICK * 600),
            Ok(()),
            "said at once: the thread was nudged"
        );
        assert!(
            last(&kept).contains("Fetch the firmware")
                && last(&kept).ends_with(" still running after 30.0\u{a0}s"),
            "{:?}",
            last(&kept)
        );
    }

    /// Verifies: REQ-CLI-290. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// Where nothing is drawn, the board's own thread, turned while a
    /// question has the board, says nothing and waits; given the board
    /// back, it is nudged, and says the step that ran past a bound
    /// meanwhile.
    #[test]
    fn the_board_s_thread_says_after_a_question_what_ran_past_a_bound() {
        let (clock, hand, reads) = Hand::turned_by_the_board();
        let (board, kept, told) = told(false, clock, crate::look::PLAIN_WIDTH);
        let begun = hand.now();
        hand.set(bound(4) + bound(1));
        board.add(step_since("Open the vault", begun), None);
        assert_eq!(told.recv_timeout(TICK * 600), Ok(()), "said by the thread");
        let turned_while_asked = board.suspended(|| {
            while reads.try_recv().is_ok() {}
            hand.set(bound(5) + MOMENT);
            // Added while asked, it nudges the thread, which turns: it
            // reads the clock, says nothing and waits to be nudged again.
            board.add(step_since("Read the vault's key", hand.now()), None);
            reads.recv_timeout(TICK * 600)
        });
        assert_eq!(turned_while_asked, Ok(()), "the thread turned");
        assert_eq!(
            told.recv_timeout(TICK * 600),
            Ok(()),
            "said once the board is back: the thread was nudged"
        );
        assert!(
            last(&kept).contains("Open the vault")
                && last(&kept).ends_with(" still running after 18\u{a0}min"),
            "{:?}",
            last(&kept)
        );
    }
}
