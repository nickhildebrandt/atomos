// SPDX-License-Identifier: Apache-2.0

//! The lines at the foot of the terminal that change while a command runs:
//! one for each running step -- its activity indicator, its place, its name,
//! the bytes it has moved and the time it has taken -- and under it, once it
//! has logged anything, what it is doing now, a part of the step's own entry. Everything else a command says
//! goes above them, once, as it is.
//!
//! Written here rather than taken from `indicatif` (Q-205): what is drawn is
//! a few lines put back in place ten times a second, which takes three of the
//! terminal's own controls (ECMA-48) -- the line's start, up a line, and
//! clear to the end of the screen -- and a clock. Every line is cut a column
//! short of the terminal's width, so that none of them wraps and the board
//! is always as many rows as it has lines.

use std::fmt::Write as _;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::look::{self, Look};

/// How often the indicator and the times move.
const TICK: Duration = Duration::from_millis(100);

/// A running step on the board, as [`Board::add`] answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Id(u64);

/// A running step as the board shows it: its line, and under it what it is
/// doing now, once anything is logged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Running {
    /// Its place on the route: `[9/41]`.
    pub(crate) place: String,
    /// Its name.
    pub(crate) name: String,
    /// When it began.
    pub(crate) since: Instant,
    /// How many bytes of how many it has moved, if it moves bytes.
    pub(crate) bytes: Option<(u64, u64)>,
    /// What it is doing now: the newest line logged while it runs.
    pub(crate) doing: Option<String>,
}

/// The board, drawn on a terminal, or nothing at all where there is none.
pub(crate) struct Board {
    shared: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    ticker: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for Board {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Board")
            .field("steps", &self.state().steps.len())
            .finish_non_exhaustive()
    }
}

/// The board's running steps, and where they are drawn.
struct State {
    steps: Vec<(Id, Running)>,
    next: u64,
    /// How many rows of it are on the screen now, the cursor at the end of
    /// the last.
    on_screen: usize,
    frame: usize,
    /// While something else has the terminal: drawn again when it is done.
    paused: bool,
    drawn: bool,
    look: Look,
    out: Box<dyn Write + Send>,
    width: Box<dyn Fn() -> usize + Send>,
}

impl Board {
    /// A board on `out`, `width()` columns wide -- drawn when `drawn`, and
    /// otherwise only ever the lines said above it.
    pub(crate) fn new(
        drawn: bool,
        look: Look,
        out: Box<dyn Write + Send>,
        width: Box<dyn Fn() -> usize + Send>,
    ) -> Self {
        let shared = Arc::new(Mutex::new(State {
            steps: Vec::new(),
            next: 0,
            on_screen: 0,
            frame: 0,
            paused: false,
            drawn,
            look,
            out,
            width,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let ticker = drawn.then(|| {
            let (shared, stop) = (Arc::clone(&shared), Arc::clone(&stop));
            std::thread::spawn(move || {
                // Ordering: Acquire -- pairs with the Release store in `Board::drop`; the
                // flag publishes no data of its own, the state being behind its mutex.
                while !stop.load(Ordering::Acquire) {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "the indicator's next frame and the time it shows, drawn each \
                                tick: an animation's period, which no event marks"
                    )]
                    std::thread::sleep(TICK);
                    let mut state = shared.lock().unwrap_or_else(PoisonError::into_inner);
                    if !state.paused && !state.steps.is_empty() {
                        state.frame = state.frame.wrapping_add(1);
                        state.draw();
                    }
                }
            })
        });
        Self {
            shared,
            stop,
            ticker: Mutex::new(ticker),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Nothing that holds it can panic; a poisoned lock is still the state.
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Put a running step on the board, at its foot.
    pub(crate) fn add(&self, step: Running) -> Id {
        let mut state = self.state();
        let id = Id(state.next);
        state.next += 1;
        state.steps.push((id, step));
        state.draw();
        id
    }

    /// Change what a running step shows: nothing, for one taken off.
    pub(crate) fn update(&self, id: Id, change: impl FnOnce(&mut Running)) {
        let mut state = self.state();
        if let Some((_, step)) = state.steps.iter_mut().find(|(step, _)| *step == id) {
            change(step);
            state.draw();
        }
    }

    /// What a running step shows now, for a test to read.
    #[cfg(test)]
    pub(crate) fn step(&self, id: Id) -> Option<Running> {
        self.state()
            .steps
            .iter()
            .find(|(step, _)| *step == id)
            .map(|(_, step)| step.clone())
    }

    /// Take a step off the board.
    pub(crate) fn remove(&self, id: Id) {
        let mut state = self.state();
        state.steps.retain(|(step, _)| *step != id);
        state.draw();
    }

    /// A line said above the board, once, as it is.
    pub(crate) fn above(&self, text: &str) {
        let mut state = self.state();
        let mut out = state.home();
        out.push_str(text);
        out.push('\n');
        state.on_screen = 0;
        state.write(&out);
        state.draw();
    }

    /// Do something with the board off the screen -- ask a question -- and
    /// put it back afterwards.
    pub(crate) fn suspended<R>(&self, work: impl FnOnce() -> R) -> R {
        {
            let mut state = self.state();
            let out = state.home();
            state.on_screen = 0;
            state.paused = true;
            state.write(&out);
        }
        let answer = work();
        let mut state = self.state();
        state.paused = false;
        state.draw();
        answer
    }
}

impl Drop for Board {
    /// The ticker stops, and nothing of the board is left on the screen.
    fn drop(&mut self) {
        // Ordering: Release -- pairs with the ticker's Acquire load; the flag publishes
        // no data of its own, the state being behind its mutex and the ticker joined.
        self.stop.store(true, Ordering::Release);
        let ticker = self
            .ticker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(ticker) = ticker {
            let _ = ticker.join();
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

    /// The board drawn again, as it is now.
    fn draw(&mut self) {
        if !self.drawn || self.paused {
            return;
        }
        // A column short, so that no line reaches the terminal's edge and
        // wraps.
        let width = (self.width)().saturating_sub(1);
        let spinner = look::SPINNER[self.frame % look::SPINNER.len()];
        let lines: Vec<String> = self
            .steps
            .iter()
            .flat_map(|(_, step)| rendered(self.look, step, spinner, width))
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

/// A running step as the terminal shows it, each line `width` columns at
/// most: its own, and what it is doing under it.
fn rendered(look: Look, step: &Running, spinner: &str, width: usize) -> Vec<String> {
    let took = look::duration(step.since.elapsed());
    let right = match step.bytes {
        Some((done, total)) => {
            format!("{} of {}  {took}", look::size(done), look::size(total))
        }
        None => took,
    };
    let start = format!(" {spinner} {} ", step.place);
    let room = width
        .saturating_sub(look::width(&start))
        .saturating_sub(look::width(&right) + 1);
    let name = look::cut(&step.name, room);
    let left = format!(
        " {} {} {name}",
        look.turning(spinner),
        look.dim(&step.place)
    );
    let gap = width
        .saturating_sub(look::width(&left) + look::width(&right))
        .max(1);
    let mut lines = vec![format!("{left}{}{}", " ".repeat(gap), look.dim(&right))];
    if let Some(doing) = &step.doing {
        let start = format!("   {} ", look::ACTIVITY);
        let text = look::cut(doing, width.saturating_sub(look::width(&start)));
        lines.push(look.dim(&format!("{start}{text}")));
    }
    lines
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;
    use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use atomos_testkit::timeout::Timeout;
    use atomos_testkit::waited::received;

    use super::{Board, Running};
    use crate::look::Look;

    /// Bytes written, kept for the test to read.
    #[derive(Clone, Default)]
    pub(crate) struct Kept(pub(crate) Arc<Mutex<Vec<u8>>>);

    impl Write for Kept {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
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

    fn board(width: usize) -> (Board, Kept) {
        let kept = Kept::default();
        let board = Board::new(
            true,
            Look::new(false),
            Box::new(kept.clone()),
            Box::new(move || width),
        );
        (board, kept)
    }

    /// Bytes written, kept as [`Kept`] keeps them, each write told on a
    /// channel: what a test waits on for the board to draw.
    struct Told {
        kept: Kept,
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
    fn told_board(width: usize) -> (Board, Kept, Receiver<()>) {
        let kept = Kept::default();
        let (writes, told) = std::sync::mpsc::channel();
        let board = Board::new(
            true,
            Look::new(false),
            Box::new(Told {
                kept: kept.clone(),
                writes,
            }),
            Box::new(move || width),
        );
        (board, kept, told)
    }

    fn step(name: &str) -> Running {
        Running {
            place: "[3/9]".to_owned(),
            name: name.to_owned(),
            since: Instant::now(),
            bytes: None,
            doing: None,
        }
    }

    fn seen(kept: &Kept) -> Vec<String> {
        screen(&kept.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    #[test]
    fn a_running_step_is_one_line_and_what_it_does_is_one_under_it() {
        let (board, kept) = board(60);
        let installing = board.add(step("Install packages: chromium"));
        board.update(installing, |step| {
            step.doing = Some("Unpacking chromium ...".to_owned());
        });
        let screen = seen(&kept);
        assert_eq!(screen.len(), 2, "{screen:?}");
        assert!(
            screen[0].contains("[3/9] Install packages: chromium"),
            "{screen:?}"
        );
        assert!(
            screen[0].ends_with(" s"),
            "the time it has taken: {screen:?}"
        );
        assert!(screen[1].contains("Unpacking chromium ..."), "{screen:?}");
    }

    #[test]
    fn what_is_said_goes_above_and_the_board_comes_back_under_it() {
        let (board, kept) = board(60);
        let one = board.add(step("Lay the root filesystem"));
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
        board.add(Running {
            doing: Some(long.to_owned()),
            ..step(long)
        });
        for row in seen(&kept) {
            assert!(crate::look::width(&row) < 40, "{row:?}");
        }
        assert!(seen(&kept)[0].contains('\u{2026}'), "cut, and says so");
    }

    #[test]
    fn a_step_that_moves_bytes_says_how_many_of_how_many() {
        let (board, kept) = board(80);
        let id = board.add(step("Lay the root filesystem"));
        board.update(id, |step| step.bytes = Some((12_900_000, 42_000_000)));
        assert!(
            seen(&kept)[0].contains("12.3 MiB of 40.1 MiB"),
            "{:?}",
            seen(&kept)
        );
    }

    /// State transition of a drawn board (a line added, then nothing
    /// said), oracle the module's contract: the indicator and the time are
    /// drawn again each tick on their own, and the board stays one line.
    #[test]
    fn a_step_taken_off_is_changed_no_more_and_a_log_counts_the_steps_left() {
        // State transition: a step removed, then changed -- the change finds
        // no step, and none is made of it. Oracle: the board's steps stay as
        // the removal left them; a log of the board says how many steps it
        // has, never what they say.
        let (board, kept) = board(60);
        let kept_step = board.add(step("Lay the root filesystem"));
        let gone = board.add(step("Check schema"));
        assert_eq!(format!("{board:?}"), "Board { steps: 2, .. }");
        board.remove(gone);
        board.update(gone, |step| step.name = "never shown".to_owned());
        assert_eq!(
            board.step(kept_step).map(|step| step.name).as_deref(),
            Some("Lay the root filesystem")
        );
        assert!(seen(&kept)[0].contains("Lay the root filesystem"));
        assert_eq!(format!("{board:?}"), "Board { steps: 1, .. }");
    }

    #[test]
    fn the_indicator_and_the_time_move_on_their_own() {
        let (board, kept, told) = told_board(60);
        board.add(step("Squash the root filesystem"));
        // What the line's adding wrote is told already: the ticker alone
        // writes after it, and where it drew in between, it draws again.
        while told.try_recv().is_ok() {}
        // The ticker's drawing waited for, within a start's liveness bound
        // -- a minute, which a passing test does not reach -- never a pause
        // it must have drawn within, which a loaded machine's scheduler
        // outlasts.
        let drawn = received(&told, Timeout::Start);
        assert_eq!(drawn, Ok(()), "drawn again without anything said");
        assert_eq!(seen(&kept).len(), 1, "and still one line");
    }

    /// State transition of a drawn board (drawn, suspended, drawn again),
    /// oracle the contract of `Board::suspended`: while the work runs the
    /// board is off the screen and nothing of it is drawn, and afterwards
    /// it is back.
    #[test]
    fn a_question_has_the_terminal_to_itself() {
        let (board, kept, told) = told_board(60);
        board.add(step("Open the vault"));
        #[expect(
            clippy::disallowed_methods,
            reason = "a window that is the case's subject (§5d rule 44): two ticks and a half in which the suspended board is not to be drawn; an event would be the ticker's word that it ticked twice while the board was suspended, which the board does not give"
        )]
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
        let kept = Kept::default();
        let board = Board::new(
            false,
            Look::new(false),
            Box::new(kept.clone()),
            Box::new(|| 80),
        );
        board.add(step("Lay the root filesystem"));
        board.above("a line");
        drop(board);
        assert_eq!(
            String::from_utf8_lossy(&kept.0.lock().unwrap_or_else(PoisonError::into_inner)),
            "a line\n"
        );
    }
}
