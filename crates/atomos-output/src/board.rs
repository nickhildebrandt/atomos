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
//! is always as many rows as it has lines. The clock runs only while the
//! board has a line: a display that draws none starts no thread and wakes
//! nobody.

use std::fmt::Write as _;
use std::io::Write;
use std::sync::mpsc::{RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::look::{self, Look};

/// How often the indicator and the times move.
const TICK: Duration = Duration::from_millis(100);

/// A line on the board, as [`Board::add`] answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Id(u64);

/// What a line on the board shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Line {
    /// A running step: its place, its name, since when, and how many bytes of
    /// how many it has moved, if it moves bytes.
    Step {
        place: String,
        name: String,
        since: Instant,
        bytes: Option<(u64, u64)>,
    },
    /// What the step above it is doing now.
    Doing(String),
}

/// The board, drawn on a terminal, or nothing at all where there is none.
pub(crate) struct Board {
    shared: Arc<Mutex<State>>,
    /// The ticker, while the board has a line to move: started with its
    /// first and stopped with its last, so that a display that draws no line
    /// -- a test program's, a command that says only what it found -- wakes
    /// nobody (outputonce, review finding 2). Held while a line is added or
    /// taken off, so that whether one runs follows the lines; taken before
    /// the state, which the ticker takes alone.
    ticker: Mutex<Option<Ticker>>,
}

/// A thread that draws the board again each [`TICK`] until it is stopped.
struct Ticker {
    /// Dropped to stop it: its wait ends at once, not at the tick's end.
    stop: Sender<()>,
    thread: JoinHandle<()>,
}

impl Ticker {
    fn start(shared: Arc<Mutex<State>>) -> Self {
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            // The indicator's next frame and the time it shows, drawn each
            // tick -- an animation's period, which no event marks -- until
            // the board is done with it, which ends the wait at once.
            while stopped.recv_timeout(TICK) == Err(RecvTimeoutError::Timeout) {
                let mut state = shared.lock().unwrap_or_else(PoisonError::into_inner);
                if !state.paused && !state.lines.is_empty() {
                    state.frame = state.frame.wrapping_add(1);
                    state.draw();
                }
            }
        });
        Self { stop, thread }
    }

    /// Stopped, and its thread ended: nothing of it draws after this.
    fn stop(self) {
        drop(self.stop);
        // A ticker that panicked has nothing left to draw either.
        let _ = self.thread.join();
    }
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
            lines: Vec::new(),
            next: 0,
            on_screen: 0,
            frame: 0,
            paused: false,
            drawn,
            look,
            out,
            width,
        }));
        Self {
            shared,
            ticker: Mutex::new(None),
        }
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
        // Nothing that holds it can panic; a poisoned lock is still the state.
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Put a line on the board: at its foot, or right under `after`.
    pub(crate) fn add(&self, line: Line, after: Option<Id>) -> Id {
        let mut ticker = self.ticker();
        let (id, drawn) = {
            let mut state = self.state();
            let id = Id(state.next);
            state.next += 1;
            let at = after
                .and_then(|after| state.lines.iter().position(|(id, _)| *id == after))
                .map_or(state.lines.len(), |at| at + 1);
            state.lines.insert(at, (id, line));
            state.draw();
            (id, state.drawn)
        };
        if drawn && ticker.is_none() {
            *ticker = Some(Ticker::start(Arc::clone(&self.shared)));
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

    /// Take a line off the board.
    pub(crate) fn remove(&self, id: Id) {
        let mut ticker = self.ticker();
        let empty = {
            let mut state = self.state();
            state.lines.retain(|(line, _)| *line != id);
            state.draw();
            state.lines.is_empty()
        };
        if empty && let Some(ticker) = ticker.take() {
            ticker.stop();
        }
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
            .lines
            .iter()
            .map(|(_, line)| rendered(self.look, line, spinner, width))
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

/// A line as the terminal shows it, `width` columns at most.
fn rendered(look: Look, line: &Line, spinner: &str, width: usize) -> String {
    match line {
        Line::Step {
            place,
            name,
            since,
            bytes,
        } => {
            let took = look::duration(since.elapsed());
            let right = match bytes {
                Some((done, total)) => {
                    format!("{} of {}  {took}", look::size(*done), look::size(*total))
                }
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
    use std::time::{Duration, Instant};

    use super::{Board, Line, TICK};
    use crate::kept::Buffer;
    use crate::look::Look;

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
        let kept = Buffer::default();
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

    fn step(name: &str) -> Line {
        Line::Step {
            place: "[3/9]".to_owned(),
            name: name.to_owned(),
            since: Instant::now(),
            bytes: None,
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
            screen[0].ends_with(" s"),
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
            seen(&kept)[0].contains("12.3 MiB of 40.1 MiB"),
            "{:?}",
            seen(&kept)
        );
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
    fn a_board_with_no_line_wakes_nobody_and_its_ticker_ends_with_its_last_line() {
        let (board, kept, told) = told_board(60);
        assert!(!board.ticking(), "no line, no ticker");
        let first = board.add(step("Read configuration"), None);
        let doing = board.add(Line::Doing("reading".to_owned()), Some(first));
        assert!(board.ticking(), "started with the first line");
        board.remove(doing);
        assert!(board.ticking(), "a line is still there to move");
        board.remove(first);
        assert!(!board.ticking(), "stopped with the last");
        // What taking the last line off wrote is told already; nothing
        // writes after it within two ticks and a half.
        while told.try_recv().is_ok() {}
        assert_eq!(
            told.recv_timeout(Duration::from_millis(250)),
            Err(RecvTimeoutError::Timeout),
            "nothing drawn with no line on the board"
        );
        // A line again, a ticker again.
        board.add(step("Check schema"), None);
        assert!(board.ticking());
        drop(board);
        assert!(String::from_utf8_lossy(&kept.bytes()).contains("Check schema"));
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
            Box::new(kept.clone()),
            Box::new(|| 80),
        );
        board.add(step("Lay the root filesystem"), None);
        board.above("a line");
        drop(board);
        assert_eq!(String::from_utf8_lossy(&kept.bytes()), "a line\n");
    }
}
