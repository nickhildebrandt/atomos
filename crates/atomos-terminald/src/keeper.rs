// SPDX-License-Identifier: GPL-3.0-or-later

//! A terminal kept: the emulator fed what the program writes, slice by
//! slice, and the answers it owes the program queued until they are
//! written, to a bound.
//!
//! The answers are the emulator's alone ([`Terminal::take_replies`]): what
//! the terminal says of itself -- its attributes, the cursor's place, a
//! mode, a colour --, each whole, in seven bits, never a text a program set
//! (REQ-TERMINAL-3). Nothing a program writes reaches its input by another
//! way: the keeper has no other writer of it.

use atomos_terminal_emulator::terminal::{DEFAULT_SIZE, Terminal};

/// The most bytes of answers queued for a program that reads none of them:
/// 64 KiB, more than four times the pseudo-terminal's own room for what is
/// written to a program (some 12 KiB: the flip buffer's 8 KiB and the line
/// discipline's 4 KiB, Linux's `drivers/tty/pty.c` and `n_tty.c`; up to
/// 20 KiB measured, the buffers' rounding counted), so that a program that
/// reads its input late finds every answer it asked for, and one that never
/// reads it -- `cat` of a file of questions -- costs the daemon no more
/// than this.
pub const ANSWERS_MAX: usize = 64 * 1024;

/// The rows of history a terminal keeps: the Console's own default today
/// (`scrollback-lines`, 10,000), a fixed bound for every terminal (the
/// coordinator's answer to the study's Q6, (a)).
pub const SCROLLBACK_LINES: u64 = 10_000;

/// A terminal's emulator beside its program, and the answers owed it.
#[derive(Debug)]
pub struct Keeper {
    /// The emulator, fed what the program wrote.
    terminal: Terminal,
    /// The answers not yet written to the program, whole ones alone.
    answers: Vec<u8>,
    /// Whether answers were dropped since the queue was last empty: every
    /// answer is dropped then until it is, so that what the program reads
    /// is the answers to its first questions, in order, never a gap.
    dropping: bool,
    /// Whether a drop was told: once in the terminal's life, whatever a
    /// program does, as a program could otherwise write a line into the
    /// journal at every round of asking and reading.
    told: bool,
}

impl Keeper {
    /// A terminal of VTE's default size, 80 columns and 24 rows, keeping
    /// [`SCROLLBACK_LINES`] rows of history: its size is the view's, which
    /// sets the pseudo-terminal's and the emulator's at once (06-terminald2).
    #[must_use]
    pub fn new() -> Self {
        Self {
            terminal: Terminal::new(DEFAULT_SIZE, SCROLLBACK_LINES),
            answers: Vec::new(),
            dropping: false,
            told: false,
        }
    }

    /// `slice`, what the program wrote, fed to the emulator, and the
    /// answers it owes for it queued behind those before -- all of them,
    /// or where the queue would pass [`ANSWERS_MAX`], none, and none after
    /// them until the program has read every answer queued: an answer is
    /// queued whole or not at all, and the program reads the answers to its
    /// first questions, never one after a gap. What a view would be told of
    /// it -- the bell, a size asked for -- is let go, as no view is
    /// attached (06-terminald2 hands it on).
    ///
    /// Returns the bytes of answers dropped where they are the first the
    /// terminal drops, for the daemon to say once.
    pub fn fed(&mut self, slice: &[u8]) -> Option<usize> {
        self.terminal.feed(slice);
        let answers = self.terminal.take_replies();
        drop(self.terminal.take_events());
        if answers.is_empty() {
            return None;
        }
        if !self.dropping && self.answers.len() + answers.len() <= ANSWERS_MAX {
            self.answers.extend_from_slice(&answers);
            return None;
        }
        // Nothing queued, nothing to wait for: the next answer that fits is
        // queued, as none would be written to end the drop.
        self.dropping = !self.answers.is_empty();
        (!std::mem::replace(&mut self.told, true)).then_some(answers.len())
    }

    /// The answers owed the program, in the order they were asked for.
    #[must_use]
    pub fn answers(&self) -> &[u8] {
        &self.answers
    }

    /// The first `bytes` of the answers written to the program, taken from
    /// the queue; once it is empty, answers are queued again.
    pub fn written(&mut self, bytes: usize) {
        self.answers.drain(..bytes.min(self.answers.len()));
        if self.answers.is_empty() {
            self.dropping = false;
        }
    }

    /// The program's end: the answers owed it are let go, as nobody reads
    /// them; the screen is kept.
    pub fn ended(&mut self) {
        self.answers = Vec::new();
        self.dropping = false;
    }

    /// The emulator: the screen, the cursor, the modes and the title the
    /// program left.
    #[must_use]
    pub const fn terminal(&self) -> &Terminal {
        &self.terminal
    }
}

impl Default for Keeper {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use atomos_terminal_emulator::cell::Cell;
    use atomos_terminal_emulator::terminal::{DEFAULT_SIZE, Terminal};
    use proptest::prelude::{Just, Strategy, any, prop_assert_eq, prop_oneof, proptest};
    use proptest::sample::select;

    use super::{ANSWERS_MAX, Keeper, SCROLLBACK_LINES};

    /// The pieces a program's output is drawn from: text of one and of two
    /// columns, renditions, moves, erases, the alternate screen, a
    /// screen's fill, saves and restores, tabs, titles, control strings of
    /// both introducers and questions.
    const PIECES: [&[u8]; 22] = [
        b"text ",
        "\u{e9}\u{65e5}\u{672c}\u{1f642}e\u{301}".as_bytes(),
        b"\x1b[31;1m",
        b"\x1b[0m",
        b"\r\n",
        b"\x1b[6n",
        b"\x1b[c",
        b"\x1b]2;a title\x07",
        b"\x1b[21t",
        b"\x1b[2J",
        b"\x1b[H",
        b"\x1b#8",
        b"\x1b[?1049h",
        b"\x1b[?1049l",
        b"\t",
        b"\x1b[5;10H",
        b"\x1bP$qm\x1b\\",
        "\u{9d}0;x\u{9c}".as_bytes(),
        b"\x1b[3L",
        b"\x08",
        b"\x1b7",
        b"\x1b8",
    ];

    /// What one feed left: every row of the screen shown -- its cells up
    /// to the last that is not a blank of the default rendition, and
    /// whether it wraps, a row never written as one with none, as a view
    /// draws both --, the cursor, the modes,
    /// whether the alternate screen is shown, the title, and the answers
    /// owed.
    fn left(keeper: &Keeper) -> impl PartialEq + std::fmt::Debug + use<> {
        let terminal = keeper.terminal();
        (
            (0..terminal.rows())
                .map(|row| {
                    terminal.row(row).map_or_else(
                        || (Vec::new(), false),
                        |row| {
                            let cells = row.cells();
                            let written = cells
                                .iter()
                                .rposition(|cell| *cell != Cell::BASIC)
                                .map_or(0, |last| last + 1);
                            (cells[..written].to_vec(), row.soft_wrapped)
                        },
                    )
                })
                .collect::<Vec<_>>(),
            terminal.cursor(),
            (*terminal.modes_ecma(), *terminal.modes_private()),
            terminal.is_alternate_screen(),
            terminal.window_title().to_owned(),
            keeper.answers().to_vec(),
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TERMINAL-22, REQ-TERMINAL-12. Technique: property. Oracle: the
        /// emulator fed the whole output in one read.
        ///
        /// However a program's output is split into reads -- a character,
        /// an escape sequence or a control string cut anywhere --, the
        /// keeper fed it read by read leaves the screen, the cursor, the
        /// modes, the title and the answers that one read of it leaves.
        #[test]
        fn any_split_of_a_program_s_output_leaves_what_one_read_of_it_leaves(
            output in proptest::collection::vec(
                prop_oneof![
                    select(PIECES.to_vec()).prop_map(<[u8]>::to_vec),
                    proptest::collection::vec(any::<u8>(), 0..6),
                    Just(Vec::new()),
                ],
                0..48,
            ).prop_map(|pieces| pieces.concat()),
            cuts in proptest::collection::vec(any::<proptest::sample::Index>(), 0..12),
        ) {
            let mut whole = Keeper::new();
            whole.fed(&output);
            let mut at: Vec<usize> = cuts.iter().map(|cut| cut.index(output.len() + 1)).collect();
            at.push(0);
            at.push(output.len());
            at.sort_unstable();
            let mut split = Keeper::new();
            for pair in at.windows(2) {
                split.fed(&output[pair[0]..pair[1]]);
            }
            prop_assert_eq!(left(&split), left(&whole));
        }
    }

    /// Verifies: REQ-TERMINAL-23. Technique: boundary, state-transition.
    /// Oracle: specification.
    ///
    /// Answers owed a program that reads none are queued to 64 KiB
    /// exactly: a slice whose answers would pass it is answered not at
    /// all, and no answer after it until what waits is read whole, so that
    /// the program reads the answers to its first questions, in order; the
    /// first drop is told, no later one.
    #[test]
    fn answers_are_queued_to_their_bound_then_none_until_the_program_has_read_them_all() {
        let mut keeper = Keeper::new();
        let mut oracle = Terminal::new(DEFAULT_SIZE, SCROLLBACK_LINES);
        oracle.feed(b"\x1b[c");
        let answer = oracle.take_replies();
        // As many whole answers as the bound holds, asked in one slice.
        let fit = ANSWERS_MAX / answer.len();
        let asked = b"\x1b[c".repeat(fit);
        assert_eq!(keeper.fed(&asked), None);
        assert_eq!(keeper.answers(), answer.repeat(fit));
        let room = ANSWERS_MAX - keeper.answers().len();
        assert!(room < answer.len(), "{room}");
        let full = ANSWERS_MAX - room;
        // One more question: past the bound, dropped, told; again: not told.
        assert_eq!(keeper.fed(b"\x1b[c"), Some(answer.len()));
        assert_eq!(keeper.fed(b"\x1b[c\x1b[c"), None);
        assert_eq!(keeper.answers().len(), full);
        // Read in part: room for an answer, yet none is queued behind the
        // gap.
        keeper.written(answer.len());
        assert_eq!(keeper.fed(b"\x1b[c"), None);
        assert_eq!(keeper.answers().len(), full - answer.len());
        // Read to its last byte but one: still none.
        keeper.written(full - answer.len() - 1);
        assert_eq!(keeper.fed(b"\x1b[c"), None);
        assert_eq!(keeper.answers().len(), 1);
        // Read whole: answered again, and a later drop is not told.
        keeper.written(1);
        assert_eq!(keeper.answers(), b"");
        assert_eq!(keeper.fed(b"\x1b[c"), None);
        assert_eq!(keeper.answers(), answer);
        keeper.written(usize::MAX);
        assert_eq!(keeper.fed(&b"\x1b[c".repeat(fit)), None);
        assert_eq!(keeper.fed(b"\x1b[c"), None);
        assert_eq!(keeper.answers().len(), full);
        // One slice whose answers alone pass the bound, nothing queued:
        // dropped, and the next question answered.
        let mut keeper = Keeper::new();
        assert_eq!(
            keeper.fed(&b"\x1b[c".repeat(fit + 1)),
            Some(answer.len() * (fit + 1))
        );
        assert_eq!(keeper.answers(), b"");
        assert_eq!(keeper.fed(b"\x1b[c"), None);
        assert_eq!(keeper.answers(), answer);
    }

    /// Verifies: REQ-TERMINAL-23. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// At the program's end the answers owed it go and the screen stays;
    /// what a view would be told -- a bell -- is let go, never queued.
    #[test]
    fn at_the_program_s_end_its_answers_go_and_its_screen_stays() {
        let mut keeper = Keeper::default();
        assert_eq!(keeper.fed(b"last words\x07\x1b[5n"), None);
        assert_eq!(keeper.answers(), b"\x1b[0n");
        keeper.ended();
        assert_eq!(keeper.answers(), b"");
        assert_eq!(keeper.terminal().text(0), "last words");
        assert_eq!(
            (keeper.terminal().columns(), keeper.terminal().rows()),
            (80, 24)
        );
        // Answers dropped before the end: at it they are let go with the
        // rest, the queue empty, a question after it answered again.
        let flood = b"\x1b[5n".repeat(ANSWERS_MAX);
        let mut keeper = Keeper::new();
        assert_eq!(keeper.fed(b"\x1b[5n"), None);
        assert_eq!(keeper.fed(&flood), Some(4 * ANSWERS_MAX));
        assert_eq!(keeper.answers(), b"\x1b[0n");
        keeper.ended();
        assert_eq!(keeper.answers(), b"");
        assert_eq!(keeper.fed(b"\x1b[5n"), None);
        assert_eq!(keeper.answers(), b"\x1b[0n");
    }
}
