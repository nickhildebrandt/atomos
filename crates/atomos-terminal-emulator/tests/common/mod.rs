// SPDX-License-Identifier: GPL-3.0-or-later

//! What the emulator's integration tests share: a terminal of the usual
//! size, the replies to what it is fed, its cursor, and the tables of
//! known sequences.

#![allow(
    dead_code,
    reason = "every test binary compiles all of this, and only some use all of it"
)]

pub(crate) mod sequences;

use atomos_terminal_emulator::colour::Rgb;
use atomos_terminal_emulator::shown::Damage;
use atomos_terminal_emulator::terminal::{DEFAULT_SIZE, Terminal};

/// The colour of 16 bits a component.
pub(crate) const fn rgb(red: u16, green: u16, blue: u16) -> Rgb {
    Rgb { red, green, blue }
}

/// A new terminal of 80 columns and 24 rows, keeping 100 rows of history.
pub(crate) fn standard() -> Terminal {
    Terminal::new(DEFAULT_SIZE, 100)
}

/// A new terminal of 80 columns and 24 rows fed `input`.
pub(crate) fn fed(input: &(impl AsRef<[u8]> + ?Sized)) -> Terminal {
    let mut terminal = standard();
    terminal.feed(input.as_ref());
    terminal
}

/// The replies to `input` fed to a new terminal of 80 columns and 24 rows.
pub(crate) fn replies(input: &[u8]) -> Vec<u8> {
    let mut terminal = standard();
    terminal.feed(input);
    terminal.take_replies()
}

/// Whether `damage` draws every row of its screen anew.
pub(crate) fn every_row(damage: &Damage) -> bool {
    damage.count() == usize::from(damage.height())
}

/// The cursor's row from the screen's top and its column.
pub(crate) fn cursor(terminal: &Terminal) -> (i64, i64) {
    let position = terminal.cursor();
    (position.row, position.col)
}

/// The characters of the cell at `column` of the row `row` as its row is
/// shown, empty if not written.
pub(crate) fn cell_text(terminal: &mut Terminal, row: u16, column: usize) -> String {
    terminal
        .shown_row(i64::from(row))
        .map_or_else(String::new, |shown| shown.cell_text(column).to_owned())
}

/// The hyperlink, `id;uri`, of the cell at `row` and `col`, as the
/// terminal's pool or its history keeps it; empty for none.
pub(crate) fn hyperlink_at(terminal: &mut Terminal, row: i64, col: i64) -> String {
    terminal.hyperlink_at(row, col).unwrap_or_default()
}
