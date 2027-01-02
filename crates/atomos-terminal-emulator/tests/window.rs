// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's functions (VTE 0.80.1's DECSLPP and XTWINOPS in
//! vteseq.cc) and the kitty keyboard protocol's flags, an addition past
//! VTE 0.80.1, through [`Terminal::feed`], [`Terminal::take_events`],
//! [`Terminal::take_replies`] and [`Terminal::keyboard_flags`].

mod common;

use atomos_terminal_emulator::terminal::{ALTERNATE, Event, NORMAL, Size, Terminal};
use proptest::prelude::{any, proptest};

use common::standard;

/// The events of `input` fed to a new terminal of 80 columns and 24 rows.
fn events(input: &[u8]) -> Vec<Event> {
    let mut terminal = standard();
    terminal.feed(input);
    terminal.take_events()
}

/// The replies to `input` fed to a new terminal of 80 columns and 24 rows,
/// its cells 10 pixels wide and 20 high.
fn replies_with_cells(input: &[u8]) -> Vec<u8> {
    let mut terminal = standard();
    terminal.set_cell_size(10, 20);
    terminal.feed(input);
    terminal.take_replies()
}

/// The event of a resize to `columns` and `rows`.
fn resize(columns: u16, rows: u16) -> Vec<Event> {
    vec![Event::ResizeWindow { columns, rows }]
}

/// The flags in force on the screen shown after `input`.
fn flags_after(terminal: &mut Terminal, input: &[u8]) -> u32 {
    terminal.feed(input);
    let screen = if terminal.is_alternate_screen() {
        ALTERNATE
    } else {
        NORMAL
    };
    terminal.keyboard_flags().flags(screen)
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
/// vteseq.cc `DECSLPP` and `DECSLPP_OR_XTERM_WM` (0 means 24, fewer than
/// 24 is XTWINOPS or ignored) and `emit_resize_window` (at most 511).
#[test]
fn decslpp_asks_for_rows() {
    assert_eq!(events(b"\x1b[30t"), resize(80, 30));
    assert_eq!(events(b"\x1b[0t"), resize(80, 24));
    assert_eq!(events(b"\x1b[24t"), resize(80, 24));
    assert_eq!(events(b"\x1b[511t"), resize(80, 511));
    assert_eq!(events(b"\x1b[512t"), vec![]);
    assert_eq!(events(b"\x1b[65535t"), vec![]);
    assert_eq!(events(b"\x1b[t"), vec![]);
    let mut wide = Terminal::new(Size::new(600, 24).unwrap(), 0);
    wide.feed(b"\x1b[30t");
    assert_eq!(wide.take_events(), vec![]);
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
/// vteseq.cc `XTERM_WM` 8 and `emit_resize_window` (2 to 511 columns, 1
/// to 511 rows; no parameter default).
#[test]
fn xterm_wm_resizes_in_cells_within_bounds() {
    assert_eq!(events(b"\x1b[8;40;100t"), resize(100, 40));
    assert_eq!(events(b"\x1b[8;1;2t"), resize(2, 1));
    assert_eq!(events(b"\x1b[8;511;511t"), resize(511, 511));
    for refused in [
        b"\x1b[8;1;1t".as_slice(),
        b"\x1b[8;0;80t",
        b"\x1b[8;512;80t",
        b"\x1b[8;24;512t",
        b"\x1b[8;24t",
        b"\x1b[8;;80t",
        b"\x1b[8t",
    ] {
        assert_eq!(events(refused), vec![], "{refused:?}");
    }
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `XTERM_WM` 4 (the size in pixels over the cell's size; VTE
/// swaps the cell's width and height there, here each divides its own).
#[test]
fn xterm_wm_resizes_in_pixels_by_the_cell_size() {
    let mut terminal = standard();
    terminal.set_cell_size(10, 20);
    terminal.feed(b"\x1b[4;400;800t");
    assert_eq!(terminal.take_events(), resize(80, 20));
    terminal.feed(b"\x1b[4;25;25t");
    assert_eq!(terminal.take_events(), resize(2, 1));
    terminal.feed(b"\x1b[4;19;800t\x1b[4;400t");
    assert_eq!(terminal.take_events(), vec![]);
}

/// Verifies: REQ-TERMINAL-3. Technique: state transition. Oracle: VTE
/// 0.80.1's vteseq.cc `XTERM_WM` 1, 2 and 11 (1 shown, 2 iconified) and
/// xterm's ctlseqs; RIS forgets the iconified state.
#[test]
fn xterm_wm_reports_the_window_state() {
    assert_eq!(replies_with_cells(b"\x1b[11t"), b"\x1b[1t");
    assert_eq!(replies_with_cells(b"\x1b[2t\x1b[11t"), b"\x1b[2t");
    assert_eq!(replies_with_cells(b"\x1b[2t\x1b[1t\x1b[11t"), b"\x1b[1t");
    assert_eq!(replies_with_cells(b"\x1b[2t\x1bc\x1b[11t"), b"\x1b[1t");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `XTERM_WM` 13, 14, 18 and 19 (a fixed origin; the text
/// area in pixels and cells) and xterm's ctlseqs.
#[test]
fn xterm_wm_reports_position_and_sizes() {
    assert_eq!(replies_with_cells(b"\x1b[13t"), b"\x1b[3;0;0t");
    assert_eq!(replies_with_cells(b"\x1b[14t"), b"\x1b[4;480;800t");
    assert_eq!(replies_with_cells(b"\x1b[18t"), b"\x1b[8;24;80t");
    assert_eq!(replies_with_cells(b"\x1b[19t"), b"\x1b[9;24;80t");
    let mut big = Terminal::new(Size::new(1000, 1000).unwrap(), 0);
    big.set_cell_size(65535, 65535);
    big.feed(b"\x1b[14t");
    assert_eq!(big.take_replies(), b"\x1b[4;65535;65535t");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `XTERM_WM` 20 and 21 (empty titles, CVE-2003-0070).
#[test]
fn xterm_wm_reports_empty_titles() {
    assert_eq!(replies_with_cells(b"\x1b[20t"), b"\x1b]L\x1b\\");
    assert_eq!(replies_with_cells(b"\x1b[21t"), b"\x1b]l\x1b\\");
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `XTERM_WM` (move, raise, lower, refresh, maximise, full
/// screen and none do nothing).
#[test]
fn xterm_wm_operations_vte_leaves_undone_do_nothing() {
    for input in [
        b"\x1b[3;10;10t".as_slice(),
        b"\x1b[5t",
        b"\x1b[6t",
        b"\x1b[7t",
        b"\x1b[9;1t",
        b"\x1b[9t",
        b"\x1b[10;1t",
        b"\x1b[12t",
        b"\x1b[15t",
    ] {
        let mut terminal = standard();
        terminal.feed(input);
        assert_eq!(terminal.take_replies(), b"", "{input:?}");
        assert_eq!(terminal.take_events(), vec![], "{input:?}");
    }
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
/// vteseq.cc `XTERM_WM` 22 and 23 (at most 8 titles, the bottom one
/// dropped; a pop of an empty stack does nothing; the icon's title, 1, is
/// not pushed).
#[test]
fn title_stack_holds_eight_titles() {
    let mut terminal = standard();
    terminal.take_changes();
    for _ in 0..9 {
        terminal.feed(b"\x1b[22;0t");
    }
    for _ in 0..8 {
        terminal.feed(b"\x1b[23t");
        assert!(terminal.take_changes().title);
    }
    terminal.feed(b"\x1b[23t");
    assert!(!terminal.take_changes().title);
    terminal.feed(b"\x1b[22;1t\x1b[22;3t\x1b[23t\x1b[23;2t\x1b[23;0t");
    assert!(!terminal.take_changes().title);
    terminal.feed(b"\x1b[22;2t\x1b[23;1t");
    assert!(!terminal.take_changes().title);
    terminal.feed(b"\x1b[23;2t");
    assert!(terminal.take_changes().title);
    terminal.feed(b"\x1b[22t\x1bc");
    terminal.take_changes();
    terminal.feed(b"\x1b[23t");
    assert!(!terminal.take_changes().title);
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vteseq.cc `XTERM_WM` 22 and 23 with OSC 2 (the title popped
/// back; the bottom of a full stack dropped).
#[test]
fn title_stack_restores_titles() {
    let mut terminal = standard();
    terminal.feed(b"\x1b]2;one\x07\x1b[22t\x1b]2;two\x07");
    assert_eq!(terminal.window_title(), "two");
    terminal.take_changes();
    terminal.feed(b"\x1b[23t");
    assert_eq!(terminal.window_title(), "one");
    let changes = terminal.take_changes();
    assert!(changes.title && changes.properties);
    for title in 0..10 {
        terminal.feed(format!("\x1b]0;t{title}\x07\x1b[22t").as_bytes());
    }
    for title in (2..10).rev() {
        terminal.feed(b"\x1b[23t");
        assert_eq!(terminal.window_title(), format!("t{title}"));
    }
    terminal.feed(b"\x1b[23t");
    assert_eq!(terminal.window_title(), "t2");
}

/// Verifies: REQ-TERMINAL-8. Technique: state transition. Oracle:
/// specification (kitty's keyboard protocol: push, pop, query, CSI ? u
/// answered with CSI ? flags u).
#[test]
fn kitty_flags_push_pop_and_query() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[?u");
    assert_eq!(terminal.take_replies(), b"\x1b[?0u");
    assert_eq!(flags_after(&mut terminal, b"\x1b[>1u"), 1);
    assert_eq!(flags_after(&mut terminal, b"\x1b[>3u"), 3);
    assert_eq!(terminal.keyboard_flags().depth(NORMAL), 2);
    terminal.feed(b"\x1b[?u");
    assert_eq!(terminal.take_replies(), b"\x1b[?3u");
    assert_eq!(flags_after(&mut terminal, b"\x1b[<u"), 1);
    assert_eq!(flags_after(&mut terminal, b"\x1b[<1u"), 0);
    assert_eq!(terminal.keyboard_flags().depth(NORMAL), 0);
    assert_eq!(flags_after(&mut terminal, b"\x1b[>u"), 0);
    assert_eq!(terminal.keyboard_flags().depth(NORMAL), 1);
    assert_eq!(flags_after(&mut terminal, b"\x1b[>255u"), 31);
    assert_eq!(flags_after(&mut terminal, b"\x1b[<0u"), 0);
    assert_eq!(terminal.keyboard_flags().depth(NORMAL), 1);
    assert_eq!(flags_after(&mut terminal, b"\x1b[<65535u"), 0);
    assert_eq!(terminal.keyboard_flags().depth(NORMAL), 0);
    assert_eq!(terminal.keyboard_flags().flags(7), 0);
    assert_eq!(terminal.keyboard_flags().depth(7), 0);
}

/// Verifies: REQ-TERMINAL-8. Technique: state transition. Oracle:
/// specification (kitty's keyboard protocol: CSI = flags ; mode u, mode 1
/// sets, 2 sets the bits given, 3 resets them; a pop that empties the
/// stack resets the flags).
#[test]
fn kitty_flags_set_by_mode() {
    let mut terminal = standard();
    assert_eq!(flags_after(&mut terminal, b"\x1b[=5u"), 5);
    assert_eq!(flags_after(&mut terminal, b"\x1b[=2;2u"), 7);
    assert_eq!(flags_after(&mut terminal, b"\x1b[=1;3u"), 6);
    assert_eq!(flags_after(&mut terminal, b"\x1b[=9;1u"), 9);
    assert_eq!(flags_after(&mut terminal, b"\x1b[=31;4u"), 9);
    assert_eq!(flags_after(&mut terminal, b"\x1b[=31;0u"), 9);
    assert_eq!(flags_after(&mut terminal, b"\x1b[=64;1u"), 0);
    assert_eq!(flags_after(&mut terminal, b"\x1b[=u"), 0);
    assert_eq!(flags_after(&mut terminal, b"\x1b[=3u\x1b[>16u"), 16);
    assert_eq!(flags_after(&mut terminal, b"\x1b[=1;2u"), 17);
    assert_eq!(flags_after(&mut terminal, b"\x1b[<u"), 0);
    assert_eq!(flags_after(&mut terminal, b"\x1b[=3u\x1b[<u"), 0);
}

/// Verifies: REQ-TERMINAL-8. Technique: boundary. Oracle: specification
/// (kitty's keyboard protocol: a push onto a full stack evicts the oldest
/// entry; this crate's bound, 8).
#[test]
fn kitty_flags_stack_evicts_the_oldest() {
    let mut terminal = standard();
    for flags in 1..=8 {
        terminal.feed(format!("\x1b[>{flags}u").as_bytes());
    }
    assert_eq!(terminal.keyboard_flags().depth(NORMAL), 8);
    assert_eq!(flags_after(&mut terminal, b"\x1b[>9u"), 9);
    assert_eq!(terminal.keyboard_flags().depth(NORMAL), 8);
    assert_eq!(flags_after(&mut terminal, b"\x1b[<7u"), 2);
    assert_eq!(terminal.keyboard_flags().depth(NORMAL), 1);
    assert_eq!(flags_after(&mut terminal, b"\x1b[<u"), 0);
}

/// Verifies: REQ-TERMINAL-8. Technique: state transition. Oracle:
/// specification (kitty's keyboard protocol: the main and the alternate
/// screen keep independent stacks); RIS resets both.
#[test]
fn kitty_flags_are_kept_each_screen() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[>1u\x1b[?1049h");
    assert!(terminal.is_alternate_screen());
    terminal.feed(b"\x1b[?u");
    assert_eq!(terminal.take_replies(), b"\x1b[?0u");
    terminal.feed(b"\x1b[>4u\x1b[>8u\x1b[=1;2u");
    assert_eq!(terminal.keyboard_flags().flags(ALTERNATE), 9);
    assert_eq!(terminal.keyboard_flags().flags(NORMAL), 1);
    terminal.feed(b"\x1b[?1049l\x1b[?u");
    assert_eq!(terminal.take_replies(), b"\x1b[?1u");
    terminal.feed(b"\x1b[<u");
    assert_eq!(terminal.keyboard_flags().flags(NORMAL), 0);
    assert_eq!(terminal.keyboard_flags().flags(ALTERNATE), 9);
    assert_eq!(terminal.keyboard_flags().depth(ALTERNATE), 2);
    terminal.feed(b"\x1b[>2u\x1bc");
    assert_eq!(terminal.keyboard_flags().flags(NORMAL), 0);
    assert_eq!(terminal.keyboard_flags().depth(NORMAL), 0);
    assert_eq!(terminal.keyboard_flags().flags(ALTERNATE), 0);
    assert_eq!(terminal.keyboard_flags().depth(ALTERNATE), 0);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TERMINAL-8. Technique: property. Oracle:
    /// specification (the stacks stay bounded, and the flags within the
    /// five the protocol defines, whatever the program sends).
    #[test]
    fn kitty_flags_stay_bounded(operations in proptest::collection::vec((0_u8..5, any::<u16>(), 0_u8..5), 0..64)) {
        let mut terminal = standard();
        for (operation, value, mode) in operations {
            let input = match operation {
                0 => format!("\x1b[>{value}u"),
                1 => format!("\x1b[<{value}u"),
                2 => format!("\x1b[={value};{mode}u"),
                3 => "\x1b[?u".to_owned(),
                _ => "\x1b[?1049h".to_owned(),
            };
            terminal.feed(input.as_bytes());
            for screen in [NORMAL, ALTERNATE] {
                proptest::prop_assert!(terminal.keyboard_flags().depth(screen) <= 8);
                proptest::prop_assert!(terminal.keyboard_flags().flags(screen) <= 31);
            }
        }
    }

    /// Verifies: REQ-TERMINAL-4. Technique: property. Oracle: VTE 0.80.1's
    /// vteseq.cc `emit_resize_window` (no resize outside 2 to 511 columns
    /// and 1 to 511 rows, whatever the parameters).
    #[test]
    fn resizes_stay_within_bounds(operation in 0_u16..30, first in any::<u16>(), second in any::<u16>()) {
        let mut terminal = standard();
        terminal.feed(format!("\x1b[{operation};{first};{second}t").as_bytes());
        for event in terminal.take_events() {
            if let Event::ResizeWindow { columns, rows } = event {
                proptest::prop_assert!((2..=511).contains(&columns));
                proptest::prop_assert!((1..=511).contains(&rows));
            }
        }
    }
}
