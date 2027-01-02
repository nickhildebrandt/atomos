// SPDX-License-Identifier: GPL-3.0-or-later

//! The functions that set modes, margins, character sets and graphic
//! rendition, save and restore the cursor, and reset, each through
//! `Terminal::feed` and the terminal's public state, as VTE 0.80.1's
//! vteseq.cc and sgr.hh carry them out.

mod common;

use atomos_terminal_emulator::cell::{
    Attributes, COLOUR_BRIGHT_OFFSET, DEFAULT_BACKGROUND, DEFAULT_FOREGROUND,
    LEGACY_COLOURS_OFFSET, rgb_colour, rgb_colour_8,
};
use atomos_terminal_emulator::modes::{EcmaMode, PrivateMode};
use atomos_terminal_emulator::terminal::{CursorStyle, Event, Position, Terminal};
use proptest::prelude::{prop, prop_assert, proptest};

use common::{every_row, standard};

/// The attributes new characters take after `input` on a new terminal.
fn attributes_after(input: &[u8]) -> Attributes {
    let mut terminal = standard();
    terminal.feed(input);
    terminal.defaults()
}

/// The position at `row` and `col` from the screen's top.
const fn at(row: i64, col: i64) -> Position {
    Position { row, col }
}

/// The margins: top, bottom, left, right.
fn margins(terminal: &Terminal) -> (i64, i64, i64, i64) {
    let region = terminal.scrolling_region();
    (region.top(), region.bottom(), region.left(), region.right())
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: ECMA-48 section
/// 8.3.117 and VTE 0.80.1's sgr.hh (`collect_sgr`).
#[test]
fn sgr_sets_each_attribute_and_resets_it_by_its_own_number() {
    let set = attributes_after(b"\x1b[1;2;3;4;5;7;8;9;53m");
    assert!(set.bold() && set.dim() && set.italic() && set.blink() && set.reverse());
    assert!(set.invisible() && set.strikethrough() && set.overline());
    assert_eq!(set.underline(), 1);
    let reset = attributes_after(b"\x1b[1;2;3;4;5;7;8;9;53m\x1b[22;23;24;25;27;28;29;55m");
    assert_eq!(reset, Attributes::DEFAULT);
    assert!(attributes_after(b"\x1b[6m").blink());
    assert_eq!(attributes_after(b"\x1b[21m").underline(), 2);
    let unknown = attributes_after(b"\x1b[1;999;10;60m");
    assert!(unknown.bold());
    assert_eq!(unknown.underline(), 0);
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
/// sgr.hh (no parameter and an empty one reset everything).
#[test]
fn sgr_without_parameters_or_with_an_empty_one_resets_every_attribute() {
    assert_eq!(
        attributes_after(b"\x1b[1;31;44m\x1b[m"),
        Attributes::DEFAULT
    );
    assert_eq!(
        attributes_after(b"\x1b[1;31;44m\x1b[0m"),
        Attributes::DEFAULT
    );
    let empty = attributes_after(b"\x1b[1;;3m");
    assert!(!empty.bold());
    assert!(empty.italic());
    let trailing = attributes_after(b"\x1b[1;m");
    assert_eq!(trailing, Attributes::DEFAULT);
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
/// sgr.hh (SGR 4's subparameter 0 to 5; one out of range skips the run,
/// vte issue 2640).
#[test]
fn sgr_4_takes_the_underline_style_from_its_subparameter() {
    for style in 0..=5_u32 {
        let input = format!("\x1b[4:{style}m");
        assert_eq!(attributes_after(input.as_bytes()).underline(), style);
    }
    assert_eq!(attributes_after(b"\x1b[4:m").underline(), 1);
    let skipped = attributes_after(b"\x1b[4:3m\x1b[4:6;1m");
    assert_eq!(skipped.underline(), 3);
    assert!(skipped.bold());
    assert_eq!(attributes_after(b"\x1b[4:3;24m").underline(), 0);
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: ECMA-48 section
/// 8.3.117 and VTE 0.80.1's sgr.hh (the legacy colours, their bright set,
/// and the defaults).
#[test]
fn sgr_sets_the_legacy_colours_and_the_defaults() {
    assert_eq!(attributes_after(b"\x1b[30m").fore(), LEGACY_COLOURS_OFFSET);
    assert_eq!(
        attributes_after(b"\x1b[37m").fore(),
        LEGACY_COLOURS_OFFSET + 7
    );
    assert_eq!(
        attributes_after(b"\x1b[90m").fore(),
        LEGACY_COLOURS_OFFSET + COLOUR_BRIGHT_OFFSET
    );
    assert_eq!(
        attributes_after(b"\x1b[97m").fore(),
        LEGACY_COLOURS_OFFSET + COLOUR_BRIGHT_OFFSET + 7
    );
    assert_eq!(attributes_after(b"\x1b[40m").back(), LEGACY_COLOURS_OFFSET);
    assert_eq!(
        attributes_after(b"\x1b[47m").back(),
        LEGACY_COLOURS_OFFSET + 7
    );
    assert_eq!(
        attributes_after(b"\x1b[100m").back(),
        LEGACY_COLOURS_OFFSET + COLOUR_BRIGHT_OFFSET
    );
    assert_eq!(
        attributes_after(b"\x1b[107m").back(),
        LEGACY_COLOURS_OFFSET + COLOUR_BRIGHT_OFFSET + 7
    );
    let defaults = attributes_after(b"\x1b[31;41m\x1b[39;49m");
    assert_eq!(defaults.fore(), DEFAULT_FOREGROUND);
    assert_eq!(defaults.back(), DEFAULT_BACKGROUND);
    let outside = attributes_after(b"\x1b[38m\x1b[98m\x1b[108m");
    assert_eq!(outside.fore(), DEFAULT_FOREGROUND);
    assert_eq!(outside.back(), DEFAULT_BACKGROUND);
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// sgr.hh (`collect_sgr_color`: ITU-T T.416's colon forms and the de facto
/// semicolon forms; vte issue 1972 and vte issue 2460).
#[test]
fn sgr_reads_the_indexed_and_direct_colours_with_colons_and_semicolons() {
    assert_eq!(attributes_after(b"\x1b[38;5;100m").fore(), 100);
    assert_eq!(attributes_after(b"\x1b[38:5:200m").fore(), 200);
    assert_eq!(attributes_after(b"\x1b[38:5:7:9m").fore(), 7);
    assert_eq!(attributes_after(b"\x1b[48;5;255m").back(), 255);
    assert_eq!(attributes_after(b"\x1b[48:5:0m").back(), 0);
    assert_eq!(
        attributes_after(b"\x1b[38;2;1;2;3m").fore(),
        rgb_colour_8(1, 2, 3)
    );
    assert_eq!(
        attributes_after(b"\x1b[38:2::4:5:6m").fore(),
        rgb_colour_8(4, 5, 6)
    );
    assert_eq!(
        attributes_after(b"\x1b[38:2:7:8:9m").fore(),
        rgb_colour_8(7, 8, 9)
    );
    assert_eq!(
        attributes_after(b"\x1b[48;2;255;0;255m").back(),
        rgb_colour_8(255, 0, 255)
    );
    assert_eq!(
        attributes_after(b"\x1b[58:2::255:255:255m").deco(),
        rgb_colour(4, 5, 4, 255, 255, 255)
    );
    assert_eq!(attributes_after(b"\x1b[58;5;9m").deco(), 9);
    assert_eq!(
        attributes_after(b"\x1b[58;5;9m\x1b[59m").deco(),
        DEFAULT_FOREGROUND
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
/// sgr.hh (components above 255, a colour space given, too few
/// subparameters and an unknown space are refused; the semicolon form goes
/// on after the last parameter it took).
#[test]
fn sgr_refuses_colours_out_of_range_and_reads_on_after_them() {
    let refused: [&[u8]; 7] = [
        b"\x1b[38;5;256m",
        b"\x1b[38:3:1m",
        b"\x1b[38;2;1;2;300m",
        b"\x1b[38:2:0:10:11:12m",
        b"\x1b[38:2:1:2m",
        b"\x1b[38:5m",
        b"\x1b[38;2;1;2m",
    ];
    for input in refused {
        assert_eq!(
            attributes_after(input).fore(),
            DEFAULT_FOREGROUND,
            "{input:?}"
        );
    }
    assert!(attributes_after(b"\x1b[38;5;256;1m").bold());
    assert!(attributes_after(b"\x1b[38;3;1m").bold());
    let colon = attributes_after(b"\x1b[38:2:1:2;3m");
    assert!(colon.italic());
    assert_eq!(colon.fore(), DEFAULT_FOREGROUND);
    let others = attributes_after(b"\x1b[48;5;256m\x1b[58;2;1;2;256m");
    assert_eq!(others.back(), DEFAULT_BACKGROUND);
    assert_eq!(others.deco(), DEFAULT_FOREGROUND);
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vteseq.cc (SGR copies the colours, not the attributes, to the
/// erased cells' attributes; DECSGR copies nothing).
#[test]
fn sgr_gives_its_colours_to_erased_cells_and_decsgr_does_not() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[1;41m\x1b7");
    let saved = terminal.screen().saved;
    assert_eq!(saved.colour_defaults.attr.back(), LEGACY_COLOURS_OFFSET + 1);
    assert!(!saved.colour_defaults.attr.bold());
    assert!(saved.defaults.attr.bold());
    terminal.feed(b"\x1b[?0m\x1b7");
    let saved = terminal.screen().saved;
    assert_eq!(saved.defaults.attr, Attributes::DEFAULT);
    assert_eq!(saved.colour_defaults.attr.back(), LEGACY_COLOURS_OFFSET + 1);
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC PPLV2 and
/// VTE 0.80.1's sgr.hh (`collect_decsgr`: 0, 6 and 26 only).
#[test]
fn decsgr_sets_and_resets_only_the_overline_and_resets_all() {
    let set = attributes_after(b"\x1b[1m\x1b[?6m");
    assert!(set.overline() && set.bold());
    let reset = attributes_after(b"\x1b[1m\x1b[?6m\x1b[?26m");
    assert!(!reset.overline() && reset.bold());
    let ignored = attributes_after(b"\x1b[1m\x1b[?4;5;8;24;28m");
    assert!(ignored.bold());
    assert_eq!(attributes_after(b"\x1b[1;53m\x1b[?m"), Attributes::DEFAULT);
    assert_eq!(attributes_after(b"\x1b[1;53m\x1b[?;6m").bits(), {
        let mut overline = Attributes::DEFAULT;
        overline.set_overline(true);
        overline.bits()
    });
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VT525
/// (DECSC, DECRC) and VTE 0.80.1's vteseq.cc and vte.cc (`save_cursor`,
/// `restore_cursor`).
#[test]
fn decsc_and_decrc_restore_the_cursor_attributes_and_character_sets() {
    let mut terminal = standard();
    terminal.feed(b"abc\x1b[1m\x1b(0\x1b7\x1b[m\x1b(Bde");
    assert_eq!(terminal.cursor(), at(0, 5));
    terminal.feed(b"\x1b8");
    assert_eq!(terminal.cursor(), at(0, 3));
    assert!(terminal.defaults().bold());
    terminal.feed(b"q");
    assert_eq!(terminal.text(0), "abc\u{2500}e");
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VT525 (DECRC
/// without DECSC homes the cursor and resets the attributes).
#[test]
fn decrc_without_decsc_homes_the_cursor_and_resets_the_attributes() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[1mxyz\x1b8");
    assert_eq!(terminal.cursor(), at(0, 0));
    assert_eq!(terminal.defaults(), Attributes::DEFAULT);
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`save_cursor` keeps DECSCNM and DECOM).
#[test]
fn decsc_saves_decscnm_and_decom_and_decrc_restores_them() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[?5;6h\x1b7\x1b[?5;6l");
    assert!(!terminal.private_mode(PrivateMode::DecReverseImage));
    assert!(!terminal.private_mode(PrivateMode::DecOrigin));
    terminal.feed(b"\x1b8");
    assert!(terminal.private_mode(PrivateMode::DecReverseImage));
    assert!(terminal.private_mode(PrivateMode::DecOrigin));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vteseq.cc (`DECSLRM_OR_SCOSC`: SCOSC while DECLRMM is reset,
/// vte issue 48; SCORC as DECRC).
#[test]
fn scosc_and_scorc_save_and_restore_the_cursor_while_declrmm_is_reset() {
    let mut terminal = standard();
    terminal.feed(b"ab\x1b[1m\x1b[s\x1b[mcd");
    assert_eq!(terminal.cursor(), at(0, 4));
    terminal.feed(b"\x1b[u");
    assert_eq!(terminal.cursor(), at(0, 2));
    assert!(terminal.defaults().bold());
    assert!(!terminal.scrolling_region().is_restricted());
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VT525 (DECSLRM)
/// and VTE 0.80.1's vteseq.cc (clamped to the page; fewer than two columns
/// ignored; DECSLRM only while DECLRMM is set, which resetting resets the
/// margins).
#[test]
fn decslrm_sets_the_left_and_right_margins_within_bounds() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[5;10s");
    assert_eq!(margins(&terminal), (0, 23, 0, 79));
    terminal.feed(b"\x1b[?69h\x1b[5;10s");
    assert_eq!(margins(&terminal), (0, 23, 4, 9));
    assert!(terminal.scrolling_region().is_restricted());
    let ignored: [&[u8]; 5] = [
        b"\x1b[10;5s",
        b"\x1b[5;5s",
        b"\x1b[80s",
        b"\x1b[99999;99999s",
        b"\x1b[0;0s",
    ];
    for ignored in ignored {
        terminal.feed(ignored);
        assert_eq!(margins(&terminal), (0, 23, 4, 9), "{ignored:?}");
    }
    terminal.feed(b"\x1b[s");
    assert_eq!(margins(&terminal), (0, 23, 0, 79));
    assert!(!terminal.scrolling_region().is_restricted());
    terminal.feed(b"\x1b[79;99999s");
    assert_eq!(margins(&terminal), (0, 23, 78, 79));
    terminal.feed(b"\x1b[?69l");
    assert_eq!(margins(&terminal), (0, 23, 0, 79));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VT525 5-149
/// (DECSTBM) and VTE 0.80.1's vteseq.cc (clamped to the page; fewer than
/// two rows ignored).
#[test]
fn decstbm_sets_the_top_and_bottom_margins_within_bounds() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[5;10r");
    assert_eq!(margins(&terminal), (4, 9, 0, 79));
    let ignored: [&[u8]; 5] = [
        b"\x1b[10;5r",
        b"\x1b[5;5r",
        b"\x1b[24r",
        b"\x1b[99999r",
        b"\x1b[23;0r",
    ];
    for ignored in ignored {
        terminal.feed(ignored);
        assert_eq!(margins(&terminal), (4, 9, 0, 79), "{ignored:?}");
    }
    terminal.feed(b"\x1b[r");
    assert_eq!(margins(&terminal), (0, 23, 0, 79));
    assert!(!terminal.scrolling_region().is_restricted());
    terminal.feed(b"\x1b[0;99999r");
    assert_eq!(margins(&terminal), (0, 23, 0, 79));
    terminal.feed(b"\x1b[23r");
    assert_eq!(margins(&terminal), (22, 23, 0, 79));
}

/// Verifies: REQ-TERMINAL-4. Technique: specification. Oracle: VTE 0.80.1's
/// vteseq.cc (restricting margins makes the ring hold the whole screen,
/// vte issue 2036).
#[test]
fn restricting_margins_makes_every_row_of_the_screen() {
    let mut terminal = standard();
    assert!(terminal.row(23).is_none());
    terminal.feed(b"\x1b[2;5r");
    assert!(terminal.row(23).is_some());
    let mut terminal = self::standard();
    terminal.feed(b"\x1b[?69h\x1b[2;5s");
    assert!(terminal.row(23).is_some());
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VT525
/// (DECSTBM and DECSLRM home the cursor, in origin mode to the margins'
/// corner).
#[test]
fn decstbm_and_decslrm_home_the_cursor() {
    let mut terminal = standard();
    terminal.feed(b"abc\x1b[5;10r");
    assert_eq!(terminal.cursor(), at(0, 0));
    terminal.feed(b"abc\x1b[?6h\x1b[?69h\x1b[3;8s");
    assert_eq!(terminal.cursor(), at(4, 2));
    terminal.feed(b"abc\x1b[?6h");
    assert_eq!(terminal.cursor(), at(4, 2));
    terminal.feed(b"abc\x1b[?6l");
    assert_eq!(terminal.cursor(), at(0, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VT525
/// (DECSTR) and VTE 0.80.1's vte.cc (`reset(false, false)` keeps the text).
#[test]
fn decstr_resets_modes_attributes_margins_and_sets_but_keeps_the_text() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[5;10rhello\x1b[1m\x1b[4h\x1b[?7l\x1b[?1h\x1b(0\x1b[3 q\x1b[!p");
    assert_eq!(terminal.text(0), "hello");
    assert_eq!(terminal.defaults(), Attributes::DEFAULT);
    assert!(!terminal.ecma_mode(EcmaMode::Irm));
    assert!(terminal.ecma_mode(EcmaMode::Bdsm));
    assert!(terminal.private_mode(PrivateMode::DecAutowrap));
    assert!(!terminal.private_mode(PrivateMode::DecApplicationCursorKeys));
    assert_eq!(margins(&terminal), (0, 23, 0, 79));
    assert_eq!(terminal.cursor_style(), CursorStyle::TerminalDefault);
    terminal.feed(b"q");
    assert_eq!(terminal.text(0), "helloq");
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: ECMA-48
/// section 8.3.105 (RIS) and VTE 0.80.1's vte.cc (`reset(true, true)`).
#[test]
fn ris_resets_everything_and_empties_both_screens() {
    let mut terminal = standard();
    terminal.feed(b"hello\x1b[1m\x1b[?1049halt\x1b[?2026h\x1bc");
    assert!(!terminal.is_alternate_screen());
    assert_eq!(terminal.text(0), "");
    assert_eq!(terminal.cursor(), at(0, 0));
    assert_eq!(terminal.defaults(), Attributes::DEFAULT);
    assert!(!terminal.private_mode(PrivateMode::SynchronisedOutput));
    assert_eq!(terminal.take_replies(), b"");
    terminal.feed(b"x");
    assert_eq!(terminal.text(0), "x");
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: ECMA-48 sections
/// 8.3.125 and 8.3.106 (SM, RM) and VTE 0.80.1's modes.py (IRM and BDSM
/// kept, the others fixed or unknown and ignored).
#[test]
fn sm_and_rm_set_and_reset_the_ecma_modes_kept() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[4h");
    assert!(terminal.ecma_mode(EcmaMode::Irm));
    terminal.feed(b"\x1b[4l");
    assert!(!terminal.ecma_mode(EcmaMode::Irm));
    terminal.feed(b"\x1b[8l");
    assert!(!terminal.ecma_mode(EcmaMode::Bdsm));
    terminal.feed(b"\x1b[8h");
    assert!(terminal.ecma_mode(EcmaMode::Bdsm));
    let before = *terminal.modes_ecma();
    terminal.feed(b"\x1b[2;12;20;9999h\x1b[h\x1b[4:1h");
    assert_eq!(*terminal.modes_ecma(), before);
    terminal.feed(b"\x1b[2;4;9999h");
    assert!(terminal.ecma_mode(EcmaMode::Irm));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VT525 (DECSET,
/// DECRST), VTE 0.80.1's modes.py, and the departures table for modes 2026
/// and 2027 (REQ-TERMINAL-8: kept only).
#[test]
fn sm_and_rm_dec_set_and_reset_the_private_modes_kept() {
    let mut terminal = standard();
    let listed = [
        PrivateMode::DecApplicationCursorKeys,
        PrivateMode::DecApplicationKeypad,
        PrivateMode::XtermReadlineBracketedPaste,
        PrivateMode::SynchronisedOutput,
        PrivateMode::GraphemeClustering,
    ];
    terminal.feed(b"\x1b[?1;66;2004;2026;2027h");
    for mode in listed {
        assert!(terminal.private_mode(mode), "{}", mode.word());
    }
    terminal.feed(b"abc");
    assert_eq!(terminal.text(0), "abc");
    terminal.feed(b"\x1b[?1;66;2004;2026;2027l");
    for mode in listed {
        assert!(!terminal.private_mode(mode), "{}", mode.word());
    }
    terminal.feed(b"\x1b[?7;25l");
    assert!(!terminal.private_mode(PrivateMode::DecAutowrap));
    assert!(!terminal.private_mode(PrivateMode::DecTextCursor));
    let before = *terminal.modes_private();
    terminal.feed(b"\x1b[?8l\x1b[?2h\x1b[?1005h\x1b[?99999h\x1b[?h");
    assert_eq!(*terminal.modes_private(), before);
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VT525
/// (DECKPAM, DECKPNM).
#[test]
fn deckpam_and_deckpnm_switch_the_keypad_mode() {
    let mut terminal = standard();
    assert!(!terminal.private_mode(PrivateMode::DecApplicationKeypad));
    terminal.feed(b"\x1b=");
    assert!(terminal.private_mode(PrivateMode::DecApplicationKeypad));
    terminal.feed(b"\x1b>");
    assert!(!terminal.private_mode(PrivateMode::DecApplicationKeypad));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: xterm's
/// ctlseqs (mode 1049) and VTE 0.80.1's vteseq.cc (the cursor saved on the
/// normal screen, kept across the switch, restored on leaving).
#[test]
fn mode_1049_saves_the_cursor_switches_screens_and_restores_it() {
    let mut terminal = standard();
    terminal.feed(b"normal\x1b[1m\x1b[?1049h");
    assert!(terminal.is_alternate_screen());
    assert!(terminal.private_mode(PrivateMode::XtermOptAltbufSaveCursor));
    assert_eq!(terminal.text(0), "");
    assert_eq!(terminal.cursor(), at(0, 6));
    terminal.feed(b"alt\x1b[m");
    assert_eq!(terminal.text(0), "      alt");
    terminal.feed(b"\x1b[?1049l");
    assert!(!terminal.is_alternate_screen());
    assert_eq!(terminal.text(0), "normal");
    assert_eq!(terminal.cursor(), at(0, 6));
    assert!(terminal.defaults().bold());
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: xterm's
/// ctlseqs (mode 1049 clears the alternate screen on entering it).
#[test]
fn mode_1049_clears_the_alternate_screen_on_entering_it() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[?1049halt\x1b[?1049l\x1b[?1049h");
    assert_eq!(terminal.text(0), "");
    assert_eq!(terminal.cursor(), at(0, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: xterm's
/// ctlseqs (mode 47 switches without saving or clearing).
#[test]
fn mode_47_switches_screens_without_saving_or_clearing() {
    let mut terminal = standard();
    terminal.feed(b"ab\x1b[?47hcd");
    assert!(terminal.is_alternate_screen());
    assert_eq!(terminal.cursor(), at(0, 4));
    terminal.feed(b"\x1b[?47l");
    assert!(!terminal.is_alternate_screen());
    assert_eq!(terminal.text(0), "ab");
    assert_eq!(terminal.cursor(), at(0, 4));
    terminal.feed(b"\x1b[?47h");
    assert_eq!(terminal.text(0), "  cd");
    terminal.feed(b"\x1b[?47h");
    assert!(terminal.is_alternate_screen());
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: xterm's
/// ctlseqs (mode 1047 clears the alternate screen on leaving it).
#[test]
fn mode_1047_clears_the_alternate_screen_on_leaving_it() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[?1047hx\x1b[?1047l\x1b[?1047h");
    assert_eq!(terminal.text(0), "");
    terminal.feed(b"\x1b[?1047l\x1b[?1047l");
    assert!(!terminal.is_alternate_screen());
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: xterm's
/// ctlseqs (mode 1048 saves on set, restores on reset).
#[test]
fn mode_1048_saves_and_restores_the_cursor() {
    let mut terminal = standard();
    terminal.feed(b"abc\x1b[?1048hde");
    assert_eq!(terminal.cursor(), at(0, 5));
    terminal.feed(b"\x1b[?1048l");
    assert_eq!(terminal.cursor(), at(0, 3));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: xterm's
/// ctlseqs (XTSAVE, XTRESTORE) and VTE 0.80.1's vteseq.cc (a mode never
/// saved is restored reset; two parameters are DECPCTERM's, not carried
/// out).
#[test]
fn xtsave_and_xtrestore_round_trip_the_private_modes() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[?7s\x1b[?7l");
    assert!(!terminal.private_mode(PrivateMode::DecAutowrap));
    terminal.feed(b"\x1b[?7r");
    assert!(terminal.private_mode(PrivateMode::DecAutowrap));
    terminal.feed(b"\x1b[?1h\x1b[?1r");
    assert!(!terminal.private_mode(PrivateMode::DecApplicationCursorKeys));
    terminal.feed(b"\x1b[?66s\x1b[?66h\x1b[?66;7r");
    assert!(terminal.private_mode(PrivateMode::DecApplicationKeypad));
    terminal.feed(b"\x1b[?66r");
    assert!(!terminal.private_mode(PrivateMode::DecApplicationKeypad));
    terminal.feed(b"\x1b[?2026h\x1b[?2026s\x1b[?2026l\x1b[?2026r");
    assert!(terminal.private_mode(PrivateMode::SynchronisedOutput));
    let before = *terminal.modes_private();
    terminal.feed(b"\x1b[?8;99999s\x1b[?8r\x1b[?99999r");
    assert_eq!(*terminal.modes_private(), before);
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vteseq.cc (XTRESTORE carries out what setting the mode does).
#[test]
fn xtrestore_of_mode_1049_switches_back_to_the_normal_screen() {
    let mut terminal = standard();
    terminal.feed(b"ab\x1b[?1049s\x1b[?1049hcd");
    assert!(terminal.is_alternate_screen());
    terminal.feed(b"\x1b[?1049r");
    assert!(!terminal.is_alternate_screen());
    assert_eq!(terminal.cursor(), at(0, 2));
    assert_eq!(terminal.text(0), "ab");
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc (DECCOLM acts only while mode 40 allows it: the margins
/// reset).
#[test]
fn deccolm_resets_the_margins_only_while_mode_40_is_set() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[5;10r\x1b[?3h");
    assert!(terminal.private_mode(PrivateMode::Dec132Column));
    assert_eq!(margins(&terminal), (4, 9, 0, 79));
    terminal.feed(b"\x1b[?40h\x1b[?69h\x1b[3;8s\x1b[5;10r\x1b[?3l");
    assert!(!terminal.private_mode(PrivateMode::Dec132Column));
    assert_eq!(margins(&terminal), (0, 23, 0, 79));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc (DECCOLM asks the view for 132 or 80 columns of the rows
/// there are, while mode 40 allows it; the screen cleared, the cursor
/// homed).
#[test]
fn deccolm_asks_for_132_or_80_columns_while_mode_40_is_set() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[?3h");
    assert_eq!(terminal.take_events(), Vec::<Event>::new());
    terminal.feed(b"hello\x1b[?40h\x1b[?3h");
    assert_eq!(
        terminal.take_events(),
        [Event::ResizeWindow {
            columns: 132,
            rows: 24
        }]
    );
    assert_eq!(terminal.text(0), "");
    assert_eq!(terminal.cursor(), at(0, 0));
    terminal.feed(b"\x1b[?3l");
    assert_eq!(
        terminal.take_events(),
        [Event::ResizeWindow {
            columns: 80,
            rows: 24
        }]
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: specification. Oracle: VTE 0.80.1's
/// vteseq.cc (DECSCNM redraws every row).
#[test]
fn decscnm_redraws_every_row() {
    let mut terminal = standard();
    terminal.feed(b"x");
    let _ = terminal.take_damage();
    terminal.feed(b"\x1b[?5h");
    assert!(terminal.private_mode(PrivateMode::DecReverseImage));
    assert!(every_row(&terminal.take_damage()));
    terminal.feed(b"\x1b[?5l");
    assert!(every_row(&terminal.take_damage()));
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VT525 5-126 and
/// xterm's ctlseqs (DECSCUSR 0 to 6, default 0; others ignored).
#[test]
fn decscusr_sets_the_cursor_style_from_0_to_6() {
    let mut terminal = standard();
    for number in 0..=6 {
        let input = format!("\x1b[{number} q");
        terminal.feed(input.as_bytes());
        assert_eq!(terminal.cursor_style().number(), number);
        assert_eq!(
            CursorStyle::from_number(number),
            Some(terminal.cursor_style())
        );
    }
    terminal.feed(b"\x1b[7 q\x1b[99999 q");
    assert_eq!(terminal.cursor_style(), CursorStyle::SteadyIbeam);
    let _ = terminal.take_changes();
    terminal.feed(b"\x1b[6 q");
    assert!(!terminal.take_changes().cursor);
    terminal.feed(b"\x1b[ q");
    assert_eq!(terminal.cursor_style(), CursorStyle::TerminalDefault);
    assert!(terminal.take_changes().cursor);
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: DEC STD 070
/// 5-177 (DECSACE: 0 and 1 the stream, 2 the rectangle) through DECCARA.
#[test]
fn decsace_chooses_the_stream_or_the_rectangle_for_deccara() {
    let mut terminal = standard();
    terminal.feed(b"aaaaaaaaaa\x1b[2;1Haaaaaaaaaa\x1b[2*x\x1b[1;5;2;6;1$r");
    assert!(terminal.cell(0, 3).is_some_and(|cell| !cell.attr.bold()));
    assert!(terminal.cell(0, 4).is_some_and(|cell| cell.attr.bold()));
    assert!(terminal.cell(0, 7).is_some_and(|cell| !cell.attr.bold()));
    let mut terminal = self::standard();
    terminal.feed(b"aaaaaaaaaa\x1b[2;1Haaaaaaaaaa\x1b[*x\x1b[1;5;2;6;1$r");
    assert!(terminal.cell(0, 7).is_some_and(|cell| cell.attr.bold()));
    assert!(terminal.cell(1, 0).is_some_and(|cell| cell.attr.bold()));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: ECMA-35 section
/// 14.3 and VTE 0.80.1's vteseq.cc (`GnDm`: DEC Special Graphics into G0 or
/// G1 maps to line drawing, any other set to none, G2 and G3 ignored; LS0
/// and LS1 shift G0 and G1 in).
#[test]
fn gndm_designates_line_drawing_into_g0_and_g1_and_ls0_ls1_shift_them_in() {
    let mut terminal = standard();
    terminal.feed(b"\x1b(0q\x1b(Bq\x1b)0\x0eq\x0fq\x1b(0\x1b(Aq");
    assert_eq!(terminal.text(0), "\u{2500}q\u{2500}qq");
    let mut terminal = self::standard();
    terminal.feed(b"\x1b*0q\x1bnq\x1b+0\x1boq\x1b-0q");
    assert_eq!(terminal.text(0), "qqqq");
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc (ACS, LS1R, LS2, LS2R, LS3, LS3R, SS2, SS3, DECSCL and
/// XTSHIFTESCAPE are left undone).
#[test]
fn the_functions_vte_leaves_undone_change_nothing() {
    let undone: [&[u8]; 13] = [
        b"\x1b~",
        b"\x1bn",
        b"\x1b}",
        b"\x1bo",
        b"\x1b|",
        b"\x1bN",
        b"\x1bO",
        b"\x1b F",
        b"\x1b G",
        b"\x1b 6",
        b"\x1b[61\"p",
        b"\x1b[62;1\"p",
        b"\x1b[>1s",
    ];
    for input in undone {
        let mut terminal = standard();
        terminal.feed(b"\x1b[1mab");
        let (ecma, private) = (*terminal.modes_ecma(), *terminal.modes_private());
        terminal.feed(input);
        terminal.feed(b"c");
        assert_eq!(terminal.text(0), "abc", "{input:?}");
        assert_eq!(terminal.cursor(), at(0, 3), "{input:?}");
        assert!(terminal.defaults().bold(), "{input:?}");
        assert_eq!(*terminal.modes_ecma(), ecma, "{input:?}");
        assert_eq!(*terminal.modes_private(), private, "{input:?}");
        assert!(terminal.take_replies().is_empty(), "{input:?}");
    }
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: ECMA-48 sections
/// 8.3.111 and 8.3.130 (SCP, SPD) and VTE 0.80.1's vteseq.cc (the
/// direction applied to the paragraph at whose start the cursor stands).
#[test]
fn scp_and_spd_set_the_direction_of_the_paragraph_at_its_start() {
    /// A row's right-to-left flag (VTE's `VTE_BIDI_FLAG_RTL`).
    const RTL: u8 = 1 << 1;
    let mut terminal = standard();
    terminal.feed(b"\x1b[2;24r\x1b[2 k");
    assert_eq!(terminal.row(0).map(|row| row.bidi_flags & RTL), Some(RTL));
    terminal.feed(b"\x1b[1 k");
    assert_eq!(terminal.row(0).map(|row| row.bidi_flags & RTL), Some(0));
    terminal.feed(b"\x1b[3 S");
    assert_eq!(terminal.row(0).map(|row| row.bidi_flags & RTL), Some(RTL));
    terminal.feed(b"\x1b[4 S\x1b[9 k");
    assert_eq!(terminal.row(0).map(|row| row.bidi_flags & RTL), Some(RTL));
    terminal.feed(b"\x1b[ S");
    assert_eq!(terminal.row(0).map(|row| row.bidi_flags & RTL), Some(0));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`maybe_apply_bidi_attributes`: the flags go to the
/// whole paragraph from its first row, not from a row it wrapped into;
/// modes 2500 and 2501 set their own flags).
#[test]
fn the_direction_goes_to_the_whole_paragraph_from_its_start_only() {
    /// A row's right-to-left flag (VTE's `VTE_BIDI_FLAG_RTL`).
    const RTL: u8 = 1 << 1;
    /// A row's flag of the direction detected (VTE's `VTE_BIDI_FLAG_AUTO`).
    const AUTO: u8 = 1 << 2;
    /// A row's flag of box drawing mirrored (VTE's
    /// `VTE_BIDI_FLAG_BOX_MIRROR`).
    const BOX_MIRROR: u8 = 1 << 3;
    let flags = |terminal: &Terminal, row: i64| terminal.row(row).map(|data| data.bidi_flags);
    let mut terminal = standard();
    terminal.feed(&[b'a'; 81]);
    terminal.feed(b"\x08\x1b[2 k");
    assert_eq!(terminal.cursor(), at(1, 0));
    assert_eq!(flags(&terminal, 1).map(|bits| bits & RTL), Some(0));
    terminal.feed(b"\x1b[H\x1b[2 k");
    assert_eq!(flags(&terminal, 0).map(|bits| bits & RTL), Some(RTL));
    assert_eq!(flags(&terminal, 1).map(|bits| bits & RTL), Some(RTL));
    terminal.feed(b"\x1b[?2501;2500h");
    assert_eq!(
        flags(&terminal, 1).map(|bits| bits & (AUTO | BOX_MIRROR)),
        Some(AUTO | BOX_MIRROR)
    );
    terminal.feed(b"\x1b[?2501l");
    assert_eq!(flags(&terminal, 0).map(|bits| bits & AUTO), Some(0));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc (SCP and SPD change only the direction: not the text, the
/// cursor or the modes).
#[test]
fn scp_and_spd_leave_the_text_and_the_cursor() {
    let mut terminal = standard();
    terminal.feed(b"ab\x1b[2 k\x1b[3 S\x1b[0 k\x1b[7 Sc");
    assert_eq!(terminal.text(0), "abc");
    assert_eq!(terminal.cursor(), at(0, 3));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TERMINAL-4. Technique: property. Oracle: invariant (no
    /// parameters panic these functions; the margins stay ordered inside
    /// the screen, the cursor inside it or just past its last column).
    #[test]
    fn any_parameters_keep_the_margins_and_the_cursor_inside_the_screen(
        steps in prop::collection::vec(
            (
                0_usize..16,
                prop::collection::vec(-1_i32..3000, 0..6),
                prop::bool::ANY,
            ),
            1..24,
        ),
    ) {
        const FINALS: [&str; 16] = [
            "m", "?m", "r", "s", "?s", "?r", "h", "l", "?h", "?l", " q", "*x", " k", " S", "!p",
            "u",
        ];
        let mut terminal = Terminal::new(20, 6, 10);
        for (final_index, params, colons) in steps {
            let separator = if colons { ":" } else { ";" };
            let list: Vec<String> = params
                .iter()
                .map(|&param| if param < 0 { String::new() } else { param.to_string() })
                .collect();
            let final_part = FINALS.get(final_index).copied().unwrap_or("m");
            let (prefix, rest) = final_part
                .strip_prefix('?')
                .map_or(("", final_part), |rest| ("?", rest));
            let input = format!("\x1b[{prefix}{}{rest}xy", list.join(separator));
            terminal.feed(input.as_bytes());
            let region = terminal.scrolling_region();
            prop_assert!(region.top() >= 0 && region.top() < region.bottom());
            prop_assert!(region.bottom() < terminal.rows());
            prop_assert!(region.left() >= 0 && region.left() < region.right());
            prop_assert!(region.right() < terminal.columns());
            let cursor = terminal.cursor();
            prop_assert!(cursor.row >= 0 && cursor.row < terminal.rows(), "{:?}", cursor);
            prop_assert!(cursor.col >= 0 && cursor.col <= terminal.columns(), "{:?}", cursor);
        }
    }
}
