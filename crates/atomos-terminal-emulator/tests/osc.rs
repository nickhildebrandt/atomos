// SPDX-License-Identifier: GPL-3.0-or-later

//! The operating system commands (VTE 0.80.1's OSC handler in vteseq.cc
//! and its palette in vte.cc): titles, colours, terminal properties,
//! hyperlinks and shell integration, through [`Terminal::feed`],
//! [`Terminal::take_replies`], [`Terminal::window_title`],
//! [`Terminal::palette`], [`Terminal::properties`] and the cells'
//! attributes.

mod common;

use atomos_terminal_emulator::cell::{
    BOLD_FOREGROUND, CURSOR_BACKGROUND, CURSOR_FOREGROUND, DEFAULT_BACKGROUND, DEFAULT_FOREGROUND,
    HIGHLIGHT_BACKGROUND, HIGHLIGHT_FOREGROUND, ShellIntegration,
};
use atomos_terminal_emulator::colour::Rgb;
use atomos_terminal_emulator::terminal::{Palette, Properties, Terminal};
use atomos_terminal_emulator::termprops::{Id, Registry, Value};
use proptest::prelude::{prop_assert, proptest};

use common::{replies, standard};

/// A terminal of 80 columns and 24 rows that keeps hyperlinks.
fn hyperlinked() -> Terminal {
    let mut terminal = standard();
    terminal.set_allow_hyperlink(true);
    terminal
}

/// The colour of 16 bits a component.
const fn rgb(red: u16, green: u16, blue: u16) -> Rgb {
    Rgb { red, green, blue }
}

/// The grey of 16 bits `value`.
const fn grey(value: u16) -> Rgb {
    rgb(value, value, value)
}

/// The value of the property `id` of `terminal`.
fn property(terminal: &Terminal, id: Id) -> Option<Value> {
    terminal.properties().value(id).cloned()
}

/// The text of the URI property `id` of `terminal`, if it has one.
fn uri(terminal: &Terminal, id: Id) -> Option<String> {
    match terminal.properties().value(id) {
        Some(Value::Uri(uri)) => Some(uri.text().to_owned()),
        _ => None,
    }
}

/// The hyperlink, `id;uri`, of the cell at `row` and `col`; empty for
/// none.
fn hyperlink_at(terminal: &Terminal, row: i64, col: i64) -> String {
    let index = terminal
        .cell(row, col)
        .map_or(0, |cell| cell.attr.hyperlink);
    terminal.screen().ring.hyperlink(index).to_owned()
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vte.cc (`set_colors_default`: the 16 colours, the cube, the greys, the
/// default foreground and background, the other special colours unset).
#[test]
fn the_default_palette_is_vtes() {
    let palette = Palette::default();
    assert_eq!(palette.colour(0), Some(grey(0)));
    assert_eq!(palette.colour(1), Some(rgb(0xc000, 0, 0)));
    assert_eq!(palette.colour(6), Some(rgb(0, 0xc000, 0xc000)));
    assert_eq!(palette.colour(7), Some(grey(0xc000)));
    assert_eq!(palette.colour(8), Some(grey(0x3fff)));
    assert_eq!(palette.colour(9), Some(rgb(0xffff, 0x3fff, 0x3fff)));
    assert_eq!(palette.colour(15), Some(grey(0xffff)));
    assert_eq!(palette.colour(16), Some(grey(0)));
    assert_eq!(palette.colour(17), Some(rgb(0, 0, 0x5f5f)));
    assert_eq!(palette.colour(196), Some(rgb(0xffff, 0, 0)));
    assert_eq!(palette.colour(231), Some(grey(0xffff)));
    assert_eq!(palette.colour(232), Some(grey(0x0808)));
    assert_eq!(palette.colour(255), Some(grey(0xeeee)));
    assert_eq!(palette.colour(DEFAULT_FOREGROUND), Some(grey(0xc000)));
    assert_eq!(palette.colour(DEFAULT_BACKGROUND), Some(grey(0)));
    for index in [
        BOLD_FOREGROUND,
        HIGHLIGHT_FOREGROUND,
        HIGHLIGHT_BACKGROUND,
        CURSOR_BACKGROUND,
        CURSOR_FOREGROUND,
        263,
        u32::MAX,
    ] {
        assert_eq!(palette.colour(index), None, "{index}");
    }
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`get_color`: OSC's colour over the view's;
/// `set_colors` with a palette of eight: foreground and background from
/// it).
#[test]
fn the_views_colours_yield_to_oscs() {
    let mut terminal = standard();
    let mut palette = terminal.palette().clone();
    assert!(palette.set_api_colour(3, grey(0x1111)));
    assert!(!palette.set_api_colour(3, grey(0x1111)));
    assert!(!palette.set_api_colour(263, grey(0x1111)));
    assert_eq!(palette.colour(3), Some(grey(0x1111)));
    assert!(palette.reset_api_colour(3));
    assert_eq!(palette.colour(3), None);
    let eight: Vec<Rgb> = (0..8).map(|level| grey(level * 0x1000)).collect();
    palette.set_colours(None, None, &eight);
    assert_eq!(palette.colour(DEFAULT_FOREGROUND), Some(grey(0x7000)));
    assert_eq!(palette.colour(DEFAULT_BACKGROUND), Some(grey(0)));
    assert_eq!(palette.colour(8), Some(grey(0x3fff)));
    terminal.feed(b"\x1b]4;3;#010203\x1b\\");
    assert_eq!(
        terminal.palette().colour(3),
        Some(rgb(0x0101, 0x0202, 0x0303))
    );
    assert_eq!(
        terminal.palette().escape_colour(3),
        Some(rgb(0x0101, 0x0202, 0x0303))
    );
}

/// Verifies: REQ-TERMINAL-3. Technique: partition, boundary. Oracle: VTE
/// 0.80.1's vteseq.cc (`set_color`, `set_color_index`: `osc;number;rgb:`
/// with four digits a component, the terminator of the query; 256 is OSC
/// 5's bold, answered by its fallback; past 260 nothing).
#[test]
fn osc_4_queries_are_answered_in_their_terminator() {
    assert_eq!(
        replies(b"\x1b]4;1;?\x07"),
        b"\x1b]4;1;rgb:c000/0000/0000\x07"
    );
    assert_eq!(
        replies(b"\x1b]4;1;?\x1b\\"),
        b"\x1b]4;1;rgb:c000/0000/0000\x1b\\"
    );
    assert_eq!(
        replies(b"\x1b]4;0;?;255;?\x07"),
        b"\x1b]4;0;rgb:0000/0000/0000\x07\x1b]4;255;rgb:eeee/eeee/eeee\x07"
    );
    assert_eq!(
        replies(b"\x1b]4;0007;?\x07"),
        b"\x1b]4;7;rgb:c000/c000/c000\x07"
    );
    assert_eq!(
        replies(b"\x1b]4;256;?\x07"),
        b"\x1b]4;256;rgb:c000/c000/c000\x07"
    );
    assert_eq!(
        replies(b"\x1b]4;260;?\x07"),
        b"\x1b]4;260;rgb:c000/c000/c000\x07"
    );
    for nothing in [
        &b"\x1b]4;261;?\x07"[..],
        b"\x1b]4;65535;?\x07",
        b"\x1b]4;65536;?\x07",
        b"\x1b]4;x;?\x07",
        b"\x1b]4;;?\x07",
        b"\x1b]4;1\x07",
        b"\x1b]4\x07",
    ] {
        assert_eq!(replies(nothing), b"", "{nothing:?}");
    }
    // A pair whose number is no number is skipped, the next one taken.
    assert_eq!(
        replies(b"\x1b]4;x;?;2;?\x07"),
        b"\x1b]4;2;rgb:0000/c000/0000\x07"
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vteseq.cc (OSC 4 sets a colour Pango reads; OSC 104 resets
/// those named, or all 256 and bold; RIS the 256 only) and vte.cc
/// (`invalidate_all`).
#[test]
fn osc_4_sets_and_osc_104_resets_colours() {
    let mut terminal = standard();
    terminal.take_damage();
    terminal.feed(b"\x1b]4;1;#123456;2;rgb:ff/00/80;3;red;4;nosuchcolour\x07");
    assert_eq!(
        terminal.palette().colour(1),
        Some(rgb(0x1212, 0x3434, 0x5656))
    );
    assert_eq!(terminal.palette().colour(2), Some(rgb(0xffff, 0, 0x8080)));
    assert_eq!(terminal.palette().colour(3), Some(rgb(0xffff, 0, 0)));
    assert_eq!(terminal.palette().colour(4), Some(rgb(0, 0, 0xc000)));
    assert!(terminal.take_damage().all);
    terminal.feed(b"\x1b]4;1;?\x07");
    assert_eq!(terminal.take_replies(), b"\x1b]4;1;rgb:1212/3434/5656\x07");
    terminal.feed(b"\x1b]104;1;x;3\x07");
    assert_eq!(terminal.palette().colour(1), Some(rgb(0xc000, 0, 0)));
    assert_eq!(terminal.palette().colour(2), Some(rgb(0xffff, 0, 0x8080)));
    assert_eq!(terminal.palette().colour(3), Some(rgb(0xc000, 0xc000, 0)));
    terminal.feed(b"\x1b]4;256;#ffffff\x07\x1b]4;255;#000000\x07\x1b]104\x07");
    assert_eq!(terminal.palette().colour(2), Some(rgb(0, 0xc000, 0)));
    assert_eq!(terminal.palette().colour(255), Some(grey(0xeeee)));
    assert_eq!(terminal.palette().colour(BOLD_FOREGROUND), None);
    terminal.feed(b"\x1b]4;5;#000000\x07\x1b]10;#ffffff\x07\x1b]104;\x07");
    assert_eq!(terminal.palette().colour(5), Some(rgb(0xc000, 0, 0xc000)));
    assert_eq!(
        terminal.palette().colour(DEFAULT_FOREGROUND),
        Some(grey(0xffff))
    );
    terminal.feed(b"\x1b]4;5;#000000\x07\x1bc");
    assert_eq!(terminal.palette().colour(5), Some(rgb(0xc000, 0, 0xc000)));
    assert_eq!(
        terminal.palette().colour(DEFAULT_FOREGROUND),
        Some(grey(0xffff))
    );
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc (OSC 5: 0 is bold, answered by the foreground while unset; 1
/// to 4 are known and not kept; OSC 105 resets bold).
#[test]
fn osc_5_sets_and_queries_the_special_colours() {
    let mut terminal = standard();
    terminal.feed(b"\x1b]5;0;?;1;?\x07");
    assert_eq!(
        terminal.take_replies(),
        b"\x1b]5;0;rgb:c000/c000/c000\x07\x1b]5;1;rgb:c000/c000/c000\x07"
    );
    terminal.feed(b"\x1b]5;0;#102030;2;#ffffff;5;#ffffff\x07");
    assert_eq!(
        terminal.palette().colour(BOLD_FOREGROUND),
        Some(rgb(0x1010, 0x2020, 0x3030))
    );
    terminal.feed(b"\x1b]5;0;?;5;?\x07");
    assert_eq!(terminal.take_replies(), b"\x1b]5;0;rgb:1010/2020/3030\x07");
    terminal.feed(b"\x1b]105;1\x07");
    assert_eq!(
        terminal.palette().colour(BOLD_FOREGROUND),
        Some(rgb(0x1010, 0x2020, 0x3030))
    );
    terminal.feed(b"\x1b]105\x07");
    assert_eq!(terminal.palette().colour(BOLD_FOREGROUND), None);
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc (`set_special_color`: OSC 10, 11, 12, 17 and 19 report
/// without a number; the cursor's and the highlight's background fall
/// back on the foreground, the highlight's foreground on the background;
/// only the first token is taken).
#[test]
fn osc_10_to_19_query_the_special_colours() {
    let expected: [(&[u8], &[u8]); 5] = [
        (b"\x1b]10;?\x07", b"\x1b]10;rgb:c000/c000/c000\x07"),
        (b"\x1b]11;?\x1b\\", b"\x1b]11;rgb:0000/0000/0000\x1b\\"),
        (b"\x1b]12;?\x07", b"\x1b]12;rgb:c000/c000/c000\x07"),
        (b"\x1b]17;?\x07", b"\x1b]17;rgb:c000/c000/c000\x07"),
        (b"\x1b]19;?\x07", b"\x1b]19;rgb:0000/0000/0000\x07"),
    ];
    for (input, reply) in expected {
        assert_eq!(replies(input), reply, "{input:?}");
    }
    assert_eq!(
        replies(b"\x1b]10;?;?\x07"),
        b"\x1b]10;rgb:c000/c000/c000\x07"
    );
    for nothing in [
        &b"\x1b]10\x07"[..],
        b"\x1b]13;?\x07",
        b"\x1b]14;?\x07",
        b"\x1b]18;?\x07",
    ] {
        assert_eq!(replies(nothing), b"", "{nothing:?}");
    }
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vteseq.cc (OSC 10 to 19 set, OSC 110 to 119 reset what OSC
/// set) and vte.cc (a cursor's colour redraws the cursor only).
#[test]
fn osc_10_to_19_set_and_osc_110_to_119_reset_the_special_colours() {
    let mut terminal = standard();
    terminal.feed(b"\x1b]10;#010101\x07\x1b]11;#020202\x07\x1b]17;#030303\x07\x1b]19;#040404\x07");
    terminal.take_damage();
    terminal.feed(b"\x1b]12;#050505\x07");
    let damage = terminal.take_damage();
    assert!(!damage.all);
    assert_eq!(damage.rows, Some((0, 0)));
    let palette = terminal.palette();
    assert_eq!(palette.colour(DEFAULT_FOREGROUND), Some(grey(0x0101)));
    assert_eq!(palette.colour(DEFAULT_BACKGROUND), Some(grey(0x0202)));
    assert_eq!(palette.colour(HIGHLIGHT_BACKGROUND), Some(grey(0x0303)));
    assert_eq!(palette.colour(HIGHLIGHT_FOREGROUND), Some(grey(0x0404)));
    assert_eq!(palette.colour(CURSOR_BACKGROUND), Some(grey(0x0505)));
    terminal.feed(b"\x1b]12;?\x07");
    assert_eq!(terminal.take_replies(), b"\x1b]12;rgb:0505/0505/0505\x07");
    terminal.feed(b"\x1b]110\x07\x1b]112\x07\x1b]117\x07\x1b]119\x07");
    let palette = terminal.palette();
    assert_eq!(palette.colour(DEFAULT_FOREGROUND), Some(grey(0xc000)));
    assert_eq!(palette.colour(DEFAULT_BACKGROUND), Some(grey(0x0202)));
    assert_eq!(palette.colour(CURSOR_BACKGROUND), None);
    assert_eq!(palette.colour(HIGHLIGHT_BACKGROUND), None);
    assert_eq!(palette.colour(HIGHLIGHT_FOREGROUND), None);
}

/// Verifies: REQ-TERMINAL-8. Technique: partition. Oracle: VTE after
/// 0.80.1 (master's vteseq.cc: OSC 111 resets the default background;
/// 0.80.1 reset the foreground) and xterm's ctlseqs.
#[test]
fn osc_111_resets_the_background_not_the_foreground() {
    let mut terminal = standard();
    terminal.feed(b"\x1b]10;#010101\x07\x1b]11;#020202\x07\x1b]111\x07");
    assert_eq!(
        terminal.palette().colour(DEFAULT_FOREGROUND),
        Some(grey(0x0101))
    );
    assert_eq!(terminal.palette().colour(DEFAULT_BACKGROUND), Some(grey(0)));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition, boundary. Oracle: VTE
/// 0.80.1's vteseq.cc (OSC 0 and 2 set `xterm.title`, no number is OSC 0,
/// OSC 1 is ignored; none or more than 1024 bytes reset it; the change is
/// told only where the title changed or was reset).
#[test]
fn osc_0_and_2_set_the_title_bounded() {
    let mut terminal = standard();
    terminal.feed(b"\x1b]2;one; two\x07");
    assert_eq!(terminal.window_title(), "one; two");
    assert_eq!(
        property(&terminal, Id::XTERM_TITLE),
        Some(Value::String("one; two".into()))
    );
    let changes = terminal.take_changes();
    assert!(changes.title && changes.properties);
    terminal.feed(b"\x1b]0;one; two\x1b\\");
    assert!(!terminal.take_changes().title);
    terminal.feed("\x1b];\u{e9}t\u{e9}\x07".as_bytes());
    assert_eq!(terminal.window_title(), "\u{e9}t\u{e9}");
    terminal.feed(b"\x1b]1;icon\x07");
    assert_eq!(terminal.window_title(), "\u{e9}t\u{e9}");
    let longest = "a".repeat(1024);
    terminal.feed(format!("\x1b]2;{longest}\x07").as_bytes());
    assert_eq!(terminal.window_title(), longest);
    terminal.feed(format!("\x1b]2;{longest}b\x07").as_bytes());
    assert_eq!(terminal.window_title(), "");
    assert_eq!(property(&terminal, Id::XTERM_TITLE), None);
    terminal.feed(b"\x1b]2;x\x07");
    terminal.take_changes();
    terminal.feed(b"\x1b]2\x07");
    assert_eq!(terminal.window_title(), "");
    assert!(terminal.take_changes().title);
    terminal.feed(b"\x1b]2;\x07");
    assert_eq!(
        property(&terminal, Id::XTERM_TITLE),
        Some(Value::String(String::new()))
    );
}

/// Verifies: REQ-TERMINAL-3. Technique: error guessing. Oracle:
/// specification (xterm's CVE-2003-0070: a title is never reported; VTE
/// 0.80.1's XTWINOPS 20 and 21 report an empty one).
#[test]
fn a_title_is_never_echoed() {
    let mut terminal = standard();
    terminal
        .feed(b"\x1b]0;secret\x07\x1b]2;secret\x1b\\\x1b[20t\x1b[21t\x1b]666;xterm.title?\x1b\\");
    let replies = terminal.take_replies();
    assert!(
        !replies.windows(6).any(|window| window == b"secret"),
        "{replies:?}"
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: partition, boundary. Oracle: VTE
/// 0.80.1's vteseq.cc (`set_current_hyperlink`: off unless allowed; an id
/// of up to 250 bytes, else one made `:n`; a URI of 1 to 2083 bytes, its
/// `;` kept; an empty one ends the link) and ring.cc's pool.
#[test]
fn osc_8_sets_hyperlinks_within_vtes_bounds() {
    let mut terminal = standard();
    terminal.feed(b"\x1b]8;;http://a\x1b\\x");
    assert_eq!(hyperlink_at(&terminal, 0, 0), "");
    let mut terminal = hyperlinked();
    terminal.feed(b"\x1b]8;;http://a\x1b\\x\x1b]8;;\x1b\\y\x1b]8;;http://b;c\x07z");
    assert_eq!(hyperlink_at(&terminal, 0, 0), ":0;http://a");
    assert_eq!(hyperlink_at(&terminal, 0, 1), "");
    assert_eq!(hyperlink_at(&terminal, 0, 2), ":2;http://b;c");
    assert_eq!(
        terminal.defaults().hyperlink,
        terminal.cell(0, 2).map_or(0, |cell| cell.attr.hyperlink)
    );
    let id = "i".repeat(250);
    terminal.feed(format!("\r\n\x1b]8;x=1:id={id}:id=no;http://c\x07a").as_bytes());
    assert_eq!(hyperlink_at(&terminal, 1, 0), format!("{id};http://c"));
    terminal.feed(format!("\x1b]8;id={id}i;http://c\x07b").as_bytes());
    assert_eq!(hyperlink_at(&terminal, 1, 1), ":3;http://c");
    terminal.feed(b"\x1b]8;id=;http://d\x07c");
    assert_eq!(hyperlink_at(&terminal, 1, 2), ":4;http://d");
    let longest = format!("http://{}", "u".repeat(2083 - 7));
    terminal.feed(format!("\r\n\x1b]8;id=l;{longest}\x07a").as_bytes());
    assert_eq!(hyperlink_at(&terminal, 2, 0), format!("l;{longest}"));
    terminal.feed(format!("\x1b]8;id=l;{longest}u\x07b").as_bytes());
    assert_eq!(hyperlink_at(&terminal, 2, 1), "");
    assert_eq!(terminal.defaults().hyperlink, 0);
    // No URI token at all leaves the hyperlink, the id made used up.
    terminal.feed(b"\x1b]8;;http://e\x07\x1b]8;\x07c\x1b]8\x07d\x1b]8;;http://f\x07e");
    assert_eq!(hyperlink_at(&terminal, 2, 2), ":5;http://e");
    assert_eq!(hyperlink_at(&terminal, 2, 3), ":5;http://e");
    assert_eq!(hyperlink_at(&terminal, 2, 4), ":7;http://f");
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vteseq.cc (`set_current_shell_integration_mode`: A prompt, B
/// command, C output; D and others start no mode; the mark goes into the
/// attributes new characters take).
#[test]
fn osc_133_marks_prompt_command_and_output() {
    let mut terminal = standard();
    assert_eq!(
        terminal.defaults().shell_integration(),
        ShellIntegration::Output
    );
    terminal.feed(b"\x1b]133;A\x07$ \x1b]133;B;x=1\x07ls\x1b]133;C\x1b\\out");
    let mode = |terminal: &Terminal, col| {
        terminal
            .cell(0, col)
            .map(|cell| cell.attr.shell_integration())
    };
    assert_eq!(mode(&terminal, 0), Some(ShellIntegration::Prompt));
    assert_eq!(mode(&terminal, 2), Some(ShellIntegration::Command));
    assert_eq!(mode(&terminal, 4), Some(ShellIntegration::Output));
    terminal.feed(b"\x1b]133;A\x07\x1b]133;D\x07\x1b]133;Z\x07\x1b]133;\x07\x1b]133\x07");
    assert_eq!(
        terminal.defaults().shell_integration(),
        ShellIntegration::Prompt
    );
}

/// Verifies: REQ-TERMINAL-8. Technique: partition, boundary. Oracle:
/// specification (`FinalTerm`'s and iTerm2's OSC 133 ; D ; status; VTE
/// 0.80.1's `vte.shell.postexec`, an unsigned value, ephemeral, "the exit
/// code"; VTE ignores D's status).
#[test]
fn osc_133_d_records_the_exit_status() {
    let mut terminal = standard();
    terminal.feed(b"\x1b]133;D;0\x07");
    assert_eq!(
        property(&terminal, Id::SHELL_POSTEXEC),
        Some(Value::Uint(0))
    );
    assert!(terminal.take_changes().properties);
    terminal.feed(b"\x1b]133;D;127;aid=1\x1b\\");
    assert_eq!(
        property(&terminal, Id::SHELL_POSTEXEC),
        Some(Value::Uint(127))
    );
    terminal.feed(b"\x1b]133;D;18446744073709551615\x07");
    assert_eq!(
        property(&terminal, Id::SHELL_POSTEXEC),
        Some(Value::Uint(u64::MAX))
    );
    for ignored in [
        &b"\x1b]133;D\x07"[..],
        b"\x1b]133;D;\x07",
        b"\x1b]133;D;-1\x07",
        b"\x1b]133;D;+1\x07",
        b"\x1b]133;D;1x\x07",
        b"\x1b]133;D;18446744073709551616\x07",
    ] {
        terminal.take_changes();
        terminal.feed(ignored);
        assert_eq!(
            property(&terminal, Id::SHELL_POSTEXEC),
            Some(Value::Uint(u64::MAX)),
            "{ignored:?}"
        );
        assert!(!terminal.take_changes().properties, "{ignored:?}");
    }
    let mut terminal = self::standard();
    terminal.feed(b"\x1b]133;D;1\x07");
    let mut properties = terminal.properties().clone();
    let changes = properties.take_changes();
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes.first().and_then(|change| change.value.clone()),
        Some(Value::Uint(1))
    );
    assert_eq!(properties.value(Id::SHELL_POSTEXEC), None);
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
/// vteseq.cc (OSC 133 ; L: carriage return and line feed until the
/// cursor starts a paragraph).
#[test]
fn osc_133_l_starts_the_prompt_on_its_own_paragraph() {
    let mut terminal = standard();
    terminal.feed(b"\x1b]133;L\x07");
    assert_eq!((terminal.cursor().row, terminal.cursor().col), (0, 0));
    terminal.feed(b"abc\x1b]133;L\x07");
    assert_eq!((terminal.cursor().row, terminal.cursor().col), (1, 0));
    // A carriage return after a soft wrap: the paragraph goes on.
    terminal.feed(&[b'x'; 81]);
    terminal.feed(b"\r\x1b]133;L\x07");
    assert_eq!((terminal.cursor().row, terminal.cursor().col), (3, 0));
    terminal.feed(b"\x1b[24;1H\x1b]133;L\x07");
    assert_eq!((terminal.cursor().row, terminal.cursor().col), (23, 0));
    terminal.feed(b"x\x1b]133;L\x07");
    assert_eq!((terminal.cursor().row, terminal.cursor().col), (23, 0));
    assert_eq!(terminal.text(22), "x");
}

/// Verifies: REQ-TERMINAL-8. Technique: error guessing. Oracle:
/// specification (bounded time: VTE 0.80.1's OSC 133 ; L loops forever
/// where the cursor stands on the last row below restricted margins after
/// a soft wrap; this stops).
#[test]
fn osc_133_l_ends_where_the_cursor_cannot_move() {
    let mut terminal = standard();
    terminal.feed(b"\x1b[1;10r\x1b[23;1H");
    terminal.feed(&[b'y'; 81]);
    assert_eq!((terminal.cursor().row, terminal.cursor().col), (23, 1));
    terminal.feed(b"\x1b]133;L\x07");
    assert_eq!((terminal.cursor().row, terminal.cursor().col), (23, 0));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc (`set_termprop_uri`: OSC 7 sets `vte.cwd`, OSC 6 `vte.cwf`, to
/// a `file:` URI; none, another scheme or no URI resets it).
#[test]
fn osc_7_and_6_set_the_working_directory_and_file() {
    let mut terminal = standard();
    terminal.feed(b"\x1b]7;file://host/home/user\x1b\\\x1b]6;FILE:///etc/hosts\x07");
    assert_eq!(
        uri(&terminal, Id::CURRENT_DIRECTORY).as_deref(),
        Some("file://host/home/user")
    );
    assert_eq!(
        uri(&terminal, Id::CURRENT_FILE).as_deref(),
        Some("FILE:///etc/hosts")
    );
    assert_eq!(
        terminal.properties().value_of("vte.cwd"),
        terminal.properties().value(Id::CURRENT_DIRECTORY)
    );
    assert!(terminal.take_changes().properties);
    terminal.feed(b"\x1b]7;file://host/home/user\x07");
    assert!(!terminal.take_changes().properties);
    terminal.feed(b"\x1b]7;http://host/\x07");
    assert_eq!(uri(&terminal, Id::CURRENT_DIRECTORY), None);
    terminal.feed(b"\x1b]6\x07");
    assert_eq!(uri(&terminal, Id::CURRENT_FILE), None);
    assert!(terminal.take_changes().properties);
    terminal.feed(b"\x1b]6;\x07");
    assert!(!terminal.take_changes().properties);
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc (`vte_termprop`: statements terminated by ST only; a query
/// answered once with an empty statement; a property kept from OSC not
/// set).
#[test]
fn osc_666_sets_and_queries_terminal_properties() {
    let mut terminal = standard();
    terminal.feed(b"\x1b]666;vte.container.name=box;vte.container.uid=1000\x1b\\");
    assert_eq!(
        property(&terminal, Id::CONTAINER_NAME),
        Some(Value::String("box".into()))
    );
    assert_eq!(
        property(&terminal, Id::CONTAINER_UID),
        Some(Value::Uint(1000))
    );
    assert!(terminal.take_changes().properties);
    terminal.feed(b"\x1b]666;vte.container.name=other\x07");
    assert_eq!(
        property(&terminal, Id::CONTAINER_NAME),
        Some(Value::String("box".into()))
    );
    terminal.feed(b"\x1b]666;xterm.title=x;vte.container.\x1b\\");
    assert_eq!(terminal.window_title(), "");
    assert_eq!(property(&terminal, Id::CONTAINER_NAME), None);
    assert_eq!(terminal.take_replies(), b"");
    terminal.feed(b"\x1b]666;vte.cwd?;no.such?\x1b\\");
    assert_eq!(terminal.take_replies(), b"\x1b]666\x1b\\");
    terminal.feed(b"\x1b]666;vte.cwd?\x07");
    assert_eq!(terminal.take_replies(), b"");
}

/// Verifies: REQ-TERMINAL-4. Technique: decision table. Oracle: VTE
/// 0.80.1's vteseq.cc (`conemu_extension`: 9;4 only, ST only; states 0 to
/// 4; an empty value VTE's -1 as unsigned).
#[test]
fn osc_9_4_sets_the_progress() {
    let mut terminal = standard();
    let progress = |terminal: &Terminal| {
        (
            property(terminal, Id::PROGRESS_HINT),
            property(terminal, Id::PROGRESS_VALUE),
        )
    };
    terminal.feed(b"\x1b]9;4;1;50\x07");
    assert_eq!(progress(&terminal), (None, None));
    terminal.feed(b"\x1b]9;4;1;50\x1b\\");
    assert_eq!(
        progress(&terminal),
        (Some(Value::Int(1)), Some(Value::Uint(50)))
    );
    terminal.feed(b"\x1b]9;4;2;7\x1b\\");
    assert_eq!(
        progress(&terminal),
        (Some(Value::Int(2)), Some(Value::Uint(7)))
    );
    terminal.feed(b"\x1b]9;4;3;7\x1b\\");
    assert_eq!(
        progress(&terminal),
        (Some(Value::Int(3)), Some(Value::Uint(0)))
    );
    terminal.feed(b"\x1b]9;4;4\x1b\\");
    assert_eq!(
        progress(&terminal),
        (Some(Value::Int(4)), Some(Value::Uint(0)))
    );
    terminal.feed(b"\x1b]9;4;1;\x1b\\");
    assert_eq!(
        progress(&terminal),
        (Some(Value::Int(1)), Some(Value::Uint(u64::MAX)))
    );
    terminal.feed(b"\x1b]9;4;5;1\x1b\\\x1b]9;4;;1\x1b\\\x1b]9;3;1;1\x1b\\");
    assert_eq!(
        progress(&terminal),
        (Some(Value::Int(1)), Some(Value::Uint(u64::MAX)))
    );
    terminal.feed(b"\x1b]9;4;x\x1b\\");
    assert_eq!(progress(&terminal), (None, None));
}

/// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc (`urxvt_extension` only with `enable-legacy-osc777`, off by
/// default; the other numbers VTE knows and ignores, and unknown ones,
/// change nothing).
#[test]
fn ignored_commands_change_nothing() {
    let mut terminal = standard();
    terminal.take_changes();
    for input in [
        &b"\x1b]777;precmd\x1b\\"[..],
        b"\x1b]777;container;push;box;podman;1\x1b\\",
        b"\x1b]1;icon\x07",
        b"\x1b]3;x=y\x07",
        b"\x1b]52;c;aGVsbG8=\x07",
        b"\x1b]1337;SetMark\x07",
        b"\x1b]9999;x\x07",
        b"\x1b]x;title\x07",
        b"\x1b]65536;title\x07",
        b"\x1b]3008;start=1\x07",
    ] {
        terminal.feed(input);
        let changes = terminal.take_changes();
        assert!(!changes.title && !changes.properties, "{input:?}");
    }
    assert_eq!(terminal.window_title(), "");
    assert_eq!(property(&terminal, Id::CONTAINER_NAME), None);
    assert_eq!(terminal.take_replies(), b"");
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vteseq.cc (`urxvt_extension` with `enable-legacy-osc777`:
/// precmd and preexec signalled; `vte.shell.postexec` is of a value and so
/// not signalled; a container pushed sets what is given after resetting
/// all three, popped resets them).
#[test]
fn osc_777_signals_the_shell_and_sets_the_container_when_enabled() {
    let mut terminal = standard();
    terminal.set_enable_legacy_osc777(true);
    terminal
        .feed(b"\x1b]777;precmd\x1b\\\x1b]777;preexec\x07\x1b]777;notify;Command completed\x07");
    assert!(terminal.properties().is_dirty(Id::SHELL_PRECMD));
    assert!(terminal.properties().is_dirty(Id::SHELL_PREEXEC));
    assert!(!terminal.properties().is_dirty(Id::SHELL_POSTEXEC));
    assert!(terminal.take_changes().properties);
    let container = |terminal: &Terminal| {
        (
            property(terminal, Id::CONTAINER_NAME),
            property(terminal, Id::CONTAINER_RUNTIME),
            property(terminal, Id::CONTAINER_UID),
        )
    };
    terminal.feed(b"\x1b]777;container;push;box;podman;1000\x07");
    assert_eq!(
        container(&terminal),
        (
            Some(Value::String("box".into())),
            Some(Value::String("podman".into())),
            Some(Value::Uint(1000))
        )
    );
    terminal.feed(b"\x1b]777;container;swap;x\x07");
    assert_eq!(container(&terminal).0, Some(Value::String("box".into())));
    terminal.feed(b"\x1b]777;container;push;other;podman;-1\x07");
    assert_eq!(
        container(&terminal),
        (
            Some(Value::String("other".into())),
            Some(Value::String("podman".into())),
            None
        )
    );
    terminal.feed(b"\x1b]777;container;push;inner\x07");
    assert_eq!(
        container(&terminal),
        (Some(Value::String("inner".into())), None, None)
    );
    terminal.feed(b"\x1b]777;container;pop\x07");
    assert_eq!(container(&terminal), (None, None, None));
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`set_color` and `reset_color` of the API source,
/// `set_colors`; OSC's colour wins over the view's).
#[test]
fn the_views_setters_change_the_palette_under_oscs() {
    let mut terminal = standard();
    terminal.take_damage();
    terminal.set_colour(3, Some(grey(0x1111)));
    assert_eq!(terminal.palette().colour(3), Some(grey(0x1111)));
    assert!(terminal.take_damage().all);
    terminal.feed(b"\x1b]4;3;#222222\x07");
    terminal.set_colour(3, Some(grey(0x3333)));
    assert_eq!(terminal.palette().colour(3), Some(grey(0x2222)));
    terminal.feed(b"\x1b]104;3\x07");
    assert_eq!(terminal.palette().colour(3), Some(grey(0x3333)));
    terminal.set_colour(3, None);
    assert_eq!(terminal.palette().colour(3), None);
    terminal.set_colours(Some(grey(0x4444)), None, &[]);
    assert_eq!(
        terminal.palette().colour(DEFAULT_FOREGROUND),
        Some(grey(0x4444))
    );
    assert_eq!(terminal.palette().colour(3), Some(rgb(0xc000, 0xc000, 0)));
}

/// Whether `replies` consist only of colour reports and OSC 666's empty
/// answer, each ended by BEL or ST.
fn only_colour_reports(replies: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(replies) else {
        return false;
    };
    let mut rest = text;
    while !rest.is_empty() {
        let Some(body) = rest.strip_prefix("\x1b]") else {
            return false;
        };
        let (body, after) = match (body.find('\x07'), body.find("\x1b\\")) {
            (Some(bel), Some(st)) if st < bel => (&body[..st], &body[st + 2..]),
            (Some(bel), _) => (&body[..bel], &body[bel + 1..]),
            (None, Some(st)) => (&body[..st], &body[st + 2..]),
            (None, None) => return false,
        };
        if !(body == "666" || is_colour_report(body)) {
            return false;
        }
        rest = after;
    }
    true
}

/// Whether `body` is `n;` or `n;m;` and `rgb:` with three components of
/// four lower-case hexadecimal digits.
fn is_colour_report(body: &str) -> bool {
    let Some((numbers, colour)) = body.split_once(";rgb:") else {
        return false;
    };
    let numbers_ok = !numbers.is_empty()
        && numbers.split(';').count() <= 2
        && numbers
            .split(';')
            .all(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()));
    let components: Vec<&str> = colour.split('/').collect();
    numbers_ok
        && components.len() == 3
        && components.iter().all(|component| {
            component.len() == 4
                && component
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Verifies: REQ-TERMINAL-4. Technique: specification-based. Oracle: VTE
/// 0.80.1's vte.cc (`m_termprop_values` over the registry: the properties
/// of a registry start without values).
#[test]
fn properties_start_without_values_over_their_registry() {
    let registry = Registry::new();
    let count = registry.len();
    let properties = Properties::new(registry);
    assert_eq!(properties.registry().len(), count);
    assert!(properties.registry().find("xterm.title").is_some());
    assert_eq!(properties.value(Id::XTERM_TITLE), None);
    assert_eq!(properties.value_of("vte.progress.hint"), None);
}

/// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
/// 0.80.1's vte.cc (`set_color` redraws only where the colour changed).
#[test]
fn an_osc_4_of_the_same_colour_redraws_nothing() {
    let mut terminal = standard();
    terminal.feed(b"\x1b]4;1;rgb:12/34/56\x1b\\");
    assert!(terminal.take_damage().all);
    terminal.feed(b"\x1b]4;1;rgb:12/34/56\x1b\\");
    assert!(!terminal.take_damage().all);
    assert_eq!(
        terminal.palette().escape_colour(1),
        Some(rgb(0x1212, 0x3434, 0x5656))
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: decision table. Oracle: VTE
/// 0.80.1's vteseq.cc (`urxvt_extension`: no command, an unknown one, a
/// notify of another text, and a container without its subcommand or
/// with its fields cut short).
#[test]
fn osc_777_ignores_what_it_does_not_know_and_stops_where_fields_end() {
    let mut terminal = standard();
    terminal.set_enable_legacy_osc777(true);
    terminal.take_changes();
    terminal.feed(b"\x1b]777\x07\x1b]777;rename\x07\x1b]777;notify;Command failed\x07");
    terminal.feed(b"\x1b]777;notify\x07\x1b]777;container\x07");
    assert!(!terminal.take_changes().properties);
    assert!(!terminal.properties().is_dirty(Id::SHELL_POSTEXEC));
    terminal.feed(b"\x1b]777;container;push;box;podman;1000\x07");
    terminal.feed(b"\x1b]777;container;push\x07");
    let container = |terminal: &Terminal| {
        (
            property(terminal, Id::CONTAINER_NAME),
            property(terminal, Id::CONTAINER_RUNTIME),
            property(terminal, Id::CONTAINER_UID),
        )
    };
    assert_eq!(container(&terminal), (None, None, None));
    terminal.feed(b"\x1b]777;container;push;box;podman\x07");
    assert_eq!(
        container(&terminal),
        (
            Some(Value::String("box".into())),
            Some(Value::String("podman".into())),
            None
        )
    );
}

/// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
/// vteseq.cc (`conemu_extension`: no subfunction is ignored; 9;4 without a
/// state is state 0, which resets the progress).
#[test]
fn osc_9_without_its_fields() {
    let mut terminal = standard();
    let progress = |terminal: &Terminal| {
        (
            property(terminal, Id::PROGRESS_HINT),
            property(terminal, Id::PROGRESS_VALUE),
        )
    };
    terminal.feed(b"\x1b]9;4;1;50\x1b\\\x1b]9\x1b\\");
    assert_eq!(
        progress(&terminal),
        (Some(Value::Int(1)), Some(Value::Uint(50)))
    );
    terminal.feed(b"\x1b]9;4\x1b\\");
    assert_eq!(progress(&terminal), (None, None));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TERMINAL-3. Technique: property. Oracle:
    /// specification (an OSC never panics, the cursor stays on the screen,
    /// and a reply is a colour report or OSC 666's empty answer, never
    /// text the program wrote).
    #[test]
    fn any_osc_payload_is_safe_and_never_echoed(
        number in proptest::sample::select(vec![
            "", "0", "2", "4", "5", "6", "7", "8", "9", "10", "11", "12", "17", "19", "104", "105",
            "110", "111", "133", "666", "777", "x", "65536",
        ]),
        payload in "[ -~\u{e9}\u{3a9}]{0,120}",
        bel in proptest::bool::ANY,
    ) {
        let mut terminal = hyperlinked();
        let terminator = if bel { "\x07" } else { "\x1b\\" };
        terminal.feed(format!("abc\x1b]{number};{payload}{terminator}def").as_bytes());
        let replies = terminal.take_replies();
        prop_assert!(only_colour_reports(&replies), "{replies:?}");
        let cursor = terminal.cursor();
        prop_assert!((0..24).contains(&cursor.row) && (0..=80).contains(&cursor.col));
    }

    /// Verifies: REQ-TERMINAL-3. Technique: property. Oracle:
    /// specification (a title of any text is kept, bounded, and no reply
    /// carries it).
    #[test]
    fn a_title_is_kept_bounded_and_never_replied(title in "[a-z\u{e9}]{4,700}") {
        let mut terminal = standard();
        terminal.feed(format!("\x1b]2;{title}\x07\x1b[21t\x1b]666;xterm.title?\x1b\\").as_bytes());
        if title.len() <= 1024 {
            prop_assert!(terminal.window_title() == title);
        } else {
            prop_assert!(terminal.window_title().is_empty());
        }
        let replies = String::from_utf8_lossy(&terminal.take_replies()).into_owned();
        prop_assert!(!replies.contains(&title), "{replies:?}");
    }
}
