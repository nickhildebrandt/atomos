// SPDX-License-Identifier: GPL-3.0-or-later

//! The reports the terminal answers (VTE 0.80.1's handlers in vteseq.cc
//! that reply), through [`Terminal::feed`] and [`Terminal::take_replies`],
//! each reply's bytes as VTE's release build writes them.

mod common;

use atomos_terminal_emulator::terminal::{COLUMNS_MIN, Size, Terminal};
use proptest::prelude::proptest;

use common::{replies, standard};

/// The reply to DECRQSS asking for `request` after `before`.
fn decrqss(before: &[u8], request: &[u8]) -> Vec<u8> {
    let mut input = before.to_vec();
    input.extend_from_slice(b"\x1bP$q");
    input.extend_from_slice(request);
    input.extend_from_slice(b"\x1b\\");
    replies(&input)
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DA1` (level 61 outside VTE's tests; features 1, 21, 22, 28).
#[test]
fn da1_reports_level_and_features_and_ignores_a_reply() {
    assert_eq!(replies(b"\x1b[c"), b"\x1b[?61;1;21;22;28c");
    assert_eq!(replies(b"\x1b[0c"), b"\x1b[?61;1;21;22;28c");
    assert_eq!(replies(b"\x1b[1c"), b"");
    assert_eq!(replies(b"\x1b[65535c"), b"");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DA2` and `firmware_version` ((0 * 100 + 80) * 100 + 1).
#[test]
fn da2_reports_level_and_vte_version() {
    assert_eq!(replies(b"\x1b[>c"), b"\x1b[>61;8001;1c");
    assert_eq!(replies(b"\x1b[>0c"), b"\x1b[>61;8001;1c");
    assert_eq!(replies(b"\x1b[>1c"), b"");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DA3` and parser-reply.hh (`~VTE` in hexadecimal).
#[test]
fn da3_reports_the_unit_id() {
    assert_eq!(replies(b"\x1b[=c"), b"\x1bP!|7E565445\x1b\\");
    assert_eq!(replies(b"\x1b[=0c"), b"\x1bP!|7E565445\x1b\\");
    assert_eq!(replies(b"\x1b[=1c"), b"");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DECREQTPARM` and `DECREQTPARM_OR_WYCDIR` (more than one
/// parameter is WYCDIR, not carried out).
#[test]
fn decreqtparm_reports_fixed_parameters() {
    assert_eq!(replies(b"\x1b[x"), b"\x1b[2;1;1;120;120;1;0x");
    assert_eq!(replies(b"\x1b[0x"), b"\x1b[2;1;1;120;120;1;0x");
    assert_eq!(replies(b"\x1b[1x"), b"\x1b[3;1;1;120;120;1;0x");
    assert_eq!(replies(b"\x1b[2x"), b"");
    assert_eq!(replies(b"\x1b[3x"), b"");
    assert_eq!(replies(b"\x1b[0;1x"), b"");
    assert_eq!(replies(b"\x1b[1;2;3x"), b"");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DECRQCRA` as its release build (a dummy checksum, the
/// screen never read back).
#[test]
fn decrqcra_replies_a_dummy_checksum_with_the_id() {
    assert_eq!(replies(b"abc\x1b[5;1;1;1;1;3*y"), b"\x1bP5!~0000\x1b\\");
    assert_eq!(replies(b"\x1b[*y"), b"\x1bP!~0000\x1b\\");
    assert_eq!(
        replies(b"\x1b[65535;0;99;99;1;1*y"),
        b"\x1bP65535!~0000\x1b\\"
    );
}

/// Verifies: REQ-TERMINAL-3. Technique: boundary. Oracle: VTE 0.80.1's
/// vteseq.cc `DECRQDE` (DEC STD 070 p5-88).
#[test]
fn decrqde_reports_the_screen_shown() {
    assert_eq!(replies(b"\x1b[\"v"), b"\x1b[24;80;1;1;1\"w");
    let mut small = Terminal::new(Size::new(COLUMNS_MIN, 1).unwrap(), 0);
    small.feed(b"\x1b[\"v");
    assert_eq!(small.take_replies(), b"\x1b[1;2;1;1;1\"w");
    let mut resized = standard();
    resized.resize(Size::new(132, 50).unwrap());
    resized.feed(b"\x1b[\"v");
    assert_eq!(resized.take_replies(), b"\x1b[50;132;1;1;1\"w");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DECRQM_DEC` and modes.py (unknown 0, set 1, reset 2, always
/// set 3, always reset 4); mode 2026 from the added modes, and mode 2027,
/// which the terminal does not keep (D-20270101-2317), not known.
#[test]
fn decrqm_dec_reports_each_kind_of_mode() {
    assert_eq!(replies(b"\x1b[?7$p"), b"\x1b[?7;1$y");
    assert_eq!(replies(b"\x1b[?6$p"), b"\x1b[?6;2$y");
    assert_eq!(replies(b"\x1b[?6h\x1b[?6$p"), b"\x1b[?6;1$y");
    assert_eq!(replies(b"\x1b[?2$p"), b"\x1b[?2;3$y");
    assert_eq!(replies(b"\x1b[?4$p"), b"\x1b[?4;4$y");
    assert_eq!(replies(b"\x1b[?9999$p"), b"\x1b[?9999;0$y");
    assert_eq!(replies(b"\x1b[?$p"), b"\x1b[?;0$y");
    assert_eq!(replies(b"\x1b[?2026$p"), b"\x1b[?2026;2$y");
    assert_eq!(replies(b"\x1b[?2026h\x1b[?2026$p"), b"\x1b[?2026;1$y");
    assert_eq!(replies(b"\x1b[?2027$p"), b"\x1b[?2027;0$y");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DECRQM_ECMA` and modes.py (IRM 4 kept, BDSM 8 set, 9 always
/// set, 1 always reset).
#[test]
fn decrqm_ecma_reports_each_kind_of_mode() {
    assert_eq!(replies(b"\x1b[4$p"), b"\x1b[4;2$y");
    assert_eq!(replies(b"\x1b[4h\x1b[4$p"), b"\x1b[4;1$y");
    assert_eq!(replies(b"\x1b[8$p"), b"\x1b[8;1$y");
    assert_eq!(replies(b"\x1b[9$p"), b"\x1b[9;3$y");
    assert_eq!(replies(b"\x1b[1$p"), b"\x1b[1;4$y");
    assert_eq!(replies(b"\x1b[9999$p"), b"\x1b[9999;0$y");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DECRQPSR` (an error report for 1 and 2, none otherwise).
#[test]
fn decrqpsr_answers_an_error_report() {
    assert_eq!(replies(b"\x1b[1$w"), b"\x1bP0$u\x1b\\");
    assert_eq!(replies(b"\x1b[2$w"), b"\x1bP0$u\x1b\\");
    assert_eq!(replies(b"\x1b[$w"), b"");
    assert_eq!(replies(b"\x1b[0$w"), b"");
    assert_eq!(replies(b"\x1b[3$w"), b"");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DECRQTSR` (an error report for 1 and 2, none otherwise).
#[test]
fn decrqtsr_answers_an_error_report() {
    assert_eq!(replies(b"\x1b[1$u"), b"\x1bP0$s\x1b\\");
    assert_eq!(replies(b"\x1b[2;1$u"), b"\x1bP0$s\x1b\\");
    assert_eq!(replies(b"\x1b[$u"), b"");
    assert_eq!(replies(b"\x1b[3$u"), b"");
}

/// Verifies: REQ-TERMINAL-3. Technique: state transition. Oracle: VTE
/// 0.80.1's vteseq.cc `DECRQSS` (margins, cursor style, DECSACE, lines
/// per page) and xterm's ctlseqs (DECRPSS 1 for valid).
#[test]
fn decrqss_reports_margins_style_and_page() {
    assert_eq!(decrqss(b"", b"r"), b"\x1bP1$r1;24r\x1b\\");
    assert_eq!(decrqss(b"\x1b[5;10r", b"r"), b"\x1bP1$r5;10r\x1b\\");
    assert_eq!(decrqss(b"", b"s"), b"\x1bP1$r1;80s\x1b\\");
    assert_eq!(
        decrqss(b"\x1b[?69h\x1b[3;40s", b"s"),
        b"\x1bP1$r3;40s\x1b\\"
    );
    assert_eq!(decrqss(b"", b" q"), b"\x1bP1$r0 q\x1b\\");
    assert_eq!(decrqss(b"\x1b[4 q", b" q"), b"\x1bP1$r4 q\x1b\\");
    assert_eq!(decrqss(b"", b"*x"), b"\x1bP1$r0*x\x1b\\");
    assert_eq!(decrqss(b"\x1b[2*x", b"*x"), b"\x1bP1$r2*x\x1b\\");
    assert_eq!(decrqss(b"", b"t"), b"\x1bP1$r24t\x1b\\");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DECRQSS` and `append_attr_sgr_params` (a reset first, then
/// each attribute, colours legacy, palette and direct).
#[test]
fn decrqss_reports_the_graphic_rendition() {
    assert_eq!(decrqss(b"", b"m"), b"\x1bP1$r0m\x1b\\");
    assert_eq!(
        decrqss(b"\x1b[1;2;3;5;7;8;9;53m", b"m"),
        b"\x1bP1$r0;1;2;3;5;7;8;9;53m\x1b\\"
    );
    assert_eq!(decrqss(b"\x1b[4m", b"m"), b"\x1bP1$r0;4m\x1b\\");
    assert_eq!(decrqss(b"\x1b[21m", b"m"), b"\x1bP1$r0;21m\x1b\\");
    assert_eq!(decrqss(b"\x1b[4:3m", b"m"), b"\x1bP1$r0;4:3m\x1b\\");
    assert_eq!(decrqss(b"\x1b[31;42m", b"m"), b"\x1bP1$r0;31;42m\x1b\\");
    assert_eq!(decrqss(b"\x1b[97;100m", b"m"), b"\x1bP1$r0;97;100m\x1b\\");
    assert_eq!(
        decrqss(b"\x1b[38;5;100;48:2::1:2:3m", b"m"),
        b"\x1bP1$r0;38:5:100;48:2::1:2:3m\x1b\\"
    );
    assert_eq!(decrqss(b"\x1b[58:5:9m", b"m"), b"\x1bP1$r0;58:5:9m\x1b\\");
    // The decoration's direct colour, kept in 4, 5 and 4 bits, widened back.
    assert_eq!(
        decrqss(b"\x1b[58:2::255:0:0m", b"m"),
        b"\x1bP1$r0;58:2::248:4:8m\x1b\\"
    );
    assert_eq!(decrqss(b"\x1b[1m\x1b[0m", b"m"), b"\x1bP1$r0m\x1b\\");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DECRQSS` and `append_attr_decsgr_params`.
#[test]
fn decrqss_reports_the_dec_graphic_rendition() {
    assert_eq!(decrqss(b"", b"?m"), b"\x1bP1$r?0m\x1b\\");
    assert_eq!(decrqss(b"\x1b[53m", b"?m"), b"\x1bP1$r?0;6m\x1b\\");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DECRQSS` (parameters, two settings, an empty string, a
/// setting not kept such as DECSCA, all invalid: DECRPSS 0).
#[test]
fn decrqss_refuses_requests_not_valid() {
    let invalid: &[u8] = b"\x1bP0$r\x1b\\";
    assert_eq!(decrqss(b"", b""), invalid);
    assert_eq!(decrqss(b"", b"1m"), invalid);
    assert_eq!(decrqss(b"", b"mm"), invalid);
    assert_eq!(decrqss(b"", b"\"q"), invalid);
    assert_eq!(decrqss(b"", b"\"p"), invalid);
    assert_eq!(decrqss(b"", b"z"), invalid);
    assert_eq!(decrqss(b"", "m\u{e9}".as_bytes()), invalid);
}

/// Verifies: REQ-TERMINAL-3. Technique: state transition. Oracle: VTE
/// 0.80.1's vteseq.cc `DECSR` (reset as RIS, then DECSRC with the token;
/// the replies before dropped).
#[test]
fn decsr_resets_and_confirms_with_the_token() {
    let mut terminal = standard();
    terminal.feed(b"hello\x1b[5n\x1b[7+p");
    assert_eq!(terminal.take_replies(), b"\x1b[7*q");
    assert_eq!(terminal.text(0), "");
    assert_eq!(terminal.cursor().row, 0);
    assert_eq!(terminal.cursor().col, 0);
    assert_eq!(replies(b"\x1b[+p"), b"\x1b[*q");
    assert_eq!(replies(b"\x1b[65535+p"), b"\x1b[65535*q");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DSR_DEC` (VT525 5-173; xterm's ctlseqs).
#[test]
fn dsr_dec_reports_each_status() {
    assert_eq!(replies(b"\x1b[?6n"), b"\x1b[?1;1;1R");
    assert_eq!(replies(b"\x1b[3;7H\x1b[?6n"), b"\x1b[?3;7;1R");
    assert_eq!(replies(b"\x1b[?15n"), b"\x1b[?13n");
    assert_eq!(replies(b"\x1b[?25n"), b"\x1b[?21n");
    assert_eq!(replies(b"\x1b[?26n"), b"\x1b[?27;0;0;5n");
    assert_eq!(replies(b"\x1b[?55n"), b"\x1b[?53n");
    assert_eq!(replies(b"\x1b[?56n"), b"\x1b[?57;0n");
    assert_eq!(replies(b"\x1b[?62n"), b"\x1b[0*{");
    assert_eq!(replies(b"\x1b[?63;9n"), b"\x1bP9!~0000\x1b\\");
    assert_eq!(replies(b"\x1b[?63n"), b"\x1bP!~0000\x1b\\");
    assert_eq!(replies(b"\x1b[?75n"), b"\x1b[?70n");
    assert_eq!(replies(b"\x1b[?85n"), b"\x1b[?83n");
    assert_eq!(replies(b"\x1b[?n"), b"");
    assert_eq!(replies(b"\x1b[?5n"), b"");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `DSR_ECMA` (ECMA-48 8.3.35; 0 to 4 are reports).
#[test]
fn dsr_ecma_reports_status_and_cursor() {
    assert_eq!(replies(b"\x1b[5n"), b"\x1b[0n");
    assert_eq!(replies(b"\x1b[6n"), b"\x1b[1;1R");
    assert_eq!(replies(b"\x1b[24;80H\x1b[6n"), b"\x1b[24;80R");
    for report in [
        b"\x1b[n".as_slice(),
        b"\x1b[0n",
        b"\x1b[3n",
        b"\x1b[4n",
        b"\x1b[7n",
    ] {
        assert_eq!(replies(report), b"");
    }
}

/// Verifies: REQ-TERMINAL-3. Technique: boundary. Oracle: VTE 0.80.1's
/// vteseq.cc `DSR_ECMA` and `get_xterm_cursor_column` (a cursor past the
/// last column after a graphic character reports the last column) and
/// origin mode (the position from the margins).
#[test]
fn cursor_reports_are_bounded_and_relative_in_origin_mode() {
    let mut line = b"\x1b[1;1H".to_vec();
    line.extend_from_slice(&[b'a'; 80]);
    line.extend_from_slice(b"\x1b[6n");
    assert_eq!(replies(&line), b"\x1b[1;80R");
    assert_eq!(replies(b"\x1b[5;10r\x1b[?6h\x1b[2;3H\x1b[6n"), b"\x1b[2;3R");
    assert_eq!(
        replies(b"\x1b[5;10r\x1b[?6h\x1b[2;3H\x1b[?6n"),
        b"\x1b[?2;3;1R"
    );
    assert_eq!(
        replies(b"\x1b[5;10r\x1b[?6h\x1b[99;99H\x1b[6n"),
        b"\x1b[6;80R"
    );
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `XTERM_REPORTSGR` as its release build (no reply).
#[test]
fn xterm_reportsgr_replies_nothing() {
    assert_eq!(replies(b"\x1b[1mab\x1b[1;1;1;1#|"), b"");
    assert_eq!(replies(b"\x1b[#|"), b"");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `XTERM_SMGRAPHICS` (status 1, no values) and xterm's
/// ctlseqs.
#[test]
fn xterm_smgraphics_reports_an_error() {
    assert_eq!(replies(b"\x1b[?1;1S"), b"\x1b[?1;1S");
    assert_eq!(replies(b"\x1b[?2;4S"), b"\x1b[?2;1S");
    assert_eq!(replies(b"\x1b[?0;3;256S"), b"\x1b[?0;1S");
    assert_eq!(replies(b"\x1b[?S"), b"\x1b[?;1S");
}

/// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
/// vteseq.cc `XTERM_VERSION` (`VTE(%d)` of `firmware_version`).
#[test]
fn xterm_version_reports_vte_and_its_version() {
    assert_eq!(replies(b"\x1b[>q"), b"\x1bP>|VTE(8001)\x1b\\");
    assert_eq!(replies(b"\x1b[>0q"), b"\x1bP>|VTE(8001)\x1b\\");
    assert_eq!(replies(b"\x1b[>1q"), b"");
}

/// Every request of a report: none may carry a title back.
const REQUESTS: [&[u8]; 28] = [
    b"\x1b[c",
    b"\x1b[>c",
    b"\x1b[=c",
    b"\x1b[x",
    b"\x1b[1;1;1;1;1;1*y",
    b"\x1b[\"v",
    b"\x1b[?7$p",
    b"\x1b[4$p",
    b"\x1b[1$w",
    b"\x1b[1$u",
    b"\x1bP$qm\x1b\\",
    b"\x1bP$q q\x1b\\",
    b"\x1bP$qr\x1b\\",
    b"\x1bP$qt\x1b\\",
    b"\x1b[5n",
    b"\x1b[6n",
    b"\x1b[?6n",
    b"\x1b[?26n",
    b"\x1b[?63;1n",
    b"\x1b[?1;1S",
    b"\x1b[>q",
    b"\x1b[11t",
    b"\x1b[13t",
    b"\x1b[14t",
    b"\x1b[18t",
    b"\x1b[20t",
    b"\x1b[21t",
    b"\x1b[?u",
];

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TERMINAL-3. Technique: property. Oracle:
    /// specification (a reply never echoes a title a program set; xterm's
    /// CVE-2003-0070, VTE's empty title reports).
    #[test]
    fn no_reply_carries_a_title(
        title in "[A-Za-z\u{e9}\u{3a9}]{6,30}",
        osc in 0_u8..3,
        pushed in proptest::bool::ANY,
    ) {
        let mut terminal = standard();
        let mut input = format!("\x1b]{osc};{title}\x07").into_bytes();
        if pushed {
            input.extend_from_slice(b"\x1b[22t\x1b]2;other\x07\x1b[23t");
        }
        terminal.feed(&input);
        if osc != 1 {
            proptest::prop_assert_eq!(terminal.window_title(), title.as_str());
        }
        for request in REQUESTS {
            terminal.feed(request);
        }
        let replies = terminal.take_replies();
        let needle = title.as_bytes();
        proptest::prop_assert!(!replies.windows(needle.len()).any(|window| window == needle));
    }
}
