// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vteseq.cc; src/sgr.hh, the SGR it reports), by Red
// Hat, Inc., David Herrmann, Christian Persch and Egmont Koblinger, under the
// LGPL-3.0-or- later, conveyed under the GPL-3.0-or-later as section 2 of the
// LGPL lets; the notice is in this crate's ATTRIBUTION.md; changed for atomos
// as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/sgr.hh`, `src/vte.cc`, `src/vtedefines.hh`,
//! `src/vteseq.cc`; translated into Rust, answering as VTE's release build,
//! a direct decoration colour reported.
//!
//! The functions that ask the terminal for a report: device
//! attributes, status, modes, settings (VTE's handlers in vteseq.cc), and
//! the replies' writing (VTE's `send` and `reply`, vte.cc).
//!
//! VTE answers as the build it is: a release build. Where VTE's debug
//! build under test answers otherwise (the level 65 in DA1 and DA2, the
//! checksum of DECRQCRA, the attributes XTREPORTSGR reports), the release
//! build's answer is kept: it reads nothing of the screen back, so a reply
//! never carries text a program wrote.

use super::State;
use crate::cell::{
    Attributes, COLOUR_BRIGHT_OFFSET, DEFAULT_BACKGROUND, DEFAULT_FOREGROUND, LEGACY_COLOURS_OFFSET,
};
use crate::modes::{self, Lookup};
use crate::parser::sgr;
use crate::parser::{
    Command, Introducer, Kind, Parser, Reply, Sequence, SequenceBuilder, StringTerminator,
};

/// VTE's version, 0.80.1, as DA2's firmware version and XTVERSION's
/// number: (major * 100 + minor) * 100 + micro (VTE's `firmware_version`).
pub(crate) const FIRMWARE_VERSION: i32 = 8001;

/// The terminal's level DA1 and DA2 report: 61, a VT100-like level 1,
/// since VTE does not carry out all a higher level asks; VTE reports 65
/// only under test (vte issue 2724).
const DEVICE_LEVEL: i32 = 61;

/// The bit VTE sets on a colour SGR 2 made faint (VTE's `VTE_DIM_COLOR`).
pub(super) const DIM_COLOUR: u32 = 1 << 10;

/// SGR's colour specification of a direct colour (VTE's
/// `VTE_SGR_COLOR_SPEC_RGB`).
const COLOUR_SPEC_RGB: i32 = 2;

/// SGR's colour specification of a palette colour (VTE's
/// `VTE_SGR_COLOR_SPEC_LEGACY`).
const COLOUR_SPEC_LEGACY: i32 = 5;

/// How a colour of the foreground, background or decoration is reported
/// as SGR parameters (the arguments of VTE's `append_color`).
struct ColourReport {
    /// The colour that is not reported, the default.
    default: u32,
    /// The SGR of a colour by specification: 38, 48 or 58.
    spec: i32,
    /// The SGRs of the legacy colours: first and last of the normal ones,
    /// first of the bright ones; -1 each for the decoration, as VTE has
    /// them, which SGR never sets to a legacy colour.
    legacy: (i32, i32, i32),
    /// The bits of red, green and blue of a direct colour.
    bits: (u32, u32, u32),
}

/// A number of a report as a parameter, saturated.
pub(super) fn parameter(value: i64) -> i32 {
    i32::try_from(value).unwrap_or(if value < 0 { i32::MIN } else { i32::MAX })
}

/// A component of a direct colour of `bits` bits at `shift`, widened to
/// eight bits (VTE's `VTE_RGB_COLOR_GET_COMPONENT`).
pub(super) fn colour_component(packed: u32, shift: u32, bits: u32) -> i32 {
    let value = (((packed >> shift) & ((1 << bits) - 1)) << (8 - bits)) | ((1 << (8 - bits)) >> 1);
    i32::try_from(value).unwrap_or(0)
}

/// Appends the SGR parameters of the colour `colour` (VTE's
/// `append_color` in `append_attr_sgr_params`).
fn append_colour(builder: &mut SequenceBuilder, colour: u32, report: &ColourReport) {
    let mut colour = colour;
    if colour == report.default {
        return;
    }
    let (red_bits, green_bits, blue_bits) = report.bits;
    if colour & (1 << (red_bits + green_bits + blue_bits)) != 0 {
        // A direct colour.
        let red = colour_component(colour, green_bits + blue_bits, red_bits);
        let green = colour_component(colour, blue_bits, green_bits);
        let blue = colour_component(colour, 0, blue_bits);
        builder.append_subparams(&[report.spec, COLOUR_SPEC_RGB, -1, red, green, blue]);
        return;
    }
    colour &= !DIM_COLOUR;
    if colour & LEGACY_COLOURS_OFFSET != 0 {
        // A legacy colour: SGR sets only the 16, the normal ones and from
        // [`COLOUR_BRIGHT_OFFSET`] their bright twins, so VTE's checks
        // that the index is one of them always hold.
        let (first, last, bright_first) = report.legacy;
        let index = i64::from(colour - LEGACY_COLOURS_OFFSET);
        let value = if index < i64::from(last - first + 1) {
            i64::from(first) + index
        } else {
            i64::from(bright_first) + index - i64::from(COLOUR_BRIGHT_OFFSET)
        };
        builder.append_param(parameter(value));
        return;
    }
    // A palette colour: SGR sets only the 256, and the colours past them
    // it sets are the defaults, returned above; so VTE's check that the
    // index is below 256 always holds.
    builder.append_subparams(&[
        report.spec,
        COLOUR_SPEC_LEGACY,
        parameter(i64::from(colour)),
    ]);
}

/// Appends the SGR parameters that set `attr` from nothing (VTE's
/// `append_attr_sgr_params`).
fn append_attr_sgr_params(attr: Attributes, builder: &mut SequenceBuilder) {
    // The VT520/525 manual shows a reply to DECRQSS SGR that starts with
    // 0, resetting all.
    builder.append_param(sgr::RESET_ALL);
    if attr.bold() {
        builder.append_param(sgr::SET_BOLD);
    }
    if attr.dim() {
        builder.append_param(sgr::SET_DIM);
    }
    if attr.italic() {
        builder.append_param(sgr::SET_ITALIC);
    }
    match attr.underline() {
        0 => {}
        1 => builder.append_param(sgr::SET_UNDERLINE),
        2 => builder.append_param(sgr::SET_UNDERLINE_DOUBLE),
        style => builder.append_subparams(&[sgr::SET_UNDERLINE, i32::try_from(style).unwrap_or(0)]),
    }
    if attr.blink() {
        builder.append_param(sgr::SET_BLINK);
    }
    if attr.reverse() {
        builder.append_param(sgr::SET_REVERSE);
    }
    if attr.invisible() {
        builder.append_param(sgr::SET_INVISIBLE);
    }
    if attr.strikethrough() {
        builder.append_param(sgr::SET_STRIKETHROUGH);
    }
    if attr.overline() {
        builder.append_param(sgr::SET_OVERLINE);
    }
    append_colour(
        builder,
        attr.fore(),
        &ColourReport {
            default: DEFAULT_FOREGROUND,
            spec: sgr::SET_FORE_SPEC,
            legacy: (
                sgr::SET_FORE_LEGACY_START,
                sgr::SET_FORE_LEGACY_END,
                sgr::SET_FORE_LEGACY_BRIGHT_START,
            ),
            bits: (8, 8, 8),
        },
    );
    append_colour(
        builder,
        attr.back(),
        &ColourReport {
            default: DEFAULT_BACKGROUND,
            spec: sgr::SET_BACK_SPEC,
            legacy: (
                sgr::SET_BACK_LEGACY_START,
                sgr::SET_BACK_LEGACY_END,
                sgr::SET_BACK_LEGACY_BRIGHT_START,
            ),
            bits: (8, 8, 8),
        },
    );
    // VTE reads the decoration colour as of 4, 5 and 5 bits, though SGR 58
    // keeps it in 4, 5 and 4, so that VTE never reports a direct one; read
    // here as it is kept.
    append_colour(
        builder,
        attr.deco(),
        &ColourReport {
            default: DEFAULT_FOREGROUND,
            spec: sgr::SET_DECO_SPEC,
            legacy: (-1, -1, -1),
            bits: (4, 5, 4),
        },
    );
}

/// Appends the DECSGR parameters that set `attr` from nothing (VTE's
/// `append_attr_decsgr_params`).
fn append_attr_decsgr_params(attr: Attributes, builder: &mut SequenceBuilder) {
    // As for SGR, the reply starts with 0, resetting all.
    builder.append_param(sgr::DEC_RESET_ALL);
    if attr.overline() {
        builder.append_param(sgr::DEC_SET_OVERLINE);
    }
}

impl State {
    /// Queues `builder` as the reply to `sequence`: in C0, and an OSC reply
    /// to an OSC ended with BEL ended with BEL too (VTE's `send` of a
    /// sequence and a builder; vte issue 65).
    pub(crate) fn send(&mut self, sequence: &Sequence, builder: &SequenceBuilder) {
        let terminator = if sequence.kind() == Kind::Osc
            && builder.kind() == Kind::Osc
            && sequence.is_st_bel()
        {
            StringTerminator::Bel
        } else {
            StringTerminator::Default
        };
        let text = builder.write(false, Introducer::Default, terminator);
        self.replies.extend_from_slice(text.as_bytes());
    }

    /// Queues the reply `reply` with `params`, -1 for a default and -2 for
    /// none, to `sequence` (VTE's `reply`).
    pub(crate) fn reply(&mut self, sequence: &Sequence, reply: Reply, params: &[i32]) {
        self.send(sequence, &reply.build(params));
    }

    /// Queues the reply `reply` with `params` and the string `string`
    /// (VTE's `reply` with a format).
    pub(crate) fn reply_with_string(
        &mut self,
        sequence: &Sequence,
        reply: Reply,
        params: &[i32],
        string: &str,
    ) {
        let mut builder = reply.build(params);
        builder.set_string(string);
        self.send(sequence, &builder);
    }

    /// Queues the reply `reply` with `params` and as its string the body of
    /// `inner`, without introducer and terminator (VTE's `reply` with a
    /// builder).
    pub(crate) fn reply_with_builder(
        &mut self,
        sequence: &Sequence,
        reply: Reply,
        params: &[i32],
        inner: &SequenceBuilder,
    ) {
        let string = inner.write(true, Introducer::None, StringTerminator::None);
        self.reply_with_string(sequence, reply, params, &string);
    }

    /// The cursor's row and column from 1, within the margins in origin
    /// mode, as CPR and DECXCPR report them.
    fn cursor_position_report(&self) -> (i32, i32) {
        let (top, bottom, left, right) = if self.modes_private.get(modes::PrivateMode::DecOrigin) {
            let region = self.scrolling_region;
            (region.top(), region.bottom(), region.left(), region.right())
        } else {
            (0, self.row_count - 1, 0, self.column_count - 1)
        };
        let row = self.xterm_cursor_row().min(bottom).max(top) - top;
        let col = self.xterm_cursor_column().min(right).max(left) - left;
        (parameter(row + 1), parameter(col + 1))
    }

    /// DA1, primary device attributes (CSI c): replies DECDA1R with the
    /// level and the features VTE has: 132 columns (1), horizontal
    /// scrolling (21), colour text (22) and rectangular editing (28).
    /// Features the level implies are not listed. A parameter but 0 is a
    /// reply, not a request (ECMA-48 8.3.24; VT525).
    pub(super) fn da1(&mut self, sequence: &Sequence) {
        if sequence.collect1(0, 0) != 0 {
            return;
        }
        self.reply(sequence, Reply::Decda1r, &[DEVICE_LEVEL, 1, 21, 22, 28]);
    }

    /// DA2, secondary device attributes (CSI > c): replies DECDA2R with
    /// the level, VTE's version as the firmware version so that programs
    /// can decode it, and 1, a PC keyboard (VT525; DEC STD 070 p4-24).
    pub(super) fn da2(&mut self, sequence: &Sequence) {
        // A parameter but 0 is a reply, not a request.
        if sequence.collect1(0, 0) != 0 {
            return;
        }
        self.reply(
            sequence,
            Reply::Decda2r,
            &[DEVICE_LEVEL, FIRMWARE_VERSION, 1],
        );
    }

    /// DA3, tertiary device attributes (CSI = c): replies DECRPTUI, the
    /// terminal's unit ID, always `~VTE` in hexadecimal.
    pub(super) fn da3(&mut self, sequence: &Sequence) {
        if sequence.collect1(0, 0) != 0 {
            return;
        }
        self.reply(sequence, Reply::Decrptui, &[]);
    }

    /// DECREQTPARM, request terminal parameters (CSI x): 0 or none asks
    /// for DECREPTPARM 2, 1 for DECREPTPARM 3, with no parity, 8 bits a
    /// character, 19200 baud each way (120), a bit rate multiplier of 16
    /// and no switches; 2 and 3 are reports, not requests (VT100).
    pub(super) fn decreqtparm(&mut self, sequence: &Sequence) {
        match sequence.collect1(0, -1) {
            -1 | 0 => self.reply(sequence, Reply::Decreptparm, &[2, 1, 1, 120, 120, 1, 0]),
            1 => self.reply(sequence, Reply::Decreptparm, &[3, 1, 1, 120, 120, 1, 0]),
            _ => {}
        }
    }

    /// DECREQTPARM or WYCDIR, which share CSI x: a request of DECREQTPARM
    /// has at most one parameter, WYCDIR three, so the count tells them
    /// apart; WYCDIR is not carried out.
    pub(super) fn decreqtparm_or_wycdir(&mut self, sequence: &Sequence) {
        if sequence.size_final() <= 1 {
            self.decreqtparm(sequence);
        }
    }

    /// DECRQCRA, request checksum of a rectangular area (CSI Pi ; Pp ; Pt ;
    /// Pl ; Pb ; Pr * y): replies DECCKSR with the identifier and a dummy
    /// checksum 0000. A checksum of a rectangle of one cell would read the
    /// screen back, so VTE's release build computes none; nor is any
    /// computed here (VT525; xterm).
    pub(super) fn decrqcra(&mut self, sequence: &Sequence) {
        let id = sequence.collect1(0, -1);
        self.reply_with_string(sequence, Reply::Deccksr, &[id], "0000");
    }

    /// DECRQDE, request displayed extent (CSI " v): replies DECRPDE with
    /// the rows and columns shown, the first column, row and page shown,
    /// each 1 (DEC STD 070 p5-88; VT525).
    pub(super) fn decrqde(&mut self, sequence: &Sequence) {
        let (rows, columns) = (parameter(self.row_count), parameter(self.column_count));
        self.reply(sequence, Reply::Decrpde, &[rows, columns, 1, 1, 1]);
    }

    /// DECRQM for DEC's private modes (CSI ? Ps $ p): replies DECRPM with
    /// the mode and 0 if unknown, 1 if set, 2 if reset, 3 if always set, 4
    /// if always reset (VT525).
    pub(super) fn decrqm_dec(&mut self, sequence: &Sequence) {
        let param = sequence.collect1(0, -1);
        let value = match modes::private(param) {
            Lookup::Unknown => 0,
            Lookup::AlwaysSet => 3,
            Lookup::AlwaysReset => 4,
            Lookup::Kept(mode) => {
                if self.modes_private.get(mode) {
                    1
                } else {
                    2
                }
            }
        };
        self.reply(sequence, Reply::DecrpmDec, &[param, value]);
    }

    /// DECRQM for ECMA-48's modes (CSI Ps $ p): as [`Self::decrqm_dec`]
    /// (VT525).
    pub(super) fn decrqm_ecma(&mut self, sequence: &Sequence) {
        let param = sequence.collect1(0, -1);
        let value = match modes::ecma(param) {
            Lookup::Unknown => 0,
            Lookup::AlwaysSet => 3,
            Lookup::AlwaysReset => 4,
            Lookup::Kept(mode) => {
                if self.modes_ecma.get(mode) {
                    1
                } else {
                    2
                }
            }
        };
        self.reply(sequence, Reply::DecrpmEcma, &[param, value]);
    }

    /// DECRQPSR, request presentation state report (CSI Ps $ w): the
    /// cursor information report (1) and the tab stop report (2) are
    /// answered with an error report, DECPSR 0, for now; anything else
    /// with none (DEC STD 070 p5-197; VT525).
    pub(super) fn decrqpsr(&mut self, sequence: &Sequence) {
        if matches!(sequence.collect1(0, -1), 1 | 2) {
            self.reply(sequence, Reply::Decpsr, &[0]);
        }
    }

    /// DECRQSS, request selection or setting (DCS $ q D...D ST): the string
    /// holds the intermediates and final of the control sequence whose
    /// setting is asked for; replies DECRPSS 1 and the setting, or DECRPSS
    /// 0 for a request not valid or a setting not kept. VT525's manual has
    /// the 0 and 1 swapped; DEC STD 070 and xterm are followed.
    pub(super) fn decrqss(&mut self, sequence: &Sequence) {
        // A parser of its own reads the request after a CSI. Only a whole
        // string that ends one control sequence without parameters is a
        // request; more than one setting would parse as graphic characters.
        let mut parser = Parser::new();
        parser.feed('\u{9b}');
        let mut kind = Kind::None;
        let string = sequence.string();
        let printable = string
            .iter()
            .take_while(|character| (' '..'\u{7f}').contains(*character))
            .count();
        for &character in string.get(..printable).unwrap_or_default() {
            kind = parser.feed(character);
        }
        let request = parser.sequence();
        if printable != string.len() || kind != Kind::Csi || request.size() > 0 {
            self.reply(sequence, Reply::Decrpss, &[0]);
            return;
        }
        let region = self.scrolling_region;
        let setting =
            match request.command() {
                Command::Decsace => {
                    Reply::Decsace.build(&[if self.decsace_is_rectangle { 2 } else { 0 }])
                }
                Command::Decscusr => Reply::Decscusr.build(&[self.cursor_style.number()]),
                Command::Decsgr => {
                    let mut builder = Reply::Decsgr.build(&[]);
                    append_attr_decsgr_params(self.defaults.attr, &mut builder);
                    builder
                }
                Command::Decstbm => Reply::Decstbm
                    .build(&[parameter(region.top() + 1), parameter(region.bottom() + 1)]),
                Command::Decslpp | Command::DecslppOrXtermWm => {
                    Reply::Decslpp.build(&[parameter(self.row_count)])
                }
                Command::Decslrm | Command::DecslrmOrScosc => Reply::Decslrm
                    .build(&[parameter(region.left() + 1), parameter(region.right() + 1)]),
                Command::Sgr => {
                    let mut builder = Reply::Sgr.build(&[]);
                    append_attr_sgr_params(self.defaults.attr, &mut builder);
                    builder
                }
                // Not kept, so reported as not valid, as VTE lists them: DECAC,
                // DECARR, DECATC, DECCRTST, DECDLDA, DECSASD, DECSCA, DECSCL,
                // DECSCP, DECSCPP, DECSCS, DECSDDT, DECSDPT, DECSEST, DECSFC,
                // DECSKCV, DECSLCK, DECSMBV, DECSNLS, DECSPMA, DECSPP, DECSPPCS,
                // DECSPRTT, DECSSCLS, DECSSDT, DECSSL, DECSTGLT, DECSTRL,
                // DECSWBV, DECSZS, DECTME, XTMODKEYS, XTSTM; and any other.
                _ => {
                    self.reply(sequence, Reply::Decrpss, &[0]);
                    return;
                }
            };
        self.reply_with_builder(sequence, Reply::Decrpss, &[1], &setting);
    }

    /// DECRQTSR, request terminal state report (CSI Ps $ u): the terminal
    /// state (1) and the colour table (2) are answered with an error
    /// report, DECTSR 0, for now; anything else with none (DEC STD 070
    /// p5-206; VT525).
    pub(super) fn decrqtsr(&mut self, sequence: &Sequence) {
        if matches!(sequence.collect1(0, -1), 1 | 2) {
            self.reply(sequence, Reply::Dectsr, &[0]);
        }
    }

    /// DECSR, secure reset (CSI Pt + p, and CSI Pt * q as VTE's table has
    /// it too): resets as RIS does and confirms with DECSRC and the token.
    /// The token is read first, and the reply sent after the reset, which
    /// drops the replies queued before (VT525).
    pub(super) fn decsr(&mut self, sequence: &Sequence) {
        let token = sequence.collect1(0, -1);
        self.reset(true, true);
        let text = Reply::Decsrc.build(&[token]).to_text(false);
        self.replies.extend_from_slice(text.as_bytes());
    }

    /// DSR of DEC (CSI ? Ps n): the extended cursor position (6, with page
    /// 1 as xterm), the printer (15: none), the user-defined keys (25:
    /// locked, none kept), the keyboard (26: undetermined language, ready,
    /// PCXAL), the locator (55: none; 56: unknown type), the macro space
    /// (62: none), the memory checksum (63: a dummy), data integrity (75:
    /// no error) and multiple sessions (85: not configured) (VT525 5-173;
    /// VT330; xterm).
    pub(super) fn dsr_dec(&mut self, sequence: &Sequence) {
        match sequence.collect1(0, -1) {
            6 => {
                let (row, col) = self.cursor_position_report();
                self.reply(sequence, Reply::Decxcpr, &[row, col, 1]);
            }
            15 => self.reply(sequence, Reply::Decdsr, &[13]),
            25 => self.reply(sequence, Reply::Decdsr, &[21]),
            26 => self.reply(sequence, Reply::Decdsr, &[27, 0, 0, 5]),
            55 => self.reply(sequence, Reply::Decdsr, &[53]),
            56 => self.reply(sequence, Reply::Decdsr, &[57, 0]),
            62 => self.reply(sequence, Reply::Decmsr, &[0]),
            63 => {
                let id = sequence.collect1(1, -1);
                self.reply_with_string(sequence, Reply::Deccksr, &[id], "0000");
            }
            75 => self.reply(sequence, Reply::Decdsr, &[70]),
            85 => self.reply(sequence, Reply::Decdsr, &[83]),
            _ => {}
        }
    }

    /// DSR of ECMA-48 (CSI Ps n): the operating status (5: ok) and the
    /// cursor position (6: CPR, within the margins in origin mode); 0 to
    /// 4 are reports, not requests (ECMA-48 8.3.35).
    pub(super) fn dsr_ecma(&mut self, sequence: &Sequence) {
        match sequence.collect1(0, -1) {
            5 => self.reply(sequence, Reply::Dsr, &[0]),
            6 => {
                let (row, col) = self.cursor_position_report();
                self.reply(sequence, Reply::Cpr, &[row, col]);
            }
            _ => {}
        }
    }

    /// XTREPORTSGR, report the attributes of a rectangle (CSI Pt ; Pl ; Pb
    /// ; Pr # |): nothing. VTE's release build answers none, since the
    /// attributes would read the screen back; only its debug build under
    /// test does, for esctest (xterm 334; vte issue 23).
    pub(super) fn xterm_reportsgr(&mut self, sequence: &Sequence) {
        let _ = (&self, sequence);
    }

    /// XTSMGRAPHICS, set or ask graphics attributes (CSI ? Pi ; Pa ; Pv
    /// S): neither SIXEL nor `ReGIS` is carried out, so the reply says the
    /// item asked for is an error, status 1 (xterm).
    pub(super) fn xterm_smgraphics(&mut self, sequence: &Sequence) {
        let item = sequence.collect1(0, -1);
        self.reply(sequence, Reply::XtermSmgraphicsReport, &[item, 1, -2, -2]);
    }

    /// XTVERSION, ask the terminal's name and version (CSI > Ps q):
    /// replies DCS > | VTE(8001) ST, VTE's name and version as VTE's
    /// [`FIRMWARE_VERSION`]; a parameter but 0 asks nothing (xterm).
    pub(super) fn xterm_version(&mut self, sequence: &Sequence) {
        if sequence.collect1(0, 0) != 0 {
            return;
        }
        self.reply_with_string(
            sequence,
            Reply::XtermDsr,
            &[],
            &format!("VTE({FIRMWARE_VERSION})"),
        );
    }
}
