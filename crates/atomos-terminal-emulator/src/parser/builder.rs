// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/parser-glue.hh's SequenceBuilder and ReplyBuilder,
// src/parser-reply.hh), by Christian Persch, under the LGPL-3.0-or-later,
// conveyed under the GPL-3.0-or-later as section 2 of the LGPL lets; the
// notice is in this crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/parser-glue.hh`, `src/parser-reply.hh`; translated
//! into Rust, one builder for UTF-8 and UTF-32, and an escape sequence's
//! introducer asked as C1 written ESC.
//!
//! Sequences written: what the terminal answers a program, and what the
//! tests feed the parser.
//!
//! A builder holds a sequence's kind, final, parameter character,
//! intermediates, parameters and string, and writes it as text, its
//! introducer and string terminator C0 (ESC and a final) or C1 (one
//! control), which UTF-8 writes as two bytes. VTE writes UTF-8 and UTF-32
//! with two builders; a Rust string is both, its characters the UTF-32 and
//! its bytes the UTF-8. VTE's UTF-8 builder writes an escape sequence's
//! introducer, asked as C1, as the bytes 0xC2 0x1B, no character at all;
//! here it is ESC in either form, as VTE's UTF-32 builder writes it.

use super::{ARGUMENTS_MAX, Argument, Kind};

/// The most intermediates a builder holds, VTE's.
const INTERMEDIATES_MAX: usize = 4;

/// The introducer a sequence is written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Introducer {
    /// None: the sequence's body alone.
    None,
    /// C1 or C0 as the call asks.
    Default,
    /// ESC and a final (C0).
    C0,
    /// One C1 control.
    C1,
}

/// The string terminator a control string is written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringTerminator {
    /// None: the string is left open.
    None,
    /// C1 or C0 as the call asks.
    Default,
    /// ESC \ (C0).
    C0,
    /// ST (C1).
    C1,
    /// BEL, which only an OSC string may end with (xterm's form).
    Bel,
}

/// A sequence to be written (VTE's `SequenceBuilder`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceBuilder {
    /// What the sequence is.
    kind: Kind,
    /// Its final; NUL for none.
    terminator: char,
    /// Its parameter character, 3/12 to 3/15.
    parameter_character: Option<char>,
    /// Its intermediates, 2/0 to 2/15.
    intermediates: Vec<char>,
    /// Its parameters.
    arguments: Vec<Argument>,
    /// Its string, of an OSC or DCS sequence.
    string: String,
}

impl SequenceBuilder {
    /// A sequence of `kind` and final `terminator`, nothing else yet.
    #[must_use]
    pub const fn new(kind: Kind, terminator: char) -> Self {
        Self {
            kind,
            terminator,
            parameter_character: None,
            intermediates: Vec::new(),
            arguments: Vec::new(),
            string: String::new(),
        }
    }

    /// A control string of `kind` holding `string`.
    #[must_use]
    pub fn with_string(kind: Kind, string: &str) -> Self {
        let mut builder = Self::new(kind, '\0');
        builder.set_string(string);
        builder
    }

    /// The sequence's kind.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// The sequence's final.
    #[must_use]
    pub const fn terminator(&self) -> char {
        self.terminator
    }

    /// The parameters.
    #[must_use]
    pub fn arguments(&self) -> &[Argument] {
        &self.arguments
    }

    /// Sets the final.
    pub fn set_final(&mut self, terminator: char) {
        self.terminator = terminator;
    }

    /// Appends an intermediate; past four, VTE's bound, it is dropped.
    pub fn append_intermediate(&mut self, intermediate: char) {
        if self.intermediates.len() < INTERMEDIATES_MAX {
            self.intermediates.push(intermediate);
        }
    }

    /// Sets the parameter character, 3/12 to 3/15.
    pub fn set_parameter_character(&mut self, character: char) {
        self.parameter_character = Some(character);
    }

    /// The parameter `value`: -1 or any other negative for the default, a
    /// value past 16 bits saturated, as VTE's `vte_seq_arg_init` of
    /// `std::min(p, 0xffff)`.
    fn argument(value: i32) -> Argument {
        Argument::of(u16::try_from(value.min(i32::from(u16::MAX))).ok())
    }

    /// Appends a parameter, -1 for the default; past [`ARGUMENTS_MAX`],
    /// which the parser holds no more than, it is dropped.
    pub fn append_param(&mut self, value: i32) {
        if self.arguments.len() < ARGUMENTS_MAX {
            self.arguments.push(Self::argument(value));
        }
    }

    /// Appends parameters, -1 for the default, -2 for none at all.
    pub fn append_params(&mut self, values: &[i32]) {
        for &value in values {
            if value != -2 {
                self.append_param(value);
            }
        }
    }

    /// Appends one parameter of subparameters, -1 for the default, -2 for
    /// none at all: each but the last followed by a colon.
    pub fn append_subparams(&mut self, values: &[i32]) {
        for &value in values {
            if value != -2 && self.arguments.len() < ARGUMENTS_MAX {
                let mut argument = Self::argument(value);
                argument.finish(true);
                self.arguments.push(argument);
            }
        }
        if let Some(last) = self.arguments.last_mut() {
            *last = Argument::of(u16::try_from(last.value(-1)).ok());
        }
    }

    /// Removes every parameter.
    pub fn reset_params(&mut self) {
        self.arguments.clear();
    }

    /// Sets the string of a control string.
    pub fn set_string(&mut self, string: &str) {
        string.clone_into(&mut self.string);
    }

    /// Appends the introducer: C1 or the ESC form.
    fn push_introducer(&self, out: &mut String, c1: bool) {
        let (control, last) = match self.kind {
            Kind::Escape => ('\u{1b}', None),
            Kind::Csi => ('\u{9b}', Some('[')),
            Kind::Dcs => ('\u{90}', Some('P')),
            Kind::Osc => ('\u{9d}', Some(']')),
            Kind::Apc => ('\u{9f}', Some('_')),
            Kind::Pm => ('\u{9e}', Some('^')),
            Kind::Sos => ('\u{98}', Some('X')),
            Kind::Sci => ('\u{9a}', Some('Z')),
            Kind::None | Kind::Ignore | Kind::Graphic | Kind::Control => return,
        };
        if c1 {
            out.push(control);
        } else {
            out.push('\u{1b}');
            out.extend(last);
        }
    }

    /// Appends the parameters of a CSI or DCS sequence.
    fn push_params(&self, out: &mut String) {
        out.extend(self.parameter_character);
        for (at, argument) in self.arguments.iter().enumerate() {
            if argument.has_value() {
                out.push_str(&argument.value(-1).to_string());
            }
            if at + 1 < self.arguments.len() {
                out.push(if argument.is_nonfinal() { ':' } else { ';' });
            }
        }
    }

    /// Writes the sequence: introduced in C1 if `c1`, and its string, if any,
    /// ended as `terminator` says (VTE's `to_string`; its length limit of
    /// the string, which it inverts, is not kept).
    #[must_use]
    pub fn write(&self, c1: bool, introducer: Introducer, terminator: StringTerminator) -> String {
        let mut out = String::new();
        match introducer {
            Introducer::None => {}
            Introducer::Default => self.push_introducer(&mut out, c1),
            Introducer::C0 => self.push_introducer(&mut out, false),
            Introducer::C1 => self.push_introducer(&mut out, true),
        }
        if matches!(self.kind, Kind::Csi | Kind::Dcs) {
            self.push_params(&mut out);
        }
        if matches!(self.kind, Kind::Escape | Kind::Csi | Kind::Dcs) {
            out.extend(&self.intermediates);
        }
        if matches!(self.kind, Kind::Escape | Kind::Csi | Kind::Dcs | Kind::Sci)
            && self.terminator != '\0'
        {
            out.push(self.terminator);
        }
        if matches!(self.kind, Kind::Dcs | Kind::Osc) {
            out.push_str(&self.string);
            match (terminator, c1) {
                (StringTerminator::None, _) => {}
                (StringTerminator::Default, false) | (StringTerminator::C0, _) => {
                    out.push_str("\u{1b}\\");
                }
                (StringTerminator::Default, true) | (StringTerminator::C1, _) => {
                    out.push('\u{9c}');
                }
                (StringTerminator::Bel, _) => out.push('\u{7}'),
            }
        }
        out
    }

    /// Writes the sequence with its default introducer and string
    /// terminator, C1 if `c1`.
    #[must_use]
    pub fn to_text(&self, c1: bool) -> String {
        self.write(c1, Introducer::Default, StringTerminator::Default)
    }
}

/// A reply the terminal sends (VTE's `VTE_REPLY_*`, parser-reply.hh).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// APC: application program command.
    Apc,
    /// DECEKBD: extended keyboard report.
    Decekbd,
    /// CSI I: xterm's focus in report.
    XtermFocusIn,
    /// CSI < M: xterm's SGR mouse report of a press.
    XtermMouseExtSgrReportButtonPress,
    /// CSI O: xterm's focus out report.
    XtermFocusOut,
    /// CSI ? R: extended cursor position report.
    Decxcpr,
    /// CSI R: cursor position report.
    Cpr,
    /// CSI ? S: xterm's graphics attribute report.
    XtermSmgraphicsReport,
    /// CSI ? c: primary device attributes.
    Decda1r,
    /// CSI > c: secondary device attributes.
    Decda2r,
    /// CSI m: SGR.
    Sgr,
    /// CSI ? m: DECSGR.
    Decsgr,
    /// CSI < m: xterm's SGR mouse report of a release.
    XtermMouseExtSgrReportButtonRelease,
    /// CSI n: device status report.
    Dsr,
    /// CSI ? n: DEC's device status report.
    Decdsr,
    /// CSI SP q: set the cursor style.
    Decscusr,
    /// CSI * q: secure reset confirmation.
    Decsrc,
    /// CSI r: set top and bottom margins.
    Decstbm,
    /// CSI s: set left and right margins.
    Decslrm,
    /// CSI t: set lines per page.
    Decslpp,
    /// CSI t: xterm's window report.
    XtermWm,
    /// CSI , v: report key type.
    Decrpkt,
    /// CSI " w: report displayed extent.
    Decrpde,
    /// CSI x: report terminal parameters.
    Decreptparm,
    /// CSI * x: report DECSACE.
    Decsace,
    /// CSI + y: program key free memory report.
    Decpkmfr,
    /// CSI $ y: report an ECMA-48 mode.
    DecrpmEcma,
    /// CSI ? $ y: report a private mode.
    DecrpmDec,
    /// CSI * {: macro space report.
    Decmsr,
    /// CSI ~: DEC's function key, and xterm's bracketed paste.
    Decfnk,
    /// DCS $ @: tabulation stop report.
    Dectabsr,
    /// DCS $ r: report state or setting.
    Decrpss,
    /// DCS $ s: terminal state report.
    Dectsr,
    /// DCS 2 $ s: colour table report.
    Decctr,
    /// DCS ! u: assign user preferred supplemental set.
    Decaupss,
    /// DCS $ u: presentation state report.
    Decpsr,
    /// DCS ! |: report terminal unit ID, `~VTE` in hexadecimal.
    Decrptui,
    /// DCS > |: xterm's terminal version report.
    XtermDsr,
    /// DCS " }: report function key.
    Decrpfk,
    /// DCS ! ~: memory checksum report.
    Deccksr,
    /// DCS " ~: report all modifiers and alphanumeric keys.
    Decrpak,
    /// OSC: operating system command.
    Osc,
    /// PM: privacy message.
    Pm,
    /// SOS: start of string.
    Sos,
}

impl Reply {
    /// The reply's kind, final, parameter character and intermediate.
    const fn form(self) -> (Kind, char, Option<char>, Option<char>) {
        match self {
            Self::Apc | Self::Decekbd => (Kind::Apc, '\0', None, None),
            Self::XtermFocusIn => (Kind::Csi, 'I', None, None),
            Self::XtermMouseExtSgrReportButtonPress => (Kind::Csi, 'M', Some('<'), None),
            Self::XtermFocusOut => (Kind::Csi, 'O', None, None),
            Self::Decxcpr => (Kind::Csi, 'R', Some('?'), None),
            Self::Cpr => (Kind::Csi, 'R', None, None),
            Self::XtermSmgraphicsReport => (Kind::Csi, 'S', Some('?'), None),
            Self::Decda1r => (Kind::Csi, 'c', Some('?'), None),
            Self::Decda2r => (Kind::Csi, 'c', Some('>'), None),
            Self::Sgr => (Kind::Csi, 'm', None, None),
            Self::Decsgr => (Kind::Csi, 'm', Some('?'), None),
            Self::XtermMouseExtSgrReportButtonRelease => (Kind::Csi, 'm', Some('<'), None),
            Self::Dsr => (Kind::Csi, 'n', None, None),
            Self::Decdsr => (Kind::Csi, 'n', Some('?'), None),
            Self::Decscusr => (Kind::Csi, 'q', None, Some(' ')),
            Self::Decsrc => (Kind::Csi, 'q', None, Some('*')),
            Self::Decstbm => (Kind::Csi, 'r', None, None),
            Self::Decslrm => (Kind::Csi, 's', None, None),
            Self::Decslpp | Self::XtermWm => (Kind::Csi, 't', None, None),
            Self::Decrpkt => (Kind::Csi, 'v', None, Some(',')),
            Self::Decrpde => (Kind::Csi, 'w', None, Some('"')),
            Self::Decreptparm => (Kind::Csi, 'x', None, None),
            Self::Decsace => (Kind::Csi, 'x', None, Some('*')),
            Self::Decpkmfr => (Kind::Csi, 'y', None, Some('+')),
            Self::DecrpmEcma => (Kind::Csi, 'y', None, Some('$')),
            Self::DecrpmDec => (Kind::Csi, 'y', Some('?'), Some('$')),
            Self::Decmsr => (Kind::Csi, '{', None, Some('*')),
            Self::Decfnk => (Kind::Csi, '~', None, None),
            Self::Dectabsr => (Kind::Dcs, '@', None, Some('$')),
            Self::Decrpss => (Kind::Dcs, 'r', None, Some('$')),
            Self::Dectsr | Self::Decctr => (Kind::Dcs, 's', None, Some('$')),
            Self::Decaupss => (Kind::Dcs, 'u', None, Some('!')),
            Self::Decpsr => (Kind::Dcs, 'u', None, Some('$')),
            Self::Decrptui => (Kind::Dcs, '|', None, Some('!')),
            Self::XtermDsr => (Kind::Dcs, '|', Some('>'), None),
            Self::Decrpfk => (Kind::Dcs, '}', None, Some('"')),
            Self::Deccksr => (Kind::Dcs, '~', None, Some('!')),
            Self::Decrpak => (Kind::Dcs, '~', None, Some('"')),
            Self::Osc => (Kind::Osc, '\0', None, None),
            Self::Pm => (Kind::Pm, '\0', None, None),
            Self::Sos => (Kind::Sos, '\0', None, None),
        }
    }

    /// The reply with the parameters `params`, -1 for a default and -2 for
    /// none (VTE's `ReplyBuilder`).
    #[must_use]
    pub fn build(self, params: &[i32]) -> SequenceBuilder {
        let (kind, terminator, parameter, intermediate) = self.form();
        let mut builder = SequenceBuilder::new(kind, terminator);
        if let Some(parameter) = parameter {
            builder.set_parameter_character(parameter);
        }
        if let Some(intermediate) = intermediate {
            builder.append_intermediate(intermediate);
        }
        match self {
            Self::Decctr => builder.append_params(&[2]),
            Self::Decrptui => builder.set_string("7E565445"),
            _ => {}
        }
        builder.append_params(params);
        builder
    }
}

#[cfg(test)]
mod tests {
    use super::{Introducer, Kind, Reply, SequenceBuilder, StringTerminator};

    /// Verifies: REQ-TERMINAL-1. Technique: syntax. Oracle: VTE 0.80.1's
    /// parser-test (`test_seq_glue_sequence_builder`).
    #[test]
    fn parameters_and_subparameters_are_written_with_their_separators() {
        let mut builder = SequenceBuilder::new(Kind::Csi, 'm');
        builder.append_param(-1);
        builder.append_param(1);
        builder.append_param(-1);
        builder.append_params(&[2, -2, -1, 3]);
        builder.append_subparams(&[4, -1, -2, 5, -1, 6]);
        builder.append_param(7);
        builder.append_param(-1);
        builder.append_param(8);
        assert_eq!(builder.to_text(false), "\u{1b}[;1;;2;;3;4::5::6;7;;8m");
        assert_eq!(builder.to_text(true), "\u{9b};1;;2;;3;4::5::6;7;;8m");
        builder.reset_params();
        builder.append_param(70_000);
        builder.append_param(-5);
        assert_eq!(builder.to_text(false), "\u{1b}[65535;m");
    }

    /// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
    /// parser-reply.hh and parser-glue.hh (`ReplyBuilder`).
    #[test]
    fn each_kind_of_reply_is_written_in_its_form() {
        assert_eq!(
            Reply::Decda1r.build(&[65, 1, 9]).to_text(false),
            "\u{1b}[?65;1;9c"
        );
        assert_eq!(Reply::Cpr.build(&[3, 4]).to_text(true), "\u{9b}3;4R");
        assert_eq!(
            Reply::DecrpmDec.build(&[1, 2]).to_text(false),
            "\u{1b}[?1;2$y"
        );
        assert_eq!(Reply::Decscusr.build(&[2]).to_text(false), "\u{1b}[2 q");
        assert_eq!(
            Reply::Decrptui.build(&[]).to_text(false),
            "\u{1b}P!|7E565445\u{1b}\\"
        );
        assert_eq!(Reply::Decctr.build(&[1]).to_text(true), "\u{90}2;1$s\u{9c}");
        assert_eq!(
            Reply::XtermDsr.build(&[]).to_text(false),
            "\u{1b}P>|\u{1b}\\"
        );
        let mut osc = Reply::Osc.build(&[]);
        osc.set_string("10;rgb:0000/0000/0000");
        assert_eq!(
            osc.write(false, Introducer::Default, StringTerminator::Bel),
            "\u{1b}]10;rgb:0000/0000/0000\u{7}"
        );
        assert_eq!(Reply::Apc.build(&[]).to_text(true), "\u{9f}");
        assert_eq!(Reply::Pm.build(&[]).to_text(false), "\u{1b}^");
        assert_eq!(Reply::Sos.build(&[]).to_text(false), "\u{1b}X");
        assert_eq!(Reply::Decekbd.build(&[]).kind(), Kind::Apc);
        for reply in [
            Reply::XtermFocusIn,
            Reply::XtermMouseExtSgrReportButtonPress,
            Reply::XtermFocusOut,
            Reply::Decxcpr,
            Reply::XtermSmgraphicsReport,
            Reply::Decda2r,
            Reply::Sgr,
            Reply::Decsgr,
            Reply::XtermMouseExtSgrReportButtonRelease,
            Reply::Dsr,
            Reply::Decdsr,
            Reply::Decsrc,
            Reply::Decstbm,
            Reply::Decslrm,
            Reply::Decslpp,
            Reply::XtermWm,
            Reply::Decrpkt,
            Reply::Decrpde,
            Reply::Decreptparm,
            Reply::Decsace,
            Reply::Decpkmfr,
            Reply::DecrpmEcma,
            Reply::Decmsr,
            Reply::Decfnk,
        ] {
            assert_eq!(reply.build(&[]).kind(), Kind::Csi, "{reply:?}");
        }
        for reply in [
            Reply::Dectabsr,
            Reply::Decrpss,
            Reply::Dectsr,
            Reply::Decaupss,
            Reply::Decpsr,
            Reply::Decrpfk,
            Reply::Deccksr,
            Reply::Decrpak,
        ] {
            assert_eq!(reply.build(&[]).kind(), Kind::Dcs, "{reply:?}");
        }
    }

    /// Verifies: REQ-TERMINAL-1. Technique: decision-table. Oracle: VTE
    /// 0.80.1's parser-glue.hh (`append_introducer`, `append_arg_string`).
    #[test]
    fn introducers_and_terminators_are_written_as_asked() {
        let builder = SequenceBuilder::with_string(Kind::Osc, "T");
        let cases = [
            (false, Introducer::None, StringTerminator::None, "T"),
            (true, Introducer::C0, StringTerminator::C1, "\u{1b}]T\u{9c}"),
            (
                false,
                Introducer::C1,
                StringTerminator::C0,
                "\u{9d}T\u{1b}\\",
            ),
            (
                false,
                Introducer::Default,
                StringTerminator::Default,
                "\u{1b}]T\u{1b}\\",
            ),
            (
                true,
                Introducer::Default,
                StringTerminator::Default,
                "\u{9d}T\u{9c}",
            ),
        ];
        for (c1, introducer, terminator, written) in cases {
            assert_eq!(builder.write(c1, introducer, terminator), written);
        }
        let mut escape = SequenceBuilder::new(Kind::Escape, '0');
        for intermediate in ['(', '!', ' ', '#', '$'] {
            escape.append_intermediate(intermediate);
        }
        assert_eq!(escape.to_text(true), "\u{1b}(! #0");
        assert_eq!(escape.terminator(), '0');
        let mut sci = SequenceBuilder::new(Kind::Sci, '\0');
        assert_eq!(sci.to_text(false), "\u{1b}Z");
        sci.set_final('a');
        assert_eq!(sci.to_text(true), "\u{9a}a");
        for kind in [Kind::None, Kind::Ignore, Kind::Graphic, Kind::Control] {
            assert_eq!(SequenceBuilder::new(kind, 'x').to_text(true), "");
        }
        let mut full = SequenceBuilder::new(Kind::Csi, 'm');
        for value in 0..40 {
            full.append_param(value);
        }
        full.append_subparams(&[1, 2]);
        assert_eq!(full.arguments().len(), 32);
        assert!(!full.arguments()[31].is_nonfinal());
        let mut empty = SequenceBuilder::new(Kind::Csi, 'm');
        empty.append_subparams(&[-2]);
        assert_eq!(empty.arguments().len(), 0);
    }
}
