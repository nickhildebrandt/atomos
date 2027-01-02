// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/parser.hh, src/parser.cc), by David Herrmann and
// Christian Persch, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/parser.cc`, `src/parser.hh`; translated into Rust,
//! the sequences VTE compiles out kept.
//!
//! The parser of control functions: VTE's state machine after Paul
//! Williams' diagram of DEC's parser (<https://vt100.net/emu/>), extended by
//! VTE, fed one character at a time.
//!
//! The parser finds whole sequences and does nothing with them: each
//! character fed says what it completed ([`Kind`]), and the [`Sequence`] it
//! completed is read from the parser until the next character. Which
//! function a sequence codes for is its [`Command`], found in the tables
//! generated from VTE's list of sequences.
//!
//! It departs from DEC's VT510 where VTE does:
//! - up to 32 parameters, not 16; a sequence with more is ignored whole,
//!   where DEC executes it with the first 16;
//! - parameter values up to 65535, not 16383;
//! - colon-separated subparameters (ITU-T T.416), where DEC ignores the
//!   sequence;
//! - a C0 control inside a CSI sequence is executed as if it came before
//!   it; inside an OSC string every control but ESC and BEL is ignored, and
//!   inside a DCS string every control but ESC is part of the string;
//! - an OSC string may end with BEL (xterm's deprecated extension);
//! - ESC Z is ECMA-48's SCI, not DECID.

mod argument;
mod builder;
mod charset;
mod commands;
mod osc;
pub mod sgr;
mod string;
mod tokeniser;

use string::ControlString;

pub use argument::{ARGUMENT_MAX, Argument};
pub use builder::{Introducer, Reply, SequenceBuilder, StringTerminator};
pub use charset::Charset;
pub use commands::Command;
pub use osc::OperatingSystemCommand;
pub use string::STRING_MAX;
pub use tokeniser::{Token, Tokeniser};

/// The most parameters a CSI or DCS sequence holds, VTE's
/// `VTE_PARSER_ARG_MAX`; a sequence with more is ignored.
pub const ARGUMENTS_MAX: usize = 32;

/// What a character fed to the parser completed (VTE's `VTE_SEQ_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Nothing yet: the character is inside a sequence.
    None,
    /// A character that ends a sequence that does nothing.
    Ignore,
    /// A graphic character, to be shown.
    Graphic,
    /// A C0 or C1 control.
    Control,
    /// An escape sequence, ECMA-35's and ECMA-48's.
    Escape,
    /// A control sequence (CSI).
    Csi,
    /// A device control string (DCS).
    Dcs,
    /// An operating system command (OSC).
    Osc,
    /// A single character function (SCI).
    Sci,
    /// An application program command (APC), which the parser ignores and
    /// a reply may be.
    Apc,
    /// A privacy message (PM), which the parser ignores and a reply may be.
    Pm,
    /// A start of string (SOS), which the parser ignores and a reply may
    /// be.
    Sos,
}

/// The parser's states (VTE's `vte::parser::State`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// The ground: characters are shown or executed.
    Ground,
    /// ESC inside a DCS string, which may begin the C0 string terminator.
    DcsPassEscape,
    /// ESC inside an OSC string, which may begin the C0 string terminator.
    OscStringEscape,
    /// After ESC.
    Escape,
    /// The intermediates of an escape sequence.
    EscapeIntermediate,
    /// After the CSI.
    CsiEntry,
    /// The parameters of a control sequence.
    CsiParameter,
    /// The intermediates of a control sequence.
    CsiIntermediate,
    /// A control sequence in error, ignored to its final character.
    CsiIgnore,
    /// After the DCS.
    DcsEntry,
    /// The parameters of a device control string.
    DcsParameter,
    /// The intermediates of a device control string.
    DcsIntermediate,
    /// The data of a device control string.
    DcsPass,
    /// A device control string in error, ignored to its terminator.
    DcsIgnore,
    /// The string of an operating system command.
    OscString,
    /// A string that is not implemented (SOS, PM, APC), ignored to its
    /// terminator.
    StringIgnore,
    /// After the SCI.
    Sci,
}

/// Where the parameter character of a CSI or DCS sequence stands in its
/// packed intermediates: the low three bits.
const PARAMETER_BITS: u32 = 3;
/// The bits each intermediate takes in the packed intermediates.
const INTERMEDIATE_BITS: u32 = 5;
/// The mask of one intermediate.
const INTERMEDIATE_MASK: u32 = (1 << INTERMEDIATE_BITS) - 1;
/// The mask of the parameter character.
const PARAMETER_MASK: u32 = (1 << PARAMETER_BITS) - 1;

/// The packed form of the intermediate `character`, 2/0 to 2/15: 1 to 16,
/// 0 being none (VTE's `VTE_SEQ_MAKE_INTERMEDIATE`).
const fn packed_intermediate(character: u32) -> u32 {
    character - 0x20 + 1
}

/// The packed form of the parameter character `character`, 3/12 to 3/15:
/// `?` 1, `>` 2, `=` 3, `<` 4 (VTE's `VTE_SEQ_MAKE_PARAMETER`).
const fn packed_parameter(character: u32) -> u32 {
    0x3f - character + 1
}

/// The first intermediate of packed intermediates (VTE's
/// `VTE_SEQ_INTERMEDIATE`).
#[must_use]
pub const fn first_intermediate(intermediates: u32) -> u32 {
    intermediates & INTERMEDIATE_MASK
}

/// The intermediates after the first (VTE's `VTE_SEQ_REMOVE_INTERMEDIATE`).
#[must_use]
pub const fn later_intermediates(intermediates: u32) -> u32 {
    intermediates >> INTERMEDIATE_BITS
}

/// The parameter character of a CSI or DCS sequence's packed intermediates
/// (VTE's `VTE_SEQ_PARAMETER`).
#[must_use]
pub const fn parameter_character(intermediates: u32) -> u32 {
    intermediates & PARAMETER_MASK
}

/// The intermediates of a CSI or DCS sequence without its parameter
/// character (VTE's `VTE_SEQ_REMOVE_PARAMETER`).
#[must_use]
pub const fn without_parameter_character(intermediates: u32) -> u32 {
    intermediates >> PARAMETER_BITS
}

/// The packed intermediates, which the dispatch reads, of `characters`
/// (2/0 to 2/15) after the parameter character `parameter` (3/12 to 3/15,
/// or none) of a CSI or DCS sequence.
#[must_use]
pub fn packed(parameter: Option<char>, characters: &[char]) -> u32 {
    let mut packed = parameter.map_or(0, |character| packed_parameter(u32::from(character)));
    for (at, &character) in (0_u32..).zip(characters) {
        packed |=
            packed_intermediate(u32::from(character)) << (PARAMETER_BITS + INTERMEDIATE_BITS * at);
    }
    packed
}

/// The packed intermediates of an escape sequence, which has no parameter
/// character.
#[must_use]
pub fn packed_escape(characters: &[char]) -> u32 {
    let mut packed = 0;
    for (at, &character) in (0_u32..).zip(characters) {
        packed |= packed_intermediate(u32::from(character)) << (INTERMEDIATE_BITS * at);
    }
    packed
}

/// The sequence the parser completed last (VTE's `vte_seq_t`, read through
/// its `Sequence`).
#[derive(Debug, Clone)]
pub struct Sequence {
    /// What the sequence is.
    kind: Kind,
    /// The function it codes for.
    command: Command,
    /// Its final character, or the graphic or control character itself.
    terminator: char,
    /// Its intermediates and parameter character, packed.
    intermediates: u32,
    /// How many intermediates it has.
    intermediate_count: u32,
    /// The character set it designates, for the designations.
    charset: Charset,
    /// The slot the character set is designated into: G0 to G3, or C0
    /// and C1.
    slot: u8,
    /// Its parameters.
    arguments: [Argument; ARGUMENTS_MAX],
    /// How many parameters it has, subparameters each counted.
    argument_count: usize,
    /// How many parameters it has, a run of subparameters counted once.
    final_argument_count: usize,
    /// The string of an OSC or DCS sequence.
    string: ControlString,
    /// The character that introduced an OSC or DCS sequence: the C1 control
    /// or the final of its ESC form.
    introducer: char,
    /// The string terminator that ended an OSC or DCS sequence: the C1 ST,
    /// the final of ESC \, or BEL; NUL while a DCS sequence is not yet
    /// ended.
    st: char,
}

#[cfg(test)]
impl Sequence {
    /// The sequence coding for `command` instead, its parameters, final
    /// and string kept: for the dispatch's tests of the functions whose
    /// handlers VTE keeps though no sequence codes for them (parser-seq.py's
    /// `_VTE_NOQ`).
    pub(crate) fn coded_for(mut self, command: Command) -> Self {
        self.command = command;
        self
    }
}

impl Default for Sequence {
    fn default() -> Self {
        Self {
            kind: Kind::None,
            command: Command::None,
            terminator: '\0',
            intermediates: 0,
            intermediate_count: 0,
            charset: Charset::None,
            slot: 0,
            arguments: [Argument::DEFAULT; ARGUMENTS_MAX],
            argument_count: 0,
            final_argument_count: 0,
            string: ControlString::new(),
            introducer: '\0',
            st: '\0',
        }
    }
}

impl Sequence {
    /// What the sequence is.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// The function the sequence codes for; [`Command::None`] for one the
    /// tables do not know.
    #[must_use]
    pub const fn command(&self) -> Command {
        self.command
    }

    /// The character set a designation designates.
    #[must_use]
    pub const fn charset(&self) -> Charset {
        self.charset
    }

    /// The slot a designation designates into: 0 to 3 for G0 to G3, 0 and
    /// 1 for C0 and C1.
    #[must_use]
    pub const fn slot(&self) -> u8 {
        self.slot
    }

    /// The character that introduced the sequence.
    #[must_use]
    pub const fn introducer(&self) -> char {
        self.introducer
    }

    /// The final character, or for a graphic or control character the
    /// character itself.
    #[must_use]
    pub const fn terminator(&self) -> char {
        self.terminator
    }

    /// The string terminator that ended an OSC or DCS sequence.
    #[must_use]
    pub const fn st(&self) -> char {
        self.st
    }

    /// Whether the sequence was introduced by a C1 control.
    #[must_use]
    pub const fn is_c1(&self) -> bool {
        self.introducer as u32 & 0x80 != 0
    }

    /// Whether the control string ended with the C1 ST.
    #[must_use]
    pub const fn is_st_c1(&self) -> bool {
        self.st as u32 & 0x80 != 0
    }

    /// Whether the control string ended with BEL, which only an OSC string
    /// may (xterm's deprecated form).
    #[must_use]
    pub const fn is_st_bel(&self) -> bool {
        self.st == '\u{7}'
    }

    /// Whether a DCS sequence is whole: its string terminator received,
    /// rather than dispatched at its final character, unripe.
    #[must_use]
    pub const fn is_ripe(&self) -> bool {
        self.st != '\0'
    }

    /// The intermediates and the parameter character, packed.
    #[must_use]
    pub const fn intermediates(&self) -> u32 {
        self.intermediates
    }

    /// How many intermediates the sequence has.
    #[must_use]
    pub const fn intermediate_count(&self) -> u32 {
        self.intermediate_count
    }

    /// The string of an OSC or DCS sequence.
    #[must_use]
    pub fn string(&self) -> &[char] {
        self.string.characters()
    }

    /// The string of an OSC or DCS sequence as UTF-8.
    #[must_use]
    pub fn string_utf8(&self) -> String {
        self.string.characters().iter().collect()
    }

    /// How many parameters the sequence has, each subparameter counted.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.argument_count
    }

    /// How many parameters the sequence has, a run of subparameters
    /// counted once.
    #[must_use]
    pub const fn size_final(&self) -> usize {
        self.final_argument_count
    }

    /// The parameters, each subparameter one.
    #[must_use]
    pub fn arguments(&self) -> &[Argument] {
        self.arguments.get(..self.argument_count).unwrap_or(&[])
    }

    /// The parameter at `index`, or the default beyond the last.
    fn argument(&self, index: usize) -> Argument {
        self.arguments()
            .get(index)
            .copied()
            .unwrap_or(Argument::DEFAULT)
    }

    /// The value of the parameter at `index`, or `default` for one left
    /// empty or beyond the last.
    #[must_use]
    pub fn param(&self, index: usize, default: i32) -> i32 {
        self.argument(index).value(default)
    }

    /// [`Self::param`] clamped to `min` to `max`, or `min` if `min` is
    /// above `max`.
    #[must_use]
    pub fn param_clamped(&self, index: usize, default: i32, min: i32, max: i32) -> i32 {
        self.param(index, default).min(max).max(min)
    }

    /// [`Self::param`] if it lies in `min` to `max`, else `out_of_range`.
    #[must_use]
    pub fn param_range(
        &self,
        index: usize,
        default: i32,
        min: i32,
        max: i32,
        out_of_range: i32,
    ) -> i32 {
        let value = self.param(index, default);
        if (min..=max).contains(&value) {
            value
        } else {
            out_of_range
        }
    }

    /// Whether subparameters follow the parameter at `index`.
    #[must_use]
    pub fn param_nonfinal(&self, index: usize) -> bool {
        self.argument(index).is_nonfinal()
    }

    /// Whether the parameter at `index` was left empty, or lies beyond the
    /// last.
    #[must_use]
    pub fn param_default(&self, index: usize) -> bool {
        self.argument(index).is_default()
    }

    /// The index of the parameter after the run of subparameters that
    /// begins at `index`.
    #[must_use]
    pub fn next(&self, index: usize) -> usize {
        let mut index = index;
        while self.param_nonfinal(index) {
            index += 1;
        }
        index + 1
    }

    /// The values of `count` final parameters from `start`, each run of
    /// subparameters read as its first, each left empty `default`; and
    /// whether the parameters began with that many (VTE's `collect`).
    #[must_use]
    pub fn collect<const N: usize>(&self, start: usize, default: i32) -> ([i32; N], bool) {
        let mut values = [default; N];
        let mut index = start;
        for value in &mut values {
            *value = self.param(index, default);
            index = self.next(index);
        }
        (values, index - start == N)
    }

    /// The value of the parameter at `index` if it is final, else
    /// `default` (VTE's `collect1`).
    #[must_use]
    pub fn collect1(&self, index: usize, default: i32) -> i32 {
        self.argument(index).final_value(default)
    }

    /// [`Self::collect1`] clamped to `min` to `max`, or `min` if `min` is
    /// above `max`.
    #[must_use]
    pub fn collect1_clamped(&self, index: usize, default: i32, min: i32, max: i32) -> i32 {
        self.collect1(index, default).min(max).max(min)
    }

    /// The values of `N` subparameters from `start`, each left empty
    /// `default`; and whether the run at `start` held that many (VTE's
    /// `collect_subparams`).
    #[must_use]
    pub fn collect_subparams<const N: usize>(
        &self,
        start: usize,
        default: i32,
    ) -> ([i32; N], bool) {
        let mut values = [default; N];
        for (offset, value) in values.iter_mut().enumerate() {
            *value = self.param(start + offset, default);
        }
        (values, start + N <= self.next(start))
    }

    /// A number of more than 16 bits, written as a run of up to four
    /// subparameters ending in a final one, the most significant first,
    /// each left empty zero but the first; `None` for a longer run or one
    /// whose first is empty (VTE's `collect_number`).
    #[must_use]
    pub fn collect_number(&self, start: usize) -> Option<u64> {
        let end = self.next(start);
        if end - start > 4 || (end != start + 1 && self.param_default(start)) {
            return None;
        }
        let mut value = 0_u64;
        for index in start..end {
            value = (value << 16) + u64::try_from(self.param(index, 0)).unwrap_or(0);
        }
        Some(value)
    }

    /// A character written as one parameter, or as a run of two: a
    /// surrogate pair, or a number of two 16-bit halves. A parameter left
    /// empty is `default`, a zero `zero` if given; `None` for a run of
    /// another length, or a character that is no scalar value or is a C0
    /// or C1 control or DELETE (VTE's `collect_char`).
    #[must_use]
    pub fn collect_char(&self, index: usize, default: u32, zero: Option<u32>) -> Option<char> {
        let value = match self.next(index) - index {
            1 => match self.param(index, -1) {
                -1 => default,
                0 => zero.unwrap_or(default),
                value => u32::try_from(value).unwrap_or(0),
            },
            2 => {
                let high = u32::try_from(self.param(index, 0)).unwrap_or(0);
                let low = u32::try_from(self.param(index + 1, 0)).unwrap_or(0);
                if high & 0xffff_fc00 == 0xd800 && low & 0xffff_fc00 == 0xdc00 {
                    ((high & 0x3ff) << 10) + (low & 0x3ff) + 0x1_0000
                } else {
                    (high << 16) | low
                }
            }
            _ => 0,
        };
        let control = value < 0x20 || (0x7f..0xa0).contains(&value);
        char::from_u32(value).filter(|_| !control)
    }
}

/// The parser (VTE's `vte::parser::Parser`).
#[derive(Debug, Clone)]
pub struct Parser {
    /// The sequence being parsed, and once completed, the last one.
    sequence: Sequence,
    /// Where the parser stands.
    state: State,
    /// Whether a known DCS sequence marked unripe is dispatched at its
    /// final character as well as at its terminator.
    dispatch_unripe: bool,
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Parser {
    /// A parser in the ground state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sequence: Sequence::default(),
            state: State::Ground,
            dispatch_unripe: false,
        }
    }

    /// The sequence the last character completed.
    #[must_use]
    pub const fn sequence(&self) -> &Sequence {
        &self.sequence
    }

    /// The bytes the string of a control string takes, at most
    /// [`STRING_MAX`] characters' worth: all the parser holds beside
    /// itself.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.sequence.string.held_bytes()
    }

    /// Back to the ground state, as CAN does.
    pub fn reset(&mut self) {
        self.state = State::Ground;
        self.ignore('\0');
    }

    /// Whether a known DCS sequence marked unripe is dispatched at its
    /// final character, so that a parser of its own may take its data,
    /// before it is dispatched again at its terminator.
    pub fn set_dispatch_unripe(&mut self, dispatch: bool) {
        self.dispatch_unripe = dispatch;
    }

    /// Makes the parser ignore the rest of the unripe DCS sequence it just
    /// dispatched, to its terminator. In any other state it does nothing.
    pub fn ignore_until_st(&mut self) {
        if self.state == State::DcsPass {
            self.state = State::DcsIgnore;
        }
    }

    /// Feeds one character; says what it completed.
    pub fn feed(&mut self, character: char) -> Kind {
        // DEC treats GR as GL; VTE does not, its input being UTF-8. An
        // unexpected C1 control cancels a sequence and begins a new one.
        match character {
            '\u{18}' => self.to(State::Ground, Self::ignore, character),
            '\u{1a}' => self.to(State::Ground, Self::execute, character),
            '\u{7f}' => Kind::None,
            '\u{80}'..='\u{8f}' | '\u{91}'..='\u{97}' | '\u{99}' => {
                self.to(State::Ground, Self::execute, character)
            }
            '\u{98}' | '\u{9e}' | '\u{9f}' => {
                self.state = State::StringIgnore;
                Kind::None
            }
            '\u{90}' => self.to(State::DcsEntry, Self::dcs_start, character),
            '\u{9a}' => self.to(State::Sci, Self::nothing, character),
            '\u{9d}' => self.to(State::OscString, Self::osc_start, character),
            '\u{9b}' => self.to(
                State::CsiEntry,
                Self::clear_intermediates_and_parameters,
                character,
            ),
            _ => self.feed_to_state(character),
        }
    }

    /// Moves to `state` and takes `action` on `character`.
    fn to(&mut self, state: State, action: fn(&mut Self, char) -> Kind, character: char) -> Kind {
        self.state = state;
        action(self, character)
    }

    /// Moves to `state` and takes no action.
    fn enter_quietly(&mut self, state: State) -> Kind {
        self.state = state;
        Kind::None
    }

    /// The transitions of each state for a character that is no C1
    /// control, CAN, SUB or DELETE.
    #[expect(
        clippy::too_many_lines,
        reason = "one state machine, its states one arm each as VTE's parser.hh writes it, read against it"
    )]
    fn feed_to_state(&mut self, character: char) -> Kind {
        let raw = u32::from(character);
        match self.state {
            State::Ground => match raw {
                0x00..=0x1a | 0x1c..=0x1f | 0x80..=0x9f => self.execute(character),
                0x1b => self.to(State::Escape, Self::clear_intermediates, character),
                _ => self.print(character),
            },
            State::DcsPassEscape | State::OscStringEscape => {
                if character == '\\' {
                    return if self.state == State::DcsPassEscape {
                        self.to(State::Ground, Self::dcs_dispatch, character)
                    } else {
                        self.to(State::Ground, Self::osc_dispatch, character)
                    };
                }
                // The deferred ESC, then the character after it.
                self.to(State::Escape, Self::clear_intermediates, '\u{1b}');
                self.feed_escape(character)
            }
            State::Escape => self.feed_escape(character),
            State::EscapeIntermediate => match raw {
                0x00..=0x1a | 0x1c..=0x1f => self.execute(character),
                0x1b => self.to(State::Escape, Self::clear_intermediates, character),
                0x20..=0x2f => self.collect_escape(character),
                0x30..=0x7e => self.to(State::Ground, Self::escape_dispatch, character),
                _ => self.to(State::Ground, Self::ignore, character),
            },
            State::CsiEntry => match raw {
                0x00..=0x1a | 0x1c..=0x1f => self.execute(character),
                0x1b => self.to(State::Escape, Self::clear_intermediates, character),
                0x20..=0x2f => self.to(State::CsiIntermediate, Self::collect_csi, character),
                0x30..=0x39 => self.to(State::CsiParameter, Self::parameter, character),
                0x3a => self.to(State::CsiParameter, Self::finish_subparameter, character),
                0x3b => self.to(State::CsiParameter, Self::finish_parameter, character),
                0x3c..=0x3f => self.to(State::CsiParameter, Self::collect_parameter, character),
                0x40..=0x7e => self.to(State::Ground, Self::csi_dispatch, character),
                0x9c => self.to(State::Ground, Self::ignore, character),
                _ => self.enter_quietly(State::CsiIgnore),
            },
            State::CsiParameter => match raw {
                0x00..=0x1a | 0x1c..=0x1f => self.execute(character),
                0x1b => self.to(State::Escape, Self::clear_intermediates, character),
                0x20..=0x2f => self.to(State::CsiIntermediate, Self::collect_csi, character),
                0x30..=0x39 => self.parameter(character),
                0x3a => self.finish_subparameter(character),
                0x3b => self.finish_parameter(character),
                0x40..=0x7e => self.to(State::Ground, Self::csi_dispatch, character),
                0x9c => self.to(State::Ground, Self::ignore, character),
                _ => self.enter_quietly(State::CsiIgnore),
            },
            State::CsiIntermediate => match raw {
                0x00..=0x1a | 0x1c..=0x1f => self.execute(character),
                0x1b => self.to(State::Escape, Self::clear_intermediates, character),
                0x20..=0x2f => self.collect_csi(character),
                0x40..=0x7e => self.to(State::Ground, Self::csi_dispatch, character),
                0x9c => self.to(State::Ground, Self::ignore, character),
                _ => self.enter_quietly(State::CsiIgnore),
            },
            State::CsiIgnore => match raw {
                0x00..=0x1a | 0x1c..=0x1f => self.execute(character),
                0x1b => self.to(State::Escape, Self::clear_intermediates, character),
                0x40..=0x7e => self.enter_quietly(State::Ground),
                0x9c => self.to(State::Ground, Self::ignore, character),
                _ => Kind::None,
            },
            State::DcsEntry => match raw {
                0x00..=0x1a | 0x1c..=0x1f => self.ignore(character),
                0x1b => self.to(State::Escape, Self::clear_intermediates, character),
                0x20..=0x2f => self.to(State::DcsIntermediate, Self::collect_csi, character),
                0x30..=0x39 => self.to(State::DcsParameter, Self::parameter, character),
                0x3a => self.to(State::DcsParameter, Self::finish_subparameter, character),
                0x3b => self.to(State::DcsParameter, Self::finish_parameter, character),
                0x3c..=0x3f => self.to(State::DcsParameter, Self::collect_parameter, character),
                0x9c => self.to(State::Ground, Self::ignore, character),
                _ => self.to(State::DcsPass, Self::dcs_consume, character),
            },
            State::DcsParameter => match raw {
                0x00..=0x1a | 0x1c..=0x1f => self.ignore(character),
                0x1b => self.to(State::Escape, Self::clear_intermediates, character),
                0x20..=0x2f => self.to(State::DcsIntermediate, Self::collect_csi, character),
                0x30..=0x39 => self.parameter(character),
                0x3a => self.finish_subparameter(character),
                0x3b => self.finish_parameter(character),
                0x3c..=0x3f => self.enter_quietly(State::DcsIgnore),
                0x9c => self.to(State::Ground, Self::ignore, character),
                _ => self.to(State::DcsPass, Self::dcs_consume, character),
            },
            State::DcsIntermediate => match raw {
                0x00..=0x1a | 0x1c..=0x1f => self.ignore(character),
                0x1b => self.to(State::Escape, Self::clear_intermediates, character),
                0x20..=0x2f => self.collect_csi(character),
                0x30..=0x3f => self.enter_quietly(State::DcsIgnore),
                0x9c => self.to(State::Ground, Self::ignore, character),
                _ => self.to(State::DcsPass, Self::dcs_consume, character),
            },
            State::DcsPass => match raw {
                0x1b => self.enter_quietly(State::DcsPassEscape),
                0x9c => self.to(State::Ground, Self::dcs_dispatch, character),
                _ => self.dcs_collect(character),
            },
            State::DcsIgnore => match raw {
                0x1b => self.to(State::Escape, Self::clear_intermediates, character),
                0x9c => self.enter_quietly(State::Ground),
                _ => Kind::None,
            },
            State::OscString => match raw {
                0x00..=0x06 | 0x08..=0x1a | 0x1c..=0x1f => Kind::None,
                0x1b => self.enter_quietly(State::OscStringEscape),
                0x07 | 0x9c => self.to(State::Ground, Self::osc_dispatch, character),
                _ => self.osc_collect(character),
            },
            State::StringIgnore => match raw {
                0x1b => self.to(State::Escape, Self::clear_intermediates, character),
                0x9c => self.to(State::Ground, Self::ignore, character),
                _ => Kind::None,
            },
            State::Sci => match raw {
                0x1b => self.to(State::Escape, Self::clear_intermediates, character),
                0x08..=0x0d | 0x20..=0x7e => self.to(State::Ground, Self::sci_dispatch, character),
                _ => self.to(State::Ground, Self::ignore, character),
            },
        }
    }

    /// The transitions of the escape state, which an ESC inside a control
    /// string's terminator falls through to as well.
    fn feed_escape(&mut self, character: char) -> Kind {
        match u32::from(character) {
            0x00..=0x1a | 0x1c..=0x1f => self.execute(character),
            0x1b => self.to(State::Escape, Self::clear_intermediates, character),
            0x20..=0x2f => self.to(State::EscapeIntermediate, Self::collect_escape, character),
            0x50 => self.to(State::DcsEntry, Self::dcs_start, character),
            0x5a => self.to(State::Sci, Self::nothing, character),
            // The rest was cleared on entering the escape state.
            0x5b => self.to(State::CsiEntry, Self::clear_parameters, character),
            0x5d => self.to(State::OscString, Self::osc_start, character),
            0x58 | 0x5e | 0x5f => self.enter_quietly(State::StringIgnore),
            0x30..=0x7e => self.to(State::Ground, Self::escape_dispatch, character),
            _ => self.to(State::Ground, Self::ignore, character),
        }
    }

    /// Whether a control string's introducer and terminator are of one set
    /// of controls, both C0 or both C1; an OSC string's BEL is C0.
    const fn matching_controls(introducer: char, terminator: char) -> bool {
        (introducer as u32 ^ terminator as u32) & 0x80 == 0
    }

    /// Leaves the parser to the sequence's other fields: the command, the
    /// terminator and the introducer are set before every dispatch.
    #[expect(
        clippy::unused_self,
        reason = "an action of the state machine, taken through the one type of action every transition takes"
    )]
    const fn nothing(&mut self, _character: char) -> Kind {
        Kind::None
    }

    /// Clears the intermediates.
    fn clear_intermediates(&mut self, _character: char) -> Kind {
        self.sequence.intermediates = 0;
        self.sequence.intermediate_count = 0;
        Kind::None
    }

    /// Clears the parameters.
    fn clear_parameters(&mut self, _character: char) -> Kind {
        // Only the parameters used and the one begun after them were
        // touched since the last clearing.
        let touched = self.sequence.argument_count + 1;
        for argument in self.sequence.arguments.iter_mut().take(touched) {
            *argument = Argument::DEFAULT;
        }
        self.sequence.argument_count = 0;
        self.sequence.final_argument_count = 0;
        Kind::None
    }

    /// Clears the intermediates and the parameters.
    fn clear_intermediates_and_parameters(&mut self, character: char) -> Kind {
        self.clear_intermediates(character);
        self.clear_parameters(character)
    }

    /// Collects an intermediate of a CSI or DCS sequence, above the
    /// parameter character's bits.
    fn collect_csi(&mut self, character: char) -> Kind {
        self.collect_intermediate(character, PARAMETER_BITS)
    }

    /// Collects an intermediate of an escape sequence.
    fn collect_escape(&mut self, character: char) -> Kind {
        self.collect_intermediate(character, 0)
    }

    /// Collects an intermediate at `base` and the bits of those before it.
    /// Past the six that fit, an intermediate is lost; no known sequence
    /// has more than two. However many a hostile sequence sends, the place
    /// is counted without overflow: past `u32`'s range it is past the six
    /// too.
    fn collect_intermediate(&mut self, character: char, base: u32) -> Kind {
        let shift = INTERMEDIATE_BITS
            .checked_mul(self.sequence.intermediate_count)
            .and_then(|bits| bits.checked_add(base));
        if let Some(bits) =
            shift.and_then(|shift| packed_intermediate(u32::from(character)).checked_shl(shift))
        {
            self.sequence.intermediates |= bits;
        }
        self.sequence.intermediate_count = self.sequence.intermediate_count.saturating_add(1);
        Kind::None
    }

    /// Collects the parameter character, 3/12 to 3/15, which a CSI or DCS
    /// sequence has at most once, before its parameters.
    fn collect_parameter(&mut self, character: char) -> Kind {
        self.sequence.intermediates |= packed_parameter(u32::from(character));
        Kind::None
    }

    /// Finishes the parameter begun, if any, at a final character.
    fn finish_last_parameter(&mut self) {
        let count = self.sequence.argument_count;
        if let Some(argument) = self.sequence.arguments.get_mut(count)
            && (count > 0 || argument.has_value())
        {
            argument.finish(false);
            self.sequence.argument_count += 1;
            self.sequence.final_argument_count += 1;
        }
    }

    /// Dispatches a control sequence.
    fn csi_dispatch(&mut self, character: char) -> Kind {
        self.finish_last_parameter();
        self.sequence.kind = Kind::Csi;
        self.sequence.terminator = character;
        self.sequence.command = commands::csi(character, self.sequence.intermediates);
        Kind::Csi
    }

    /// Dispatches a device control string at its terminator.
    fn dcs_dispatch(&mut self, character: char) -> Kind {
        self.sequence.st = character;
        if !Self::matching_controls(self.sequence.introducer, character) {
            return Kind::Ignore;
        }
        self.sequence.kind
    }

    /// Collects a character of a device control string's data; past its
    /// limit, the string is ignored to its end.
    fn dcs_collect(&mut self, character: char) -> Kind {
        if !self.sequence.string.push(character) {
            self.state = State::DcsIgnore;
        }
        Kind::None
    }

    /// Dispatches an escape sequence.
    fn escape_dispatch(&mut self, character: char) -> Kind {
        self.sequence.kind = Kind::Escape;
        self.sequence.terminator = character;
        let (command, charset, slot) = charset::escape(character, self.sequence.intermediates);
        self.sequence.command = command;
        self.sequence.charset = charset;
        self.sequence.slot = slot;
        Kind::Escape
    }

    /// Executes a control.
    fn execute(&mut self, character: char) -> Kind {
        self.sequence.kind = Kind::Control;
        self.sequence.terminator = character;
        self.sequence.command = commands::control(character);
        Kind::Control
    }

    /// Reads a device control string's final character: the sequence is
    /// known now, and is dispatched unripe if it is so marked and the
    /// parser is asked to.
    fn dcs_consume(&mut self, character: char) -> Kind {
        self.finish_last_parameter();
        self.sequence.kind = Kind::Dcs;
        self.sequence.terminator = character;
        self.sequence.st = '\0';
        let (command, unripe) = commands::dcs(character, self.sequence.intermediates);
        self.sequence.command = command;
        // VTE's one condition, `(flags & VTE_DISPATCH_UNRIPE) &&
        // m_dispatch_unripe`; VTE 0.80.1's parser-seq.py marks no DCS
        // unripe, so it never holds yet.
        let dispatch = unripe && self.dispatch_unripe;
        if dispatch { Kind::Dcs } else { Kind::None }
    }

    /// Begins a device control string.
    fn dcs_start(&mut self, character: char) -> Kind {
        self.clear_intermediates_and_parameters(character);
        self.sequence.string.reset();
        self.sequence.introducer = character;
        Kind::None
    }

    /// Ends a parameter at `;`; a parameter past the limit makes the
    /// sequence ignored.
    fn finish_parameter(&mut self, _character: char) -> Kind {
        self.finish_parameter_as(false);
        Kind::None
    }

    /// Ends a parameter at `:`, as one that subparameters follow.
    fn finish_subparameter(&mut self, _character: char) -> Kind {
        self.finish_parameter_as(true);
        Kind::None
    }

    /// Ends the parameter begun; past the limit, the sequence is ignored.
    fn finish_parameter_as(&mut self, nonfinal: bool) {
        let count = self.sequence.argument_count;
        match self.sequence.arguments.get_mut(count) {
            Some(argument) if count < ARGUMENTS_MAX - 1 => {
                argument.finish(nonfinal);
                self.sequence.argument_count += 1;
                if !nonfinal {
                    self.sequence.final_argument_count += 1;
                }
            }
            _ => self.overflow(),
        }
    }

    /// Ignores the whole sequence, which has more parameters than the
    /// parser holds.
    fn overflow(&mut self) {
        self.state = if self.state == State::CsiParameter {
            State::CsiIgnore
        } else {
            State::DcsIgnore
        };
    }

    /// Completes a character that does nothing.
    fn ignore(&mut self, character: char) -> Kind {
        self.sequence.kind = Kind::Ignore;
        self.sequence.command = Command::None;
        self.sequence.terminator = character;
        Kind::Ignore
    }

    /// Collects a character of an OSC string; past its limit, the string
    /// is ignored to its end.
    fn osc_collect(&mut self, character: char) -> Kind {
        if !self.sequence.string.push(character) {
            self.state = State::StringIgnore;
        }
        Kind::None
    }

    /// Dispatches an operating system command.
    fn osc_dispatch(&mut self, character: char) -> Kind {
        if !Self::matching_controls(self.sequence.introducer, character) {
            return Kind::Ignore;
        }
        self.sequence.kind = Kind::Osc;
        self.sequence.command = Command::Osc;
        self.sequence.st = character;
        Kind::Osc
    }

    /// Begins an OSC string.
    fn osc_start(&mut self, character: char) -> Kind {
        self.sequence.string.reset();
        self.sequence.introducer = character;
        Kind::None
    }

    /// Appends a digit to the parameter begun.
    fn parameter(&mut self, character: char) -> Kind {
        // The parameter begun is always one the parser holds: a parameter
        // ended at the last that fits overflows the sequence instead.
        let digit = u32::from(character) - u32::from('0');
        let count = self.sequence.argument_count;
        self.sequence
            .arguments
            .get_mut(count)
            .into_iter()
            .for_each(|argument| argument.push(digit));
        Kind::None
    }

    /// Completes a graphic character.
    fn print(&mut self, character: char) -> Kind {
        self.sequence.kind = Kind::Graphic;
        self.sequence.command = Command::Graphic;
        self.sequence.terminator = character;
        Kind::Graphic
    }

    /// Dispatches a single character function.
    fn sci_dispatch(&mut self, character: char) -> Kind {
        self.sequence.kind = Kind::Sci;
        self.sequence.terminator = character;
        self.sequence.command = commands::sci(character);
        Kind::Sci
    }
}
