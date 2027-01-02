// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/terminal.rs`; its names by atomos's rules, its
//! writers split into functions with tests, and a colour with no palette
//! index written as nothing instead of a panic.
//!
//! The Shell's one writer of the terminal: every control sequence it sends
//! (ECMA-48 and the xterm, kitty and OSC extensions that
//! doc_src/terminal-compatibility.rst lists), the text faces as SGR
//! sequences written only where they change, and the buffering that sends a
//! redraw in one write. A module of its own so that what the Shell may say
//! to a terminal is written in one place.

use std::cell::{RefCell, RefMut};
use std::ffi::OsStr;
use std::ops::{Deref, DerefMut};
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt as _;
use std::sync::{Mutex, PoisonError};

use atomos_aosh_colour::{Colour, Colour24};
use atomos_aosh_common::{EscapeStringStyle, escape_string, write_loop};
use atomos_aosh_feature_flags::{FeatureFlag, feature_test};
use atomos_aosh_widestring::{wcs2bytes, wcs2bytes_appending};

use crate::prelude::*;
use crate::screen::{is_dumb, only_grayscale};
use crate::text_face::{ResettableStyle, TextFace, TextStyling, UnderlineStyle};
use crate::threads::MainThread;
use crate::tty_handoff::{XTVERSION, konsole_version};
use crate::{flog, should_flog};

/// The colours the terminal draws, as `fish_term256` and `fish_term24bit`
/// say (or the terminal's own variables suggest).
#[derive(Debug, Clone, Copy, Default)]
pub struct ColourSupport {
    /// The 256-colour palette (`CSI 38;5;n m`).
    pub term_256color: bool,
    /// 24-bit colours (`CSI 38;2;r;g;b m`).
    pub term_24bit: bool,
}

/// The colour support in force, set when its variables change.
static COLOUR_SUPPORT: Mutex<ColourSupport> = Mutex::new(ColourSupport {
    term_256color: false,
    term_24bit: false,
});

/// The colour support in force.
#[must_use]
pub(crate) fn colour_support() -> ColourSupport {
    *COLOUR_SUPPORT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Sets the colour support in force.
pub(crate) fn set_colour_support(support: ColourSupport) {
    *COLOUR_SUPPORT
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = support;
}

/// What a colour of a face paints.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Paintable {
    /// The text.
    Foreground,
    /// Behind the text.
    Background,
    /// The underline.
    Underline,
}

/// The parameters of a Select Graphic Rendition sequence (`CSI ... m`,
/// ECMA-48 8.3.117), which the style writer joins into as few sequences as
/// it may.
#[derive(Debug, Clone, Copy)]
pub(crate) enum SgrTerminalCommand {
    /// Every attribute off, the default colours (`0`, written as none).
    ExitAttributeMode,
    /// Bold (`1`).
    EnterBoldMode,
    /// Dim (`2`).
    EnterDimMode,
    /// Italics (`3`).
    EnterItalicsMode,
    /// An underline of a kind (`4`, `4:2` to `4:5`).
    EnterUnderlineMode(UnderlineStyle),
    /// Reverse video (`7`).
    EnterReverseMode,
    /// Strikethrough (`9`).
    EnterStrikethroughMode,
    /// Italics off (`23`).
    ExitItalicsMode,
    /// Underline off (`24`).
    ExitUnderlineMode,
    /// Reverse video off (`27`).
    ExitReverseMode,
    /// Strikethrough off (`29`).
    ExitStrikethroughMode,
    /// A colour of the 256-colour palette.
    SelectPaletteColour(Paintable, u8),
    /// A 24-bit colour.
    SelectRgbColour(Paintable, Colour24),
    /// The terminal's own foreground (`39`).
    DefaultForegroundColour,
    /// The terminal's own background (`49`).
    DefaultBackgroundColour,
    /// The underline in the foreground's colour (`59`).
    DefaultUnderlineColour,
}

/// A command to the terminal, each written as the sequence
/// doc_src/terminal-compatibility.rst gives it.
#[derive(Debug, Clone)]
pub(crate) enum TerminalCommand<'a> {
    /// Cursor home and the whole screen cleared (`CSI H CSI 2 J`).
    ClearScreen,
    /// The rest of the line cleared (`CSI K`).
    ClearToEndOfLine,
    /// The rest of the screen cleared (`CSI J`).
    ClearToEndOfScreen,
    /// One line up (`CSI A`).
    CursorUp,
    /// One line down (`\n`).
    CursorDown,
    /// One column left (`\x08`).
    CursorLeft,
    /// One column right (`CSI C`).
    CursorRight,
    /// Some columns or lines in a direction (`CSI n A`, `CSI n D`,
    /// `CSI n C`).
    CursorMove(CardinalDirection, usize),
    /// Asks the Primary Device Attribute (`CSI 0 c`).
    QueryPrimaryDeviceAttribute,
    /// Asks the terminal's name and version (`CSI > 0 q`).
    QueryXtversion,
    /// Asks a terminfo capability by its code (`DCS + q <hex> ST`).
    QueryXtgettcap(&'static str),
    /// The alternate screen on (`CSI ? 1049 h`).
    DecsetAlternateScreenBuffer,
    /// The alternate screen off (`CSI ? 1049 l`).
    DecrstAlternateScreenBuffer,
    /// The kitty keyboard protocol on, flags 5 (`CSI = 5 u`).
    KittyKeyboardProgressiveEnhancementsEnable,
    /// The kitty keyboard protocol off (`CSI = 0 u`).
    KittyKeyboardProgressiveEnhancementsDisable,
    /// Asks the kitty keyboard protocol's flags (`CSI ? u`).
    QueryKittyKeyboardProgressiveEnhancements,
    /// xterm's modifyOtherKeys on (`CSI > 4 ; 1 m`).
    ModifyOtherKeysEnable,
    /// xterm's modifyOtherKeys off (`CSI > 4 ; 0 m`).
    ModifyOtherKeysDisable,
    /// The keypad's application mode on (`ESC =`).
    ApplicationKeypadModeEnable,
    /// The keypad's application mode off (`ESC >`).
    ApplicationKeypadModeDisable,
    /// The window's title (`OSC 0 ; <title> ST`). OSC 7 and OSC 52 are
    /// written by the language's functions, OSC 8 by the manual pages.
    Osc0WindowTitle(&'a [WString]),
    /// The tab's title (`OSC 1 ; <title> ST`).
    Osc1TabTitle(&'a [WString]),
    /// The prompt starts (`OSC 133 ; A ; click_events=1 ST`).
    Osc133PromptStart,
    /// The prompt ends (`OSC 133 ; B ST`).
    Osc133PromptEnd,
    /// A command starts (`OSC 133 ; C ; cmdline_url=<url> ST`).
    Osc133CommandStart(&'a wstr),
    /// A command ended with its status (`OSC 133 ; D ; <status> ST`).
    Osc133CommandFinished {
        /// The command's exit status.
        exit_status: libc::c_int,
    },
    /// Asks where the cursor is (`CSI 6 n`).
    QueryCursorPosition,
    /// Asks the background colour (`OSC 11 ; ? ST`).
    QueryBackgroundColour,
    /// Scrolls the content, not the viewport, up (`CSI n S`).
    ScrollContentUp {
        /// How many lines.
        lines: usize,
    },
    /// The cursor shown (`CSI ? 25 h`).
    DecsetShowCursor,
    /// Focus reports on (`CSI ? 1004 h`).
    DecsetFocusReporting,
    /// Focus reports off (`CSI ? 1004 l`).
    DecrstFocusReporting,
    /// Bracketed paste on (`CSI ? 2004 h`).
    DecsetBracketedPaste,
    /// Bracketed paste off (`CSI ? 2004 l`).
    DecrstBracketedPaste,
    /// Reports of a changed colour theme on (`CSI ? 2031 h`).
    DecsetColourThemeReporting,
    /// Reports of a changed colour theme off (`CSI ? 2031 l`).
    DecrstColourThemeReporting,
}

/// A direction the cursor moves in more than one step.
#[derive(Debug, Clone)]
pub(crate) enum CardinalDirection {
    /// Up (`A`).
    Up,
    /// Left (`D`).
    Left,
    /// Right (`C`).
    Right,
}

/// Writes `CSI <steps> <direction>`.
fn cursor_move(out: &mut Outputter, direction: &CardinalDirection, steps: usize) -> bool {
    let final_byte = match direction {
        CardinalDirection::Up => 'A',
        CardinalDirection::Left => 'D',
        CardinalDirection::Right => 'C',
    };
    write_to_output!(out, "\x1b[{steps}{final_byte}");
    true
}

/// Writes XTGETTCAP's request for the capability `code`, hex-encoded.
fn query_xtgettcap(out: &mut Outputter, code: &str) -> bool {
    write_to_output!(out, "\x1bP+q{}\x1b\\", DisplayAsHex(code));
    true
}

/// A text shown as the hexadecimal digits of its bytes, as XTGETTCAP asks.
struct DisplayAsHex<'a>(&'a str);

impl std::fmt::Display for DisplayAsHex<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0.bytes() {
            write!(f, "{byte:x}")?;
        }
        Ok(())
    }
}

/// Whether the terminal named by `TERM` is asked for the kitty keyboard
/// protocol's flags: st answers the query wrongly (fish's term-workaround).
fn kitty_query_wanted(term: Option<&OsStr>) -> bool {
    term.is_none_or(|term| term.as_bytes() != b"st-256color")
}

/// Asks the kitty keyboard protocol's flags, where the terminal is not one
/// known to answer wrongly.
fn query_kitty_progressive_enhancements(out: &mut Outputter) -> bool {
    query_kitty_for(out, std::env::var_os("TERM").as_deref())
}

/// Asks the kitty keyboard protocol's flags, unless the terminal named
/// `term` is one known to answer wrongly; whether it was asked.
fn query_kitty_for(out: &mut Outputter, term: Option<&OsStr>) -> bool {
    if !kitty_query_wanted(term) {
        return false;
    }
    out.write_bytes(b"\x1b[?u");
    true
}

/// Writes OSC 0 (the window's title) or OSC 1 (the tab's), each line of
/// `title` after the other, ended by ST.
fn osc_0_or_1_terminal_title(out: &mut Outputter, is_1: bool, title: &[WString]) -> bool {
    out.write_bytes(if is_1 { b"\x1b]1;" } else { b"\x1b]0;" });
    for title_line in title {
        out.write_bytes(&wcs2bytes(title_line));
    }
    out.write_bytes(b"\x1b\\");
    true
}

/// Whether the prompt and commands are marked with OSC 133: the feature
/// `mark-prompt` on, and the terminal no Konsole (which draws the marks),
/// unless term workarounds are off.
fn marks_prompt(xtversion: Option<&wstr>, omit_workarounds: bool, mark_prompt: bool) -> bool {
    let in_konsole = !omit_workarounds && xtversion.and_then(konsole_version).is_some();
    !in_konsole && mark_prompt
}

/// Whether the prompt and commands are marked here and now.
fn want_to_mark_prompt() -> bool {
    marks_prompt(
        XTVERSION.get().map(WString::as_utfstr),
        feature_test(FeatureFlag::OmitTermWorkarounds),
        feature_test(FeatureFlag::MarkPrompt),
    )
}

/// Writes one OSC 133 mark, `OSC 133 ; <mark> ST`, where marks are wanted.
fn osc_133(out: &mut Outputter, mark: std::fmt::Arguments<'_>) -> bool {
    want_to_mark_prompt() && {
        write_to_output!(out, "\x1b]133;{mark}\x1b\\");
        true
    }
}

/// The palette index a colour is written as: the named sixteen's where the
/// colour is one of them or the 256-colour palette is not supported.
/// A special colour has none.
fn palette_index(colour: Colour) -> Option<u8> {
    if colour.is_named() || !colour_support().term_256color {
        colour.name_index()
    } else {
        colour.palette256_index()
    }
}

/// A writer of the terminal: what it writes goes to its descriptor at once,
/// or is kept while buffering (or always, without a descriptor), and the
/// face last written is remembered so that a face is written as what
/// changed.
#[derive(Debug)]
pub struct Outputter {
    /// What is kept to be written.
    contents: Vec<u8>,
    /// How many buffering calls are open.
    buffer_count: u32,
    /// The descriptor written to, or -1 to keep everything.
    fd: RawFd,
    /// The face the terminal is taken to draw in. This holds from the
    /// terminal's default state; `set_color` alone writes faces past it.
    last: TextFace,
}

impl Outputter {
    /// A writer of descriptor `fd`; a negative one keeps everything.
    const fn new_from_fd(fd: RawFd) -> Self {
        Self {
            contents: Vec::new(),
            buffer_count: 0,
            fd,
            last: TextFace::terminal_default(),
        }
    }

    /// A writer that keeps everything, taking the terminal to be in its
    /// default face.
    #[must_use]
    pub(crate) fn new_buffering() -> Self {
        Self::new_from_fd(-1)
    }

    /// A writer that keeps everything and takes nothing of the face as
    /// known, so that every part of the first face is written.
    #[must_use]
    pub(crate) fn new_buffering_no_assume_normal() -> Self {
        let mut outputter = Self::new_buffering();
        outputter.last = TextFace::unknown();
        outputter
    }

    /// Writes `command`, unless the terminal is dumb; whether it was
    /// written.
    pub(crate) fn write_command(&mut self, command: TerminalCommand<'_>) -> bool {
        use TerminalCommand::{
            ApplicationKeypadModeDisable, ApplicationKeypadModeEnable, ClearScreen,
            ClearToEndOfLine, ClearToEndOfScreen, CursorDown, CursorLeft, CursorMove, CursorRight,
            CursorUp, DecrstAlternateScreenBuffer, DecrstBracketedPaste,
            DecrstColourThemeReporting, DecrstFocusReporting, DecsetAlternateScreenBuffer,
            DecsetBracketedPaste, DecsetColourThemeReporting, DecsetFocusReporting,
            DecsetShowCursor, KittyKeyboardProgressiveEnhancementsDisable,
            KittyKeyboardProgressiveEnhancementsEnable, ModifyOtherKeysDisable,
            ModifyOtherKeysEnable, Osc0WindowTitle, Osc1TabTitle, Osc133CommandFinished,
            Osc133CommandStart, Osc133PromptEnd, Osc133PromptStart, QueryBackgroundColour,
            QueryCursorPosition, QueryKittyKeyboardProgressiveEnhancements,
            QueryPrimaryDeviceAttribute, QueryXtgettcap, QueryXtversion, ScrollContentUp,
        };
        if is_dumb() {
            assert!(
                !matches!(command, CursorDown),
                "a dumb terminal is moved by no cursor command"
            );
            return false;
        }
        if should_flog!(reader) {
            flog!(reader, format!("Writing terminal command {command:?}"));
        }
        let sequence: &[u8] = match command {
            ClearScreen => b"\x1b[H\x1b[2J",
            ClearToEndOfLine => b"\x1b[K",
            ClearToEndOfScreen => b"\x1b[J",
            CursorUp => b"\x1b[A",
            CursorDown => b"\n",
            CursorLeft => b"\x08",
            CursorRight => b"\x1b[C",
            CursorMove(direction, steps) => return cursor_move(self, &direction, steps),
            QueryPrimaryDeviceAttribute => b"\x1b[0c",
            QueryXtversion => b"\x1b[>0q",
            QueryXtgettcap(code) => return query_xtgettcap(self, code),
            DecsetAlternateScreenBuffer => b"\x1b[?1049h",
            DecrstAlternateScreenBuffer => b"\x1b[?1049l",
            KittyKeyboardProgressiveEnhancementsEnable => b"\x1b[=5u",
            KittyKeyboardProgressiveEnhancementsDisable => b"\x1b[=0u",
            QueryKittyKeyboardProgressiveEnhancements => {
                return query_kitty_progressive_enhancements(self);
            }
            ModifyOtherKeysEnable => b"\x1b[>4;1m",
            ModifyOtherKeysDisable => b"\x1b[>4;0m",
            ApplicationKeypadModeEnable => b"\x1b=",
            ApplicationKeypadModeDisable => b"\x1b>",
            Osc0WindowTitle(title) => return osc_0_or_1_terminal_title(self, false, title),
            Osc1TabTitle(title) => return osc_0_or_1_terminal_title(self, true, title),
            Osc133PromptStart => return osc_133(self, format_args!("A;click_events=1")),
            Osc133PromptEnd => return osc_133(self, format_args!("B")),
            Osc133CommandStart(command) => {
                let url = escape_string(command, EscapeStringStyle::Url);
                return osc_133(self, format_args!("C;cmdline_url={url}"));
            }
            Osc133CommandFinished { exit_status } => {
                return osc_133(self, format_args!("D;{exit_status}"));
            }
            QueryCursorPosition => b"\x1b[6n",
            QueryBackgroundColour => b"\x1b]11;?\x1b\\",
            ScrollContentUp { lines } => {
                write_to_output!(self, "\x1b[{lines}S");
                return true;
            }
            DecsetShowCursor => b"\x1b[?25h",
            DecsetFocusReporting => b"\x1b[?1004h",
            DecrstFocusReporting => b"\x1b[?1004l",
            DecsetBracketedPaste => b"\x1b[?2004h",
            DecrstBracketedPaste => b"\x1b[?2004l",
            DecsetColourThemeReporting => b"\x1b[?2031h",
            DecrstColourThemeReporting => b"\x1b[?2031l",
        };
        self.write_bytes(sequence);
        true
    }

    /// Writes what is kept to the descriptor, unless buffering or there is
    /// none.
    fn maybe_flush(&mut self) {
        if self.fd >= 0 && self.buffer_count == 0 {
            self.flush_to(self.fd);
        }
    }

    /// A writer of SGR sequences into this one, which joins its parameters.
    pub(crate) fn style_writer(&mut self) -> OutputterStyleWriter<'_> {
        OutputterStyleWriter::new(self)
    }

    /// Resets every colour and style. A face changed right after is better
    /// set through one [`OutputterStyleWriter`], whose reset joins it.
    pub(crate) fn reset_text_face(&mut self) {
        self.style_writer().reset_text_face();
    }

    /// Draws what follows in `face`, writing only what differs from the
    /// face last written -- each write may flicker -- and drawing a
    /// foreground the same as its background black or white, so that text
    /// stays readable. A colour `None` is left as it is; a style only bold
    /// or dim set before but not now resets every attribute first, as
    /// nothing else switches those off.
    pub(crate) fn set_text_face(&mut self, face: TextFace) {
        self.set_text_face_internal(face, true, false);
    }

    /// Draws what follows in `face` exactly, an unreadable foreground too,
    /// after resetting every attribute where `with_reset`: `set_color`'s.
    pub(crate) fn set_text_face_no_magic(&mut self, face: TextFace, with_reset: bool) {
        self.set_text_face_internal(face, false, with_reset);
    }

    /// Writes `face` as what differs from the face last written.
    fn set_text_face_internal(
        &mut self,
        face: TextFace,
        salvage_unreadable: bool,
        with_reset: bool,
    ) {
        let mut style_writer = self.style_writer();
        if with_reset {
            style_writer.reset_text_face();
        }

        // Bold and dim have no sequence of their own that switches them
        // off: only a reset of every attribute does.
        let non_resettable = |mut style: TextStyling| {
            style.italics = ResettableStyle::Unchanged;
            style.underline_style = ResettableStyle::Unchanged;
            style.reverse = ResettableStyle::Unchanged;
            style.strikethrough = ResettableStyle::Unchanged;
            style
        };
        let non_resettable_attributes_to_unset = non_resettable(style_writer.last().style)
            .difference_prefer_empty(non_resettable(face.style));
        if !non_resettable_attributes_to_unset.is_empty() {
            style_writer.reset_text_face();
        }

        let mut fg = face.fg;
        if salvage_unreadable && !face.bg.is_special() && fg == face.bg {
            fg = if face.bg == Colour::WHITE {
                Colour::BLACK
            } else {
                Colour::WHITE
            };
        }
        style_writer.write_colours(fg, face.bg, face.underline_colour);
        style_writer.write_styles(face.style);
    }

    /// Writes a character.
    pub(crate) fn writech(&mut self, character: char) {
        self.write_wstr(wstr::from_char_slice(&[character]));
    }

    /// Writes a byte.
    pub(crate) fn push(&mut self, byte: u8) {
        self.contents.push(byte);
        self.maybe_flush();
    }

    /// Writes a text, as the bytes it stands for.
    pub(crate) fn write_wstr(&mut self, text: &wstr) {
        wcs2bytes_appending(&mut self.contents, text);
        self.maybe_flush();
    }

    /// What is kept.
    #[must_use]
    pub(crate) fn contents(&self) -> &[u8] {
        &self.contents
    }

    /// What is kept, to add to.
    pub(crate) fn contents_mut(&mut self) -> &mut Vec<u8> {
        &mut self.contents
    }

    /// What is kept, taken.
    #[must_use]
    pub(crate) fn take_contents(self) -> Vec<u8> {
        self.contents
    }

    /// Writes what is kept to `fd`, an error of the terminal's ignored: a
    /// redraw has nowhere to say it.
    fn flush_to(&mut self, fd: RawFd) {
        if fd >= 0 && !self.contents.is_empty() {
            _ = write_loop(&fd, &self.contents);
            self.contents.clear();
        }
    }

    /// Starts keeping what is written, until as many
    /// [`end_buffering`](Self::end_buffering) calls as these.
    pub(crate) fn begin_buffering(&mut self) {
        self.buffer_count += 1;
    }

    /// Ends one [`begin_buffering`](Self::begin_buffering); the last writes
    /// what was kept.
    pub(crate) fn end_buffering(&mut self) {
        assert!(
            self.buffer_count > 0,
            "buffering ended more often than begun"
        );
        self.buffer_count -= 1;
        self.maybe_flush();
    }

    /// Writes bytes.
    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) {
        self.contents.extend_from_slice(bytes);
        self.maybe_flush();
    }

    /// The writer of standard output, for the main thread alone.
    #[must_use]
    pub(crate) fn stdoutput() -> &'static RefCell<Outputter> {
        static STDOUTPUT: MainThread<RefCell<Outputter>> =
            MainThread::new(RefCell::new(Outputter::new_from_fd(libc::STDOUT_FILENO)));
        STDOUTPUT.get()
    }
}

/// A writer borrowed for a while and buffering meanwhile: what is written
/// through it goes out in one write when it is dropped.
#[derive(Debug)]
pub struct BufferedOutputter<'a>(RefMut<'a, Outputter>);

impl<'a> BufferedOutputter<'a> {
    /// Borrows `outputter` and starts buffering.
    pub(crate) fn new(outputter: &'a RefCell<Outputter>) -> Self {
        let mut outputter = outputter.borrow_mut();
        outputter.begin_buffering();
        Self(outputter)
    }
}

impl Drop for BufferedOutputter<'_> {
    fn drop(&mut self) {
        self.0.end_buffering();
    }
}

impl Deref for BufferedOutputter<'_> {
    type Target = Outputter;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for BufferedOutputter<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// The best of `candidates` for the terminal's `support`, `None` of none:
/// the first 24-bit colour where the 256-colour palette is supported or no
/// named colour is given, else the first named; a special colour only where
/// it is the first and nothing else fits.
pub(crate) fn best_colour(
    candidates: impl Iterator<Item = Colour>,
    support: ColourSupport,
) -> Option<Colour> {
    let mut first = None;
    let mut first_rgb = None;
    let mut first_named = None;
    for colour in candidates {
        first = first.or(Some(colour));
        if colour.is_rgb() {
            first_rgb = first_rgb.or(Some(colour));
        }
        if colour.is_named() {
            first_named = first_named.or(Some(colour));
        }
    }
    if (first_rgb.is_some() && support.term_256color) || first_named.is_none() {
        first_rgb
    } else {
        first_named
    }
    .or(first)
}

/// A writer of SGR parameters, joining as many as one sequence may hold;
/// the last sequence is ended when it is dropped.
#[derive(Debug)]
pub struct OutputterStyleWriter<'a> {
    /// The writer the sequences go to.
    out: &'a mut Outputter,
    /// The parameters of the sequence under way.
    param_count: u32,
}

impl<'a> OutputterStyleWriter<'a> {
    /// The parameters one sequence holds at most (ECMA-48 sets no bound;
    /// terminals keep 16, Linux's console's NPAR).
    const MAX_PARAMS: u32 = 16;

    /// A writer of `out`, no sequence under way.
    fn new(out: &'a mut Outputter) -> Self {
        Self {
            out,
            param_count: 0,
        }
    }

    /// The face the terminal is taken to draw in.
    fn last(&mut self) -> &mut TextFace {
        &mut self.out.last
    }

    /// Resets every colour and style.
    pub(crate) fn reset_text_face(&mut self) {
        self.write_command(SgrTerminalCommand::ExitAttributeMode);
        self.out.last = TextFace::terminal_default();
    }

    /// Writes `command`'s parameters, unless the terminal is dumb; whether
    /// they were written.
    pub(crate) fn write_command(&mut self, command: SgrTerminalCommand) -> bool {
        use SgrTerminalCommand::{
            DefaultBackgroundColour, DefaultForegroundColour, DefaultUnderlineColour,
            EnterBoldMode, EnterDimMode, EnterItalicsMode, EnterReverseMode,
            EnterStrikethroughMode, EnterUnderlineMode, ExitAttributeMode, ExitItalicsMode,
            ExitReverseMode, ExitStrikethroughMode, ExitUnderlineMode, SelectPaletteColour,
            SelectRgbColour,
        };
        if is_dumb() {
            return false;
        }
        let parameter: &[u8] = match command {
            ExitAttributeMode => b"",
            EnterBoldMode => b"1",
            EnterDimMode => b"2",
            EnterItalicsMode => b"3",
            EnterUnderlineMode(style) => return self.write_underline_mode(style),
            EnterReverseMode => b"7",
            ExitReverseMode => b"27",
            EnterStrikethroughMode => b"9",
            ExitStrikethroughMode => b"29",
            ExitItalicsMode => b"23",
            ExitUnderlineMode => b"24",
            SelectPaletteColour(paintable, index) => {
                return self.write_palette_colour(paintable, index);
            }
            SelectRgbColour(paintable, rgb) => return self.write_rgb_colour(paintable, rgb),
            DefaultForegroundColour => b"39",
            DefaultBackgroundColour => b"49",
            DefaultUnderlineColour => b"59",
        };
        self.write_param_str(1, parameter)
    }

    /// Writes the colours of a face that differ from the last face's.
    fn write_colours(&mut self, fg: Colour, bg: Colour, underline: Colour) {
        let last = self.last().fg;
        self.last().fg = self.write_paint(Paintable::Foreground, fg, last);
        let last = self.last().bg;
        self.last().bg = self.write_paint(Paintable::Background, bg, last);
        let last = self.last().underline_colour;
        self.last().underline_colour = self.write_paint(Paintable::Underline, underline, last);
    }

    /// Writes `colour` for `paintable` where it differs from `last`, the
    /// colour in force: the terminal's default for `normal`, the colour
    /// itself for a named or RGB one, nothing for no colour, which leaves
    /// `last` in force. Answers the colour in force afterwards.
    fn write_paint(&mut self, paintable: Paintable, colour: Colour, last: Colour) -> Colour {
        if colour == last {
            return last;
        }
        match colour {
            Colour::None => return last,
            Colour::Normal => {
                self.write_command(match paintable {
                    Paintable::Foreground => SgrTerminalCommand::DefaultForegroundColour,
                    Paintable::Background => SgrTerminalCommand::DefaultBackgroundColour,
                    Paintable::Underline => SgrTerminalCommand::DefaultUnderlineColour,
                });
            }
            Colour::Named { .. } | Colour::Rgb(_) => {
                self.write_colour(paintable, colour);
            }
        }
        colour
    }

    /// Writes the styles of a face that differ from the last face's.
    fn write_styles(&mut self, style: TextStyling) {
        use SgrTerminalCommand::{
            EnterBoldMode, EnterDimMode, EnterItalicsMode, EnterReverseMode,
            EnterStrikethroughMode, EnterUnderlineMode, ExitItalicsMode, ExitReverseMode,
            ExitStrikethroughMode, ExitUnderlineMode,
        };
        if style.bold && !self.last().style.bold && self.write_command(EnterBoldMode) {
            self.last().style.bold = true;
        }
        if style.underline_style != self.last().style.underline_style {
            let written = match style.underline_style {
                ResettableStyle::Unchanged => false,
                ResettableStyle::Off => self.write_command(ExitUnderlineMode),
                ResettableStyle::On(kind) => self.write_command(EnterUnderlineMode(kind)),
            };
            if written {
                self.last().style.underline_style = style.underline_style;
            }
        }
        if style.dim && !self.last().style.dim && self.write_command(EnterDimMode) {
            self.last().style.dim = true;
        }
        let mut current = self.last().style;
        self.apply_resettable_style(
            style.italics,
            &mut current.italics,
            EnterItalicsMode,
            ExitItalicsMode,
        );
        self.apply_resettable_style(
            style.reverse,
            &mut current.reverse,
            EnterReverseMode,
            ExitReverseMode,
        );
        self.apply_resettable_style(
            style.strikethrough,
            &mut current.strikethrough,
            EnterStrikethroughMode,
            ExitStrikethroughMode,
        );
        self.last().style = current;
    }

    /// Switches a resettable style to `wanted` where it differs from
    /// `current`, and notes what was written.
    fn apply_resettable_style(
        &mut self,
        wanted: ResettableStyle,
        current: &mut ResettableStyle,
        enter: SgrTerminalCommand,
        exit: SgrTerminalCommand,
    ) {
        if wanted == *current {
            return;
        }
        let command = match wanted {
            ResettableStyle::Unchanged => return,
            ResettableStyle::On(()) => enter,
            ResettableStyle::Off => exit,
        };
        if self.write_command(command) {
            *current = wanted;
        }
    }

    /// Starts `count` parameters: a new sequence where the one under way
    /// would hold too many, else a separator.
    fn prepare_for_params(&mut self, count: u32) {
        assert!(count <= Self::MAX_PARAMS, "a parameter fits one sequence");
        if self.param_count + count > Self::MAX_PARAMS {
            self.out.write_bytes(b"m");
            self.param_count = 0;
        }
        if self.param_count == 0 {
            self.out.write_bytes(b"\x1b[");
        } else {
            self.out.write_bytes(b";");
        }
        self.param_count += count;
    }

    /// Writes a parameter of `count` numbers given as bytes.
    fn write_param_str(&mut self, count: u32, parameter: &[u8]) -> bool {
        self.prepare_for_params(count);
        self.out.write_bytes(parameter);
        true
    }

    /// Writes a parameter of `count` numbers given as a format.
    fn write_param_fmt(&mut self, count: u32, parameter: std::fmt::Arguments<'_>) -> bool {
        self.prepare_for_params(count);
        crate::common::do_write_to_output(self.out, parameter);
        true
    }

    /// Whether palette colour `index` may be written: any, unless only
    /// greys are (`fish_color_*` of a greyscale terminal).
    fn is_valid_palette_index(index: u8) -> bool {
        !only_grayscale() || Colour::Named { index }.is_greyscale()
    }

    /// Writes palette colour `index`: `30`-`37` and `90`-`97` for the
    /// sixteen, `38;5;n` beyond (`+ 10` for the background), `58:5:n` for
    /// the underline.
    fn write_palette_colour(&mut self, paintable: Paintable, index: u8) -> bool {
        if !Self::is_valid_palette_index(index) {
            return false;
        }
        let background = match paintable {
            Paintable::Foreground => 0,
            Paintable::Background => 10,
            Paintable::Underline => {
                return self.write_param_fmt(1, format_args!("58:5:{index}"));
            }
        };
        match index {
            0..=7 => self.write_param_fmt(1, format_args!("{}", 30 + background + index)),
            8..=15 => self.write_param_fmt(1, format_args!("{}", 90 + background + (index - 8))),
            _ => self.write_param_fmt(3, format_args!("{};5;{index}", 38 + background)),
        }
    }

    /// Writes `colour` as the terminal supports it: 24-bit where it does,
    /// else from the palette; a colour that is no grey is dropped where
    /// only greys are, 24-bit as from the palette (fish dropped the greys
    /// there instead, the test inverted).
    fn write_colour(&mut self, paintable: Paintable, colour: Colour) -> bool {
        if let (Some(rgb), true) = (colour.rgb(), colour_support().term_24bit) {
            if only_grayscale() && !colour.is_greyscale() {
                return false;
            }
            return self.write_command(SgrTerminalCommand::SelectRgbColour(paintable, rgb));
        }
        palette_index(colour).is_some_and(|index| {
            self.write_command(SgrTerminalCommand::SelectPaletteColour(paintable, index))
        })
    }

    /// Writes a 24-bit colour: `38;2;r;g;b`, `48;2;r;g;b`, or for the
    /// underline `58:2::r:g:b` (one parameter, its parts by colons).
    fn write_rgb_colour(&mut self, paintable: Paintable, rgb: Colour24) -> bool {
        let code = match paintable {
            Paintable::Foreground => 38,
            Paintable::Background => 48,
            Paintable::Underline => {
                return self
                    .write_param_fmt(1, format_args!("58:2::{}:{}:{}", rgb.r, rgb.g, rgb.b));
            }
        };
        self.write_param_fmt(5, format_args!("{code};2;{};{};{}", rgb.r, rgb.g, rgb.b))
    }

    /// Writes an underline of `style`: `4`, or `4:n` for the kinds beyond
    /// the single.
    fn write_underline_mode(&mut self, style: UnderlineStyle) -> bool {
        let kind = match style {
            UnderlineStyle::Single => return self.write_param_str(1, b"4"),
            UnderlineStyle::Double => 2,
            UnderlineStyle::Curly => 3,
            UnderlineStyle::Dotted => 4,
            UnderlineStyle::Dashed => 5,
        };
        self.write_param_fmt(1, format_args!("4:{kind}"))
    }
}

impl Drop for OutputterStyleWriter<'_> {
    fn drop(&mut self) {
        if self.param_count != 0 {
            self.out.write_bytes(b"m");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use atomos_aosh_colour::{Colour, Colour24};
    use atomos_aosh_feature_flags::{FeatureFlag, with_overridden_feature};

    use crate::prelude::*;
    use crate::screen::ONLY_GRAYSCALE;
    use crate::terminal::{
        BufferedOutputter, CardinalDirection, ColourSupport, Outputter, Paintable,
        SgrTerminalCommand, TerminalCommand, best_colour, colour_support, kitty_query_wanted,
        marks_prompt, palette_index, query_kitty_for, set_colour_support,
    };
    use crate::tests::prelude::serial;
    use crate::text_face::{ResettableStyle, TextFace, TextStyling, UnderlineStyle};

    /// What `write` makes a fresh writer write, as text.
    fn written(write: impl FnOnce(&mut Outputter)) -> String {
        let mut out = Outputter::new_buffering_no_assume_normal();
        write(&mut out);
        String::from_utf8_lossy(out.contents()).into_owned()
    }

    /// The sequence `command` is written as, and whether it was.
    fn command(command: TerminalCommand<'_>) -> (bool, String) {
        let mut wrote = false;
        let text = written(|out| wrote = out.write_command(command));
        (wrote, text)
    }

    /// A face of a foreground and a background, styles unknown.
    fn colours(fg: Colour, bg: Colour) -> TextFace {
        TextFace::new(fg, bg, Colour::None, TextStyling::unknown())
    }

    mod commands {
        use atomos_aosh_colour::Colour;

        use super::command;
        use crate::prelude::*;
        use crate::screen::IS_DUMB;
        use crate::terminal::{CardinalDirection, Outputter, SgrTerminalCommand, TerminalCommand};
        use crate::text_face::{ResettableStyle, TextFace, TextStyling};

        /// Verifies: REQ-SHELL-104. Technique: partition. Oracle: specification.
        #[test]
        fn each_command_is_written_as_the_sequence_the_compatibility_page_gives() {
            use TerminalCommand as T;
            let _serial = crate::tests::prelude::serial();
            let title = [L!("a").to_owned(), L!("b").to_owned()];
            for (given, expected) in [
                (T::ClearScreen, "\x1b[H\x1b[2J"),
                (T::ClearToEndOfLine, "\x1b[K"),
                (T::ClearToEndOfScreen, "\x1b[J"),
                (T::CursorUp, "\x1b[A"),
                (T::CursorDown, "\n"),
                (T::CursorLeft, "\x08"),
                (T::CursorRight, "\x1b[C"),
                (T::CursorMove(CardinalDirection::Up, 3), "\x1b[3A"),
                (T::CursorMove(CardinalDirection::Left, 12), "\x1b[12D"),
                (T::CursorMove(CardinalDirection::Right, 2), "\x1b[2C"),
                (T::QueryPrimaryDeviceAttribute, "\x1b[0c"),
                (T::QueryXtversion, "\x1b[>0q"),
                (T::QueryXtgettcap("indn"), "\x1bP+q696e646e\x1b\\"),
                (T::DecsetAlternateScreenBuffer, "\x1b[?1049h"),
                (T::DecrstAlternateScreenBuffer, "\x1b[?1049l"),
                (T::KittyKeyboardProgressiveEnhancementsEnable, "\x1b[=5u"),
                (T::KittyKeyboardProgressiveEnhancementsDisable, "\x1b[=0u"),
                (T::ModifyOtherKeysEnable, "\x1b[>4;1m"),
                (T::ModifyOtherKeysDisable, "\x1b[>4;0m"),
                (T::ApplicationKeypadModeEnable, "\x1b="),
                (T::ApplicationKeypadModeDisable, "\x1b>"),
                (T::Osc0WindowTitle(&title), "\x1b]0;ab\x1b\\"),
                (T::Osc1TabTitle(&title), "\x1b]1;ab\x1b\\"),
                (T::QueryCursorPosition, "\x1b[6n"),
                (T::QueryBackgroundColour, "\x1b]11;?\x1b\\"),
                (T::ScrollContentUp { lines: 4 }, "\x1b[4S"),
                (T::DecsetShowCursor, "\x1b[?25h"),
                (T::DecsetFocusReporting, "\x1b[?1004h"),
                (T::DecrstFocusReporting, "\x1b[?1004l"),
                (T::DecsetBracketedPaste, "\x1b[?2004h"),
                (T::DecrstBracketedPaste, "\x1b[?2004l"),
                (T::DecsetColourThemeReporting, "\x1b[?2031h"),
                (T::DecrstColourThemeReporting, "\x1b[?2031l"),
            ] {
                let description = format!("{given:?}");
                assert_eq!(command(given), (true, expected.to_owned()), "{description}");
            }
        }

        /// Verifies: REQ-SHELL-104. Technique: partition. Oracle: specification.
        #[test]
        fn a_dumb_terminal_is_written_no_command() {
            let _serial = crate::tests::prelude::serial();
            IS_DUMB.store(true);
            let answers = [
                command(TerminalCommand::ClearScreen),
                command(TerminalCommand::Osc133PromptStart),
            ];
            let mut out = Outputter::new_buffering_no_assume_normal();
            let sgr = out
                .style_writer()
                .write_command(SgrTerminalCommand::EnterBoldMode);
            out.set_text_face(TextFace::new(
                Colour::Normal,
                Colour::Normal,
                Colour::None,
                TextStyling {
                    italics: ResettableStyle::On(()),
                    ..TextStyling::unknown()
                },
            ));
            IS_DUMB.store(false);
            assert_eq!(answers, [(false, String::new()), (false, String::new())]);
            assert!(!sgr);
            assert_eq!(out.contents(), b"", "no style on a dumb terminal");
        }

        /// Verifies: REQ-SHELL-104. Technique: partition. Oracle: specification.
        #[test]
        #[should_panic(expected = "a dumb terminal is moved by no cursor command")]
        fn a_dumb_terminal_is_never_asked_to_move_the_cursor_down() {
            /// Sets the terminal back to not dumb, however the test ends.
            struct Restore;
            impl Drop for Restore {
                fn drop(&mut self) {
                    IS_DUMB.store(false);
                }
            }
            let _serial = crate::tests::prelude::serial();
            let _restore = Restore;
            IS_DUMB.store(true);
            command(TerminalCommand::CursorDown);
        }
    }

    /// Verifies: REQ-SHELL-104. Technique: partition. Oracle: specification.
    #[test]
    fn the_kitty_keyboard_query_is_skipped_for_st_alone() {
        assert!(kitty_query_wanted(None));
        assert!(kitty_query_wanted(Some(OsStr::new("xterm-256color"))));
        assert!(!kitty_query_wanted(Some(OsStr::new("st-256color"))));
        let _serial = serial();
        let (wrote, text) = command(TerminalCommand::QueryKittyKeyboardProgressiveEnhancements);
        // The test's own TERM decides; either answer is the sequence or none.
        assert_eq!(text, if wrote { "\x1b[?u" } else { "" });
        let mut out = Outputter::new_buffering();
        assert!(!query_kitty_for(&mut out, Some(OsStr::new("st-256color"))));
        assert!(query_kitty_for(&mut out, Some(OsStr::new("xterm"))));
        assert_eq!(out.contents(), b"\x1b[?u");
        assert!(
            Outputter::stdoutput().try_borrow().is_ok(),
            "standard output's writer is free"
        );
    }

    /// Verifies: REQ-SHELL-108. Technique: decision-table. Oracle: specification.
    #[test]
    fn prompt_marks_are_written_where_wanted_and_not_in_konsole() {
        let konsole = Some(L!("Konsole 24.8.1"));
        // (xtversion, omit workarounds, mark-prompt) -> marks
        for (xtversion, omit, mark, marks) in [
            (None, false, true, true),
            (None, false, false, false),
            (Some(L!("kitty(0.40.1)")), false, true, true),
            (konsole, false, true, false),
            (konsole, true, true, true),
            (konsole, true, false, false),
        ] {
            assert_eq!(
                marks_prompt(xtversion, omit, mark),
                marks,
                "{xtversion:?} {omit} {mark}"
            );
        }
        let _serial = serial();
        let run = || {
            [
                command(TerminalCommand::Osc133PromptStart),
                command(TerminalCommand::Osc133PromptEnd),
                command(TerminalCommand::Osc133CommandStart(L!("ls -l"))),
                command(TerminalCommand::Osc133CommandFinished { exit_status: 3 }),
            ]
        };
        with_overridden_feature(FeatureFlag::OmitTermWorkarounds, true, || {
            with_overridden_feature(FeatureFlag::MarkPrompt, true, || {
                assert_eq!(
                    run(),
                    [
                        (true, "\x1b]133;A;click_events=1\x1b\\".to_owned()),
                        (true, "\x1b]133;B\x1b\\".to_owned()),
                        (true, "\x1b]133;C;cmdline_url=ls%20-l\x1b\\".to_owned()),
                        (true, "\x1b]133;D;3\x1b\\".to_owned()),
                    ]
                );
            });
            with_overridden_feature(FeatureFlag::MarkPrompt, false, || {
                assert!(run().iter().all(|answer| *answer == (false, String::new())));
            });
        });
    }

    /// Verifies: REQ-SHELL-105. Technique: boundary. Oracle: specification.
    #[test]
    fn sgr_parameters_are_joined_into_sequences_of_at_most_sixteen() {
        let _serial = serial();
        // None, then one, then two parameters.
        assert_eq!(written(|out| drop(out.style_writer())), "");
        assert_eq!(
            written(|out| {
                out.style_writer()
                    .write_command(SgrTerminalCommand::ExitAttributeMode);
            }),
            "\x1b[m"
        );
        assert_eq!(
            written(|out| {
                let mut style_writer = out.style_writer();
                style_writer.write_command(SgrTerminalCommand::SelectPaletteColour(
                    Paintable::Foreground,
                    0,
                ));
                style_writer.write_command(SgrTerminalCommand::SelectPaletteColour(
                    Paintable::Background,
                    0,
                ));
            }),
            "\x1b[30;40m"
        );
        // 33 parameters: 16, 16 and 1.
        let palette = |out: &mut Outputter, count: u8, then: Option<Paintable>| {
            let mut style_writer = out.style_writer();
            for index in 0..count {
                style_writer.write_command(SgrTerminalCommand::SelectPaletteColour(
                    Paintable::Foreground,
                    index % 8,
                ));
            }
            if let Some(paintable) = then {
                style_writer.write_command(SgrTerminalCommand::SelectRgbColour(
                    paintable,
                    Colour24 { r: 0, g: 0, b: 0 },
                ));
            }
        };
        assert_eq!(
            written(|out| palette(out, 33, None)),
            concat!(
                "\x1b[30;31;32;33;34;35;36;37;30;31;32;33;34;35;36;37m",
                "\x1b[30;31;32;33;34;35;36;37;30;31;32;33;34;35;36;37m",
                "\x1b[30m",
            )
        );
        // 13 and a five-parameter colour: cut before it.
        assert_eq!(
            written(|out| palette(out, 13, Some(Paintable::Foreground))),
            "\x1b[30;31;32;33;34;35;36;37;30;31;32;33;34m\x1b[38;2;0;0;0m"
        );
        // 13 and the underline's one parameter: joined.
        assert_eq!(
            written(|out| palette(out, 13, Some(Paintable::Underline))),
            "\x1b[30;31;32;33;34;35;36;37;30;31;32;33;34;58:2::0:0:0m"
        );
    }

    /// Verifies: REQ-SHELL-105. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_resettable_style_is_written_only_when_it_changes() {
        type Plain = ResettableStyle<()>;
        type Line = ResettableStyle<UnderlineStyle>;
        let _serial = serial();
        let mut out = Outputter::new_buffering_no_assume_normal();
        let mut set = |italics: Plain, reverse: Plain, strikethrough: Plain, underline: Line| {
            let style = TextStyling {
                italics,
                reverse,
                strikethrough,
                underline_style: underline,
                ..TextStyling::unknown()
            };
            out.set_text_face(TextFace::new(
                Colour::None,
                Colour::None,
                Colour::None,
                style,
            ));
        };
        let (unchanged, off, on) = (Plain::Unchanged, Plain::Off, Plain::On(()));
        let line = |kind| Line::On(kind);
        // Each attribute meets every transition among its values once;
        // setting a value twice writes nothing.
        set(on, unchanged, off, line(UnderlineStyle::Curly));
        set(on, on, unchanged, line(UnderlineStyle::Curly));
        set(unchanged, on, unchanged, Line::Unchanged);
        set(unchanged, unchanged, on, Line::Off);
        set(off, unchanged, on, Line::Off);
        set(off, off, unchanged, Line::Unchanged);
        set(unchanged, off, unchanged, line(UnderlineStyle::Dashed));
        set(unchanged, unchanged, off, line(UnderlineStyle::Dotted));
        set(
            unchanged,
            unchanged,
            unchanged,
            line(UnderlineStyle::Single),
        );
        set(
            unchanged,
            unchanged,
            unchanged,
            line(UnderlineStyle::Double),
        );
        assert_eq!(
            String::from_utf8_lossy(out.contents()),
            concat!(
                "\x1b[4:3;3;29m",
                "\x1b[7m",
                "\x1b[24;9m",
                "\x1b[23m",
                "\x1b[27m",
                "\x1b[4:5m",
                "\x1b[4:4;29m",
                "\x1b[4m",
                "\x1b[4:2m",
            )
        );
    }

    /// Verifies: REQ-SHELL-105. Technique: state-transition. Oracle: specification.
    #[test]
    fn bold_and_dim_are_left_only_by_a_reset_of_every_attribute() {
        let _serial = serial();
        let mut out = Outputter::new_buffering();
        let bold_dim = TextStyling {
            bold: true,
            dim: true,
            ..TextStyling::unknown()
        };
        out.set_text_face(TextFace::new(
            Colour::None,
            Colour::None,
            Colour::None,
            bold_dim,
        ));
        // Again: nothing.
        out.set_text_face(TextFace::new(
            Colour::None,
            Colour::None,
            Colour::None,
            bold_dim,
        ));
        out.set_text_face(TextFace::new(
            Colour::None,
            Colour::None,
            Colour::None,
            TextStyling::unknown(),
        ));
        out.reset_text_face();
        assert_eq!(
            String::from_utf8_lossy(out.contents()),
            "\x1b[1;2m\x1b[m\x1b[m"
        );
        // set_color's own: reset first where asked.
        let text = written(|out| {
            out.set_text_face_no_magic(colours(Colour::Named { index: 1 }, Colour::None), true);
        });
        assert_eq!(text, "\x1b[;31m");
    }

    /// Verifies: REQ-SHELL-106. Technique: partition. Oracle: specification.
    #[test]
    fn colours_are_written_as_the_terminal_supports_them() {
        let _serial = serial();
        // A colour of the 6x6x6 cube of xterm's palette, index
        // 16 + 36 * 0 + 6 * 1 + 2.
        let rgb = Colour::Rgb(Colour24 {
            r: 0,
            g: 95,
            b: 135,
        });
        let black = Colour::Rgb(Colour24 { r: 0, g: 0, b: 0 });
        let face = |out: &mut Outputter, fg, bg, underline| {
            out.set_text_face(TextFace::new(fg, bg, underline, TextStyling::unknown()));
        };
        set_colour_support(ColourSupport {
            term_256color: true,
            term_24bit: true,
        });
        assert_eq!(
            written(|out| face(out, rgb, Colour::Named { index: 9 }, rgb)),
            "\x1b[38;2;0;95;135;101;58:2::0:95:135m"
        );
        set_colour_support(ColourSupport {
            term_256color: true,
            term_24bit: false,
        });
        assert_eq!(
            written(|out| face(
                out,
                rgb,
                Colour::Named { index: 3 },
                Colour::Named { index: 200 }
            )),
            "\x1b[38;5;24;43;58:5:200m"
        );
        set_colour_support(ColourSupport {
            term_256color: true,
            term_24bit: true,
        });
        assert_eq!(
            written(|out| {
                face(out, rgb, black, Colour::None);
                face(out, Colour::Normal, black, Colour::None);
            }),
            "\x1b[38;2;0;95;135;48;2;0;0;0m\x1b[39m"
        );
        set_colour_support(ColourSupport::default());
        assert!(!colour_support().term_256color);
        assert_eq!(
            written(|out| face(out, black, Colour::Normal, Colour::Normal)),
            "\x1b[30;49;59m"
        );
    }

    /// Verifies: REQ-SHELL-106. Technique: partition (each kind of colour,
    /// with and without the 256-colour palette). Oracle: specification (a
    /// named colour is drawn by its own index, an RGB colour by the nearest
    /// entry of the palette shown, a special colour by none).
    #[test]
    fn only_named_and_rgb_colours_have_a_palette_index() {
        let _serial = serial();
        let teal = Colour::from_rgb(0, 95, 135);
        set_colour_support(ColourSupport {
            term_256color: true,
            term_24bit: false,
        });
        assert_eq!(palette_index(Colour::Named { index: 200 }), Some(200));
        assert_eq!(palette_index(teal), Some(24));
        assert_eq!(palette_index(Colour::Normal), None);
        set_colour_support(ColourSupport::default());
        // Of the sixteen, cyan (0x008080) is the nearest.
        assert_eq!(palette_index(teal), Some(6));
        assert_eq!(palette_index(Colour::Named { index: 3 }), Some(3));
        assert_eq!(palette_index(Colour::None), None);
    }

    /// Verifies: REQ-SHELL-106. Technique: partition. Oracle: specification.
    #[test]
    fn a_greyscale_terminal_is_written_greys_alone() {
        let _serial = serial();
        set_colour_support(ColourSupport {
            term_256color: true,
            term_24bit: true,
        });
        ONLY_GRAYSCALE.store(true);
        let grey = Colour::Rgb(Colour24 {
            r: 0x80,
            g: 0x80,
            b: 0x80,
        });
        let blue = Colour::Rgb(Colour24 {
            r: 0,
            g: 0,
            b: 0xff,
        });
        let texts = [
            written(|out| out.set_text_face(colours(Colour::Named { index: 4 }, Colour::None))),
            written(|out| out.set_text_face(colours(Colour::Named { index: 8 }, Colour::None))),
            written(|out| out.set_text_face(colours(grey, Colour::None))),
            written(|out| out.set_text_face(colours(blue, Colour::None))),
        ];
        ONLY_GRAYSCALE.store(false);
        set_colour_support(ColourSupport::default());
        // A colour that is no grey is dropped, from the palette or 24-bit.
        assert_eq!(texts, ["", "\x1b[90m", "\x1b[38;2;128;128;128m", ""]);
    }

    /// Verifies: REQ-SHELL-107. Technique: partition. Oracle: specification.
    #[test]
    fn a_foreground_on_its_own_background_is_drawn_black_or_white() {
        let _serial = serial();
        let white = Colour::WHITE;
        let red = Colour::Named { index: 1 };
        assert_eq!(
            written(|out| out.set_text_face(colours(red, red))),
            "\x1b[37;41m"
        );
        assert_eq!(
            written(|out| out.set_text_face(colours(white, white))),
            "\x1b[30;47m"
        );
        // The builtin draws what it is asked.
        assert_eq!(
            written(|out| out.set_text_face_no_magic(colours(red, red), false)),
            "\x1b[31;41m"
        );
    }

    /// Verifies: REQ-SHELL-103. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_best_colour_is_the_first_rgb_where_supported_else_the_first_named() {
        let rgb = Colour::Rgb(Colour24 { r: 1, g: 2, b: 3 });
        let named = Colour::Named { index: 2 };
        let wide = ColourSupport {
            term_256color: true,
            term_24bit: false,
        };
        let narrow = ColourSupport::default();
        assert_eq!(best_colour([].into_iter(), wide), None);
        assert_eq!(best_colour([named, rgb].into_iter(), wide), Some(rgb));
        assert_eq!(best_colour([named, rgb].into_iter(), narrow), Some(named));
        assert_eq!(best_colour([rgb].into_iter(), narrow), Some(rgb));
        assert_eq!(
            best_colour([Colour::Normal, named].into_iter(), narrow),
            Some(named)
        );
        assert_eq!(
            best_colour([Colour::Normal].into_iter(), wide),
            Some(Colour::Normal)
        );
    }

    /// Verifies: REQ-SHELL-105. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_writer_of_a_descriptor_writes_once_its_buffering_ends() {
        let _serial = serial();
        let (reader, writer) = nix::unistd::pipe().expect("a pipe");
        let cell = std::cell::RefCell::new(Outputter::new_from_fd(
            std::os::fd::AsRawFd::as_raw_fd(&writer),
        ));
        {
            let mut buffered = BufferedOutputter::new(&cell);
            buffered.writech('x');
            buffered.write_wstr(L!("yz"));
            buffered.push(b'!');
            assert_eq!(buffered.contents(), b"xyz!");
        }
        assert_eq!(cell.borrow().contents(), b"");
        // Buffering that ends with nothing kept writes nothing.
        cell.borrow_mut().begin_buffering();
        cell.borrow_mut().end_buffering();
        cell.borrow_mut().write_bytes(b"\n");
        drop(cell);
        drop(writer);
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::fs::File::from(reader), &mut text)
            .expect("the pipe is read");
        assert_eq!(text, "xyz!\n");
        // A writer without a descriptor keeps what it is given.
        let mut kept = Outputter::new_buffering();
        kept.contents_mut().extend(b"ab");
        kept.write_command(TerminalCommand::CursorMove(CardinalDirection::Up, 1));
        assert_eq!(kept.take_contents(), b"ab\x1b[1A");
    }

    /// Verifies: REQ-SHELL-105. Technique: partition. Oracle: specification.
    #[test]
    #[should_panic(expected = "buffering ended more often than begun")]
    fn buffering_cannot_end_more_often_than_it_began() {
        Outputter::new_buffering().end_buffering();
    }
}
