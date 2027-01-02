// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vteseq.cc), by Red Hat, Inc., David Herrmann and
// Christian Persch, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vte.cc`, `src/vtedefines.hh`, `src/vteseq.cc`;
//! translated into Rust, OSC 111, OSC 133's `D` and `L` and OSC 666's query
//! departing as the port's page records.
//!
//! Operating system commands: titles, colours, terminal properties,
//! hyperlinks and shell integration (VTE's OSC handler in vteseq.cc, and
//! its palette in vte.cc).
//!
//! An OSC string is `number ; rest`, where the rest may hold more `;`.
//! The window's title (OSC 0 and 2), the working directory and file (OSC 7
//! and 6), the shell's state (OSC 777), the progress (OSC 9;4) and OSC
//! 666's statements are terminal properties ([`crate::termprops`]); the
//! colours are the [`Palette`]; a hyperlink (OSC 8) and the shell
//! integration's mark (OSC 133) go into the attributes new characters
//! take. Nothing a program wrote is ever written back: a colour query is
//! answered with the colour, OSC 666's query with an empty statement, and
//! the title never.

use super::State;
use super::settings::BIDI_FLAG_ALL;
use crate::cell::{
    BOLD_FOREGROUND, CURSOR_BACKGROUND, CURSOR_FOREGROUND, DEFAULT_BACKGROUND, DEFAULT_FOREGROUND,
    HIGHLIGHT_BACKGROUND, HIGHLIGHT_FOREGROUND, PALETTE_SIZE, ShellIntegration,
};
use crate::colour::{OscColourIndex, OscColourSequence, Rgb};
use crate::parser::{OperatingSystemCommand, Reply, Sequence, Token, Tokeniser};
use crate::termprops::{self, Change, Id, Kind, MAX_STRING_CHARACTERS, Registry, Value};

/// The longest URI of a hyperlink, in bytes (VTE's
/// `VTE_HYPERLINK_URI_LENGTH_MAX`, the length Internet Explorer took).
pub(crate) const HYPERLINK_URI_LENGTH_MAX: usize = 2083;

/// The longest id of a hyperlink, in bytes (VTE's
/// `VTE_HYPERLINK_ID_LENGTH_MAX`).
const HYPERLINK_ID_LENGTH_MAX: usize = 250;

/// The longest title OSC 0 and 2 set, in bytes; a longer one resets the
/// title (VTE's `TermpropInfo::k_max_string_len`, compared with the
/// string's bytes).
const TITLE_LENGTH_MAX: usize = MAX_STRING_CHARACTERS;

/// The 256 indexed colours, those RIS resets (VTE's `VTE_DEFAULT_FG`).
const INDEXED_COLOURS: u32 = 256;

/// A progress' state, as OSC 9;4 sets `vte.progress.hint` (VTE's
/// `VTE_PROGRESS_HINT_ACTIVE`).
const PROGRESS_HINT_ACTIVE: i64 = 1;

/// A progress aborted by an error (VTE's `VTE_PROGRESS_HINT_ERROR`).
const PROGRESS_HINT_ERROR: i64 = 2;

/// A progress of no known end (VTE's `VTE_PROGRESS_HINT_INDETERMINATE`).
const PROGRESS_HINT_INDETERMINATE: i64 = 3;

/// A progress paused (VTE's `VTE_PROGRESS_HINT_PAUSED`).
const PROGRESS_HINT_PAUSED: i64 = 4;

/// Who set a colour (VTE's `ColorSource`): a control function's colour
/// wins over the view's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// A control function, OSC 4, 5 and 10 to 19.
    Escape,
    /// The view.
    Api,
}

/// One colour of the palette as each source set it (VTE's
/// `VtePaletteColor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Entry {
    /// The colour a control function set, if any.
    escape: Option<Rgb>,
    /// The colour the view set, if any.
    api: Option<Rgb>,
}

impl Entry {
    /// The colour `source` set.
    const fn source_mut(&mut self, source: Source) -> &mut Option<Rgb> {
        match source {
            Source::Escape => &mut self.escape,
            Source::Api => &mut self.api,
        }
    }
}

/// The colours: the palette's 256 and the special ones, as the view set
/// them and as OSC set them over (VTE's `m_palette`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Palette {
    /// Each colour, by its index ([`crate::cell::DEFAULT_FOREGROUND`] and
    /// the special ones after the 256).
    entries: [Entry; PALETTE_SIZE],
}

impl Default for Palette {
    /// VTE's default palette, set by the view, none by OSC (VTE's
    /// `set_colors_default`).
    fn default() -> Self {
        let mut palette = Self {
            entries: [Entry::default(); PALETTE_SIZE],
        };
        palette.set_colours(None, None, &[]);
        palette
    }
}

impl Palette {
    /// The colour of `index` in use: OSC's over the view's; `None` for a
    /// special colour neither set, and for an index past the palette
    /// (VTE's `get_color`).
    #[must_use]
    pub fn colour(&self, index: u32) -> Option<Rgb> {
        let entry = self.entry(index)?;
        entry.escape.or(entry.api)
    }

    /// The colour of `index` OSC set, if any.
    #[must_use]
    pub fn escape_colour(&self, index: u32) -> Option<Rgb> {
        self.entry(index)?.escape
    }

    /// Sets the view's colour of `index`; whether it changed (VTE's
    /// `set_color` of the API source).
    pub fn set_api_colour(&mut self, index: u32, colour: Rgb) -> bool {
        self.set(index, Source::Api, colour)
    }

    /// Unsets the view's colour of `index`; whether it was set (VTE's
    /// `reset_color` of the API source).
    pub fn reset_api_colour(&mut self, index: u32) -> bool {
        self.reset(index, Source::Api)
    }

    /// Sets the view's colours (VTE's `set_colors`): the 256 indexed ones
    /// from `palette` as far as it reaches, and VTE's defaults past it --
    /// the 16 of the eight colours and their bright twins, the cube of six
    /// a component, and 24 greys; the default foreground `foreground`, or
    /// `palette`'s colour 7 if it holds eight, or VTE's grey; the default
    /// background `background`, or `palette`'s colour 0, or black; the
    /// other special colours unset.
    pub fn set_colours(
        &mut self,
        foreground: Option<Rgb>,
        background: Option<Rgb>,
        palette: &[Rgb],
    ) {
        let foreground = foreground.or_else(|| palette.get(7).copied());
        let background =
            background.or_else(|| palette.first().copied().filter(|_| palette.len() >= 8));
        for index in (0_u32..).take(PALETTE_SIZE) {
            let mut colour = default_colour(index, foreground, background);
            if index < INDEXED_COLOURS
                && let Some(given) = usize::try_from(index).ok().and_then(|at| palette.get(at))
            {
                colour = Some(*given);
            }
            if let Some(colour) = colour {
                self.set(index, Source::Api, colour);
            } else {
                self.reset(index, Source::Api);
            }
        }
    }

    /// Forgets the colours OSC set among the 256 indexed ones, as RIS
    /// does; the special ones stay, as xterm keeps them.
    pub(crate) fn reset_escape_colours(&mut self) {
        for index in 0..INDEXED_COLOURS {
            self.reset(index, Source::Escape);
        }
    }

    /// The colour of `index`, if the palette holds one.
    fn entry(&self, index: u32) -> Option<&Entry> {
        self.entries.get(usize::try_from(index).ok()?)
    }

    /// Sets the colour of `index` `source` set; whether it changed (VTE's
    /// `set_color`).
    fn set(&mut self, index: u32, source: Source, colour: Rgb) -> bool {
        let Some(entry) = usize::try_from(index)
            .ok()
            .and_then(|at| self.entries.get_mut(at))
        else {
            return false;
        };
        let slot = entry.source_mut(source);
        if *slot == Some(colour) {
            return false;
        }
        *slot = Some(colour);
        true
    }

    /// Unsets the colour of `index` `source` set; whether it was set
    /// (VTE's `reset_color`).
    fn reset(&mut self, index: u32, source: Source) -> bool {
        usize::try_from(index)
            .ok()
            .and_then(|at| self.entries.get_mut(at))
            .and_then(|entry| entry.source_mut(source).take())
            .is_some()
    }
}

/// VTE's default colour of `index`, with the default foreground and
/// background given (the loop of VTE's `set_colors`).
pub(super) fn default_colour(
    index: u32,
    foreground: Option<Rgb>,
    background: Option<Rgb>,
) -> Option<Rgb> {
    let grey = |value: u16| Rgb {
        red: value,
        green: value,
        blue: value,
    };
    match index {
        0..16 => {
            let component = |bit: u32| {
                let base = if index & bit == 0 { 0 } else { 0xc000 };
                if index > 7 { base + 0x3fff } else { base }
            };
            Some(Rgb {
                red: component(1),
                green: component(2),
                blue: component(4),
            })
        }
        16..232 => {
            let cube = index - 16;
            let level = |step: u32| {
                let value = if step == 0 { 0 } else { step * 40 + 55 };
                u16::try_from(value | (value << 8)).unwrap_or(u16::MAX)
            };
            Some(Rgb {
                red: level(cube / 36),
                green: level((cube / 6) % 6),
                blue: level(cube % 6),
            })
        }
        232..256 => {
            let shade = 8 + (index - 232) * 10;
            Some(grey(
                u16::try_from(shade | (shade << 8)).unwrap_or(u16::MAX),
            ))
        }
        DEFAULT_BACKGROUND => Some(background.unwrap_or_default()),
        DEFAULT_FOREGROUND => Some(foreground.unwrap_or(grey(0xc000))),
        _ => None,
    }
}

/// The terminal properties' values (VTE's `m_termprop_values` and
/// `m_termprops_dirty`), over the registry of the built-in ones and those
/// installed, at most [`termprops::MAX_PROPERTIES`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Properties {
    /// The values and which changed.
    store: termprops::Properties,
}

impl Properties {
    /// The properties of `registry`, each without value.
    #[must_use]
    pub fn new(registry: Registry) -> Self {
        Self {
            store: termprops::Properties::new(registry),
        }
    }

    /// The registry.
    #[must_use]
    pub const fn registry(&self) -> &Registry {
        self.store.registry()
    }

    /// The value of the property `id`, if it has one.
    #[must_use]
    pub fn value(&self, id: Id) -> Option<&Value> {
        self.store.value(id)
    }

    /// The value of the property of the name or alias `name`, if it has
    /// one.
    #[must_use]
    pub fn value_of(&self, name: &str) -> Option<&Value> {
        self.store.value(self.store.registry().find(name)?.id())
    }

    /// Whether the property `id` changed, or a property of no value was
    /// signalled, since the changes were last taken.
    #[must_use]
    pub fn is_dirty(&self, id: Id) -> bool {
        self.store.is_dirty(id)
    }

    /// The properties changed since last taken, each with its value; an
    /// ephemeral one loses its value then (VTE's `emit_pending_signals`).
    pub fn take_changes(&mut self) -> Vec<Change> {
        self.store.take_changes()
    }

    /// Every property back unset (VTE's `reset_termprops`).
    pub(crate) fn reset(&mut self) {
        self.store.reset_all();
    }
}

/// The tokens of an OSC string and the one at hand (VTE's
/// `StringTokeniser::const_iterator`); none past the last.
#[derive(Debug, Clone)]
struct Tokens<'a> {
    /// The tokens after the one at hand.
    tokeniser: Tokeniser<'a>,
    /// The token at hand.
    current: Option<Token<'a>>,
}

impl<'a> Tokens<'a> {
    /// The tokens of `string` between `;`, at the first.
    fn new(string: &'a str) -> Self {
        let mut tokeniser = Tokeniser::new(string, ';');
        let current = tokeniser.next();
        Self { tokeniser, current }
    }

    /// The token at hand.
    const fn current(&self) -> Option<Token<'a>> {
        self.current
    }

    /// Moves on to the next token.
    fn advance(&mut self) {
        self.current = self.tokeniser.next();
    }

    /// The string from the token at hand to the end; empty past the last
    /// (VTE's `string_remaining`, and `size_remaining` as its length).
    fn remaining(&self) -> &'a str {
        self.current.map_or("", |token| token.remaining())
    }
}

impl State {
    /// OSC, operating system command (ECMA-48 8.3.89; xterm): `number ;
    /// rest`. A string that does not start with a number of at most 16
    /// bits is ignored; no number at all is OSC 0.
    pub(super) fn osc(&mut self, sequence: &Sequence) {
        let string = sequence.string_utf8();
        let mut tokens = Tokens::new(&string);
        let Some(osc) = tokens.current().and_then(|token| token.number()) else {
            return;
        };
        tokens.advance();
        if osc == -1 {
            self.set_window_title_from(&tokens);
            return;
        }
        let Some(command) = OperatingSystemCommand::from_number(osc) else {
            return;
        };
        self.osc_command(sequence, command, osc, &mut tokens);
    }

    /// Carries out the command `command`, of the number `osc`, on the
    /// tokens after its number (the switch of VTE's `OSC`). The icon's
    /// title, X properties, the mouse's and Tektronix' colours, fonts,
    /// the selection and the other commands VTE knows and ignores are
    /// ignored.
    fn osc_command(
        &mut self,
        sequence: &Sequence,
        command: OperatingSystemCommand,
        osc: i32,
        tokens: &mut Tokens<'_>,
    ) {
        use OperatingSystemCommand as Osc;
        match command {
            Osc::Vtecwf => self.set_termprop_uri(tokens, Id::CURRENT_FILE),
            Osc::Vtecwd => self.set_termprop_uri(tokens, Id::CURRENT_DIRECTORY),
            Osc::Vtehyper => self.set_current_hyperlink(tokens),
            Osc::Iterm2ShellIntegration => self.set_current_shell_integration_mode(tokens),
            Osc::XtermSetWindowAndIconTitle | Osc::XtermSetWindowTitle => {
                self.set_window_title_from(tokens);
            }
            Osc::XtermSetColour => {
                self.set_colour(sequence, tokens, OscColourSequence::XtermColour, osc);
            }
            Osc::XtermSetColourSpecial => {
                self.set_colour(sequence, tokens, OscColourSequence::XtermSpecialColour, osc);
            }
            Osc::XtermSetColourTextFg => {
                self.set_special_colour(sequence, tokens, DEFAULT_FOREGROUND, osc);
            }
            Osc::XtermSetColourTextBg => {
                self.set_special_colour(sequence, tokens, DEFAULT_BACKGROUND, osc);
            }
            Osc::XtermSetColourCursorBg => {
                self.set_special_colour(sequence, tokens, CURSOR_BACKGROUND, osc);
            }
            Osc::XtermSetColourHighlightBg => {
                self.set_special_colour(sequence, tokens, HIGHLIGHT_BACKGROUND, osc);
            }
            Osc::XtermSetColourHighlightFg => {
                self.set_special_colour(sequence, tokens, HIGHLIGHT_FOREGROUND, osc);
            }
            Osc::XtermResetColour => self.reset_colour(tokens, OscColourSequence::XtermColour),
            Osc::XtermResetColourSpecial => {
                self.reset_colour(tokens, OscColourSequence::XtermSpecialColour);
            }
            Osc::XtermResetColourTextFg => self.reset_palette_colour(DEFAULT_FOREGROUND),
            // VTE 0.80.1 resets the foreground here; VTE after it the
            // background, as xterm does.
            Osc::XtermResetColourTextBg => self.reset_palette_colour(DEFAULT_BACKGROUND),
            Osc::XtermResetColourCursorBg => self.reset_palette_colour(CURSOR_BACKGROUND),
            Osc::XtermResetColourHighlightBg => self.reset_palette_colour(HIGHLIGHT_BACKGROUND),
            Osc::XtermResetColourHighlightFg => self.reset_palette_colour(HIGHLIGHT_FOREGROUND),
            Osc::VteTermprop => self.vte_termprop(sequence, tokens),
            Osc::UrxvtExtension => self.urxvt_extension(tokens),
            Osc::ConemuExtension => self.conemu_extension(sequence, tokens),
            _ => {}
        }
    }

    /// Sets the window's title, the property `xterm.title`, to the rest of
    /// the string (OSC 0 and 2; the icon's title is not kept); none, or one
    /// longer than 1024 bytes (`TITLE_LENGTH_MAX`), resets it. The title is
    /// never written back to the program.
    fn set_window_title_from(&mut self, tokens: &Tokens<'_>) {
        match tokens.current() {
            Some(token) if token.remaining().len() <= TITLE_LENGTH_MAX => {
                let title = token.remaining();
                let same = matches!(
                    self.properties.store.value(Id::XTERM_TITLE),
                    Some(Value::String(old)) if old == title
                );
                if !same {
                    self.set_window_title(title.to_owned());
                }
            }
            _ => {
                self.properties.store.reset(Id::XTERM_TITLE);
                self.window_title.clear();
                self.changes.properties = true;
                self.changes.title = true;
            }
        }
    }

    /// Sets the window's title to `title`: the property `xterm.title` and
    /// the title, the change told; as OSC 0 and 2 set a new one, and as
    /// XTWINOPS 23 pops one (VTE's `XTERM_WM_TITLE_STACK_POP`).
    pub(crate) fn set_window_title(&mut self, title: String) {
        self.properties
            .store
            .set(Id::XTERM_TITLE, Value::String(title.clone()));
        self.window_title = title;
        self.changes.properties = true;
        self.changes.title = true;
    }

    /// Sets or queries the colours each pair of tokens names, a number and
    /// a colour or `?` (OSC 4 and 5; VTE's `set_color`). A pair whose
    /// number is no number is skipped, as is one that names no colour.
    fn set_colour(
        &mut self,
        sequence: &Sequence,
        tokens: &mut Tokens<'_>,
        kind: OscColourSequence,
        osc: i32,
    ) {
        while let Some(token) = tokens.current() {
            let value = token.number();
            tokens.advance();
            let Some(colour) = tokens.current() else {
                break;
            };
            if let Some(value) = value
                && let Some(index) = OscColourIndex::from_sequence(kind, value)
            {
                self.set_colour_index(sequence, colour.text(), Some(value), index, osc);
            }
            tokens.advance();
        }
    }

    /// Sets the colour `index` to the colour `text` writes, if it is of
    /// the palette; or, for `?`, reports it: `osc ; number ; rgb:...`, or
    /// without the number for a special colour (VTE's `set_color_index`).
    fn set_colour_index(
        &mut self,
        sequence: &Sequence,
        text: &str,
        number: Option<i32>,
        index: OscColourIndex,
        osc: i32,
    ) {
        if text == "?" {
            let colour = self.resolve_reported_colour(index).unwrap_or_default();
            let report = match number {
                Some(number) => format!("{osc};{number};{}", colour.report()),
                None => format!("{osc};{}", colour.report()),
            };
            self.reply_with_string(sequence, Reply::Osc, &[], &report);
        } else if let OscColourIndex::Palette(palette_index) = index
            && let Ok(colour) = text.parse::<Rgb>()
        {
            self.set_palette_colour(palette_index, colour);
        }
    }

    /// The colour a query of `index` reports: its own if set, else its
    /// fallback's (VTE's `resolve_reported_color`).
    fn resolve_reported_colour(&self, index: OscColourIndex) -> Option<Rgb> {
        if let OscColourIndex::Palette(palette_index) = index
            && let Some(colour) = self.palette.colour(palette_index)
        {
            return Some(colour);
        }
        self.palette.colour(index.fallback_palette_index()?)
    }

    /// Sets or queries the special colour `index` by the token at hand
    /// (OSC 10 to 19; VTE's `set_special_color`): only the first, where
    /// xterm takes the next special colours from the tokens after it.
    fn set_special_colour(
        &mut self,
        sequence: &Sequence,
        tokens: &Tokens<'_>,
        index: u32,
        osc: i32,
    ) {
        let Some(token) = tokens.current() else {
            return;
        };
        self.set_colour_index(
            sequence,
            token.text(),
            None,
            OscColourIndex::Palette(index),
            osc,
        );
    }

    /// Resets the colours OSC set that the tokens name (OSC 104 and 105;
    /// VTE's `reset_color`); none named resets all 256 for OSC 104, and
    /// for both the bold colour.
    fn reset_colour(&mut self, tokens: &mut Tokens<'_>, kind: OscColourSequence) {
        if tokens.remaining().is_empty() {
            if kind == OscColourSequence::XtermColour {
                for index in 0..INDEXED_COLOURS {
                    self.reset_palette_colour(index);
                }
            }
            self.reset_palette_colour(BOLD_FOREGROUND);
            // Underline, blink, reverse and italic here if ever kept.
            return;
        }
        while let Some(token) = tokens.current() {
            if let Some(value) = token.number()
                && let Some(OscColourIndex::Palette(index)) =
                    OscColourIndex::from_sequence(kind, value)
            {
                self.reset_palette_colour(index);
            }
            tokens.advance();
        }
    }

    /// Sets the colour of `index` as OSC sets it, and redraws (VTE's
    /// `set_color` of the escape source).
    fn set_palette_colour(&mut self, index: u32, colour: Rgb) {
        if self.palette.set(index, Source::Escape, colour) {
            self.invalidate_colour(index);
        }
    }

    /// Unsets the colour of `index` OSC set, and redraws (VTE's
    /// `reset_color` of the escape source).
    fn reset_palette_colour(&mut self, index: u32) {
        if self.palette.reset(index, Source::Escape) {
            self.invalidate_colour(index);
        }
    }

    /// Redraws what the colour of `index` paints: the cursor for the
    /// cursor's colours, told as a change of its look, since the cursor is
    /// no part of a shown row; else every row (VTE's realised
    /// `set_color`, which draws the cursor's row again).
    fn invalidate_colour(&mut self, index: u32) {
        if index == CURSOR_BACKGROUND || index == CURSOR_FOREGROUND {
            self.changes.cursor = true;
        } else {
            self.invalidate_all();
        }
    }

    /// Sets the property `id`, of type URI, to the `file:` URI the rest of
    /// the string writes (OSC 7, `vte.cwd`, and OSC 6, `vte.cwf`; VTE's
    /// `set_termprop_uri`): none resets it; a URI not of `file:`, or none
    /// read, resets it too.
    fn set_termprop_uri(&mut self, tokens: &Tokens<'_>, id: Id) {
        if self.properties.store.set_file_uri(id, tokens.remaining()) {
            self.changes.properties = true;
        }
    }

    /// Sets the hyperlink new characters take (OSC 8 ; params ; URI; VTE's
    /// `set_current_hyperlink`, after Egmont Koblinger's proposal): the
    /// `id=` of the parameters, separated by `:`, or a new id of its own
    /// that no explicit one can equal; an empty URI, or one longer than
    /// 2083 bytes (`HYPERLINK_URI_LENGTH_MAX`), ends the hyperlink. Ignored
    /// unless hyperlinks are allowed.
    fn set_current_hyperlink(&mut self, tokens: &mut Tokens<'_>) {
        let Some(parameters) = tokens.current() else {
            return;
        };
        if !self.allow_hyperlink {
            return;
        }
        // The hyperlink as the ring keeps it: "id;uri".
        let mut hyperlink = String::new();
        for parameter in Tokeniser::new(parameters.text(), ':') {
            let text = parameter.text();
            let Some(id) = text.strip_prefix("id=") else {
                continue;
            };
            // An overlong id is ignored.
            if id.len() <= HYPERLINK_ID_LENGTH_MAX {
                hyperlink.push_str(id);
            }
            break;
        }
        if hyperlink.is_empty() {
            // The colon keeps the id made from clashing with a given one.
            hyperlink = format!(":{}", self.hyperlink_auto_id);
            self.hyperlink_auto_id = self.hyperlink_auto_id.wrapping_add(1);
        }
        tokens.advance();
        if tokens.current().is_none() {
            return;
        }
        let uri = tokens.remaining();
        let index = if !uri.is_empty() && uri.len() <= HYPERLINK_URI_LENGTH_MAX {
            hyperlink.push(';');
            hyperlink.push_str(uri);
            self.screen_mut().ring.hyperlink_index(&hyperlink)
        } else {
            // None; the hyperlink current until now may be collected.
            self.screen_mut().ring.hyperlink_index("")
        };
        self.defaults.attr.hyperlink = index;
    }

    /// Marks what new characters are by the shell integration's token
    /// (OSC 133; `FinalTerm`'s and iTerm2's; VTE's
    /// `set_current_shell_integration_mode`): `A` the prompt, `B` the
    /// command, `C` the command's output; `L` makes the prompt start a
    /// paragraph of its own. `D` ends a command, and records its exit
    /// status as `vte.shell.postexec` (an addition past VTE 0.80.1).
    fn set_current_shell_integration_mode(&mut self, tokens: &mut Tokens<'_>) {
        let Some(token) = tokens.current() else {
            return;
        };
        if token.remaining().is_empty() {
            return;
        }
        match token.text() {
            "A" => self
                .defaults
                .attr
                .set_shell_integration(ShellIntegration::Prompt),
            "B" => self
                .defaults
                .attr
                .set_shell_integration(ShellIntegration::Command),
            "C" => self
                .defaults
                .attr
                .set_shell_integration(ShellIntegration::Output),
            // This deliberately starts no other mode.
            "D" => {
                tokens.advance();
                self.record_exit_status(tokens);
            }
            "L" => self.start_prompt_paragraph(),
            _ => {}
        }
    }

    /// Records the exit status the token at hand writes, a decimal number
    /// of at most 64 bits, as `vte.shell.postexec`, the property VTE 0.80.1
    /// keeps for it, ephemeral, and sets only by OSC 666 (OSC 133 ; D ;
    /// status, an addition past VTE 0.80.1, which ignores D's status).
    /// No status, or one that is no such number, records nothing.
    fn record_exit_status(&mut self, tokens: &Tokens<'_>) {
        let Some(token) = tokens.current() else {
            return;
        };
        if let Some(status) = termprops::parse_value(Kind::Uint, token.text())
            && self.properties.store.set(Id::SHELL_POSTEXEC, status)
        {
            self.changes.properties = true;
        }
    }

    /// Moves the cursor down to the start of a paragraph: carriage return
    /// and line feed until it stands in the first column after a hard wrap
    /// (OSC 133 ; L; vte issue 2681). VTE loops forever where the cursor
    /// stands below restricted margins on the last row after a soft wrap,
    /// as the cursor cannot move; this stops after a screen of rows.
    fn start_prompt_paragraph(&mut self) {
        let mut rows = self.row_count.saturating_add(1);
        while rows > 0
            && (self.screen().cursor.col > 0
                || self
                    .find_row_data(self.screen().cursor.row - 1)
                    .is_some_and(|row| row.soft_wrapped))
        {
            rows -= 1;
            self.set_cursor_column(0);
            self.cursor_down_with_scrolling(true);
        }
        self.maybe_apply_bidi_attributes(BIDI_FLAG_ALL);
    }

    /// Carries out each statement of OSC 666, VTE's own (VTE's
    /// `vte_termprop` and `parse_termprop`): sets, resets, signals and
    /// queries terminal properties. Being new, it is taken only terminated
    /// by ST, never by BEL. A query is answered once, with an empty
    /// statement, for what comes after it; VTE's debug build answering
    /// each query under test is not kept.
    fn vte_termprop(&mut self, sequence: &Sequence, tokens: &mut Tokens<'_>) {
        if sequence.is_st_bel() {
            return;
        }
        let mut applied = termprops::Applied::default();
        while let Some(token) = tokens.current() {
            applied = applied.and(self.properties.store.statement(token.text()));
            tokens.advance();
        }
        if applied.changed {
            // Told with the other changes, not at once (vte issue 2125).
            self.changes.properties = true;
        }
        if applied.queried {
            let number = OperatingSystemCommand::VteTermprop.number();
            self.reply_with_string(sequence, Reply::Osc, &[], &number.to_string());
        }
    }

    /// rxvt-unicode's extension (OSC 777; VTE's `urxvt_extension`), if
    /// enabled (`enable-legacy-osc777`, off by default): `precmd` and `preexec` signal the shell's state;
    /// `notify;Command completed` would signal `vte.shell.postexec`, which
    /// is of a value and so is not signalled, as in VTE; `container;push;
    /// name;runtime;uid` sets the container, `container;pop` resets it.
    fn urxvt_extension(&mut self, tokens: &mut Tokens<'_>) {
        if !self.enable_legacy_osc777 {
            return;
        }
        let Some(command) = tokens.current() else {
            return;
        };
        match command.text() {
            "precmd" => self.maybe_set_termprop_void(Id::SHELL_PRECMD),
            "preexec" => self.maybe_set_termprop_void(Id::SHELL_PREEXEC),
            "notify" => {
                tokens.advance();
                if tokens
                    .current()
                    .is_some_and(|token| token.text() == "Command completed")
                {
                    self.maybe_set_termprop_void(Id::SHELL_POSTEXEC);
                }
            }
            "container" => self.urxvt_container(tokens),
            _ => {}
        }
    }

    /// OSC 777's `container`: `push` or `pop` resets the container's
    /// properties, so that an incomplete `push` leaves none inconsistent,
    /// and `push` then sets those given (there is no stack of values any
    /// more).
    fn urxvt_container(&mut self, tokens: &mut Tokens<'_>) {
        tokens.advance();
        let Some(subcommand) = tokens.current() else {
            return;
        };
        let push = match subcommand.text() {
            "push" => true,
            "pop" => false,
            _ => return,
        };
        self.maybe_reset_termprop(Id::CONTAINER_NAME);
        self.maybe_reset_termprop(Id::CONTAINER_RUNTIME);
        self.maybe_reset_termprop(Id::CONTAINER_UID);
        if !push {
            return;
        }
        tokens.advance();
        let Some(name) = tokens.current() else {
            return;
        };
        self.maybe_set_termprop(Id::CONTAINER_NAME, Value::String(name.text().to_owned()));
        tokens.advance();
        let Some(runtime) = tokens.current() else {
            return;
        };
        self.maybe_set_termprop(
            Id::CONTAINER_RUNTIME,
            Value::String(runtime.text().to_owned()),
        );
        tokens.advance();
        let Some(uid) = tokens.current() else {
            return;
        };
        if let Some(value) = termprops::parse_value(Kind::Uint, uid.text()) {
            self.maybe_set_termprop(Id::CONTAINER_UID, value);
        }
    }

    /// `ConEmu`'s extension (OSC 9; VTE's `conemu_extension`): only 9;4,
    /// the progress, which sets `vte.progress.hint` and
    /// `vte.progress.value`: state 0 resets them, 1 running, 2 error, 3
    /// indeterminate, 4 paused, each with its value from 0. Though `ConEmu`
    /// takes BEL, it is new elsewhere and so taken only terminated by ST.
    /// An empty value is VTE's default -1, which it keeps as the largest
    /// unsigned value.
    fn conemu_extension(&mut self, sequence: &Sequence, tokens: &mut Tokens<'_>) {
        if sequence.is_st_bel() {
            return;
        }
        let Some(subfunction) = tokens.current() else {
            return;
        };
        tokens.advance();
        if subfunction.number().unwrap_or(0) != 4 {
            return;
        }
        let state = tokens.current().map_or(Some(0), |token| token.number());
        if tokens.current().is_some() {
            tokens.advance();
        }
        let value = tokens
            .current()
            .map_or(0, |token| token.number().unwrap_or(0));
        // VTE's uint64_t of an int: -1 is the largest value.
        let value = u64::try_from(value).unwrap_or(u64::MAX);
        let (hint, value) = match state.unwrap_or(0) {
            0 => {
                self.maybe_reset_termprop(Id::PROGRESS_HINT);
                self.maybe_reset_termprop(Id::PROGRESS_VALUE);
                return;
            }
            1 => (PROGRESS_HINT_ACTIVE, value),
            2 => (PROGRESS_HINT_ERROR, value),
            3 => (PROGRESS_HINT_INDETERMINATE, 0),
            4 => (PROGRESS_HINT_PAUSED, value),
            // 5 and 6, a long run's start and end, are not carried out.
            _ => return,
        };
        self.maybe_set_termprop(Id::PROGRESS_HINT, Value::Int(hint));
        self.maybe_set_termprop(Id::PROGRESS_VALUE, Value::Uint(value));
    }

    /// Signals the property `id` of no value; nothing for one of a value
    /// (VTE's `maybe_set_termprop_void`).
    fn maybe_set_termprop_void(&mut self, id: Id) {
        if self.properties.store.signal(id, true) {
            self.changes.properties = true;
        }
    }

    /// Sets the property `id` to `value` where it differs (VTE's
    /// `maybe_set_termprop`).
    fn maybe_set_termprop(&mut self, id: Id, value: Value) {
        if self.properties.store.set(id, value) {
            self.changes.properties = true;
        }
    }

    /// Resets the property `id` where it has a value (VTE's
    /// `maybe_reset_termprop`).
    fn maybe_reset_termprop(&mut self, id: Id) {
        if self.properties.store.reset(id) {
            self.changes.properties = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::terminal::Terminal;

    /// A terminal of 80 columns and 24 rows that keeps hyperlinks.
    fn hyperlinked() -> Terminal {
        let mut terminal = Terminal::new(80, 24, 100);
        terminal.set_allow_hyperlink(true);
        terminal
    }

    /// The hyperlink, `id;uri`, as the pool keeps it, of the cell at `row`
    /// and `col`; empty for none. The pool's index is the crate's own, so
    /// the test that reads the ids OSC 8 makes stands here.
    fn hyperlink_at(terminal: &Terminal, row: i64, col: i64) -> String {
        let index = terminal
            .cell(row, col)
            .map_or(0, |cell| cell.attr.hyperlink);
        terminal.screen().ring.hyperlink(index).to_owned()
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition, boundary. Oracle: VTE
    /// 0.80.1's vteseq.cc (`set_current_hyperlink`: off unless allowed; an id
    /// of up to 250 bytes, else one made `:n`; a URI of 1 to 2083 bytes, its
    /// `;` kept; an empty one ends the link) and ring.cc's pool.
    #[test]
    fn osc_8_sets_hyperlinks_within_vtes_bounds() {
        let mut terminal = Terminal::new(80, 24, 100);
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
}
