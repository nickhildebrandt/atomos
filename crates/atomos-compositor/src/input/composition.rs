// SPDX-License-Identifier: GPL-3.0-or-later

//! The one composer of the seat: the text a key types after dead keys, the
//! compose key and Unicode entry, composed once in the compositor for
//! every client that reads keys by `atomos_keys_v1` -- what GTK's
//! `GtkIMContextSimple` composed in each application before.
//!
//! - **Dead keys and compose sequences** are libxkbcommon's, from the
//!   locale's compose table ([`ComposeTable`]); a sequence pending is shown
//!   as GTK shows it ([`TextComposer::preedit`]): a dead key as its spacing
//!   character, the compose key as a middle dot while nothing is typed
//!   after it. Escape cancels a sequence and Backspace takes back its last
//!   key. A key that breaks a sequence types what was pending followed by
//!   its own text, so that nothing typed is lost: a dead acute and q give
//!   "´q"; a key that can begin a sequence of its own, a second dead key,
//!   begins it.
//! - **Unicode entry** is GTK's: Ctrl+Shift+U, then hexadecimal digits --
//!   a key's digit at any of its levels in any layout, so that it works on
//!   any layout and with Control and Shift still held --, ended by Space,
//!   Return, or Control or Shift let go after a digit, with the code
//!   point's character, or by Escape with nothing; Backspace takes back a
//!   digit, and the entry with none left. A digit past U+10FFFF, and any
//!   other key, is taken and types nothing.
//! - **One composer at a time**: a key with Control, Alt or the logo key
//!   in effect and not consumed passes it untouched, as a shortcut; the
//!   keys an input method takes are never fed to it, and the keys it types
//!   back pass it (the desktop's routing, decision 0222).
//!
//! The composer's state is the seat's: the desktop starts it anew where
//! the keyboard's focus moves, the layout changes, or an input method takes
//! the keyboard ([`TextComposer::reset`]).
//!
//! **Which table.** The locale's own table under libX11's locale data,
//! where it has one, else `en_US.UTF-8`'s, which `compose.dir` names for
//! nearly every other UTF-8 locale (two it names a sibling's for,
//! `el_CY.UTF-8` and `sr_ME.UTF-8`, compose by `en_US.UTF-8`'s here):
//! never `$XCOMPOSEFILE`, `~/.XCompose` or `~/.config/XCompose`, which
//! libxkbcommon's own lookup would read. A file any program of the
//! person's can write is not parsed by C in the compositor, as decision
//! 0222 keeps a client's keymap from being compiled there.
//!
//! **When it is compiled.** The table is found at start, and a file that
//! is missing or too large is said then; it is read and compiled at the
//! first key handed to it, once for the process. A session in which no
//! key needs composing never holds it. Its text is kept as long as the
//! table: freeing a block that large raises the C library's threshold for
//! mapping memory of its own to the block's size, after which the
//! compositor's buffers of up to that size come from the heap, which gives
//! nothing back to the system while anything above them stays in use.

use std::cell::OnceCell;
use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atomos_journal::Priority;
use atomos_journal::message::compositor::COMPOSITOR_COMPOSE_TABLE_UNREAD;
use atomos_wayland_protocols::atomos_keys::server::atomos_keyboard_v1::{Handling, Modifier};
use xkbcommon::xkb;
use xkbcommon::xkb::compose;
use xkbcommon::xkb::keysyms;

use super::keyboard::Resolution;

/// Where libX11's locale data lies, each locale's compose table in a
/// directory of its name.
pub const LOCALE_DATA: &str = "/usr/share/X11/locale";

/// The locale whose table every UTF-8 locale without one of its own
/// composes by, as `compose.dir` names it.
pub const COMMON_LOCALE: &str = "en_US.UTF-8";

/// The most bytes a compose table may have: Debian's largest has about
/// 300 KiB.
pub const TABLE_BYTES: u64 = 4 << 20;

/// The most hexadecimal digits Unicode entry takes, as GTK.
pub const UNICODE_DIGITS: usize = 8;

/// Why no compose table could be had.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The table's file could not be read.
    #[error("the compose table {0} could not be read")]
    Read(PathBuf, #[source] io::Error),
    /// The table's place holds no plain file.
    #[error("the compose table {0} is not a file")]
    Kind(PathBuf),
    /// The table's file is larger than [`TABLE_BYTES`].
    #[error("the compose table {0} is larger than {TABLE_BYTES} bytes")]
    Large(PathBuf),
    /// libxkbcommon compiled no table of the file.
    #[error("libxkbcommon compiled no compose table of {0}")]
    Compile(PathBuf),
}

/// A locale's compose sequences: the file found, compiled by libxkbcommon
/// at the first key handed to it, once for every copy.
#[derive(Clone)]
pub struct ComposeTable {
    path: PathBuf,
    /// The locale directory's name, which libxkbcommon compiles it for.
    directory: String,
    /// The table compiled, none where that failed; empty until a key
    /// needed it.
    compiled: Rc<OnceCell<Option<Compiled>>>,
}

/// A table compiled and the text it was compiled from, kept together (the
/// module's **When it is compiled**).
struct Compiled {
    table: compose::Table,
    _text: Vec<u8>,
}

impl std::fmt::Debug for ComposeTable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ComposeTable")
            .field("path", &self.path)
            .field("compiled", &self.is_compiled())
            .finish_non_exhaustive()
    }
}

/// The name of the directory under the locale data whose table `locale`
/// -- a value of `LC_ALL`, `LC_CTYPE` or `LANG` -- composes by, where it
/// names a UTF-8 locale of its own: its language and territory and
/// `.UTF-8`, the codeset's spelling and any modifier dropped. None for a
/// locale that is not UTF-8 or names more than a language and territory.
#[must_use]
pub fn locale_directory(locale: &str) -> Option<String> {
    let locale = locale.split_once('@').map_or(locale, |(name, _)| name);
    let (name, codeset) = locale.split_once('.')?;
    let utf8 = codeset.eq_ignore_ascii_case("UTF-8") || codeset.eq_ignore_ascii_case("utf8");
    let plain = !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    (utf8 && plain).then(|| format!("{name}.UTF-8"))
}

impl ComposeTable {
    /// The compose table of `locale` under `data` -- [`LOCALE_DATA`] --:
    /// the locale's own where its directory has one, else
    /// [`COMMON_LOCALE`]'s; found, not yet compiled.
    ///
    /// # Errors
    ///
    /// When the table's file cannot be looked at, is no plain file, or is
    /// larger than [`TABLE_BYTES`].
    pub fn for_locale(data: &Path, locale: &str) -> Result<Self, Error> {
        let own = locale_directory(locale)
            .map(|directory| (data.join(&directory).join("Compose"), directory))
            .filter(|(path, _)| path.is_file());
        let (path, directory) = own.unwrap_or_else(|| {
            (
                data.join(COMMON_LOCALE).join("Compose"),
                COMMON_LOCALE.to_owned(),
            )
        });
        let held = std::fs::metadata(&path).map_err(|error| Error::Read(path.clone(), error))?;
        if !held.is_file() {
            return Err(Error::Kind(path));
        }
        if held.len() > TABLE_BYTES {
            return Err(Error::Large(path));
        }
        Ok(Self {
            path,
            directory,
            compiled: Rc::new(OnceCell::new()),
        })
    }

    /// The file it is compiled from.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether a key needed it and libxkbcommon compiled it.
    #[must_use]
    pub fn is_compiled(&self) -> bool {
        matches!(self.compiled.get(), Some(Some(_)))
    }

    /// The table compiled, compiling it where no key needed it before;
    /// none where that failed, which is said to the journal once.
    fn compiled(&self) -> Option<&compose::Table> {
        let compiled = self.compiled.get_or_init(|| {
            self.compile()
                .inspect_err(|error| {
                    atomos_journal::say(
                        Priority::Warning,
                        &COMPOSITOR_COMPOSE_TABLE_UNREAD,
                        format!(
                            "{}, so dead keys and the compose key compose nothing",
                            atomos_error::said(error)
                        ),
                    );
                })
                .ok()
        });
        compiled.as_ref().map(|compiled| &compiled.table)
    }

    /// The file read and compiled.
    fn compile(&self) -> Result<Compiled, Error> {
        let path = &self.path;
        let mut text = Vec::new();
        let file = File::open(path).map_err(|error| Error::Read(path.clone(), error))?;
        file.take(TABLE_BYTES + 1)
            .read_to_end(&mut text)
            .map_err(|error| Error::Read(path.clone(), error))?;
        if text.len() as u64 > TABLE_BYTES {
            return Err(Error::Large(path.clone()));
        }
        // The one context of the compositor's XKB, of the system's data
        // alone (decision 0297, point 2).
        let context = super::keyboard::context();
        // The directory's name holds letters, digits, '_', '.' and '-'
        // alone, never the NUL the binding would refuse with a panic.
        let table = compose::Table::new_from_buffer(
            &context,
            &text,
            &self.directory,
            compose::FORMAT_TEXT_V1,
            compose::COMPILE_NO_FLAGS,
        )
        .map_err(|()| Error::Compile(path.clone()))?;
        Ok(Compiled { table, _text: text })
    }
}

/// The locale the session's text is typed in, as the C library chooses
/// the character type's: `LC_ALL`, else `LC_CTYPE`, else `LANG`, the
/// first set and not empty; `C` where none is.
#[must_use]
pub fn session_locale(variable: impl Fn(&str) -> Option<String>) -> String {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .into_iter()
        .find_map(|name| variable(name).filter(|value| !value.is_empty()))
        .unwrap_or_else(|| String::from("C"))
}

/// What the composer made of a key: its `Debug` says how it is handled and
/// how much it types, never what -- a password's key among them.
#[derive(Clone, PartialEq, Eq)]
pub struct Composed {
    /// Whether the client acts on the key, or the composer took it.
    pub handling: Handling,
    /// What the key types.
    pub text: String,
    /// The composition pending after the key, where the key changed it.
    pub composing: Option<String>,
}

/// The seat's composer: the compose sequence or the Unicode entry
/// pending, and the keys it took.
pub struct TextComposer {
    table: Option<ComposeTable>,
    /// The table's state, made at the first key handed to it.
    state: Option<compose::State>,
    /// The keysyms of the compose sequence pending, as typed.
    sequence: Vec<xkb::Keysym>,
    /// The digits of the Unicode entry pending.
    unicode: Option<String>,
    /// The keys whose presses the composer took: their releases are its.
    taken: Vec<u32>,
}

impl std::fmt::Debug for Composed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Composed")
            .field("handling", &self.handling)
            .field("characters", &self.text.chars().count())
            .field("composing", &self.composing.is_some())
            .finish()
    }
}

impl std::fmt::Debug for TextComposer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TextComposer")
            .field("composes", &self.table.is_some())
            .field("pending", &self.is_pending())
            .finish_non_exhaustive()
    }
}

/// The character `keysym` stands for, where it stands for one.
fn character(keysym: xkb::Keysym) -> Option<char> {
    char::from_u32(xkb::keysym_to_utf32(keysym)).filter(|character| *character != '\0')
}

/// How a dead key is shown while its sequence is pending: its spacing
/// character where Unicode has one, else its combining mark; none for a
/// keysym this names no character of, which [`TextComposer::preedit`]
/// shows as a middle dot.
#[must_use]
pub fn dead_key_shown(keysym: xkb::Keysym) -> Option<char> {
    Some(match keysym.raw() {
        keysyms::KEY_dead_grave => '\u{60}',
        keysyms::KEY_dead_acute => '\u{b4}',
        keysyms::KEY_dead_circumflex => '\u{5e}',
        keysyms::KEY_dead_tilde => '\u{7e}',
        keysyms::KEY_dead_macron => '\u{af}',
        keysyms::KEY_dead_breve => '\u{2d8}',
        keysyms::KEY_dead_abovedot => '\u{2d9}',
        keysyms::KEY_dead_diaeresis => '\u{a8}',
        keysyms::KEY_dead_abovering => '\u{2da}',
        keysyms::KEY_dead_doubleacute => '\u{2dd}',
        keysyms::KEY_dead_caron => '\u{2c7}',
        keysyms::KEY_dead_cedilla => '\u{b8}',
        keysyms::KEY_dead_ogonek => '\u{2db}',
        keysyms::KEY_dead_iota => '\u{37a}',
        keysyms::KEY_dead_voiced_sound => '\u{309b}',
        keysyms::KEY_dead_semivoiced_sound => '\u{309c}',
        keysyms::KEY_dead_belowdot => '\u{323}',
        keysyms::KEY_dead_hook => '\u{309}',
        keysyms::KEY_dead_horn => '\u{31b}',
        keysyms::KEY_dead_stroke => '\u{2f}',
        keysyms::KEY_dead_abovecomma => '\u{313}',
        keysyms::KEY_dead_abovereversedcomma => '\u{314}',
        keysyms::KEY_dead_doublegrave => '\u{30f}',
        keysyms::KEY_dead_belowring => '\u{325}',
        keysyms::KEY_dead_belowmacron => '\u{331}',
        keysyms::KEY_dead_belowcircumflex => '\u{32d}',
        keysyms::KEY_dead_belowtilde => '\u{330}',
        keysyms::KEY_dead_belowbreve => '\u{32e}',
        keysyms::KEY_dead_belowdiaeresis => '\u{324}',
        keysyms::KEY_dead_invertedbreve => '\u{311}',
        keysyms::KEY_dead_belowcomma => '\u{326}',
        keysyms::KEY_dead_currency => '\u{a4}',
        _ => return None,
    })
}

/// The middle dot the compose key is shown as, and any key of a sequence
/// that stands for no character, so that nothing pending is ever shown as
/// nothing.
const COMPOSE_KEY_SHOWN: char = '\u{b7}';

/// Whether `resolution` starts Unicode entry: Control and Shift in effect
/// with the key of the Latin U, neither Alt nor the logo key.
fn starts_unicode(resolution: &Resolution) -> bool {
    let held = resolution.modifiers;
    held.contains(Modifier::CONTROL)
        && held.contains(Modifier::SHIFT)
        && !held.intersects(Modifier::ALT)
        && !held.intersects(Modifier::LOGO)
        && matches!(
            resolution.latin_keysym.raw(),
            keysyms::KEY_u | keysyms::KEY_U
        )
}

/// The text of Unicode entry's `digits`: the character of their code point,
/// none for no digits, a surrogate, or a control character.
fn entered(digits: &str) -> String {
    u32::from_str_radix(digits, 16)
        .ok()
        .and_then(char::from_u32)
        .filter(|character| !character.is_control())
        .map_or_else(String::new, String::from)
}

impl TextComposer {
    /// A composer of `table`'s sequences, or of Unicode entry alone where
    /// there is no table or it cannot be compiled.
    #[must_use]
    pub fn new(table: Option<&ComposeTable>) -> Self {
        Self {
            table: table.cloned(),
            state: None,
            sequence: Vec::new(),
            unicode: None,
            taken: Vec::new(),
        }
    }

    /// Whether a composition is pending.
    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.unicode.is_some() || !self.sequence.is_empty()
    }

    /// The composition pending, as a field shows it: `u` and the digits of
    /// Unicode entry, or each key of the sequence -- a dead key as
    /// [`dead_key_shown`], the compose key as a middle dot where it is the
    /// only key, not the first, or one of several, as GTK shows it, any
    /// other key as its character, and a key of no character as a middle
    /// dot. Empty where none is pending.
    #[must_use]
    pub fn preedit(&self) -> String {
        if let Some(digits) = &self.unicode {
            return format!("u{digits}");
        }
        let composes = |keysym: &&xkb::Keysym| keysym.raw() == keysyms::KEY_Multi_key;
        let compose_keys = self.sequence.iter().filter(composes).count();
        let lone = self.sequence.len() == 1;
        self.sequence
            .iter()
            .enumerate()
            .filter_map(|(index, keysym)| {
                if keysym.raw() == keysyms::KEY_Multi_key {
                    (lone || index > 0 || compose_keys > 1).then_some(COMPOSE_KEY_SHOWN)
                } else {
                    Some(
                        dead_key_shown(*keysym)
                            .or_else(|| character(*keysym))
                            .unwrap_or(COMPOSE_KEY_SHOWN),
                    )
                }
            })
            .collect()
    }

    /// Starts anew: what is pending dropped. Whether anything was.
    pub fn reset(&mut self) -> bool {
        let pending = self.is_pending();
        self.cancel();
        self.unicode = None;
        pending
    }

    /// Forgets the keys it took, whose releases will not come: the
    /// session's keyboards were taken away.
    pub fn forget_keys(&mut self) {
        self.taken.clear();
    }

    /// The key `code`, pressed or released, meaning `resolution`, composed.
    pub fn key(&mut self, code: u32, pressed: bool, resolution: &Resolution) -> Composed {
        if !pressed {
            if let Some(text) = self.unicode_ended_by_release(resolution) {
                return Composed {
                    handling: Handling::Composer,
                    text,
                    composing: Some(String::new()),
                };
            }
            let taken = self.taken.contains(&code);
            self.taken.retain(|held| *held != code);
            return Composed {
                handling: if taken {
                    Handling::Composer
                } else {
                    Handling::Client
                },
                text: String::new(),
                composing: None,
            };
        }
        let before = self.preedit();
        let (handling, text) = self.press(resolution);
        if handling == Handling::Composer && !self.taken.contains(&code) {
            self.taken.push(code);
        }
        let after = self.preedit();
        Composed {
            handling,
            text,
            composing: (after != before).then_some(after),
        }
    }

    /// A press meaning `resolution`: whose it is, and what it types.
    fn press(&mut self, resolution: &Resolution) -> (Handling, String) {
        if resolution.keysym.is_modifier_key() {
            // Shift for a capital, or Control let go: nothing ends.
            return (Handling::Client, String::new());
        }
        if let Some(digits) = self.unicode.take() {
            let (kept, text) = Self::unicode_key(digits, resolution);
            self.unicode = kept;
            return (Handling::Composer, text);
        }
        if starts_unicode(resolution) {
            self.cancel();
            self.unicode = Some(String::new());
            return (Handling::Composer, String::new());
        }
        if resolution.is_shortcut() {
            return (Handling::Client, String::new());
        }
        self.sequence_key(resolution)
    }

    /// Where `resolution` is the release of Control or Shift while Unicode
    /// entry holds digits: its end, as GTK ends it when the keys that began
    /// it are let go. What it types.
    fn unicode_ended_by_release(&mut self, resolution: &Resolution) -> Option<String> {
        let ends = matches!(
            resolution.keysym.raw(),
            keysyms::KEY_Control_L
                | keysyms::KEY_Control_R
                | keysyms::KEY_Shift_L
                | keysyms::KEY_Shift_R
        );
        let digits = self
            .unicode
            .as_ref()
            .filter(|digits| ends && !digits.is_empty())?;
        let text = entered(digits);
        self.unicode = None;
        Some(text)
    }

    /// A key of Unicode entry, whose `digits` were typed so far: a digit,
    /// its end, its cancellation, or a key it refuses. The digits after
    /// it, none where the entry ended, and what it types.
    fn unicode_key(mut digits: String, resolution: &Resolution) -> (Option<String>, String) {
        match resolution.keysym.raw() {
            keysyms::KEY_Escape => return (None, String::new()),
            keysyms::KEY_BackSpace => {
                if digits.pop().is_none() {
                    return (None, String::new());
                }
            }
            keysyms::KEY_space
            | keysyms::KEY_KP_Space
            | keysyms::KEY_Return
            | keysyms::KEY_KP_Enter
            | keysyms::KEY_ISO_Enter => return (None, entered(&digits)),
            _ => {
                if let Some(digit) = resolution.hex_digit {
                    let longer = format!("{digits}{digit}");
                    let within = u32::from_str_radix(&longer, 16)
                        .is_ok_and(|value| value <= u32::from(char::MAX));
                    if longer.len() <= UNICODE_DIGITS && within {
                        digits = longer;
                    }
                }
            }
        }
        (Some(digits), String::new())
    }

    /// A key fed to the compose table, where there is one.
    fn sequence_key(&mut self, resolution: &Resolution) -> (Handling, String) {
        let keysym = resolution.keysym;
        if !self.sequence.is_empty() {
            match keysym.raw() {
                keysyms::KEY_Escape => {
                    self.cancel();
                    return (Handling::Composer, String::new());
                }
                keysyms::KEY_BackSpace => {
                    let _last = self.sequence.pop();
                    self.refeed();
                    return (Handling::Composer, String::new());
                }
                _ => {}
            }
        }
        // No table, or a keysym the table passes over (a modifier's, which
        // never comes this far): the key types its own text.
        let status = self.state().and_then(|state| {
            (state.feed(keysym) == compose::FeedResult::Accepted).then(|| state.status())
        });
        let Some(status) = status else {
            return (Handling::Client, resolution.text.clone());
        };
        match status {
            compose::Status::Composing => {
                self.sequence.push(keysym);
                (Handling::Composer, String::new())
            }
            compose::Status::Composed => {
                // libxkbcommon gives a sequence's keysym's text where it
                // names no string of its own.
                let text = self
                    .state
                    .as_ref()
                    .and_then(compose::State::utf8)
                    .filter(|text| !text.chars().any(char::is_control))
                    .unwrap_or_default();
                self.cancel();
                (Handling::Composer, text)
            }
            compose::Status::Cancelled => {
                let mut text: String = self
                    .sequence
                    .iter()
                    .filter_map(|keysym| match keysym.raw() {
                        keysyms::KEY_Multi_key => None,
                        _ => dead_key_shown(*keysym).or_else(|| character(*keysym)),
                    })
                    .collect();
                self.cancel();
                // The key that broke it begins a sequence of its own where
                // it can, as GTK feeds it anew: a second dead key.
                let begins = self.state.as_mut().is_some_and(|state| {
                    let begins = state.feed(keysym) == compose::FeedResult::Accepted
                        && state.status() == compose::Status::Composing;
                    if !begins {
                        state.reset();
                    }
                    begins
                });
                if begins {
                    self.sequence.push(keysym);
                    return (Handling::Composer, text);
                }
                text.push_str(&resolution.text);
                (Handling::Client, text)
            }
            compose::Status::Nothing => (Handling::Client, resolution.text.clone()),
        }
    }

    /// The table's state, made where none is and the table compiles.
    fn state(&mut self) -> Option<&mut compose::State> {
        if self.state.is_none() {
            self.state = self
                .table
                .as_ref()
                .and_then(ComposeTable::compiled)
                .map(|table| compose::State::new(table, compose::STATE_NO_FLAGS));
        }
        self.state.as_mut()
    }

    /// The compose sequence pending dropped.
    fn cancel(&mut self) {
        self.sequence.clear();
        if let Some(state) = self.state.as_mut() {
            state.reset();
        }
    }

    /// The table's state fed the sequence pending anew, from its start:
    /// what Backspace leaves.
    fn refeed(&mut self) {
        let sequence = &self.sequence;
        self.state.iter_mut().for_each(|state| {
            state.reset();
            for keysym in sequence {
                let _fed = state.feed(*keysym);
            }
        });
    }
}
