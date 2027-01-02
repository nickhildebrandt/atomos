// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/termprops.hh; src/uuid.cc and src/uuid.hh, their
// reading of a UUID; src/vteseq.cc's parse_termprop and set_termprop_uri;
// src/vteinternal.hh's reset_termprop; src/vte.cc's emit_pending_signals, its
// termprops; src/vtegtk.cc's built-in termprops, vte_install_termprop and
// vte_install_termprop_alias; src/vtedefines.hh's VTE_MAX_TERMPROP_NUM;
// src/vte/vteglobals.h, the names of the built-in termprops), by Christian
// Persch and the other authors VTE names, under the LGPL-3.0-or-later,
// conveyed under the GPL-3.0-or-later as section 2 of the LGPL lets; the
// notice is in this crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/termprops.hh`, `src/uuid.cc`, `src/uuid.hh`,
//! `src/vte.cc`, `src/vte/vteglobals.h`, `src/vtedefines.hh`,
//! `src/vtegtk.cc`, `src/vteinternal.hh`, `src/vteseq.cc`; translated into
//! Rust, with atomos's one base64 and URI readers and the 256 properties
//! enforced.
//!
//! The terminal's properties (VTE's termprops): named values a program
//! sets, resets, signals and queries by OSC 666, and the terminal sets by
//! its other control functions -- the title by OSC 0 and 2, the working
//! directory and file by OSC 7 and 6, the shell's state and the container
//! by OSC 777, the progress by OSC 9;4.
//!
//! A property has a name, a [`Kind`] its value is of, and [`Flags`]; the
//! [`Registry`] holds the thirteen VTE builds in and those installed after
//! them, under `vte.ext.`, up to [`MAX_PROPERTIES`]. A terminal's
//! [`Properties`] hold each one's value and whether it changed since the
//! changes were last taken ([`Properties::take_changes`]).
//!
//! A value is read from its text by [`parse_value`] and written back by
//! [`unparse_value`], as VTE reads and writes it; each reading is of
//! foreign input, bounded, and never panics.

use std::collections::BTreeMap;
use std::fmt;

use crate::colour::{Rgba, parse_any};

/// How many properties the registry holds at most, the built-in ones among
/// them (VTE's `VTE_MAX_TERMPROP_NUM`, which VTE 0.80.1 defines and does
/// not check; atomos holds to it).
pub const MAX_PROPERTIES: usize = 256;

/// How many characters a value of type string holds at most (VTE's
/// `TermpropInfo::k_max_string_len`).
pub const MAX_STRING_CHARACTERS: usize = 1024;

/// How many bytes a value of type data holds at most (VTE's
/// `TermpropInfo::k_max_data_len`).
pub const MAX_DATA_BYTES: usize = 2048;

/// What the name of every property installed after the built-in ones
/// starts with (VTE's `VTE_TERMPROP_NAME_PREFIX`).
pub const EXTENSION_PREFIX: &str = "vte.ext.";

/// What a property's value is (VTE's `TermpropType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// No value: the property is only signalled.
    Valueless,
    /// `1`, `true`, `True`, `TRUE` or `0`, `false`, `False`, `FALSE`.
    Bool,
    /// A signed integer of 64 bits, in decimal.
    Int,
    /// An unsigned integer of 64 bits, in decimal.
    Uint,
    /// A finite double, in decimal, as C++'s `from_chars` reads it.
    Double,
    /// A colour, opaque.
    Rgb,
    /// A colour with its opacity.
    Rgba,
    /// Text of at most [`MAX_STRING_CHARACTERS`] characters, `;`, line
    /// feed and backslash escaped as `\s`, `\n` and `\\`.
    String,
    /// Bytes, at most [`MAX_DATA_BYTES`], in base64.
    Data,
    /// A UUID.
    Uuid,
    /// A URI of a scheme other than `data`.
    Uri,
    /// An image, which no control function sets.
    Image,
}

/// How a property behaves (VTE's `TermpropFlags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Flags {
    /// Its value lasts until its change is taken, and is then reset.
    pub ephemeral: bool,
    /// OSC 666 may query and reset it, but not set or signal it: only the
    /// terminal sets it.
    pub no_osc: bool,
}

impl Flags {
    /// Neither ephemeral nor kept from OSC 666.
    pub const NONE: Self = Self {
        ephemeral: false,
        no_osc: false,
    };
    /// Ephemeral.
    pub const EPHEMERAL: Self = Self {
        ephemeral: true,
        no_osc: false,
    };
    /// Kept from OSC 666's setting.
    pub const NO_OSC: Self = Self {
        ephemeral: false,
        no_osc: true,
    };
}

/// A property's number in its registry, in the order installed (VTE's
/// termprop ID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(usize);

impl Id {
    /// `vte.cwd`: the working directory, a `file:` URI, set by OSC 7.
    pub const CURRENT_DIRECTORY: Self = Self(0);
    /// `vte.cwf`: the file worked on, a `file:` URI, set by OSC 6.
    pub const CURRENT_FILE: Self = Self(1);
    /// `xterm.title`: the window's title, set by OSC 0 and 2.
    pub const XTERM_TITLE: Self = Self(2);
    /// `vte.container.name`: the container the shell runs in.
    pub const CONTAINER_NAME: Self = Self(3);
    /// `vte.container.runtime`: the runtime of that container.
    pub const CONTAINER_RUNTIME: Self = Self(4);
    /// `vte.container.uid`: the user the container runs as.
    pub const CONTAINER_UID: Self = Self(5);
    /// `vte.shell.precmd`: the shell is about to show its prompt.
    pub const SHELL_PRECMD: Self = Self(6);
    /// `vte.shell.preexec`: the shell is about to run a command.
    pub const SHELL_PREEXEC: Self = Self(7);
    /// `vte.shell.postexec`: a command ended, with its exit status.
    pub const SHELL_POSTEXEC: Self = Self(8);
    /// `vte.progress.hint`: the state of a progress, set by OSC 9;4.
    pub const PROGRESS_HINT: Self = Self(9);
    /// `vte.progress.value`: the progress in per cent, set by OSC 9;4.
    pub const PROGRESS_VALUE: Self = Self(10);
    /// `vte.icon.color`: the colour of the terminal's icon.
    pub const ICON_COLOUR: Self = Self(11);
    /// `vte.icon.image`: the terminal's icon.
    pub const ICON_IMAGE: Self = Self(12);

    /// The number.
    #[must_use]
    pub const fn index(self) -> usize {
        self.0
    }
}

/// The properties VTE builds in, in the order of their numbers.
const BUILT_IN: [(&str, Kind, Flags); 13] = [
    ("vte.cwd", Kind::Uri, Flags::NO_OSC),
    ("vte.cwf", Kind::Uri, Flags::NO_OSC),
    ("xterm.title", Kind::String, Flags::NO_OSC),
    ("vte.container.name", Kind::String, Flags::NONE),
    ("vte.container.runtime", Kind::String, Flags::NONE),
    ("vte.container.uid", Kind::Uint, Flags::NONE),
    ("vte.shell.precmd", Kind::Valueless, Flags::NONE),
    ("vte.shell.preexec", Kind::Valueless, Flags::NONE),
    ("vte.shell.postexec", Kind::Uint, Flags::EPHEMERAL),
    ("vte.progress.hint", Kind::Int, Flags::NO_OSC),
    ("vte.progress.value", Kind::Uint, Flags::NO_OSC),
    ("vte.icon.color", Kind::Rgb, Flags::NONE),
    ("vte.icon.image", Kind::Image, Flags::NONE),
];

/// A property of the registry (VTE's `TermpropInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    id: Id,
    name: String,
    kind: Kind,
    flags: Flags,
}

impl Info {
    /// Its number.
    #[must_use]
    pub const fn id(&self) -> Id {
        self.id
    }

    /// Its name, as installed: not an alias of it.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What its value is.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// How it behaves.
    #[must_use]
    pub const fn flags(&self) -> Flags {
        self.flags
    }
}

/// Why the registry refused to install a property or an alias.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A property or alias of the name is installed already.
    #[error("a terminal property of the name is installed already")]
    Installed,
    /// The name does not start with [`EXTENSION_PREFIX`], or is no valid
    /// name of four components ([`validate_name`]).
    #[error("the name is not one of vte.ext. and four components")]
    Name,
    /// The flags are other than [`Flags::NONE`] and [`Flags::EPHEMERAL`].
    #[error("a terminal property is installed as ephemeral or not at all")]
    Flags,
    /// The registry holds [`MAX_PROPERTIES`] already.
    #[error("the registry holds as many terminal properties as it may")]
    Full,
    /// The property an alias would name is not installed.
    #[error("the terminal property the alias names is not installed")]
    Target,
}

/// The properties a terminal knows: the built-in ones and those installed
/// after them, by number and by name and alias (VTE's
/// `s_registered_termprops` and `s_registered_termprops_by_name`, which
/// VTE keeps for the process and atomos for each terminal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registry {
    properties: Vec<Info>,
    names: BTreeMap<String, Id>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// The registry of the built-in properties (VTE's class initialisation
    /// in vtegtk.cc).
    #[must_use]
    pub fn new() -> Self {
        let mut registry = Self {
            properties: Vec::with_capacity(BUILT_IN.len()),
            names: BTreeMap::new(),
        };
        for (name, kind, flags) in BUILT_IN {
            registry.register(name, kind, flags);
        }
        registry
    }

    /// Installs the property `name`, of values `kind`, behaving as `flags`
    /// (VTE's `vte_install_termprop`): its name starts with
    /// [`EXTENSION_PREFIX`] and has four components or more.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: the name is installed already or invalid, the flags are
    /// other than none or ephemeral, or the registry is full.
    pub fn install(&mut self, name: &str, kind: Kind, flags: Flags) -> Result<Id, Refusal> {
        if self.names.contains_key(name) {
            return Err(Refusal::Installed);
        }
        if flags.no_osc {
            return Err(Refusal::Flags);
        }
        Self::extension(name)?;
        if self.properties.len() >= MAX_PROPERTIES {
            return Err(Refusal::Full);
        }
        Ok(self.register(name, kind, flags))
    }

    /// Installs `name` as another name of the property `target` (VTE's
    /// `vte_install_termprop_alias`).
    ///
    /// # Errors
    ///
    /// [`Refusal`]: `name` is installed already or invalid, or `target` is
    /// not installed.
    pub fn install_alias(&mut self, name: &str, target: &str) -> Result<Id, Refusal> {
        if self.names.contains_key(name) {
            return Err(Refusal::Installed);
        }
        Self::extension(name)?;
        let id = *self.names.get(target).ok_or(Refusal::Target)?;
        self.names.insert(name.to_owned(), id);
        Ok(id)
    }

    /// The property of the name or alias `name`.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<&Info> {
        self.info(*self.names.get(name)?)
    }

    /// The property of the number `id`.
    #[must_use]
    pub fn info(&self, id: Id) -> Option<&Info> {
        self.properties.get(id.0)
    }

    /// The properties, in the order of their numbers.
    pub fn iter(&self) -> impl Iterator<Item = &Info> {
        self.properties.iter()
    }

    /// How many properties are installed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.properties.len()
    }

    /// Whether none is; never, as the built-in ones always are.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.properties.is_empty()
    }

    /// Whether `name` may be installed after the built-in properties.
    fn extension(name: &str) -> Result<(), Refusal> {
        if name.starts_with(EXTENSION_PREFIX) && validate_name(name, 4) {
            Ok(())
        } else {
            Err(Refusal::Name)
        }
    }

    /// Adds a property, checked (VTE's `register_termprop`).
    fn register(&mut self, name: &str, kind: Kind, flags: Flags) -> Id {
        let id = Id(self.properties.len());
        self.properties.push(Info {
            id,
            name: name.to_owned(),
            kind,
            flags,
        });
        self.names.insert(name.to_owned(), id);
        id
    }
}

/// Whether `name` is a valid name of at least `components` components
/// (VTE's `validate_termprop_name`): components separated by `.`, each
/// starting with a lower-case letter; `-` between letters and digits, never
/// two together; a digit only after a letter or a digit, and no letter
/// after a digit, except that a component past the `components`-th may
/// start with a digit.
#[must_use]
pub fn validate_name(name: &str, components: usize) -> bool {
    let (mut allow_dot, mut allow_letter, mut allow_digit) = (false, true, false);
    let mut dots = 0_usize;
    let mut length = 0_usize;
    for byte in name.bytes() {
        length += 1;
        match byte {
            b'0'..=b'9' => {
                if !allow_digit {
                    return false;
                }
                allow_letter = false;
                allow_dot = true;
            }
            b'a'..=b'z' => {
                if !allow_letter {
                    return false;
                }
                allow_dot = true;
                allow_digit = true;
            }
            b'.' | b'-' => {
                if byte == b'.' {
                    dots += 1;
                }
                if !allow_dot {
                    return false;
                }
                allow_dot = false;
                allow_digit = byte == b'.' && dots >= components;
                allow_letter = true;
                length = 0;
            }
            _ => return false,
        }
    }
    dots + 1 >= components && length > 0
}

/// A UUID (VTE's `vte::uuid`): sixteen bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Uuid([u8; 16]);

impl Uuid {
    /// The nil UUID, all zero.
    pub const NIL: Self = Self([0; 16]);

    /// The UUID of the bytes `bytes`, as they are.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    #[must_use]
    pub const fn bytes(self) -> [u8; 16] {
        self.0
    }

    /// The UUID `text` writes (VTE's `uuid(str, format::ANY)`): 32
    /// hexadecimal digits in either case, as `8-4-4-4-12`, bare, in braces,
    /// or after `urn:uuid:`; the nil UUID, or one of version 1 to 5 and
    /// RFC 4122's variant.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let body = if let Some(rest) = text.strip_prefix("urn:uuid:") {
            rest
        } else if let Some(rest) = text.strip_prefix('{') {
            rest.strip_suffix('}')?
        } else {
            text
        };
        if body.len() != 36 {
            return None;
        }
        let mut digits = Vec::with_capacity(32);
        for (at, byte) in body.bytes().enumerate() {
            if matches!(at, 8 | 13 | 18 | 23) {
                if byte != b'-' {
                    return None;
                }
            } else {
                digits.push(u8::try_from(char::from(byte).to_digit(16)?).ok()?);
            }
        }
        let mut bytes = [0; 16];
        let (pairs, _) = digits.as_chunks::<2>();
        for (slot, &[high, low]) in bytes.iter_mut().zip(pairs) {
            *slot = high << 4 | low;
        }
        let uuid = Self(bytes);
        if uuid.is_nil() || ((1..=5).contains(&uuid.version()) && uuid.variant() == 2) {
            Some(uuid)
        } else {
            None
        }
    }

    /// Whether it is the nil UUID.
    #[must_use]
    pub fn is_nil(self) -> bool {
        self == Self::NIL
    }

    /// Its version: the high four bits of its seventh byte.
    #[must_use]
    pub const fn version(self) -> u8 {
        self.0[6] >> 4
    }

    /// Its variant: the high two bits of its ninth byte; 2 for RFC 4122's.
    #[must_use]
    pub const fn variant(self) -> u8 {
        self.0[8] >> 6
    }
}

impl fmt::Display for Uuid {
    /// The simple form, in lower case (VTE's `str(format::SIMPLE)`).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (group, (start, end)) in [(0, 4), (4, 6), (6, 8), (8, 10), (10, 16)]
            .into_iter()
            .enumerate()
        {
            if group > 0 {
                formatter.write_str("-")?;
            }
            formatter.write_str(&atomos_hexadecimal::encode(
                self.0.get(start..end).unwrap_or_default(),
            ))?;
        }
        Ok(())
    }
}

/// A URI and the text it was read from (VTE's `TermpropURIValue`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uri {
    reference: atomos_uri::Reference,
    text: String,
}

impl Uri {
    /// The URI `text` writes, as a property of type URI takes it (VTE's
    /// `parse_termprop_uri`): of a scheme, and not `data`.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        Self::of_scheme(text, |scheme| scheme != "data")
    }

    /// The `file:` URI `text` writes, as OSC 7 and OSC 6 take it (VTE's
    /// `set_termprop_uri`).
    #[must_use]
    pub fn read_file(text: &str) -> Option<Self> {
        Self::of_scheme(text, |scheme| scheme == "file")
    }

    /// The URI read.
    #[must_use]
    pub const fn reference(&self) -> &atomos_uri::Reference {
        &self.reference
    }

    /// The text it was read from, as it was.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The URI `text` writes, its scheme, in lower case, `allowed`.
    fn of_scheme(text: &str, allowed: impl Fn(&str) -> bool) -> Option<Self> {
        let reference = atomos_uri::Reference::read(text).ok()?;
        if !allowed(reference.scheme()?) {
            return None;
        }
        Some(Self {
            reference,
            text: text.to_owned(),
        })
    }
}

/// A property's value (VTE's `TermpropValue`, but for its image, which no
/// control function sets).
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// Of [`Kind::Bool`].
    Bool(bool),
    /// Of [`Kind::Int`].
    Int(i64),
    /// Of [`Kind::Uint`].
    Uint(u64),
    /// Of [`Kind::Double`], finite.
    Double(f64),
    /// Of [`Kind::Rgb`], opaque, or [`Kind::Rgba`].
    Rgba(Rgba),
    /// Of [`Kind::String`], unescaped.
    String(String),
    /// Of [`Kind::Data`], decoded.
    Data(Vec<u8>),
    /// Of [`Kind::Uuid`].
    Uuid(Uuid),
    /// Of [`Kind::Uri`].
    Uri(Uri),
}

impl Value {
    /// Whether it is a value of `kind`.
    #[must_use]
    pub const fn is_of(&self, kind: Kind) -> bool {
        matches!(
            (kind, self),
            (Kind::Bool, Self::Bool(_))
                | (Kind::Int, Self::Int(_))
                | (Kind::Uint, Self::Uint(_))
                | (Kind::Double, Self::Double(_))
                | (Kind::Rgb | Kind::Rgba, Self::Rgba(_))
                | (Kind::String, Self::String(_))
                | (Kind::Data, Self::Data(_))
                | (Kind::Uuid, Self::Uuid(_))
                | (Kind::Uri, Self::Uri(_))
        )
    }
}

/// The value of `kind` the text `text` writes (VTE's
/// `parse_termprop_value`); `None` for a property of no value or of an
/// image, and for text that writes none.
#[must_use]
pub fn parse_value(kind: Kind, text: &str) -> Option<Value> {
    match kind {
        Kind::Valueless | Kind::Image => None,
        Kind::Bool => match text {
            "1" | "true" | "True" | "TRUE" => Some(Value::Bool(true)),
            "0" | "false" | "False" | "FALSE" => Some(Value::Bool(false)),
            _ => None,
        },
        Kind::Int => unsigned_first(text)?.parse().ok().map(Value::Int),
        Kind::Uint => unsigned_first(text)?.parse().ok().map(Value::Uint),
        Kind::Double => unsigned_first(text)?
            .parse::<f64>()
            .ok()
            .filter(|value| value.is_finite())
            .map(Value::Double),
        Kind::Rgb => parse_any(text).map(|colour| {
            Value::Rgba(Rgba {
                alpha: 1.0,
                ..colour
            })
        }),
        Kind::Rgba => parse_any(text).map(Value::Rgba),
        Kind::String => unescape(text).map(Value::String),
        Kind::Data => decode(text).map(Value::Data),
        Kind::Uuid => Uuid::read(text).map(Value::Uuid),
        Kind::Uri => Uri::read(text).map(Value::Uri),
    }
}

/// The text a property of `kind` writes `value` as (VTE's
/// `unparse_termprop_value`), which [`parse_value`] reads back as it;
/// `None` for a property of no value or of an image, and for a value not
/// of `kind`.
#[must_use]
pub fn unparse_value(kind: Kind, value: &Value) -> Option<String> {
    if !value.is_of(kind) {
        return None;
    }
    Some(match value {
        Value::Bool(value) => String::from(if *value { "1" } else { "0" }),
        Value::Int(value) => value.to_string(),
        Value::Uint(value) => value.to_string(),
        Value::Double(value) => scientific(*value),
        Value::Rgba(colour) => colour.hex(kind == Kind::Rgba),
        Value::String(text) => escape(text),
        Value::Data(bytes) => atomos_cryptography::base64::encode(bytes),
        Value::Uuid(uuid) => uuid.to_string(),
        Value::Uri(uri) => uri.text.clone(),
    })
}

/// `text` unless it starts with `+`, which C++'s `from_chars` and
/// `fast_float`'s refuse and Rust's `parse` takes.
fn unsigned_first(text: &str) -> Option<&str> {
    (!text.starts_with('+')).then_some(text)
}

/// `value` as C++'s `to_chars` writes a double in scientific notation, the
/// shortest that reads back as it: `1e-01`, `2.5e+08`, the exponent signed
/// and of two digits at least.
fn scientific(value: f64) -> String {
    let written = format!("{value:e}");
    let (mantissa, exponent) = written.split_once('e').unwrap_or((&written, "0"));
    let (sign, digits) = exponent
        .strip_prefix('-')
        .map_or(('+', exponent), |digits| ('-', digits));
    format!("{mantissa}e{sign}{digits:0>2}")
}

/// The text of type string `text` writes (VTE's `parse_termprop_string`):
/// `\s`, `\n` and `\\` for `;`, line feed and backslash; no other escape,
/// no `;` unescaped, and no more than [`MAX_STRING_CHARACTERS`].
fn unescape(text: &str) -> Option<String> {
    let mut unescaped = String::with_capacity(text.len());
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        unescaped.push(match character {
            '\\' => match characters.next()? {
                'n' => '\n',
                '\\' => '\\',
                's' => ';',
                _ => return None,
            },
            ';' => return None,
            other => other,
        });
    }
    (unescaped.chars().count() <= MAX_STRING_CHARACTERS).then_some(unescaped)
}

/// `text` with `;`, line feed and backslash escaped (VTE's
/// `unparse_termprop_string`).
fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            ';' => escaped.push_str("\\s"),
            '\n' => escaped.push_str("\\n"),
            '\\' => escaped.push_str("\\\\"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// The bytes of type data `text` writes in base64, at most
/// [`MAX_DATA_BYTES`]. As GLib's `g_base64_decode_step`, which VTE reads
/// it by, every character outside base64's alphabet and `=` is skipped,
/// and what is left must be whole groups of four; unlike it, `=` stands
/// only as one or two last, as OpenSSL reads base64.
fn decode(text: &str) -> Option<Vec<u8>> {
    let kept: String = text
        .chars()
        .filter(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '+' | '/' | '=')
        })
        .collect();
    let unpadded = kept.trim_end_matches('=');
    if kept.len() % 4 != 0 || kept.len() - unpadded.len() > 2 || unpadded.contains('=') {
        return None;
    }
    let bytes = atomos_cryptography::base64::decode(&kept).ok()?;
    (bytes.len() <= MAX_DATA_BYTES).then_some(bytes)
}

/// What a statement of OSC 666 did, or several together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Applied {
    /// A property changed, was reset or was signalled: its change is to be
    /// taken ([`Properties::take_changes`]).
    pub changed: bool,
    /// A property was queried: the terminal answers OSC 666 with nothing
    /// after it, `ESC ] 666 ST`, once for the whole sequence.
    pub queried: bool,
}

impl Applied {
    /// What this and `other` did together.
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        Self {
            changed: self.changed || other.changed,
            queried: self.queried || other.queried,
        }
    }
}

/// A property that changed, with its value when its change was taken.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    /// The property.
    pub id: Id,
    /// Its value, `None` where it was reset, signalled or has none.
    pub value: Option<Value>,
}

/// A terminal's properties: the registry, and each property's value and
/// whether it changed (VTE's `m_termprop_values` and `m_termprops_dirty`).
#[derive(Debug, Clone, PartialEq)]
pub struct Properties {
    registry: Registry,
    values: Vec<Option<Value>>,
    dirty: Vec<bool>,
}

impl Default for Properties {
    fn default() -> Self {
        Self::new(Registry::new())
    }
}

impl Properties {
    /// The properties of `registry`, each without value and unchanged.
    #[must_use]
    pub fn new(registry: Registry) -> Self {
        let count = registry.len();
        Self {
            registry,
            values: vec![None; count],
            dirty: vec![false; count],
        }
    }

    /// The registry.
    #[must_use]
    pub const fn registry(&self) -> &Registry {
        &self.registry
    }

    /// The value of the property `id`, if it has one.
    #[must_use]
    pub fn value(&self, id: Id) -> Option<&Value> {
        self.values.get(id.0)?.as_ref()
    }

    /// The bytes the values take: a place for each property's value and
    /// whether it changed, and what each value holds beside it -- a
    /// string's, data's and a URI's text, and the URI read. The registry is
    /// what the holder installed, no output of a program's.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        let places = self
            .values
            .capacity()
            .saturating_mul(size_of::<Option<Value>>())
            .saturating_add(self.dirty.capacity());
        self.values
            .iter()
            .flatten()
            .map(|value| match value {
                Value::String(text) => text.capacity(),
                Value::Data(bytes) => bytes.capacity(),
                Value::Uri(uri) => uri
                    .text
                    .capacity()
                    .saturating_add(uri.reference.held_bytes()),
                Value::Bool(_)
                | Value::Int(_)
                | Value::Uint(_)
                | Value::Double(_)
                | Value::Rgba(_)
                | Value::Uuid(_) => 0,
            })
            .fold(places, usize::saturating_add)
    }

    /// Whether the property `id` changed since the changes were last taken.
    #[must_use]
    pub fn is_dirty(&self, id: Id) -> bool {
        self.dirty.get(id.0).copied().unwrap_or(false)
    }

    /// Carries out one statement of OSC 666, which the terminal takes only
    /// terminated by ST, never by BEL (VTE's `parse_termprop`):
    /// - `name` resets the property, or, where no property is so named and
    ///   it ends with `.`, every property whose name starts with it;
    /// - `name=value` sets it to the value, or resets it where the value
    ///   reads as none; not a property of no value nor one kept from OSC;
    /// - `name?` queries it, whatever the name;
    /// - `name!` signals a property of no value not kept from OSC.
    pub fn statement(&mut self, statement: &str) -> Applied {
        let mut applied = Applied::default();
        let (name, rest) = statement
            .find(['=', '?', '!'])
            .and_then(|at| statement.split_at_checked(at))
            .unwrap_or((statement, ""));
        let info = self.registry.find(name).cloned();
        let value = rest.get(1..).unwrap_or_default();
        match (rest.as_bytes().first(), info) {
            (None, Some(info)) => {
                if let Some(slot) = self.values.get_mut(info.id.0)
                    && slot.take().is_some()
                {
                    applied.changed = true;
                    self.mark(info.id, info.kind != Kind::Valueless);
                }
            }
            (None, None) if name.ends_with('.') => {
                for (info, (slot, dirty)) in self
                    .registry
                    .properties
                    .iter()
                    .zip(self.values.iter_mut().zip(self.dirty.iter_mut()))
                {
                    if info.name.starts_with(name) && slot.take().is_some() {
                        applied.changed = true;
                        *dirty = info.kind != Kind::Valueless;
                    }
                }
            }
            (Some(b'='), Some(info)) if info.kind != Kind::Valueless && !info.flags.no_osc => {
                match parse_value(info.kind, value) {
                    Some(value) => applied.changed = self.set(info.id, value),
                    None => {
                        if self
                            .values
                            .get_mut(info.id.0)
                            .and_then(Option::take)
                            .is_some()
                        {
                            applied.changed = true;
                            self.mark(info.id, true);
                        }
                    }
                }
            }
            (Some(b'?'), _) if value.is_empty() => applied.queried = true,
            (Some(b'!'), Some(info))
                if value.is_empty()
                    && info.kind == Kind::Valueless
                    && !info.flags.no_osc
                    && !self.is_dirty(info.id) =>
            {
                applied.changed = true;
                self.mark(info.id, true);
            }
            _ => {}
        }
        applied
    }

    /// Sets the property `id` to `value` where it differs from its value,
    /// marking it changed (VTE's `maybe_set_termprop`, and how OSC 0 and 2
    /// set the title): whether it did; never where `value` is not of the
    /// property's kind.
    pub fn set(&mut self, id: Id, value: Value) -> bool {
        let Some(info) = self.registry.info(id) else {
            return false;
        };
        if !value.is_of(info.kind) || self.value(id) == Some(&value) {
            return false;
        }
        self.store(id, Some(value));
        self.mark(id, true);
        true
    }

    /// Resets the property `id` (VTE's `reset_termprop`): a value it has is
    /// dropped, and it is marked changed unless it is of no value; a
    /// signal of a property of no value is withdrawn. Whether it had a
    /// value.
    pub fn reset(&mut self, id: Id) -> bool {
        let Some(info) = self.registry.info(id) else {
            return false;
        };
        let valueless = info.kind == Kind::Valueless;
        let had = self.values.get_mut(id.0).and_then(Option::take).is_some();
        if had || valueless {
            self.mark(id, had && !valueless);
        }
        had
    }

    /// Resets every property (VTE's `reset_termprops`).
    pub fn reset_all(&mut self) {
        for index in 0..self.values.len() {
            self.reset(Id(index));
        }
    }

    /// Signals the property `id` of no value where `signal`, or withdraws
    /// its signal (VTE's `maybe_set_termprop_void`, by which OSC 777 says
    /// the shell's state): whether it is of no value.
    pub fn signal(&mut self, id: Id, signal: bool) -> bool {
        if self.registry.info(id).map(Info::kind) != Some(Kind::Valueless) {
            return false;
        }
        self.mark(id, signal);
        true
    }

    /// Sets the property `id`, of type URI, to the `file:` URI `text` as
    /// OSC 7 (`vte.cwd`) and OSC 6 (`vte.cwf`) do (VTE's
    /// `set_termprop_uri`): empty text resets it; text that is its value
    /// already does nothing; text of no `file:` URI resets it. Whether
    /// something is to be taken as changed.
    pub fn set_file_uri(&mut self, id: Id, text: &str) -> bool {
        if self.registry.info(id).map(Info::kind) != Some(Kind::Uri) {
            return false;
        }
        let current = self.value(id);
        if text.is_empty() {
            if current.is_none() {
                return false;
            }
        } else if let Some(Value::Uri(uri)) = current
            && uri.text == text
        {
            return false;
        } else if let Some(uri) = Uri::read_file(text) {
            self.store(id, Some(Value::Uri(uri)));
            self.mark(id, true);
            return true;
        }
        self.reset(id);
        true
    }

    /// The properties changed since the changes were last taken, in the
    /// order of their numbers, each with its value (VTE's
    /// `emit_pending_signals`): each is then unchanged; and where an
    /// ephemeral property is among them, every ephemeral one changed loses
    /// its value.
    pub fn take_changes(&mut self) -> Vec<Change> {
        let mut changes = Vec::new();
        let mut ephemeral = false;
        for (info, (value, dirty)) in self
            .registry
            .properties
            .iter()
            .zip(self.values.iter().zip(self.dirty.iter_mut()))
        {
            if *dirty {
                changes.push(Change {
                    id: info.id,
                    value: value.clone(),
                });
                if info.flags.ephemeral {
                    ephemeral = true;
                } else {
                    *dirty = false;
                }
            }
        }
        if ephemeral {
            for (value, dirty) in self.values.iter_mut().zip(self.dirty.iter_mut()) {
                if *dirty {
                    *value = None;
                    *dirty = false;
                }
            }
        }
        changes
    }

    /// Marks the property `id` changed or unchanged.
    fn mark(&mut self, id: Id, dirty: bool) {
        self.dirty
            .get_mut(id.0)
            .into_iter()
            .for_each(|slot| *slot = dirty);
    }

    /// Gives the property `id` the value `value`.
    fn store(&mut self, id: Id, value: Option<Value>) {
        let _previous = self
            .values
            .get_mut(id.0)
            .map(|slot| std::mem::replace(slot, value));
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{
        Just, Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };

    use super::{
        Applied, Change, Flags, Id, Info, Kind, MAX_DATA_BYTES, MAX_PROPERTIES, Properties,
        Refusal, Registry, Uri, Uuid, Value, parse_value, unparse_value, validate_name,
    };
    use crate::colour::Rgba;

    /// Every kind.
    const KINDS: [Kind; 12] = [
        Kind::Valueless,
        Kind::Bool,
        Kind::Int,
        Kind::Uint,
        Kind::Double,
        Kind::Rgb,
        Kind::Rgba,
        Kind::String,
        Kind::Data,
        Kind::Uuid,
        Kind::Uri,
        Kind::Image,
    ];

    /// The value `text` writes as `kind`, which must read; written back, it
    /// reads as itself (VTE's `assert_termprop_parse_value`).
    fn read(kind: Kind, text: &str) -> Value {
        let value = parse_value(kind, text).expect("the text reads as a value of its kind");
        let written = unparse_value(kind, &value).expect("the value is written");
        assert_eq!(
            parse_value(kind, &written).as_ref(),
            Some(&value),
            "{written:?}"
        );
        value
    }

    /// Each text of `texts` reads as no value of `kind`.
    fn nothing(kind: Kind, texts: &[&str]) {
        for text in texts {
            assert_eq!(parse_value(kind, text), None, "{text:?} as {kind:?}");
        }
    }

    /// The colour of `value` packed as eight bits a component, with an
    /// opacity last if `alpha`.
    fn packed(value: u64, alpha: bool) -> Value {
        Value::Rgba(Rgba::from_bits(value, 8, alpha))
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// termprops-test.cc (`test_termprops_names`).
    #[test]
    fn names_are_valid_as_vte_validates_them() {
        for (name, components) in [
            ("a.b", 2),
            ("a.b.c", 2),
            ("a.b.c.d", 2),
            ("a-a.b", 2),
            ("a0.b", 2),
            ("a-a1.b", 2),
            ("a.b-b", 2),
            ("a.b1-b", 2),
            ("a", 1),
            ("a.b", 2),
            ("a.b.c", 3),
            ("a.b.c.d", 4),
            ("a.b.c.d.e", 5),
            ("a.b.0", 2),
        ] {
            assert!(validate_name(name, components), "{name} of {components}");
        }
        for (name, components) in [
            ("a", 2),
            ("a.", 2),
            (".a", 2),
            ("-a.b", 2),
            ("0.b", 2),
            ("0.b0a", 2),
            ("-0.b", 2),
            ("a.0", 2),
            ("a.b0a", 2),
            ("a.-b", 2),
            ("a.-0", 2),
            ("a.b", 3),
            ("a.b.c", 4),
            ("a.b.c.d", 5),
            ("a.b.c.d.e", 6),
            ("a..b", 2),
            ("a--b", 2),
            ("A.b", 2),
            ("a.B", 2),
            ("a.b.0", 3),
            ("a.b.0-1", 2),
            ("", 0),
            ("a.\u{e9}", 2),
        ] {
            assert!(!validate_name(name, components), "{name} of {components}");
        }
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// termprops-test.cc (`test_termprops_register`) and vtegtk.cc's
    /// `vte_install_termprop` and `vte_install_termprop_alias`.
    #[test]
    fn a_property_installed_is_found_by_its_name_and_its_alias() {
        let mut registry = Registry::new();
        for (name, kind) in [
            ("vte.ext.test.valueless", Kind::Valueless),
            ("vte.ext.test.bool", Kind::Bool),
            ("vte.ext.test.uint", Kind::Uint),
            ("vte.ext.test.string", Kind::String),
            ("vte.ext.test.data", Kind::Data),
        ] {
            let id = registry.install(name, kind, Flags::NONE).expect("installs");
            let info = registry.find(name).expect("is found");
            assert_eq!(
                (info.id(), info.name(), info.kind(), info.flags()),
                (id, name, kind, Flags::NONE)
            );
        }
        assert_eq!(registry.len(), 18);
        assert!(!registry.is_empty());
        let id = registry
            .install("vte.ext.test.ephemeral", Kind::Int, Flags::EPHEMERAL)
            .expect("installs");
        assert_eq!(
            registry.install_alias("vte.ext.other.bool", "vte.ext.test.bool"),
            Ok(Id(14))
        );
        assert_eq!(
            registry.find("vte.ext.other.bool").map(Info::name),
            Some("vte.ext.test.bool")
        );
        assert_eq!(registry.info(id).map(Info::flags), Some(Flags::EPHEMERAL));
        assert_eq!(
            registry.install("vte.ext.test.bool", Kind::Bool, Flags::NONE),
            Err(Refusal::Installed)
        );
        assert_eq!(
            registry.install("vte.cwd", Kind::Uri, Flags::NONE),
            Err(Refusal::Installed)
        );
        assert_eq!(
            registry.install("vte.ext.test.x", Kind::Bool, Flags::NO_OSC),
            Err(Refusal::Flags)
        );
        assert_eq!(
            registry.install("vte.test.x.y", Kind::Bool, Flags::NONE),
            Err(Refusal::Name)
        );
        assert_eq!(
            registry.install("vte.ext.test", Kind::Bool, Flags::NONE),
            Err(Refusal::Name)
        );
        assert_eq!(
            registry.install_alias("vte.ext.other.bool", "vte.cwd"),
            Err(Refusal::Installed)
        );
        assert_eq!(
            registry.install_alias("vte.ext.other", "vte.cwd"),
            Err(Refusal::Name)
        );
        assert_eq!(
            registry.install_alias("vte.ext.other.x", "vte.ext.none.x"),
            Err(Refusal::Target)
        );
        assert_eq!(registry.find("vte.ext.none.x"), None);
        assert_eq!(registry.info(Id(MAX_PROPERTIES)), None);
        for refusal in [
            Refusal::Installed,
            Refusal::Name,
            Refusal::Flags,
            Refusal::Full,
            Refusal::Target,
        ] {
            assert_ne!(refusal.to_string(), "");
        }
    }

    /// Verifies: REQ-TERMINAL-2. Technique: boundary. Oracle: VTE 0.80.1's
    /// vtedefines.hh (`VTE_MAX_TERMPROP_NUM`), held to as atomos's bound.
    #[test]
    fn the_registry_holds_no_more_than_256_properties() {
        let mut registry = Registry::default();
        let built_in = registry.len();
        for number in built_in..MAX_PROPERTIES {
            let name = format!("vte.ext.test.p{number}");
            assert_eq!(
                registry.install(&name, Kind::Bool, Flags::NONE),
                Ok(Id(number))
            );
        }
        assert_eq!(
            registry.install("vte.ext.test.full", Kind::Bool, Flags::NONE),
            Err(Refusal::Full)
        );
        assert_eq!(registry.len(), MAX_PROPERTIES);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: vtegtk.cc's
    /// built-in termprops of VTE 0.80.1 and vteglobals.h's names.
    #[test]
    fn the_thirteen_built_in_properties_have_vte_s_numbers() {
        let registry = Registry::new();
        let built_in: Vec<(Id, &str, Kind, Flags)> = registry
            .iter()
            .map(|info| (info.id(), info.name(), info.kind(), info.flags()))
            .collect();
        assert_eq!(
            built_in,
            [
                (Id::CURRENT_DIRECTORY, "vte.cwd", Kind::Uri, Flags::NO_OSC),
                (Id::CURRENT_FILE, "vte.cwf", Kind::Uri, Flags::NO_OSC),
                (Id::XTERM_TITLE, "xterm.title", Kind::String, Flags::NO_OSC),
                (
                    Id::CONTAINER_NAME,
                    "vte.container.name",
                    Kind::String,
                    Flags::NONE
                ),
                (
                    Id::CONTAINER_RUNTIME,
                    "vte.container.runtime",
                    Kind::String,
                    Flags::NONE
                ),
                (
                    Id::CONTAINER_UID,
                    "vte.container.uid",
                    Kind::Uint,
                    Flags::NONE
                ),
                (
                    Id::SHELL_PRECMD,
                    "vte.shell.precmd",
                    Kind::Valueless,
                    Flags::NONE
                ),
                (
                    Id::SHELL_PREEXEC,
                    "vte.shell.preexec",
                    Kind::Valueless,
                    Flags::NONE
                ),
                (
                    Id::SHELL_POSTEXEC,
                    "vte.shell.postexec",
                    Kind::Uint,
                    Flags::EPHEMERAL
                ),
                (
                    Id::PROGRESS_HINT,
                    "vte.progress.hint",
                    Kind::Int,
                    Flags::NO_OSC
                ),
                (
                    Id::PROGRESS_VALUE,
                    "vte.progress.value",
                    Kind::Uint,
                    Flags::NO_OSC
                ),
                (Id::ICON_COLOUR, "vte.icon.color", Kind::Rgb, Flags::NONE),
                (Id::ICON_IMAGE, "vte.icon.image", Kind::Image, Flags::NONE),
            ]
        );
        assert_eq!(Id::ICON_IMAGE.index(), 12);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// termprops-test.cc (`test_termprops_valueless`, `test_termprops_bool`).
    #[test]
    fn a_property_of_no_value_reads_none_and_a_boolean_reads_vte_s_words() {
        nothing(Kind::Valueless, &["", "0", "1", "a"]);
        nothing(Kind::Image, &["", "a"]);
        for (text, value) in [
            ("0", false),
            ("1", true),
            ("false", false),
            ("true", true),
            ("False", false),
            ("True", true),
            ("FALSE", false),
            ("TRUE", true),
        ] {
            assert_eq!(read(Kind::Bool, text), Value::Bool(value));
        }
        nothing(Kind::Bool, &["tRue", "FaLSe", "yes", "no"]);
    }

    /// Verifies: REQ-TERMINAL-2. Technique: boundary. Oracle: VTE 0.80.1's
    /// termprops-test.cc (`test_termprops_int`, `test_termprops_uint`).
    #[test]
    fn integers_read_to_the_bounds_of_64_bits() {
        for (text, value) in [
            ("0", 0),
            ("1", 1),
            ("9223372036854775807", i64::MAX),
            ("-1", -1),
            ("-9223372036854775808", i64::MIN),
        ] {
            assert_eq!(read(Kind::Int, text), Value::Int(value));
        }
        nothing(
            Kind::Int,
            &[
                "9223372036854775808",
                "-9223372036854775809",
                "0a",
                "a0",
                "-",
                "-a",
                "+1",
                " 1",
                "",
            ],
        );
        for (text, value) in [
            ("0", 0),
            ("1", 1),
            ("18446744073709551614", u64::MAX - 1),
            ("18446744073709551615", u64::MAX),
        ] {
            assert_eq!(read(Kind::Uint, text), Value::Uint(value));
        }
        nothing(
            Kind::Uint,
            &["-1", "0a", "a0", "18446744073709551616", "+1"],
        );
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// termprops-test.cc (`test_termprops_double`); C++'s `to_chars` for the
    /// text written back.
    #[test]
    fn doubles_read_finite_and_are_written_in_scientific_notation() {
        for (text, value) in [("0", 0.0), ("0.1", 0.1), ("1.0", 1.0), ("2.0E8", 2.0E8)] {
            assert_eq!(read(Kind::Double, text), Value::Double(value));
        }
        nothing(
            Kind::Double,
            &[
                " 1.0",
                "1.0 ",
                "0x12345678",
                "Inf",
                "-Inf",
                "NaN",
                "+1",
                "1e999",
                "1e",
                "",
            ],
        );
        for (value, text) in [
            (0.1, "1e-01"),
            (2.0E8, "2e+08"),
            (0.0, "0e+00"),
            (-1.5, "-1.5e+00"),
            (1e300, "1e+300"),
        ] {
            assert_eq!(
                unparse_value(Kind::Double, &Value::Double(value)).as_deref(),
                Some(text)
            );
        }
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// termprops-test.cc (`test_termprops_rgb`, `test_termprops_rgba`).
    #[test]
    fn colours_read_opaque_as_rgb_and_with_their_opacity_as_rgba() {
        for (text, value) in [
            ("#123456", 0x12_3456),
            ("#abcdef", 0xab_cdef),
            ("#ABCDEF", 0xab_cdef),
            ("#000", 0),
            ("#0000", 0),
        ] {
            assert_eq!(read(Kind::Rgb, text), packed(value, false));
        }
        for (text, value) in [
            ("#123456", 0x1234_56ff),
            ("#abcdef", 0xabcd_efff),
            ("#ABCDEF", 0xabcd_efff),
            ("#12345678", 0x1234_5678),
            ("#abcdef01", 0xabcd_ef01),
            ("#ABCDEF76", 0xabcd_ef76),
            ("#0000", 0),
        ] {
            assert_eq!(read(Kind::Rgba, text), packed(value, true));
        }
        assert_eq!(read(Kind::Rgba, "#000"), packed(0, false));
        let texts = [
            "0", "00", "000", "0000", "00000", "000000", "#0", "#00", "#00000",
        ];
        nothing(Kind::Rgb, &texts);
        nothing(Kind::Rgba, &texts);
        nothing(Kind::Rgba, &["0000000", "00000000"]);
    }

    /// Verifies: REQ-TERMINAL-2. Technique: boundary, partition. Oracle: VTE
    /// 0.80.1's termprops-test.cc (`test_termprops_string`).
    #[test]
    fn strings_read_unescaped_up_to_1024_characters() {
        assert_eq!(read(Kind::String, ""), Value::String(String::new()));
        assert_eq!(read(Kind::String, "abc"), Value::String("abc".into()));
        let longest = "a".repeat(1024);
        assert_eq!(read(Kind::String, &longest), Value::String(longest.clone()));
        nothing(Kind::String, &[format!("{longest}a").as_str()]);
        let wide = "\u{e9}".repeat(1024);
        assert_eq!(read(Kind::String, &wide), Value::String(wide.clone()));
        assert_eq!(
            read(Kind::String, "a\\sb\\nc\\\\d"),
            Value::String("a;b\nc\\d".into())
        );
        assert_eq!(read(Kind::String, "a=b"), Value::String("a=b".into()));
        assert_eq!(read(Kind::String, "a!"), Value::String("a!".into()));
        nothing(Kind::String, &["a;b", "a\\", "a\\a"]);
    }

    /// Verifies: REQ-TERMINAL-2. Technique: boundary, partition. Oracle: VTE
    /// 0.80.1's termprops-test.cc (`test_termprops_data`); GLib's
    /// `g_base64_decode_step` for the characters skipped.
    #[test]
    fn data_reads_from_base64_up_to_2048_bytes() {
        for (text, bytes) in [
            ("", &b""[..]),
            ("YQ==", b"a"),
            ("YWE=", b"aa"),
            ("YWFh", b"aaa"),
            ("AA==", b"\0"),
            ("YQBi", b"a\0b"),
            ("gMH/YWJj", b"\x80\xc1\xffabc"),
        ] {
            assert_eq!(read(Kind::Data, text), Value::Data(bytes.to_vec()));
        }
        nothing(
            Kind::Data,
            &["YQ=", "YQ", "Y", "====", "Y===", "YQ==YQ==", "Y=Q="],
        );
        assert_eq!(
            parse_value(Kind::Data, "Y Q\n=!="),
            Some(Value::Data(b"a".to_vec()))
        );
        let longest = "A".repeat(MAX_DATA_BYTES / 3 * 4) + "AAA=";
        assert_eq!(
            parse_value(Kind::Data, &longest),
            Some(Value::Data(vec![0; MAX_DATA_BYTES]))
        );
        let longer = "A".repeat((MAX_DATA_BYTES / 3 + 1) * 4);
        nothing(Kind::Data, &[longer.as_str()]);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// termprops-test.cc (`test_termprops_uuid`) and uuid-test.cc
    /// (`test_uuid_string`, `test_uuid_to_string`).
    #[test]
    fn uuids_read_in_their_three_forms_and_are_written_simple() {
        let uuid = Uuid::from_bytes([
            0x49, 0xec, 0x52, 0x48, 0x2d, 0x9a, 0x49, 0x3f, 0x99, 0xfa, 0x9e, 0x1c, 0xfb, 0x95,
            0xb4, 0x30,
        ]);
        for text in [
            "49ec5248-2d9a-493f-99fa-9e1cfb95b430",
            "{49ec5248-2d9a-493f-99fa-9e1cfb95b430}",
            "urn:uuid:49ec5248-2d9a-493f-99fa-9e1cfb95b430",
            "49EC5248-2D9A-493F-99FA-9E1CFB95B430",
        ] {
            assert_eq!(read(Kind::Uuid, text), Value::Uuid(uuid));
        }
        nothing(
            Kind::Uuid,
            &[
                "49ec5248-2d9a-493f-99fa-9e1cfb95b43",
                "{49ec5248-2d9a-493f-99fa-9e1cfb95b430",
                "urn:49ec5248-2d9a-493f-99fa-9e1cfb95b430",
                "{urn:uuid:49ec5248-2d9a-493f-99fa-9e1cfb95b430}",
                "6079c6d3-ffe3-42ac-a3cf",
                "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz",
                "(6079c6d3-ffe3-42ac-a3cf-7137b101b6ca}",
                " 6079c6d3-ffe3-42ac-a3cf-7137b101b6ca ",
                "urn:uuid:{6079c6d3-ffe3-42ac-a3cf-7137b101b6ca}",
                "6079c6d3+ffe3-42ac-a3cf-7137b101b6ca",
                "6079c6d3-ffe3-02ac-a3cf-7137b101b6ca",
                "6079c6d3-ffe3-62ac-a3cf-7137b101b6ca",
                "6079c6d3-ffe3-42ac-c3cf-7137b101b6ca",
                "6079c6d3-ffe3-42ac-a3cf-7137b101b6c\u{e9}",
            ],
        );
        let nil = Uuid::read("00000000-0000-0000-0000-000000000000").expect("nil reads");
        assert!(nil.is_nil());
        assert_eq!(nil, Uuid::NIL);
        let dummy = Uuid::read("00000001-0002-1003-8004-000000000005").expect("reads");
        assert_eq!((dummy.version(), dummy.variant()), (1, 2));
        let x500 = Uuid::read("{6ba7b814-9dad-11d1-80b4-00c04fd430c8}").expect("reads");
        assert_eq!(x500.to_string(), "6ba7b814-9dad-11d1-80b4-00c04fd430c8");
        assert_eq!(Uuid::from_bytes(x500.bytes()), x500);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// termprops-test.cc (`test_termprops_uri`).
    #[test]
    fn uris_read_of_any_scheme_but_data_and_keep_their_text() {
        for text in ["https://www.gnome.org/index.html", "file:///uri/bin"] {
            let uri = Uri::read(text).expect("the URI reads");
            assert_eq!(read(Kind::Uri, text), Value::Uri(uri.clone()));
            assert_eq!(uri.text(), text);
            assert_eq!(uri.reference().to_string(), text);
        }
        nothing(
            Kind::Uri,
            &[
                "data:text/plain;base64,QQo=",
                "data:text/plain%3BQbase64,Qo=",
                "DATA:,a",
                "/relative/path",
                "http://a/%7",
            ],
        );
        assert!(Uri::read_file("file:///home").is_some());
        assert!(Uri::read_file("https://host/").is_none());
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: termprops.hh's
    /// `unparse_termprop_value`: a value not of the kind, or of a kind that
    /// has none, is written as nothing.
    #[test]
    fn a_value_is_written_only_as_its_own_kind() {
        let values = [
            Value::Bool(true),
            Value::Int(-2),
            Value::Uint(2),
            Value::Double(2.5),
            packed(0x12_3456, false),
            Value::String("a;b\n\\".into()),
            Value::Data(vec![1, 2]),
            Value::Uuid(Uuid::NIL),
            parse_value(Kind::Uri, "file:///").expect("reads"),
        ];
        for kind in KINDS {
            for value in &values {
                let written = unparse_value(kind, value);
                assert_eq!(written.is_some(), value.is_of(kind), "{kind:?} {value:?}");
                if let Some(written) = written {
                    assert_eq!(
                        parse_value(kind, &written).as_ref(),
                        Some(value),
                        "{written:?}"
                    );
                }
            }
        }
        assert_eq!(
            unparse_value(Kind::String, &Value::String("a;b\n\\".into())).as_deref(),
            Some("a\\sb\\n\\\\")
        );
        assert_eq!(
            unparse_value(Kind::Rgb, &packed(0x1234_5678, true)).as_deref(),
            Some("#123456")
        );
        assert_eq!(
            unparse_value(Kind::Rgba, &packed(0x1234_5678, true)).as_deref(),
            Some("#12345678")
        );
    }

    /// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
    /// 0.80.1's vteseq.cc (`parse_termprop`) and vte.cc
    /// (`emit_pending_signals`).
    #[test]
    fn statements_set_reset_query_and_signal_as_vte_s_do() {
        let mut properties = Properties::default();
        let changed = Applied {
            changed: true,
            queried: false,
        };
        let nothing = Applied::default();
        assert_eq!(properties.statement("vte.container.name=box"), changed);
        assert_eq!(properties.statement("vte.container.name=box"), nothing);
        assert_eq!(properties.statement("vte.container.uid=1000"), changed);
        assert_eq!(
            properties.take_changes(),
            [
                Change {
                    id: Id::CONTAINER_NAME,
                    value: Some(Value::String("box".into())),
                },
                Change {
                    id: Id::CONTAINER_UID,
                    value: Some(Value::Uint(1000)),
                },
            ]
        );
        assert_eq!(properties.take_changes(), []);
        // A value that reads as none resets.
        assert_eq!(properties.statement("vte.container.uid=-1"), changed);
        assert_eq!(properties.statement("vte.container.uid=-1"), nothing);
        assert!(properties.is_dirty(Id::CONTAINER_UID));
        assert_eq!(properties.value(Id::CONTAINER_UID), None);
        // A name alone resets.
        assert_eq!(properties.statement("vte.container.name"), changed);
        assert_eq!(properties.statement("vte.container.name"), nothing);
        // Kept from OSC, or of no value: not set by it, but reset.
        assert_eq!(properties.statement("xterm.title=a"), nothing);
        assert_eq!(properties.statement("vte.shell.precmd=1"), nothing);
        assert!(properties.set(Id::XTERM_TITLE, Value::String("t".into())));
        assert_eq!(properties.statement("xterm.title"), changed);
        // Queries, whatever the name; not with anything after the mark.
        let queried = Applied {
            changed: false,
            queried: true,
        };
        assert_eq!(properties.statement("vte.cwd?"), queried);
        assert_eq!(properties.statement("vte.ext.unknown.x?"), queried);
        assert_eq!(properties.statement("vte.cwd?x"), nothing);
        assert_eq!(
            queried.and(changed),
            Applied {
                changed: true,
                queried: true
            }
        );
        // Signals, once until taken; not of a value, not with anything after.
        assert_eq!(properties.statement("vte.shell.precmd!x"), nothing);
        assert_eq!(properties.statement("vte.shell.precmd!"), changed);
        assert_eq!(properties.statement("vte.shell.precmd!"), nothing);
        assert_eq!(properties.statement("vte.container.uid!"), nothing);
        assert_eq!(properties.statement("vte.ext.unknown.x!"), nothing);
        assert_eq!(properties.statement("vte.ext.unknown.x=1"), nothing);
        assert_eq!(properties.statement("vte.ext.unknown.x"), nothing);
        properties.take_changes();
        assert!(!properties.is_dirty(Id::SHELL_PRECMD));
        assert!(!properties.is_dirty(Id(MAX_PROPERTIES)));
    }

    /// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
    /// 0.80.1's vteseq.cc (`parse_termprop`'s prefix reset).
    #[test]
    fn a_prefix_resets_every_property_it_starts() {
        let mut properties = Properties::default();
        assert!(!properties.statement("vte.container.").changed);
        properties.statement("vte.container.name=a");
        properties.statement("vte.container.runtime=b");
        properties.statement("vte.icon.color=red");
        properties.statement("vte.shell.preexec!");
        properties.take_changes();
        assert!(properties.signal(Id::SHELL_PREEXEC, true));
        assert!(properties.statement("vte.container.").changed);
        assert!(properties.statement("vte.").changed);
        let changes = properties.take_changes();
        assert_eq!(
            changes.iter().map(|change| change.id).collect::<Vec<_>>(),
            [
                Id::CONTAINER_NAME,
                Id::CONTAINER_RUNTIME,
                Id::SHELL_PREEXEC,
                Id::ICON_COLOUR
            ]
        );
        assert!(changes.iter().all(|change| change.value.is_none()));
        assert!(!properties.statement("vte.").changed);
        assert!(!properties.statement("vte.container").changed);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
    /// 0.80.1's vte.cc (`emit_pending_signals`): an ephemeral property is
    /// reported with its value once, then loses it.
    #[test]
    fn an_ephemeral_value_is_taken_once_and_then_dropped() {
        let mut properties = Properties::default();
        assert!(properties.set(Id::SHELL_POSTEXEC, Value::Uint(1)));
        assert!(properties.set(Id::XTERM_TITLE, Value::String("t".into())));
        assert_eq!(
            properties.take_changes(),
            [
                Change {
                    id: Id::XTERM_TITLE,
                    value: Some(Value::String("t".into())),
                },
                Change {
                    id: Id::SHELL_POSTEXEC,
                    value: Some(Value::Uint(1)),
                },
            ]
        );
        assert_eq!(properties.value(Id::SHELL_POSTEXEC), None);
        assert_eq!(
            properties.value(Id::XTERM_TITLE),
            Some(&Value::String("t".into()))
        );
        assert_eq!(properties.take_changes(), []);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
    /// 0.80.1's vteinternal.hh (`reset_termprop`, `reset_termprops`) and
    /// vteseq.cc's OSC 777 (`maybe_set_termprop`, `maybe_set_termprop_void`).
    #[test]
    fn the_terminal_sets_resets_and_signals_as_vte_does() {
        let mut properties = Properties::default();
        assert!(!properties.set(Id::CONTAINER_UID, Value::Int(1)));
        assert!(!properties.set(Id(MAX_PROPERTIES), Value::Int(1)));
        assert!(properties.set(Id::PROGRESS_HINT, Value::Int(1)));
        assert!(!properties.set(Id::PROGRESS_HINT, Value::Int(1)));
        properties.take_changes();
        assert!(properties.reset(Id::PROGRESS_HINT));
        assert!(properties.is_dirty(Id::PROGRESS_HINT));
        assert!(!properties.reset(Id::PROGRESS_HINT));
        assert!(!properties.reset(Id(MAX_PROPERTIES)));
        // A signal is withdrawn by a reset.
        assert!(properties.signal(Id::SHELL_PRECMD, true));
        assert!(!properties.reset(Id::SHELL_PRECMD));
        assert!(!properties.is_dirty(Id::SHELL_PRECMD));
        assert!(!properties.signal(Id::SHELL_POSTEXEC, true));
        assert!(!properties.signal(Id(MAX_PROPERTIES), true));
        assert!(properties.signal(Id::SHELL_PREEXEC, false));
        properties.take_changes();
        assert!(properties.set(Id::CONTAINER_NAME, Value::String("a".into())));
        assert!(properties.signal(Id::SHELL_PREEXEC, true));
        properties.reset_all();
        assert_eq!(
            properties.take_changes(),
            [Change {
                id: Id::CONTAINER_NAME,
                value: None,
            }]
        );
        assert_eq!(properties.registry().len(), 13);
        let mut registry = Registry::new();
        let id = registry
            .install("vte.ext.test.flag", Kind::Bool, Flags::NONE)
            .expect("installs");
        let mut properties = Properties::new(registry);
        assert!(properties.statement("vte.ext.test.flag=true").changed);
        assert_eq!(properties.value(id), Some(&Value::Bool(true)));
    }

    /// Verifies: REQ-TERMINAL-21. Technique: partition. Oracle: specification
    /// -- what a value holds beside its place is counted by its kind: a
    /// number nothing, a string, data and a URI their bytes.
    #[test]
    fn the_values_are_counted_by_what_they_hold() {
        let mut registry = Registry::new();
        let data = registry
            .install("vte.ext.test.data", Kind::Data, Flags::NONE)
            .expect("installs");
        let mut properties = Properties::new(registry);
        let places = properties.held_bytes();
        assert!(places >= 14 * size_of::<Option<Value>>());
        assert!(properties.set(Id::PROGRESS_HINT, Value::Int(1)));
        assert_eq!(properties.held_bytes(), places);
        assert!(properties.set(Id::CONTAINER_NAME, Value::String("a".repeat(100))));
        assert!(properties.set(data, Value::Data(vec![0; 2048])));
        assert_eq!(properties.held_bytes(), places + 100 + 2048);
        assert!(properties.set_file_uri(Id::CURRENT_DIRECTORY, "file://host/home/a"));
        let uri = "file://host/home/a".len() + "file".len() + "host".len() + "/home/a".len();
        assert_eq!(properties.held_bytes(), places + 100 + 2048 + uri);
        properties.reset_all();
        assert_eq!(properties.held_bytes(), places);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: state transition. Oracle: VTE
    /// 0.80.1's vteseq.cc (`set_termprop_uri`, OSC 7 and OSC 6).
    #[test]
    fn osc_7_sets_the_working_directory_to_a_file_uri_only() {
        let mut properties = Properties::default();
        let directory = Id::CURRENT_DIRECTORY;
        assert!(!properties.set_file_uri(directory, ""));
        assert!(properties.set_file_uri(directory, "file://host/home/a"));
        assert!(!properties.set_file_uri(directory, "file://host/home/a"));
        let uri = Uri::read_file("file://host/home/a").expect("the URI reads");
        assert_eq!(uri.reference().path(), "/home/a");
        assert_eq!(properties.value(directory), Some(&Value::Uri(uri)));
        properties.take_changes();
        assert!(properties.set_file_uri(directory, "https://host/"));
        assert_eq!(properties.value(directory), None);
        assert!(properties.is_dirty(directory));
        assert!(properties.set_file_uri(directory, "https://host/"));
        assert!(properties.set_file_uri(Id::CURRENT_FILE, "file:///a"));
        assert!(properties.set_file_uri(Id::CURRENT_FILE, ""));
        assert!(!properties.set_file_uri(Id::XTERM_TITLE, "file:///a"));
    }

    /// Any text, and any text of the characters statements are made of.
    fn texts() -> impl Strategy<Value = String> {
        prop_oneof![
            any::<String>(),
            "[a-z0-9.=?!#;\\\\-]{0,24}",
            Just(String::new())
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TERMINAL-2. Technique: property. Oracle: invariant (no
        /// text panics a value's reader; what reads is of its kind, within
        /// its bounds, and is written back as text that reads as it -- a
        /// colour, which its text keeps to eight bits a component, as text
        /// that is written the same again).
        #[test]
        fn any_text_reads_as_a_value_that_is_written_back_or_as_none(text in texts()) {
            for kind in KINDS {
                if let Some(value) = parse_value(kind, &text) {
                    prop_assert!(value.is_of(kind));
                    if let Value::String(text) = &value {
                        prop_assert!(text.chars().count() <= 1024);
                    }
                    if let Value::Data(bytes) = &value {
                        prop_assert!(bytes.len() <= MAX_DATA_BYTES);
                    }
                    let written = unparse_value(kind, &value).unwrap_or_default();
                    let again = parse_value(kind, &written);
                    let rewritten = again.as_ref().and_then(|again| unparse_value(kind, again));
                    prop_assert_eq!(rewritten.as_deref(), Some(written.as_str()));
                    if !matches!(value, Value::Rgba(_)) {
                        prop_assert_eq!(again, Some(value));
                    }
                }
            }
        }

        /// Verifies: REQ-TERMINAL-2. Technique: property. Oracle: invariant (no
        /// statement panics; a property kept from OSC is never set by one).
        #[test]
        fn any_statement_leaves_the_properties_kept_from_osc_unset(
            statements in proptest::collection::vec(texts(), 0..8),
        ) {
            let mut properties = Properties::default();
            for statement in &statements {
                properties.statement(statement);
                properties.statement(&format!("vte.container.{statement}"));
                properties.statement(&format!("vte.cwd={statement}"));
            }
            prop_assert_eq!(properties.value(Id::CURRENT_DIRECTORY), None);
            prop_assert_eq!(properties.value(Id::XTERM_TITLE), None);
            let _ = properties.take_changes();
        }

        /// Verifies: REQ-TERMINAL-4. Technique: property. Oracle: relation
        /// (any text set as a string property is written back and read as
        /// itself).
        #[test]
        fn any_string_value_reads_back_as_itself(text in "[^\\x00]{0,64}") {
            let value = Value::String(text);
            let written = unparse_value(Kind::String, &value).unwrap_or_default();
            prop_assert_eq!(parse_value(Kind::String, &written), Some(value));
        }

        /// Verifies: REQ-TERMINAL-4. Technique: property. Oracle: relation
        /// (any bytes are written as base64 and read back as themselves).
        #[test]
        fn any_data_reads_back_as_itself(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let value = Value::Data(bytes);
            let written = unparse_value(Kind::Data, &value).unwrap_or_default();
            prop_assert_eq!(parse_value(Kind::Data, &written), Some(value));
        }

        /// Verifies: REQ-TERMINAL-4. Technique: property. Oracle: relation
        /// (any finite double is written and read back as itself).
        #[test]
        fn any_double_reads_back_as_itself(value in any::<f64>().prop_filter("finite", |value| value.is_finite())) {
            let written = unparse_value(Kind::Double, &Value::Double(value)).unwrap_or_default();
            prop_assert_eq!(parse_value(Kind::Double, &written), Some(Value::Double(value)));
        }
    }
}
