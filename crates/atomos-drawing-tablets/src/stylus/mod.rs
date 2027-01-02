// SPDX-License-Identifier: Apache-2.0

//! A stylus file of libwacom's (`wacom.stylus`, `lenovo.stylus`): a group
//! for each stylus, named by its identifier, holding its name, the group
//! of styli it belongs to, the styli it is paired with -- a pen with its
//! eraser end --, its eraser's kind, whether it has a lens or a wheel and
//! is a generic stylus, the number of its buttons, its axes and its kind;
//! or `AliasOf` another stylus, whose facts it takes where it gives none.
//!
//! [`read`] reads a file as libwacom's `libwacom_parse_stylus_keyfile`
//! reads it, by the one key-file reader, and refuses at its line every
//! value libwacom warns of and passes over: a group that names no stylus,
//! a key libwacom reads in no stylus, a boolean, a number, an eraser's
//! kind, an axis, an axis named twice and a kind that are none, and a
//! stylus that is no alias and says neither its name nor its kind. An
//! alias is read as written; the database resolves it ([`crate::database`]).

use std::borrow::Cow;

use atomos_desktop_entry::keyfile::{self, KeyFile, Malformed, Value};

use crate::identity::{StylusId, Unidentified};

/// A stylus, as the database holds it once its alias and its pairing are
/// resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a fact libwacom names of a stylus, as its keys are"
)]
pub struct Stylus {
    /// Its identifier.
    pub(crate) id: StylusId,
    /// Its name.
    pub(crate) name: Cow<'static, str>,
    /// The group of styli it belongs to, which a tablet may name whole.
    pub(crate) group: Option<Cow<'static, str>>,
    /// The styli it is paired with: a pen's eraser end, an eraser's pen.
    pub(crate) paired: Cow<'static, [StylusId]>,
    /// Whether one of the styli it is paired with is an eraser.
    pub(crate) has_eraser: bool,
    /// What kind of eraser it is.
    pub(crate) eraser: Eraser,
    /// Whether it has a lens: a puck's.
    pub(crate) lens: bool,
    /// Whether it has a wheel.
    pub(crate) wheel: bool,
    /// Whether it is one of libwacom's generic styli, which a tablet that
    /// tells nothing of its own takes.
    pub(crate) generic: bool,
    /// The number of its buttons.
    pub(crate) buttons: u8,
    /// Its axes.
    pub(crate) axes: Axes,
    /// Its kind.
    pub(crate) kind: Kind,
}

/// A stylus's eraser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Eraser {
    /// It is no eraser.
    None,
    /// It is the other end of a pen, which the pen is turned to.
    Invert,
    /// It is a pen's button that makes the pen an eraser.
    Button,
}

/// A stylus's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A general pen.
    General,
    /// An inking pen.
    Inking,
    /// An airbrush.
    Airbrush,
    /// A classic pen.
    Classic,
    /// A marker pen.
    Marker,
    /// A stroke pen.
    Stroke,
    /// A puck: a mouse on the tablet.
    Puck,
    /// A three-dimensional pen.
    ThreeDimensional,
    /// A pen of a mobile device.
    Mobile,
}

/// The axes a stylus reports beside its position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each an axis libwacom names, as its flags are"
)]
pub struct Axes {
    /// Its tilt.
    pub(crate) tilt: bool,
    /// Its rotation about its own axis.
    pub(crate) rotation: bool,
    /// Its distance from the tablet.
    pub(crate) distance: bool,
    /// The pressure on its tip.
    pub(crate) pressure: bool,
    /// An airbrush's slider.
    pub(crate) slider: bool,
}

/// A stylus file's group, as written: its own facts, each where it gives
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The line its group begins on.
    pub(crate) line: usize,
    /// Its identifier.
    pub(crate) id: StylusId,
    /// The stylus it is an alias of.
    pub(crate) alias_of: Option<StylusId>,
    /// `Name`.
    pub(crate) name: Option<String>,
    /// `Group`.
    pub(crate) group: Option<String>,
    /// `PairedStylusIds`.
    pub(crate) paired: Option<Vec<StylusId>>,
    /// `EraserType`.
    pub(crate) eraser: Option<Eraser>,
    /// `HasLens`.
    pub(crate) lens: Option<bool>,
    /// `HasWheel`.
    pub(crate) wheel: Option<bool>,
    /// `IsGenericStylus`.
    pub(crate) generic: Option<bool>,
    /// `Buttons`.
    pub(crate) buttons: Option<u8>,
    /// `Axes`.
    pub(crate) axes: Option<Axes>,
    /// `Type`.
    pub(crate) kind: Option<Kind>,
}

atomos_error::error! {
    /// Why a stylus file does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is no key file.
        #[error(transparent)]
        KeyFile(#[from] keyfile::Error),
        /// A line of it says what no stylus is.
        #[error("line {line}: {refusal}")]
        Refused {
            /// The line, counted from one.
            line: usize,
            /// What it says.
            refusal: Refusal,
        },
    }
}

atomos_error::error! {
    /// What a line of a stylus file says that no stylus is.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// A group's name, or an `AliasOf`, that is no stylus's identifier.
        #[error(transparent)]
        Identifier(#[from] Unidentified),
        /// A key libwacom reads in no stylus.
        #[error("{0:?} is no key of a stylus")]
        Key(String),
        /// A key given for a language.
        #[error("{0:?} is given for a language, and a stylus's facts are not")]
        Localised(String),
        /// A value that is not of its key's type.
        #[error("{key}: {malformed}")]
        Malformed {
            /// The key.
            key: &'static str,
            /// Why.
            malformed: Malformed,
        },
        /// An eraser's kind that is none of `None`, `Invert` and `Button`.
        #[error("{0:?} is no eraser's kind: None, Invert or Button")]
        Eraser(String),
        /// An axis that is none of `Tilt`, `RotationZ`, `Distance`, `Pressure`
        /// and `Slider`.
        #[error("{0:?} is no axis: Tilt, RotationZ, Distance, Pressure or Slider")]
        Axis(String),
        /// An axis named twice.
        #[error("the axis {0:?} is named twice")]
        AxisTwice(String),
        /// A kind libwacom does not name.
        #[error(
            "{0:?} is no stylus's kind: General, Inking, Airbrush, Classic, Marker, Stroke, Puck, 3D \
         or Mobile"
        )]
        Kind(String),
        /// A number of buttons beyond a byte.
        #[error("{0} buttons are more than a stylus has")]
        Buttons(i32),
        /// A stylus that is no alias and does not say this fact of itself.
        #[error("the stylus says no {0}, and is the alias of none")]
        Unsaid(&'static str),
    }
}

/// The keys a stylus's group may hold, as libwacom 2.20.1 reads them.
const KEYS: [&str; 11] = [
    "Name",
    "Group",
    "AliasOf",
    "PairedStylusIds",
    "EraserType",
    "HasLens",
    "HasWheel",
    "IsGenericStylus",
    "Buttons",
    "Axes",
    "Type",
];

/// The styli the stylus file `text` holds, in its order.
///
/// # Errors
///
/// [`Error`] at the first line that is no key file's, or says what no
/// stylus is.
pub fn read(text: &str) -> Result<Vec<Entry>, Error> {
    let file = keyfile::read(text)?;
    let refused = |line, refusal| Error::Refused { line, refusal };
    for (line, key, localised) in keys(&file) {
        if localised {
            return Err(refused(line, Refusal::Localised(key.to_owned())));
        }
        if !KEYS.contains(&key) {
            return Err(refused(line, Refusal::Key(key.to_owned())));
        }
    }
    file.groups()
        .into_iter()
        .map(|group| {
            let line = header(&file, group);
            let id =
                StylusId::read(group).map_err(|unidentified| refused(line, unidentified.into()))?;
            entry(&file, group, line, id)
        })
        .collect()
}

/// The stylus of the group `group`, whose header is on `line`.
fn entry(file: &KeyFile, group: &str, line: usize, id: StylusId) -> Result<Entry, Error> {
    let at = |key| file.line_of(group, key).unwrap_or(line);
    let refused = |key, refusal| Error::Refused {
        line: at(key),
        refusal,
    };
    let malformed =
        |key: &'static str| move |malformed| refused(key, Refusal::Malformed { key, malformed });
    let string = |key: &'static str| file.string(group, key).map_err(malformed(key));
    let boolean = |key: &'static str| {
        file.value(group, key)
            .map(Value::boolean)
            .transpose()
            .map_err(malformed(key))
    };
    let alias_of = file
        .value(group, "AliasOf")
        .map(|value| StylusId::read(value.raw()))
        .transpose()
        .map_err(|unidentified| refused("AliasOf", unidentified.into()))?;
    let paired = file
        .value(group, "PairedStylusIds")
        .map(|value| {
            value
                .list()
                .map_err(malformed("PairedStylusIds"))?
                .iter()
                .map(|id| {
                    StylusId::read(id)
                        .map_err(|unidentified| refused("PairedStylusIds", unidentified.into()))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let eraser = string("EraserType")?
        .map(|word| match word.as_str() {
            "None" => Ok(Eraser::None),
            "Invert" => Ok(Eraser::Invert),
            "Button" => Ok(Eraser::Button),
            _ => Err(refused("EraserType", Refusal::Eraser(word))),
        })
        .transpose()?;
    let buttons = file
        .value(group, "Buttons")
        .map(|value| {
            let number = value.integer().map_err(malformed("Buttons"))?;
            u8::try_from(number).map_err(|_| refused("Buttons", Refusal::Buttons(number)))
        })
        .transpose()?;
    let axes = file
        .value(group, "Axes")
        .map(|value| {
            let mut axes = Axes::default();
            for axis in value.list().map_err(malformed("Axes"))? {
                let flag = match axis.as_str() {
                    "Tilt" => &mut axes.tilt,
                    "RotationZ" => &mut axes.rotation,
                    "Distance" => &mut axes.distance,
                    "Pressure" => &mut axes.pressure,
                    "Slider" => &mut axes.slider,
                    _ => return Err(refused("Axes", Refusal::Axis(axis))),
                };
                if *flag {
                    return Err(refused("Axes", Refusal::AxisTwice(axis)));
                }
                *flag = true;
            }
            Ok(axes)
        })
        .transpose()?;
    let kind = string("Type")?
        .map(|word| kind(&word).ok_or_else(|| refused("Type", Refusal::Kind(word))))
        .transpose()?;
    let entry = Entry {
        line,
        id,
        alias_of,
        name: string("Name")?,
        group: string("Group")?,
        paired,
        eraser,
        lens: boolean("HasLens")?,
        wheel: boolean("HasWheel")?,
        generic: boolean("IsGenericStylus")?,
        buttons,
        axes,
        kind,
    };
    if entry.alias_of.is_none() {
        if entry.name.is_none() {
            return Err(refused("Name", Refusal::Unsaid("name")));
        }
        if entry.kind.is_none() {
            return Err(refused("Type", Refusal::Unsaid("kind")));
        }
    }
    Ok(entry)
}

/// The kind `word` names, as libwacom's `type_from_str` reads it.
fn kind(word: &str) -> Option<Kind> {
    Some(match word {
        "General" => Kind::General,
        "Inking" => Kind::Inking,
        "Airbrush" => Kind::Airbrush,
        "Classic" => Kind::Classic,
        "Marker" => Kind::Marker,
        "Stroke" => Kind::Stroke,
        "Puck" => Kind::Puck,
        "3D" => Kind::ThreeDimensional,
        "Mobile" => Kind::Mobile,
        _ => return None,
    })
}

/// Every group's header of `file` with its line, in the file's order.
pub(crate) fn headers(file: &KeyFile) -> impl Iterator<Item = (usize, &str)> {
    file.lines()
        .iter()
        .enumerate()
        .filter_map(|(index, line)| match line {
            keyfile::Line::Group(name) => Some((index + 1, name.as_str())),
            keyfile::Line::Blank | keyfile::Line::Comment(_) | keyfile::Line::Pair(_) => None,
        })
}

/// The line of the first header of the group `group`, which `file`
/// holds.
pub(crate) fn header(file: &KeyFile, group: &str) -> usize {
    headers(file)
        .find(|(_, name)| *name == group)
        .map_or(1, |(line, _)| line)
}

/// Every key's line of `file`: its line, its key and whether it is given
/// for a language.
pub(crate) fn keys(file: &KeyFile) -> impl Iterator<Item = (usize, &str, bool)> {
    file.lines()
        .iter()
        .enumerate()
        .filter_map(|(index, line)| match line {
            keyfile::Line::Pair(pair) => Some((index + 1, pair.key(), pair.locale().is_some())),
            keyfile::Line::Blank | keyfile::Line::Comment(_) | keyfile::Line::Group(_) => None,
        })
}

impl Stylus {
    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> StylusId {
        self.id
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The group of styli it belongs to.
    #[must_use]
    pub fn group(&self) -> Option<&str> {
        self.group.as_deref()
    }

    /// The styli it is paired with.
    #[must_use]
    pub fn paired(&self) -> &[StylusId] {
        &self.paired
    }

    /// Whether one of the styli it is paired with is an eraser: a pen
    /// with an eraser end.
    #[must_use]
    pub const fn has_eraser(&self) -> bool {
        self.has_eraser
    }

    /// What kind of eraser it is.
    #[must_use]
    pub const fn eraser(&self) -> Eraser {
        self.eraser
    }

    /// Whether it has a lens.
    #[must_use]
    pub const fn lens(&self) -> bool {
        self.lens
    }

    /// Whether it has a wheel.
    #[must_use]
    pub const fn wheel(&self) -> bool {
        self.wheel
    }

    /// Whether it is one of libwacom's generic styli.
    #[must_use]
    pub const fn generic(&self) -> bool {
        self.generic
    }

    /// The number of its buttons.
    #[must_use]
    pub const fn buttons(&self) -> u8 {
        self.buttons
    }

    /// Its axes.
    #[must_use]
    pub const fn axes(&self) -> Axes {
        self.axes
    }

    /// Its kind.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// The name a tool is shown by, as libinput gives it
    /// (`libinput_tablet_tool_get_name`): its name, but none for a generic
    /// stylus, whose name says nothing of the tool in a person's hand.
    #[must_use]
    pub fn tool_name(&self) -> Option<&str> {
        (!self.generic).then_some(&*self.name)
    }

    /// The buttons a tool of this stylus has, by their codes, as libinput
    /// gives a tool's (`tool_set_bits_from_libwacom`): a puck's from the
    /// mouse's left button on, as many as it has; a pen's `BTN_STYLUS`,
    /// `BTN_STYLUS2` and `BTN_STYLUS3`, as many as it has, three at most.
    /// A tool has of these only those its tablet reports.
    #[must_use]
    pub fn tool_buttons(&self) -> Vec<u16> {
        if self.kind == Kind::Puck {
            (0..u16::from(self.buttons))
                .map(|offset| crate::code::BUTTON_LEFT + offset)
                .collect()
        } else {
            [
                crate::code::STYLUS,
                crate::code::STYLUS_2,
                crate::code::STYLUS_3,
            ]
            .into_iter()
            .take(usize::from(self.buttons))
            .collect()
        }
    }

    /// Whether a pen of this stylus is offered a button that makes it an
    /// eraser, as libinput offers one (`tool_init_eraser_button`): every
    /// pen but one that is paired with an eraser and is itself of the
    /// eraser kind `Invert`. libwacom gives a pen paired with an eraser no
    /// eraser kind of its eraser's (`libwacom_setup_paired_attributes` sets
    /// `has_eraser` alone; the kind is the stylus's own `EraserType`), so a
    /// pen with an eraser end is offered the button all the same, as
    /// libinput's code offers it, whatever its comment says; no stylus of
    /// libwacom 2.20.1 is withheld it.
    #[must_use]
    pub fn eraser_button_offered(&self) -> bool {
        !(self.has_eraser && self.eraser == Eraser::Invert)
    }

    /// The axes a tool of this stylus has, as libinput gives a tool's
    /// (`tool_set_bits_from_libwacom`): the stylus's, but a puck's tilt,
    /// which libinput gives as its rotation. A tool has of these only those
    /// its tablet reports, and a wheel where [`Stylus::wheel`] says so.
    #[must_use]
    pub const fn tool_axes(&self) -> Axes {
        let turned = matches!(self.kind, Kind::Puck) && self.axes.tilt;
        Axes {
            tilt: self.axes.tilt && !turned,
            rotation: self.axes.rotation || turned,
            ..self.axes
        }
    }
}

impl Axes {
    /// Whether it reports its tilt, which libinput gives a puck as its
    /// rotation ([`Stylus::tool_axes`]).
    #[must_use]
    pub const fn tilt(self) -> bool {
        self.tilt
    }

    /// Whether it reports its rotation about its own axis.
    #[must_use]
    pub const fn rotation(self) -> bool {
        self.rotation
    }

    /// Whether it reports its distance from the tablet.
    #[must_use]
    pub const fn distance(self) -> bool {
        self.distance
    }

    /// Whether it reports the pressure on its tip.
    #[must_use]
    pub const fn pressure(self) -> bool {
        self.pressure
    }

    /// Whether it reports an airbrush's slider.
    #[must_use]
    pub const fn slider(self) -> bool {
        self.slider
    }
}

impl Kind {
    /// The kind's word, as a stylus file writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Inking => "Inking",
            Self::Airbrush => "Airbrush",
            Self::Classic => "Classic",
            Self::Marker => "Marker",
            Self::Stroke => "Stroke",
            Self::Puck => "Puck",
            Self::ThreeDimensional => "3D",
            Self::Mobile => "Mobile",
        }
    }
}

impl Eraser {
    /// The eraser's word, as a stylus file writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Invert => "Invert",
            Self::Button => "Button",
        }
    }
}

#[cfg(test)]
mod tests;
