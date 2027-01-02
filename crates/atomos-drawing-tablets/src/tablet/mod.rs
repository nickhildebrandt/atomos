// SPDX-License-Identifier: Apache-2.0

//! A tablet file of libwacom's (`<model>.tablet`): a tablet's description
//! -- its name and model, the devices it is matched to and the one paired
//! with it, its class, size and integration in a display, the styli it
//! takes, its features, its rings, strips and dials and their status
//! LEDs, its pad's buttons with their positions, mode switches and codes,
//! and the keys beside them.
//!
//! [`read`] reads a file as libwacom's `libwacom_parse_tablet_keyfile`
//! reads it, by the one key-file reader, and refuses at its line every
//! value libwacom warns of, aborts on or passes over silently: a group or a
//! key libwacom reads in no tablet ([`IGNORED`] names the six the release
//! carries and libwacom reads in none), a match, a number, a boolean, a
//! class, an integration, a stylus, a status LED, a button's letter, a code
//! and a key that are none, a size not in millimetres, a layout's name with
//! a path in it, buttons whose letters leave a gap, a button with two
//! positions or two mode switches, codes for fewer or more buttons than the
//! pad has, a button the kernel's order gives no code, and the two
//! combinations libwacom calls impossible. A stylus is read as named; the
//! database resolves it ([`crate::database`]).

use std::borrow::Cow;

use atomos_desktop_entry::keyfile::{self, KeyFile, Malformed, Value};

use crate::code;
use crate::identity::{Match, StylusId, Unidentified, Unmatched};
use crate::stylus::{header, headers};

/// A tablet, as the database holds it once its styli are resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tablet {
    /// The file it is described in.
    pub(crate) file: Cow<'static, str>,
    /// Its name, as the kernel announces the device.
    pub(crate) name: Cow<'static, str>,
    /// Its model's name, where it differs from its name.
    pub(crate) model: Option<Cow<'static, str>>,
    /// The devices it is matched to, its default first.
    pub(crate) matches: Cow<'static, [Match]>,
    /// The device of the same physical tablet with other identifiers: its
    /// touch, where that is a device of its own.
    pub(crate) paired: Option<Match>,
    /// Its class.
    pub(crate) class: Class,
    /// The width of its drawing area in millimetres, where it is known.
    pub(crate) width: Option<u16>,
    /// The height of its drawing area in millimetres, where it is known.
    pub(crate) height: Option<u16>,
    /// Where it is integrated; none where the description does not say,
    /// and the kernel's properties decide.
    pub(crate) integration: Option<Integration>,
    /// The styli it takes, by their identifiers, in libwacom's order.
    pub(crate) styli: Cow<'static, [StylusId]>,
    /// Its features.
    pub(crate) features: Features,
    /// The number of its rings.
    pub(crate) rings: u8,
    /// The number of its strips.
    pub(crate) strips: u8,
    /// The number of its dials.
    pub(crate) dials: u8,
    /// The controls whose mode a status LED shows, in the description's
    /// order: an LED group's index is its place here.
    pub(crate) status_leds: Cow<'static, [Control]>,
    /// Whether it has a pad: a `[Buttons]` or a `[Keys]` group.
    pub(crate) pad: bool,
    /// Its pad's buttons, from `A` on.
    pub(crate) buttons: Cow<'static, [Button]>,
    /// How many modes each control's mode switch steps through.
    pub(crate) modes: Modes,
    /// The keys and switches its pad reports beside its buttons.
    pub(crate) keys: Cow<'static, [Key]>,
}

/// A tablet's class: deprecated by libwacom since 1.4, and read only where
/// a pad's codes are not given, to choose their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    /// No class, or one not given.
    Unknown,
    /// Wacom's Intuos3.
    Intuos3,
    /// Wacom's Intuos4.
    Intuos4,
    /// Wacom's Intuos5.
    Intuos5,
    /// Wacom's Cintiq.
    Cintiq,
    /// Wacom's Bamboo, and an external tablet of another vendor.
    Bamboo,
    /// Wacom's Graphire.
    Graphire,
    /// Wacom's Intuos.
    Intuos,
    /// Wacom's Intuos2.
    Intuos2,
    /// A tablet built into a display, Wacom's ISDV4 and others'.
    Isdv4,
    /// A pen display.
    PenDisplay,
    /// A remote of buttons.
    Remote,
}

/// Where a tablet is integrated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Integration {
    /// In a display: a pen display, or a laptop's screen.
    pub(crate) display: bool,
    /// In the system: a laptop's or a tablet computer's own.
    pub(crate) system: bool,
    /// A remote of buttons.
    pub(crate) remote: bool,
}

/// A tablet's features.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a feature libwacom names, as its flags are"
)]
pub struct Features {
    /// It takes styli.
    pub(crate) stylus: bool,
    /// It takes touch.
    pub(crate) touch: bool,
    /// It can be turned for the left hand.
    pub(crate) reversible: bool,
    /// It has a switch that turns its touch off.
    pub(crate) touch_switch: bool,
}

/// A control that a pad's button switches the mode of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Control {
    /// The first ring.
    Ring,
    /// The second ring.
    Ring2,
    /// The first strip.
    Strip,
    /// The second strip.
    Strip2,
    /// The first dial.
    Dial,
    /// The second dial.
    Dial2,
}

/// Where a pad's button is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Position {
    /// On the left.
    Left,
    /// On the right.
    Right,
    /// At the top.
    Top,
    /// At the bottom.
    Bottom,
}

/// A pad's button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Button {
    /// Where it is, where the description says.
    pub(crate) position: Option<Position>,
    /// The control whose mode it switches, where it switches one.
    pub(crate) switches: Option<Control>,
    /// The mode it switches to.
    pub(crate) target: Target,
    /// Whether it has an OLED display beside it.
    pub(crate) oled: bool,
    /// Its code.
    pub(crate) code: u16,
}

/// The mode a button switches its control to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Target {
    /// The next mode, after the last the first: a control's one switch.
    Next,
    /// This mode: one of a control's several switches, by its place among
    /// them.
    Mode(u8),
}

/// How many modes each control's mode switch steps through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Modes {
    /// The first ring's.
    pub(crate) ring: u8,
    /// The second ring's.
    pub(crate) ring2: u8,
    /// Both strips'.
    pub(crate) strips: u8,
    /// The first dial's.
    pub(crate) dial: u8,
    /// The second dial's.
    pub(crate) dial2: u8,
}

/// A key or a switch a pad reports beside its buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Key {
    /// A key (`EV_KEY`), by its code: 0 for one that reports nothing.
    Key(u16),
    /// A switch (`EV_SW`), by its code.
    Switch(u16),
}

/// A tablet file, as written: its tablet with its styli as named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    /// The tablet, its styli not yet resolved.
    pub(crate) tablet: Tablet,
    /// Its styli as named: by their identifiers and their groups; libwacom's
    /// two fallback styli where it names none and takes styli.
    pub(crate) styli: Vec<Named>,
    /// The line of each stylus's name.
    pub(crate) styli_line: usize,
    /// The line of its matches.
    pub(crate) matches_line: usize,
}

/// A stylus as a tablet names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Named {
    /// By its identifier.
    Id(StylusId),
    /// Every stylus of a group, by the group's name.
    Group(String),
}

/// Keys the release's files carry that libwacom 2.20.1 reads in no
/// tablet, each with its group: read and passed over, as libwacom passes
/// them over, so that a key libwacom does read is never one of them. Any
/// other key libwacom does not read is refused.
pub const IGNORED: [(&str, &str, &str); 6] = [
    (
        "Device",
        "PairedIDs",
        "the example file's spelling of PairedID, which libwacom reads not: the release's \
         wacom-isdv4-2d1f-0040.tablet pairs by it, and libwacom pairs it with none",
    ),
    (
        "Features",
        "Group",
        "a stylus's key, which a tablet names its styli by in Styli",
    ),
    (
        "Features",
        "Buttons",
        "a stylus's key; a pad's buttons are its [Buttons] group's",
    ),
    (
        "Features",
        "BuiltIn",
        "a key libwacom read before its integration flags",
    ),
    (
        "Features",
        "DialNumModes",
        "a [Buttons] key, which libwacom reads there alone: the release's \
         huion-keydial-k20.tablet gives it here, and its dial steps through no modes in libwacom",
    ),
    (
        "Features",
        "EvdevCodes",
        "a [Buttons] key, which libwacom reads there alone: the release's \
         wacom-bamboo-16fg-s-p.tablet, a tablet of no buttons, gives it here",
    ),
];

/// The keys each group of a tablet may hold, as libwacom 2.20.1 reads
/// them.
const GROUPS: [(&str, &[&str]); 4] = [
    (
        "Device",
        &[
            "Name",
            "ModelName",
            "DeviceMatch",
            "PairedID",
            "Class",
            "Width",
            "Height",
            "IntegratedIn",
            "Layout",
            "Styli",
        ],
    ),
    (
        "Features",
        &[
            "Stylus",
            "Reversible",
            "Touch",
            "TouchSwitch",
            "NumRings",
            "NumDials",
            "NumStrips",
            "StatusLEDs",
        ],
    ),
    (
        "Buttons",
        &[
            "Left",
            "Right",
            "Top",
            "Bottom",
            "EvdevCodes",
            "OLEDs",
            "Ring",
            "RingNumModes",
            "Ring2",
            "Ring2NumModes",
            "Strip",
            "Strip2",
            "StripsNumModes",
            "Dial",
            "DialNumModes",
            "Dial2",
            "Dial2NumModes",
        ],
    ),
    ("Keys", &["KeyCodes"]),
];

/// The most keys a pad's description gives: libwacom's `keycodes[32]`.
const KEYS_MOST: usize = 32;

/// libwacom's generic pen with an eraser end, which a tablet that takes
/// styli and names none takes.
pub const FALLBACK_PEN: StylusId = StylusId::new(0, 0xfffff);

/// The eraser end of [`FALLBACK_PEN`].
pub const FALLBACK_ERASER: StylusId = StylusId::new(0, 0xffffe);

atomos_error::error! {
    /// Why a tablet file does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is no key file.
        #[error(transparent)]
        KeyFile(#[from] keyfile::Error),
        /// A line of it says what no tablet is.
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
    /// What a line of a tablet file says that no tablet is.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// A group libwacom reads in no tablet.
        #[error("[{0}] is no group of a tablet: Device, Features, Buttons or Keys")]
        Group(String),
        /// A key libwacom reads in no tablet.
        #[error("{key:?} is no key of a tablet's [{group}]")]
        Key {
            /// The group.
            group: String,
            /// The key.
            key: String,
        },
        /// A key given for a language.
        #[error("{0:?} is given for a language, and a tablet's facts are not")]
        Localised(String),
        /// A key every tablet gives that this one does not.
        #[error("[Device] gives no {0}")]
        Missing(&'static str),
        /// A value that is not of its key's type.
        #[error("{key}: {malformed}")]
        Malformed {
            /// The key.
            key: &'static str,
            /// Why.
            malformed: Malformed,
        },
        /// A device's match that is none.
        #[error(transparent)]
        Match(#[from] Unmatched),
        /// A stylus that is no stylus's identifier.
        #[error(transparent)]
        Stylus(#[from] Unidentified),
        /// A stylus named neither by its identifier nor by its group.
        #[error("{0:?} names no stylus: `0x` and its identifier, or `@` and its group")]
        StylusNamed(String),
        /// A number out of its range.
        #[error("{key} is {value}, and is from 0 to {most}")]
        Range {
            /// The key.
            key: &'static str,
            /// Its value.
            value: i32,
            /// The most it may be.
            most: i32,
        },
        /// A size that is no number of millimetres: libwacom warns of one below
        /// 20, and takes it for inches.
        #[error("{key} is {value}, which is no number of millimetres")]
        Inches {
            /// The key.
            key: &'static str,
            /// Its value.
            value: i32,
        },
        /// A class libwacom does not name.
        #[error("{0:?} is no tablet's class")]
        Class(String),
        /// An integration that is none of `Display`, `System` and `Remote`.
        #[error("{0:?} is no integration: Display, System or Remote")]
        Integration(String),
        /// A layout's name with a path in it.
        #[error("the layout {0:?} holds a path")]
        Layout(String),
        /// Two features libwacom calls impossible together.
        #[error("{0}")]
        Impossible(&'static str),
        /// A status LED of no control.
        #[error("{0:?} is no control with a status LED: Ring, Ring2, Strip, Strip2, Dial or Dial2")]
        Led(String),
        /// A button that is no capital letter.
        #[error("{0:?} is no button: a capital letter from A to Z")]
        Letter(String),
        /// Buttons whose letters leave a gap.
        #[error("the buttons skip {0}: a pad's are A and the letters after it")]
        Gap(char),
        /// A button given two positions.
        #[error("the button {0} is given two positions")]
        Positions(char),
        /// A button that switches two controls' modes.
        #[error("the button {0} switches two controls' modes")]
        Switches(char),
        /// More buttons switching one control to a mode each than libinput
        /// knows modes of: it takes a fifth's for the next.
        #[error("{0} buttons switch one control to a mode each, and libinput knows four modes")]
        Targets(usize),
        /// A code that is no pad's button.
        #[error(
            "{0:?} is no pad's button: BTN_ and its name, or `0x` and its code, from BTN_MISC to before BTN_DIGI"
        )]
        Code(String),
        /// Codes for fewer or more buttons than the pad has.
        #[error("{codes} codes are given for {buttons} buttons")]
        Codes {
            /// The codes given.
            codes: usize,
            /// The pad's buttons.
            buttons: usize,
        },
        /// A button the kernel's order gives no code, where no codes are
        /// given.
        #[error("no codes are given, and the kernel's order gives the button {0} none")]
        Uncoded(char),
        /// A key or a switch that is none.
        #[error("{0:?} is no pad's key or switch: KEY_ or SW_ and its name, or `0x` and a key's code")]
        KeyCode(String),
        /// More keys than libwacom holds.
        #[error("{0} keys are more than the {KEYS_MOST} a pad's description gives")]
        Keys(usize),
    }
}

/// The tablet the tablet file `text`, named `file`, describes.
///
/// # Errors
///
/// [`Error`] at the first line that is no key file's, or says what no
/// tablet is.
pub fn read(file: &str, text: &str) -> Result<Description, Error> {
    let keyfile = keyfile::read(text)?;
    Reading::new(&keyfile).description(file)
}

/// A tablet file being read.
struct Reading<'a> {
    /// The file.
    file: &'a KeyFile,
}

/// A button's facts as its keys give them, before its code.
#[derive(Debug, Clone, Copy, Default)]
struct Given {
    /// Its position.
    position: Option<Position>,
    /// The control it switches.
    switches: Option<Control>,
    /// The mode it switches to.
    target: Option<Target>,
    /// Whether it has an OLED.
    oled: bool,
}

/// The keys of `[Buttons]` that give buttons, and what each gives them.
const BUTTON_KEYS: [(&str, Flag); 11] = [
    ("Left", Flag::Position(Position::Left)),
    ("Right", Flag::Position(Position::Right)),
    ("Top", Flag::Position(Position::Top)),
    ("Bottom", Flag::Position(Position::Bottom)),
    ("Ring", Flag::Switch(Control::Ring)),
    ("Ring2", Flag::Switch(Control::Ring2)),
    ("Strip", Flag::Switch(Control::Strip)),
    ("Strip2", Flag::Switch(Control::Strip2)),
    ("OLEDs", Flag::Oled),
    ("Dial", Flag::Switch(Control::Dial)),
    ("Dial2", Flag::Switch(Control::Dial2)),
];

/// What a key of `[Buttons]` gives its buttons.
#[derive(Debug, Clone, Copy)]
enum Flag {
    /// A position.
    Position(Position),
    /// A control's mode switch.
    Switch(Control),
    /// An OLED.
    Oled,
}

impl<'a> Reading<'a> {
    /// The reading of `file`.
    const fn new(file: &'a KeyFile) -> Self {
        Self { file }
    }

    /// The line of `key` in `group`, or of the group's header where the
    /// key is not there.
    fn line(&self, group: &str, key: &str) -> usize {
        self.file
            .line_of(group, key)
            .unwrap_or_else(|| header(self.file, group))
    }

    /// `refusal` at the line of `key` in `group`.
    fn refused(&self, group: &str, key: &str, refusal: Refusal) -> Error {
        Error::Refused {
            line: self.line(group, key),
            refusal,
        }
    }

    /// The value `key` holds in `group` read by `how`, a malformed one
    /// refused at its line.
    fn typed<T>(
        &self,
        group: &str,
        key: &'static str,
        how: impl FnOnce(&Value) -> Result<T, Malformed>,
    ) -> Result<Option<T>, Error> {
        self.file
            .value(group, key)
            .map(how)
            .transpose()
            .map_err(|malformed| self.refused(group, key, Refusal::Malformed { key, malformed }))
    }

    /// The boolean `key` of `[Features]`, false where it is not given.
    fn feature(&self, key: &'static str) -> Result<bool, Error> {
        Ok(self
            .typed("Features", key, Value::boolean)?
            .unwrap_or(false))
    }

    /// The number `key` holds in `group`, from 0 to `most`, 0 where it is
    /// not given.
    fn number(&self, group: &str, key: &'static str, most: u8) -> Result<u8, Error> {
        let value = self.typed(group, key, Value::integer)?.unwrap_or(0);
        u8::try_from(value)
            .ok()
            .filter(|value| *value <= most)
            .ok_or_else(|| {
                self.refused(
                    group,
                    key,
                    Refusal::Range {
                        key,
                        value,
                        most: i32::from(most),
                    },
                )
            })
    }

    /// The tablet's description, the file being named `name`.
    fn description(&self, name: &str) -> Result<Description, Error> {
        self.shape()?;
        let device = |key: &'static str| self.typed("Device", key, Value::string);
        let display_name = device("Name")?
            .ok_or_else(|| self.refused("Device", "Name", Refusal::Missing("Name")))?;
        let mut matches: Vec<Match> = Vec::new();
        for text in self
            .typed("Device", "DeviceMatch", Value::list)?
            .ok_or_else(|| self.refused("Device", "DeviceMatch", Refusal::Missing("DeviceMatch")))?
        {
            let each = Match::read(&text)
                .map_err(|unmatched| self.refused("Device", "DeviceMatch", unmatched.into()))?;
            // A match given twice in one file is one, as libwacom keeps it
            // (`libwacom_add_match`): the release's `xp-pen-artist12.tablet`
            // gives one twice.
            if !matches.contains(&each) {
                matches.push(each);
            }
        }
        if matches.is_empty() {
            return Err(self.refused("Device", "DeviceMatch", Refusal::Missing("DeviceMatch")));
        }
        // A pairing is with a device: libwacom's `match_from_string` reads
        // no `generic` there.
        let paired = device("PairedID")?
            .map(|text| {
                Match::read(&text)
                    .ok()
                    .filter(|paired| !paired.is_generic())
                    .ok_or_else(|| self.refused("Device", "PairedID", Unmatched(text).into()))
            })
            .transpose()?;
        let class = device("Class")?
            .map(|word| {
                class(&word).ok_or_else(|| self.refused("Device", "Class", Refusal::Class(word)))
            })
            .transpose()?
            .unwrap_or(Class::Unknown);
        let integration = self.integration()?;
        let features = Features {
            stylus: self.feature("Stylus")?,
            touch: self.feature("Touch")?,
            reversible: self.feature("Reversible")?,
            touch_switch: self.feature("TouchSwitch")?,
        };
        if features.reversible && integration.is_some_and(|integration| integration.display) {
            return Err(self.refused(
                "Features",
                "Reversible",
                Refusal::Impossible("a tablet integrated in a display is not reversible"),
            ));
        }
        if features.touch_switch && !features.touch {
            return Err(self.refused(
                "Features",
                "TouchSwitch",
                Refusal::Impossible("a tablet without touch has no switch for it"),
            ));
        }
        if let Some(layout) = device("Layout")?
            && layout.contains(['/', '\\'])
        {
            return Err(self.refused("Device", "Layout", Refusal::Layout(layout)));
        }
        let (buttons, modes) = self.buttons(class)?;
        let tablet = Tablet {
            file: Cow::Owned(name.to_owned()),
            name: Cow::Owned(display_name),
            model: device("ModelName")?
                .filter(|model| !model.is_empty())
                .map(Cow::Owned),
            matches: Cow::Owned(matches),
            paired,
            class,
            width: self.size("Width")?,
            height: self.size("Height")?,
            integration,
            styli: Cow::Owned(Vec::new()),
            features,
            // As many as a description says, as libwacom takes them: the
            // release's `gaomon-m10.tablet`, written by a program, says 3
            // strips, where libwacom names two and the kernel reports two.
            rings: self.number("Features", "NumRings", u8::MAX)?,
            strips: self.number("Features", "NumStrips", u8::MAX)?,
            dials: self.number("Features", "NumDials", u8::MAX)?,
            status_leds: Cow::Owned(self.status_leds()?),
            pad: self
                .file
                .groups()
                .iter()
                .any(|group| matches!(*group, "Buttons" | "Keys")),
            buttons: Cow::Owned(buttons),
            modes,
            keys: Cow::Owned(self.keys()?),
        };
        Ok(Description {
            styli: self.styli(features.stylus)?,
            styli_line: self.line("Device", "Styli"),
            matches_line: self.line("Device", "DeviceMatch"),
            tablet,
        })
    }

    /// Every group and key a tablet holds, refused where libwacom reads
    /// none.
    fn shape(&self) -> Result<(), Error> {
        let mut group = "";
        for (index, line) in self.file.lines().iter().enumerate() {
            let refused = |refusal| Error::Refused {
                line: index + 1,
                refusal,
            };
            match line {
                keyfile::Line::Group(name) => {
                    if !GROUPS.iter().any(|(named, _)| named == name) {
                        return Err(refused(Refusal::Group(name.clone())));
                    }
                    group = name;
                }
                keyfile::Line::Pair(pair) => {
                    let key = pair.key();
                    if pair.locale().is_some() {
                        return Err(refused(Refusal::Localised(key.to_owned())));
                    }
                    let read = GROUPS
                        .iter()
                        .any(|(named, keys)| *named == group && keys.contains(&key));
                    let ignored = IGNORED
                        .iter()
                        .any(|(named, ignored, _)| *named == group && *ignored == key);
                    if !read && !ignored {
                        return Err(refused(Refusal::Key {
                            group: group.to_owned(),
                            key: key.to_owned(),
                        }));
                    }
                }
                keyfile::Line::Blank | keyfile::Line::Comment(_) => {}
            }
        }
        Ok(())
    }

    /// The size `key` gives in millimetres; none where it is 0 or not
    /// given.
    fn size(&self, key: &'static str) -> Result<Option<u16>, Error> {
        let Some(value) = self.typed("Device", key, Value::integer)? else {
            return Ok(None);
        };
        if (1..20).contains(&value) {
            return Err(self.refused("Device", key, Refusal::Inches { key, value }));
        }
        u16::try_from(value)
            .map(|size| (size > 0).then_some(size))
            .map_err(|_| {
                self.refused(
                    "Device",
                    key,
                    Refusal::Range {
                        key,
                        value,
                        most: i32::from(u16::MAX),
                    },
                )
            })
    }

    /// `IntegratedIn`: none where it is not given; an empty one integrates
    /// the tablet nowhere.
    fn integration(&self) -> Result<Option<Integration>, Error> {
        let Some(words) = self.typed("Device", "IntegratedIn", Value::list)? else {
            return Ok(None);
        };
        let mut integration = Integration::default();
        for word in words {
            let flag = match word.as_str() {
                "Display" => &mut integration.display,
                "System" => &mut integration.system,
                "Remote" => &mut integration.remote,
                _ => {
                    return Err(self.refused("Device", "IntegratedIn", Refusal::Integration(word)));
                }
            };
            *flag = true;
        }
        Ok(Some(integration))
    }

    /// The styli as named; libwacom's two fallback styli where none are
    /// named and the tablet takes styli or does not say it takes none.
    fn styli(&self, stylus: bool) -> Result<Vec<Named>, Error> {
        let Some(named) = self.typed("Device", "Styli", Value::list)? else {
            // libwacom takes them where `Stylus` is true, or not given in
            // a `[Features]` there is: GLib says a group that is not there
            // otherwise than a key, and libwacom asks for the key's.
            let features = headers(self.file).any(|(_, name)| name == "Features");
            let takes = stylus || (features && self.file.value("Features", "Stylus").is_none());
            return Ok(if takes {
                vec![Named::Id(FALLBACK_ERASER), Named::Id(FALLBACK_PEN)]
            } else {
                Vec::new()
            });
        };
        named
            .into_iter()
            .map(|text| {
                if let Some(group) = text.strip_prefix('@') {
                    Ok(Named::Group(group.to_owned()))
                } else if text.starts_with("0x") {
                    StylusId::read(&text)
                        .map(Named::Id)
                        .map_err(|unidentified| {
                            self.refused("Device", "Styli", unidentified.into())
                        })
                } else {
                    Err(self.refused("Device", "Styli", Refusal::StylusNamed(text)))
                }
            })
            .collect()
    }

    /// `StatusLEDs`, in its order.
    fn status_leds(&self) -> Result<Vec<Control>, Error> {
        self.typed("Features", "StatusLEDs", Value::list)?
            .unwrap_or_default()
            .into_iter()
            .map(|word| {
                control(&word)
                    .ok_or_else(|| self.refused("Features", "StatusLEDs", Refusal::Led(word)))
            })
            .collect()
    }

    /// The pad's buttons with their codes, and its controls' modes.
    fn buttons(&self, class: Class) -> Result<(Vec<Button>, Modes), Error> {
        let mut given: [Option<Given>; 26] = [None; 26];
        for (key, flag) in BUTTON_KEYS {
            let Some(letters) = self.typed("Buttons", key, Value::list)? else {
                continue;
            };
            let direct = letters.len() > 1;
            // libinput knows modes 0 to 3 (`pad_button_target_mode`).
            if matches!(flag, Flag::Switch(_)) && letters.len() > 4 {
                return Err(self.refused("Buttons", key, Refusal::Targets(letters.len())));
            }
            let mut mode = 0;
            for letter in letters {
                let (index, name) = match letter.as_bytes() {
                    [byte @ b'A'..=b'Z'] => (usize::from(byte - b'A'), char::from(*byte)),
                    _ => return Err(self.refused("Buttons", key, Refusal::Letter(letter))),
                };
                let button = given[index].get_or_insert_with(Given::default);
                match flag {
                    Flag::Position(position) => {
                        if button.position.replace(position).is_some() {
                            return Err(self.refused("Buttons", key, Refusal::Positions(name)));
                        }
                    }
                    Flag::Switch(control) => {
                        if button.switches.replace(control).is_some() {
                            return Err(self.refused("Buttons", key, Refusal::Switches(name)));
                        }
                        button.target = Some(if direct {
                            Target::Mode(mode)
                        } else {
                            Target::Next
                        });
                        mode += 1;
                    }
                    Flag::Oled => button.oled = true,
                }
            }
        }
        let count = given.iter().take_while(|button| button.is_some()).count();
        if given[count..].iter().any(Option::is_some) {
            return Err(self.refused("Buttons", "", Refusal::Gap(letter(count))));
        }
        let codes = self.codes(class, count)?;
        let buttons: Vec<Button> = given
            .into_iter()
            .flatten()
            .zip(codes)
            .map(|(given, code)| Button {
                position: given.position,
                switches: given.switches,
                target: given.target.unwrap_or(Target::Next),
                oled: given.oled,
                code,
            })
            .collect();
        let modes_of = |key: &'static str, controls: &[Control]| -> Result<u8, Error> {
            let given = self.number("Buttons", key, u8::MAX)?;
            if given > 0 {
                return Ok(given);
            }
            let counted = buttons
                .iter()
                .filter(|button| {
                    button
                        .switches
                        .is_some_and(|control| controls.contains(&control))
                })
                .count();
            Ok(u8::try_from(counted).unwrap_or(u8::MAX))
        };
        let modes = Modes {
            ring: modes_of("RingNumModes", &[Control::Ring])?,
            ring2: modes_of("Ring2NumModes", &[Control::Ring2])?,
            strips: modes_of("StripsNumModes", &[Control::Strip])?,
            dial: modes_of("DialNumModes", &[Control::Dial])?,
            dial2: modes_of("Dial2NumModes", &[Control::Dial2])?,
        };
        Ok((buttons, modes))
    }

    /// The codes of the pad's `count` buttons: `EvdevCodes`, or where it is
    /// not given the kernel's order libwacom assumes for the class
    /// (`set_button_codes_from_heuristics`).
    fn codes(&self, class: Class, count: usize) -> Result<Vec<u16>, Error> {
        let Some(written) = self.typed("Buttons", "EvdevCodes", Value::list)? else {
            let order: &[u16] = if matches!(class, Class::Bamboo | Class::Graphire) {
                &BAMBOO_ORDER
            } else {
                &EXPRESS_KEY_ORDER
            };
            return (0..count)
                .map(|index| {
                    order.get(index).copied().ok_or_else(|| {
                        self.refused("Buttons", "EvdevCodes", Refusal::Uncoded(letter(index)))
                    })
                })
                .collect();
        };
        if written.len() != count {
            return Err(self.refused(
                "Buttons",
                "EvdevCodes",
                Refusal::Codes {
                    codes: written.len(),
                    buttons: count,
                },
            ));
        }
        written
            .into_iter()
            .map(|text| {
                let code = if text.starts_with("BTN") {
                    code::button(&text)
                } else {
                    code::hexadecimal(&text).and_then(|code| u16::try_from(code).ok())
                };
                code.filter(|code| code::is_pad_button(*code))
                    .ok_or_else(|| self.refused("Buttons", "EvdevCodes", Refusal::Code(text)))
            })
            .collect()
    }

    /// `KeyCodes` of `[Keys]`.
    fn keys(&self) -> Result<Vec<Key>, Error> {
        let written = self
            .typed("Keys", "KeyCodes", Value::list)?
            .unwrap_or_default();
        if written.len() > KEYS_MOST {
            return Err(self.refused("Keys", "KeyCodes", Refusal::Keys(written.len())));
        }
        written
            .into_iter()
            .map(|text| {
                let key = if text.starts_with("KEY") {
                    code::key(&text).map(Key::Key)
                } else if text.starts_with("SW") {
                    code::switch(&text).map(Key::Switch)
                } else if text == "0" {
                    Some(Key::Key(0))
                } else {
                    code::hexadecimal(&text)
                        .and_then(|code| u16::try_from(code).ok())
                        .map(Key::Key)
                };
                key.ok_or_else(|| self.refused("Keys", "KeyCodes", Refusal::KeyCode(text)))
            })
            .collect()
    }
}

/// The order libwacom assumes for a Bamboo's or a Graphire's buttons: the
/// mouse's left and right, forward and back.
const BAMBOO_ORDER: [u16; 4] = [0x110, 0x111, 0x115, 0x116];

/// The order libwacom assumes for every other pad, its Express Keys':
/// `BTN_0` to `BTN_9`, `BTN_A` to `BTN_C`, `BTN_X` to `BTN_Z`, `BTN_BASE`
/// and `BTN_BASE2`.
const EXPRESS_KEY_ORDER: [u16; 18] = [
    0x100, 0x101, 0x102, 0x103, 0x104, 0x105, 0x106, 0x107, 0x108, 0x109, 0x130, 0x131, 0x132,
    0x133, 0x134, 0x135, 0x126, 0x127,
];

/// The letter of the pad's button at `index`, from `A`: past `Z`, `Z`,
/// which no index of the 26 a description gives reaches.
fn letter(index: usize) -> char {
    u8::try_from(index)
        .ok()
        .and_then(|index| b'A'.checked_add(index))
        .filter(u8::is_ascii_uppercase)
        .map_or('Z', char::from)
}

/// The class `word` names, as libwacom's `libwacom_class_string_to_enum`
/// reads it; an empty one is none.
fn class(word: &str) -> Option<Class> {
    Some(match word {
        "" => Class::Unknown,
        "Intuos3" => Class::Intuos3,
        "Intuos4" => Class::Intuos4,
        "Intuos5" => Class::Intuos5,
        "Cintiq" => Class::Cintiq,
        "Bamboo" => Class::Bamboo,
        "Graphire" => Class::Graphire,
        "Intuos" => Class::Intuos,
        "Intuos2" => Class::Intuos2,
        "ISDV4" => Class::Isdv4,
        "PenDisplay" => Class::PenDisplay,
        "Remote" => Class::Remote,
        _ => return None,
    })
}

/// The control `word` names.
fn control(word: &str) -> Option<Control> {
    Some(match word {
        "Ring" => Control::Ring,
        "Ring2" => Control::Ring2,
        "Strip" => Control::Strip,
        "Strip2" => Control::Strip2,
        "Dial" => Control::Dial,
        "Dial2" => Control::Dial2,
        _ => return None,
    })
}

impl Tablet {
    /// The file it is described in.
    #[must_use]
    pub fn file(&self) -> &str {
        &self.file
    }

    /// Its name, as the kernel announces the device.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its model's name, where it differs from its name.
    #[must_use]
    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    /// The devices it is matched to, its default first.
    #[must_use]
    pub fn matches(&self) -> &[Match] {
        &self.matches
    }

    /// The device of the same physical tablet with other identifiers.
    #[must_use]
    pub const fn paired(&self) -> Option<&Match> {
        self.paired.as_ref()
    }

    /// Its class.
    #[must_use]
    pub const fn class(&self) -> Class {
        self.class
    }

    /// The width of its drawing area in millimetres, where it is known.
    #[must_use]
    pub const fn width(&self) -> Option<u16> {
        self.width
    }

    /// The height of its drawing area in millimetres, where it is known.
    #[must_use]
    pub const fn height(&self) -> Option<u16> {
        self.height
    }

    /// Where it is integrated, as its description says; none where it
    /// does not say.
    #[must_use]
    pub const fn described_integration(&self) -> Option<Integration> {
        self.integration
    }

    /// Where it is integrated, as libwacom answers for a device
    /// (`libwacom_new_from_path`): as its description says, or where it
    /// does not say, as the kernel's properties do -- in a display where
    /// the device is `direct`, `INPUT_PROP_DIRECT` without
    /// `INPUT_PROP_POINTER`, and nowhere otherwise or where they are not
    /// known. A tablet libinput found by its identifiers alone
    /// (`libwacom_new_from_usbid`, [`crate::database::Database::of_device`]'s
    /// last resort) takes no property of the kernel's: `direct` is false
    /// for it.
    #[must_use]
    pub fn integration(&self, direct: bool) -> Integration {
        self.integration.unwrap_or(Integration {
            display: direct,
            system: false,
            remote: false,
        })
    }

    /// The styli it takes, in libwacom's order: by vendor, then by tool.
    #[must_use]
    pub fn styli(&self) -> &[StylusId] {
        &self.styli
    }

    /// Its features.
    #[must_use]
    pub const fn features(&self) -> Features {
        self.features
    }

    /// The number of its rings.
    #[must_use]
    pub const fn rings(&self) -> u8 {
        self.rings
    }

    /// The number of its strips.
    #[must_use]
    pub const fn strips(&self) -> u8 {
        self.strips
    }

    /// The number of its dials.
    #[must_use]
    pub const fn dials(&self) -> u8 {
        self.dials
    }

    /// The controls whose mode a status LED shows, in the order of their
    /// LED groups.
    #[must_use]
    pub fn status_leds(&self) -> &[Control] {
        &self.status_leds
    }

    /// Whether it has a pad.
    #[must_use]
    pub const fn pad(&self) -> bool {
        self.pad
    }

    /// Its pad's buttons, from `A` on: a button's place here is its number
    /// as libinput gives it with libwacom.
    #[must_use]
    pub fn buttons(&self) -> &[Button] {
        &self.buttons
    }

    /// How many modes each control's mode switch steps through.
    #[must_use]
    pub const fn modes(&self) -> Modes {
        self.modes
    }

    /// The keys and switches its pad reports beside its buttons.
    #[must_use]
    pub fn keys(&self) -> &[Key] {
        &self.keys
    }

    /// Whether it may be turned for the left hand, as libinput offers it
    /// (`tablet_init_left_handed`, `pad_init_left_handed`): where it is
    /// reversible.
    #[must_use]
    pub const fn left_handed(&self) -> bool {
        self.features.reversible
    }

    /// Whether its pen's motion is smoothed, as libinput smooths it
    /// (`tablet_is_aes`): not where it is Wacom's and takes an AES pen,
    /// which libwacom keeps in one group, the tool 0x11 among them.
    #[must_use]
    pub fn smoothed(&self, vendor: u16) -> bool {
        !(vendor == crate::identity::WACOM
            && self.styli.iter().any(|stylus| {
                stylus.tool == 0x11 && matches!(stylus.vendor, 0 | crate::identity::WACOM)
            }))
    }
}

impl Integration {
    /// Whether libinput takes a tablet so integrated for a display tablet
    /// (`tablet_is_display_tablet`), whose calibration it offers
    /// (`tablet_init_calibration`): integrated in a display or in the
    /// system. libinput built without libwacom takes every tablet for one.
    #[must_use]
    pub const fn display_tablet(self) -> bool {
        self.display || self.system
    }

    /// Integrated in a display.
    #[must_use]
    pub const fn display(self) -> bool {
        self.display
    }

    /// Integrated in the system.
    #[must_use]
    pub const fn system(self) -> bool {
        self.system
    }

    /// A remote.
    #[must_use]
    pub const fn remote(self) -> bool {
        self.remote
    }
}

impl Features {
    /// It takes styli.
    #[must_use]
    pub const fn stylus(self) -> bool {
        self.stylus
    }

    /// It takes touch.
    #[must_use]
    pub const fn touch(self) -> bool {
        self.touch
    }

    /// It can be turned for the left hand.
    #[must_use]
    pub const fn reversible(self) -> bool {
        self.reversible
    }

    /// It has a switch that turns its touch off.
    #[must_use]
    pub const fn touch_switch(self) -> bool {
        self.touch_switch
    }
}

impl Button {
    /// Where it is.
    #[must_use]
    pub const fn position(self) -> Option<Position> {
        self.position
    }

    /// The control whose mode it switches.
    #[must_use]
    pub const fn switches(self) -> Option<Control> {
        self.switches
    }

    /// The mode it switches to.
    #[must_use]
    pub const fn target(self) -> Target {
        self.target
    }

    /// Whether it has an OLED display beside it.
    #[must_use]
    pub const fn oled(self) -> bool {
        self.oled
    }

    /// Its code.
    #[must_use]
    pub const fn code(self) -> u16 {
        self.code
    }
}

impl Modes {
    /// How many modes `control`'s switch steps through; both strips share
    /// one number, as libwacom gives it.
    #[must_use]
    pub const fn of(self, control: Control) -> u8 {
        match control {
            Control::Ring => self.ring,
            Control::Ring2 => self.ring2,
            Control::Strip | Control::Strip2 => self.strips,
            Control::Dial => self.dial,
            Control::Dial2 => self.dial2,
        }
    }
}

impl Control {
    /// The control's word, as a description writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ring => "Ring",
            Self::Ring2 => "Ring2",
            Self::Strip => "Strip",
            Self::Strip2 => "Strip2",
            Self::Dial => "Dial",
            Self::Dial2 => "Dial2",
        }
    }
}

impl Description {
    /// The tablet, its styli not yet resolved.
    #[must_use]
    pub const fn tablet(&self) -> &Tablet {
        &self.tablet
    }

    /// Its styli as named.
    #[must_use]
    pub fn styli(&self) -> &[Named] {
        &self.styli
    }
}

#[cfg(test)]
mod tests;
