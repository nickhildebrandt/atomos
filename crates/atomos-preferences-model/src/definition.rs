// SPDX-License-Identifier: Apache-2.0

//! A setting's one declaration: its name, its type with its bounds, its
//! summary, when a change applies, and who decides its value -- the
//! deciding level, one of four, each its own type, so that what a level
//! forbids has no field to be written in (decision 0410).
//!
//! A person's setting says whether it travels, every standard and initial
//! value its source, and a person's setting what it serves and what admits
//! it beneath GNOME's bound (the desktop's rulebook, R1.8; CONTRIBUTING
//! §11b); one left out is no declaration:
//!
//! ```compile_fail,E0063
//! use atomos_preferences_model::{Admission, Constant, Evidence, Person, Serves, Way};
//!
//! const UNSAID: Person = Person {
//!     initial: Constant::Boolean(false),
//!     source: Evidence::gnome("50"),
//!     serves: Serves::Way(Way::Hardware),
//!     admitted_by: Admission::Record("0340"),
//!     private: false,
//!     executes: false,
//!     command_only: None,
//!     offer: None,
//! };
//! ```
//!
//! ```compile_fail,E0063
//! use atomos_preferences_model::{Admission, Constant, Person, Serves, Travels, Way};
//!
//! const UNSOURCED: Person = Person {
//!     initial: Constant::Boolean(false),
//!     travels: Travels::Yes,
//!     serves: Serves::Way(Way::Hardware),
//!     admitted_by: Admission::Record("0340"),
//!     private: false,
//!     executes: false,
//!     command_only: None,
//!     offer: None,
//! };
//! ```
//!
//! ```compile_fail,E0063
//! use atomos_preferences_model::{Admission, Constant, Evidence, Person, Travels};
//!
//! const UNSERVING: Person = Person {
//!     initial: Constant::Boolean(false),
//!     source: Evidence::gnome("50"),
//!     travels: Travels::Yes,
//!     admitted_by: Admission::Record("0340"),
//!     private: false,
//!     executes: false,
//!     command_only: None,
//!     offer: None,
//! };
//! ```
//!
//! ```compile_fail,E0063
//! use atomos_preferences_model::{Constant, Evidence, Person, Serves, Travels, Way};
//!
//! const UNADMITTED: Person = Person {
//!     initial: Constant::Boolean(false),
//!     source: Evidence::gnome("50"),
//!     travels: Travels::Yes,
//!     serves: Serves::Way(Way::Hardware),
//!     private: false,
//!     executes: false,
//!     command_only: None,
//!     offer: None,
//! };
//! ```
//!
//! ```compile_fail,E0063
//! use atomos_preferences_model::{Constant, Product};
//!
//! const UNSOURCED: Product = Product {
//!     standard: Constant::Boolean(true),
//!     reason: "Every peer has it.",
//! };
//! ```
//!
//! Their compiling twins:
//!
//! ```
//! use atomos_preferences_model::{
//!     Admission, Constant, Evidence, Person, Product, Serves, Stays, Travels, Way,
//! };
//!
//! const SAID: Person = Person {
//!     initial: Constant::Boolean(false),
//!     source: Evidence::gnome("50"),
//!     travels: Travels::No(Stays::DeviceFact("The panel's own brightness.")),
//!     serves: Serves::Way(Way::Hardware),
//!     admitted_by: Admission::Gnome {
//!         schema: "org.gnome.settings-daemon.plugins.power",
//!         key: "idle-dim",
//!     },
//!     private: false,
//!     executes: false,
//!     command_only: None,
//!     offer: None,
//! };
//! const SOURCED: Product = Product {
//!     standard: Constant::Boolean(true),
//!     source: Evidence::rfc(8446, "9.1"),
//!     reason: "Every peer has it.",
//! };
//! assert_eq!(SAID.travels, Travels::No(Stays::DeviceFact("The panel's own brightness.")));
//! assert_eq!(SAID.serves, Serves::Way(Way::Hardware));
//! assert_eq!(SOURCED.reason, "Every peer has it.");
//! ```

use atomos_gettext::Message;

use crate::evidence::Evidence;

/// A setting, declared once beside its program (decision 0410).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Definition {
    /// Its name: a word of the rulebook in `snake_case`, the setting's
    /// part of `<program>.<setting>` everywhere it is written.
    pub name: &'static str,
    /// Its type and the bounds of its values.
    pub kind: Kind,
    /// What it sets, in one line: the English source the command line and
    /// the documentation show, translated in the Settings alone.
    pub summary: Message,
    /// Who decides its value.
    pub decided_by: DecidedBy,
    /// When a change of its value takes effect.
    pub applies: Applies,
}

/// The type of a setting's values, with their bounds (decision 0398 point
/// 2).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    /// `true` or `false`.
    Boolean,
    /// A signed integer within `minimum..=maximum`.
    Integer {
        /// The least value.
        minimum: i64,
        /// The greatest value.
        maximum: i64,
    },
    /// An unsigned integer within `minimum..=maximum`.
    Unsigned {
        /// The least value.
        minimum: u64,
        /// The greatest value.
        maximum: u64,
    },
    /// A finite floating-point number within `minimum..=maximum`.
    Float {
        /// The least value.
        minimum: f64,
        /// The greatest value.
        maximum: f64,
    },
    /// A text of at most `length` bytes, at most [`TEXT_BOUND`].
    Text {
        /// The most bytes.
        length: usize,
    },
    /// One of the named values, each a word.
    Choice {
        /// The words, each once.
        choices: &'static [&'static str],
    },
    /// A list of at most `items` texts, at most [`LIST_BOUND`], each of
    /// at most `length` bytes.
    TextList {
        /// The most texts.
        items: usize,
        /// The most bytes a text.
        length: usize,
    },
    /// A record of named fields, each of a kind that is neither a record,
    /// a list nor a picture.
    Record {
        /// The fields, each name once.
        fields: &'static [Field],
    },
    /// A picture: the name of an object in the program's own directory,
    /// never a path the person picked, or none.
    Picture,
}

/// The most bytes a text may hold (decision 0398).
pub const TEXT_BOUND: usize = 64 * 1024;

/// The most items a list may hold (decision 0398).
pub const LIST_BOUND: usize = 4096;

/// A field of a [`Kind::Record`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Field {
    /// Its name, a word.
    pub name: &'static str,
    /// Its kind.
    pub kind: &'static Kind,
}

/// The type of a value, without its bounds: what a [`Kind`] is a kind of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    /// [`Kind::Boolean`].
    Boolean,
    /// [`Kind::Integer`].
    Integer,
    /// [`Kind::Unsigned`].
    Unsigned,
    /// [`Kind::Float`].
    Float,
    /// [`Kind::Text`].
    Text,
    /// [`Kind::Choice`].
    Choice,
    /// [`Kind::TextList`].
    TextList,
    /// [`Kind::Record`].
    Record,
    /// [`Kind::Picture`].
    Picture,
}

impl Kind {
    /// Its type.
    #[must_use]
    pub const fn type_of(&self) -> Type {
        match self {
            Self::Boolean => Type::Boolean,
            Self::Integer { .. } => Type::Integer,
            Self::Unsigned { .. } => Type::Unsigned,
            Self::Float { .. } => Type::Float,
            Self::Text { .. } => Type::Text,
            Self::Choice { .. } => Type::Choice,
            Self::TextList { .. } => Type::TextList,
            Self::Record { .. } => Type::Record,
            Self::Picture => Type::Picture,
        }
    }
}

/// Who decides a setting's value, and when: its deciding level
/// (configinterface §2.1; decision 0410).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DecidedBy {
    /// Fixed by atomos.
    Product(Product),
    /// The project's, computed at build.
    Project(Project),
    /// The machine's, chosen at the machine within a bound.
    Machine(Machine),
    /// The person's preference.
    Person(Person),
}

/// A setting atomos fixes: its standard, with the standard's source and
/// the reason in one sentence. A project departs from it only through its
/// module's semantic block, as an acknowledged weakening (S-ACK-2), never
/// by a preset or a lock: there is no field for either.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Product {
    /// The standard.
    pub standard: Constant,
    /// Where the standard comes from.
    pub source: Evidence,
    /// Why it is so, in one sentence.
    pub reason: &'static str,
}

/// A setting the project's module computes from a semantic block at build:
/// changed by no one on a running machine.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Project {
    /// The value where the image's settings file holds none, if the
    /// setting has one.
    pub initial: Option<Constant>,
}

/// A setting an administrator changes at the machine, within a bound the
/// image carries (localsettings §4.1-§4.2). It has no initial value of its
/// own: the project's lock, its preset or an offer of one entry always
/// gives its value. The library has no operation that changes it: the
/// one writer of a selection is the selections service, and the
/// resolution is handed the selection.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Machine {
    /// What bounds its values.
    pub bound: Bound,
    /// The owner's decision that admits it to the closed list.
    pub admitted_by: &'static str,
}

/// What bounds a machine's or a person's values beyond their kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    /// The project's offer, named by its key in the configuration
    /// (`keyboards`): the image's settings file lists what it offers.
    Offer(&'static str),
    /// Every zone of the tz database the image carries whole.
    Tzdata,
}

/// A person's preference (configinterface §2.1).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Person {
    /// Where the person starts until they choose, unless the project
    /// presets or locks it.
    pub initial: Constant,
    /// Where the initial value comes from.
    pub source: Evidence,
    /// Whether it travels with the person's settings to their other
    /// devices, and why not where it does not (the owner, 2026-12-29 22:01).
    pub travels: Travels,
    /// What it serves: a way people differ, or the record that allows it
    /// (the desktop's rulebook, R1.8).
    pub serves: Serves,
    /// What admits it beneath GNOME's bound: the GNOME setting it matches,
    /// or the record that allows one GNOME lacks (R1.8; D-20261223-0251-3).
    /// A fact of its own beside [`Person::source`]: a setting may match
    /// GNOME's while its initial value comes from elsewhere.
    pub admitted_by: Admission,
    /// Whether it is private: the project may neither preset nor lock it
    /// (D-20261222-2231).
    pub private: bool,
    /// Whether a program executes or starts its value: such a setting
    /// never travels.
    pub executes: bool,
    /// Where no page of the Settings or of its program offers it, the
    /// reason: reachable by the command alone.
    pub command_only: Option<&'static str>,
    /// The project's list its values are bounded by, where they are.
    pub offer: Option<&'static str>,
}

/// What a person's setting serves: a way people differ, or the record
/// that allows a setting for another reason, as `docs/desktop/settings.tsv`
/// says it of a schema's key (the desktop's rulebook, R1.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Serves {
    /// A way of R1.8's list.
    Way(Way),
    /// The record that allows it: an accepted decision by its number
    /// (`0340`), a roadmap row (`M22.18`) or a settled question (`Q-544`).
    Record(&'static str),
}

/// A way people differ: the list of the desktop's rulebook, R1.8, in its
/// order -- the owner's language, keyboard, accessibility and hardware;
/// privacy and work, proposed by settingsbound (roadmap M22.406) -- and
/// `state`, what an app keeps rather than a person chooses. This is the
/// list's one home: the conformance rule R1.8 reads its words from here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Way {
    /// The person's language.
    Language,
    /// The person's keyboard.
    Keyboard,
    /// Accessibility: since 2026-12-26 (D-20261226-1638) only the text
    /// size of the look, a font, its scale or a line's height.
    Accessibility,
    /// The person's hardware and how they use it.
    Hardware,
    /// The person's privacy.
    Privacy,
    /// How the person works.
    Work,
    /// What an app keeps rather than a person chooses.
    State,
}

impl Way {
    /// Every way, in R1.8's order.
    pub const ALL: [Self; 7] = [
        Self::Language,
        Self::Keyboard,
        Self::Accessibility,
        Self::Hardware,
        Self::Privacy,
        Self::Work,
        Self::State,
    ];

    /// Its word, as R1.8 and `docs/desktop/settings.tsv` write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Language => "language",
            Self::Keyboard => "keyboard",
            Self::Accessibility => "accessibility",
            Self::Hardware => "hardware",
            Self::Privacy => "privacy",
            Self::Work => "work",
            Self::State => "state",
        }
    }
}

/// What admits a person's setting beneath GNOME's bound (R1.8): the
/// conformance rule R1.8 holds a GNOME setting to a key
/// `docs/desktop/gnome-keys.tsv` pins, and a record to one the tree holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// The GNOME setting it matches, by its schema's id and its key.
    Gnome {
        /// The schema's id.
        schema: &'static str,
        /// The key.
        key: &'static str,
    },
    /// The record that allows a setting GNOME does not have: an accepted
    /// decision by its number (`0143`), a roadmap row (`M12.22`) or a
    /// settled question (`Q-544`).
    Record(&'static str),
}

/// Whether a person's setting travels to the person's other devices
/// (the owner, 2026-12-29 22:01).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Travels {
    /// It travels.
    Yes,
    /// It stays on the device, for this reason.
    No(Stays),
}

/// Why a person's setting stays on its device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stays {
    /// It is a fact of the device: carried to another, it would break that
    /// device. The sentence says what.
    DeviceFact(&'static str),
    /// It is private (D-20261222-2231).
    Private,
    /// A program executes or starts its value.
    Executed,
}

/// When a change of a setting's value takes effect (configinterface §3
/// item 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applies {
    /// At once, in every program that reads it.
    Live,
    /// At the program's next start.
    ProgramStart,
    /// At the machine's next start.
    MachineStart,
}

/// A value as a declaration writes it: a standard, an initial value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Constant {
    /// A boolean.
    Boolean(bool),
    /// A signed integer.
    Integer(i64),
    /// An unsigned integer.
    Unsigned(u64),
    /// A floating-point number.
    Float(f64),
    /// A text.
    Text(&'static str),
    /// One of a choice's words.
    Choice(&'static str),
    /// A list of texts.
    TextList(&'static [&'static str]),
    /// A record's fields, in its definition's order.
    Record(&'static [Constant]),
    /// No picture.
    NoPicture,
}

atomos_error::error! {
    /// What is wrong with a declaration: found by [`Definition::faults`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unsound {
        /// The name is no word of lower-case letters, digits and `_`, starting
        /// with a letter.
        #[error("its name is no word of lower-case letters, digits and underscores")]
        Name,
        /// The summary is empty or longer than one line.
        #[error("its summary is no one line")]
        Summary,
        /// A bound is wrong: a minimum above its maximum, a text or list over
        /// the file's bound, a float bound not finite.
        #[error("its bounds hold no value or pass the file's")]
        Bounds,
        /// A choice is not a word, or two are the same.
        #[error("its choices are no list of distinct words")]
        Choices,
        /// A record's field is not a word, is named twice, or is a record, a
        /// list or a picture.
        #[error("its record's fields are no list of distinct words of plain kinds")]
        Fields,
        /// The standard or initial value is not of its kind or outside its
        /// bounds.
        #[error("its {0} is not a value of its kind")]
        Value(&'static str),
        /// A reason, a sentence of a stay or of `command_only`, the admitting
        /// decision, or a part of a person's setting's admission is empty.
        #[error("its {0} is empty")]
        Empty(&'static str),
        /// A setting a program executes is declared to travel, or a reason of
        /// staying does not match what it is.
        #[error("it travels where it may not, or stays for a reason it does not have")]
        Travels,
    }
}

impl Definition {
    /// Everything wrong with the declaration, none where it is sound: its
    /// name, summary, bounds and constants, and a person's setting's
    /// travel (the table test of decision 0410 point 1 asks it of every
    /// declaration).
    #[must_use]
    pub fn faults(&self) -> Vec<Unsound> {
        let mut faults = Vec::new();
        if !is_word(self.name) {
            faults.push(Unsound::Name);
        }
        let summary = self.summary.english(None);
        if summary.is_empty() || summary.contains('\n') {
            faults.push(Unsound::Summary);
        }
        if let Err(fault) = self.kind.sound() {
            faults.push(fault);
        }
        match self.decided_by {
            DecidedBy::Product(product) => {
                if !self.holds(&product.standard) {
                    faults.push(Unsound::Value("standard"));
                }
                if product.reason.trim().is_empty() {
                    faults.push(Unsound::Empty("reason"));
                }
            }
            DecidedBy::Project(project) => {
                if let Some(initial) = project.initial
                    && !self.holds(&initial)
                {
                    faults.push(Unsound::Value("initial value"));
                }
            }
            DecidedBy::Machine(machine) => {
                if machine.admitted_by.trim().is_empty() {
                    faults.push(Unsound::Empty("admitting decision"));
                }
            }
            DecidedBy::Person(person) => {
                if !self.holds(&person.initial) {
                    faults.push(Unsound::Value("initial value"));
                }
                if person
                    .command_only
                    .is_some_and(|reason| reason.trim().is_empty())
                {
                    faults.push(Unsound::Empty("reason of being command only"));
                }
                if matches!(person.serves, Serves::Record(record) if record.trim().is_empty()) {
                    faults.push(Unsound::Empty("record it serves"));
                }
                if person.admitted_by.is_empty() {
                    faults.push(Unsound::Empty("admission"));
                }
                faults.extend(person.travel_fault());
            }
        }
        faults
    }

    /// Whether `constant` is a value of the setting's kind, within its
    /// bounds.
    fn holds(&self, constant: &Constant) -> bool {
        crate::value::Value::of(constant)
            .is_some_and(|value| crate::value::refusal(&self.kind, &value).is_none())
    }
}

impl Admission {
    /// Whether a part of it is empty.
    fn is_empty(self) -> bool {
        match self {
            Self::Gnome { schema, key } => schema.trim().is_empty() || key.trim().is_empty(),
            Self::Record(record) => record.trim().is_empty(),
        }
    }
}

impl Person {
    /// What is wrong with how it travels: a setting a program executes
    /// that travels, a private one that travels, a reason of staying that
    /// is not what the setting is, a fact of the device not said.
    fn travel_fault(&self) -> Option<Unsound> {
        let sound = match self.travels {
            Travels::Yes => !self.executes && !self.private,
            Travels::No(Stays::Executed) => self.executes,
            Travels::No(Stays::Private) => self.private && !self.executes,
            Travels::No(Stays::DeviceFact(sentence)) => {
                if sentence.trim().is_empty() {
                    return Some(Unsound::Empty("fact of the device"));
                }
                !self.executes && !self.private
            }
        };
        (!sound).then_some(Unsound::Travels)
    }
}

impl Kind {
    /// Whether its bounds hold a value and stay within the file's.
    fn sound(&self) -> Result<(), Unsound> {
        match *self {
            Self::Boolean | Self::Picture => Ok(()),
            Self::Integer { minimum, maximum } => bounded(minimum <= maximum),
            Self::Unsigned { minimum, maximum } => bounded(minimum <= maximum),
            Self::Float { minimum, maximum } => {
                bounded(minimum.is_finite() && maximum.is_finite() && minimum <= maximum)
            }
            Self::Text { length } => bounded(length <= TEXT_BOUND),
            Self::TextList { items, length } => {
                bounded(items <= LIST_BOUND && length <= TEXT_BOUND)
            }
            Self::Choice { choices } => {
                if !choices.is_empty() && distinct_words(choices.iter().copied()) {
                    Ok(())
                } else {
                    Err(Unsound::Choices)
                }
            }
            Self::Record { fields } => {
                let plain = fields.iter().all(|field| {
                    !matches!(
                        field.kind,
                        Self::Record { .. } | Self::TextList { .. } | Self::Picture
                    ) && field.kind.sound().is_ok()
                });
                if !fields.is_empty()
                    && plain
                    && distinct_words(fields.iter().map(|field| field.name))
                {
                    Ok(())
                } else {
                    Err(Unsound::Fields)
                }
            }
        }
    }
}

/// `Ok` where `sound`, else [`Unsound::Bounds`].
fn bounded(sound: bool) -> Result<(), Unsound> {
    if sound { Ok(()) } else { Err(Unsound::Bounds) }
}

/// Whether every word is one, and none twice.
fn distinct_words<'a>(words: impl Iterator<Item = &'a str>) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    words
        .into_iter()
        .all(|word| is_word(word) && seen.insert(word))
}

/// Whether `text` is a word: lower-case ASCII letters, digits and `_`,
/// starting with a letter.
#[must_use]
pub fn is_word(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;

    use super::{
        Admission, Constant, DecidedBy, Definition, Field, Kind, LIST_BOUND, Machine, Person,
        Product, Project, Serves, Stays, TEXT_BOUND, Travels, Type, Unsound, Way, is_word,
    };
    use crate::Evidence;
    use crate::tests::{definition, person};

    /// `definition` with its person's part changed by `change`.
    fn changed(definition: &Definition, change: impl FnOnce(&mut Person)) -> Definition {
        let mut changed = *definition;
        if let DecidedBy::Person(person) = &mut changed.decided_by {
            change(person);
        }
        changed
    }

    /// Each fault of a declaration is found, and only it: a breaker for
    /// each, beside the fixture's sound declarations.
    ///
    /// Verifies: REQ-PREFERENCES-1. Technique: partition, a breaker for each fault. Oracle: specification.
    #[test]
    fn each_fault_of_a_declaration_is_found() {
        let dark = definition("dark");
        let cases: [(Definition, Unsound); 10] = [
            (
                Definition {
                    name: "Dark",
                    ..*dark
                },
                Unsound::Name,
            ),
            (Definition { name: "", ..*dark }, Unsound::Name),
            (
                Definition {
                    summary: Message::new("two\nlines"),
                    ..*dark
                },
                Unsound::Summary,
            ),
            (
                Definition {
                    summary: Message::new(""),
                    ..*dark
                },
                Unsound::Summary,
            ),
            (
                person("dark", Kind::Boolean, Constant::Integer(1), None),
                Unsound::Value("initial value"),
            ),
            (
                changed(dark, |person| person.command_only = Some(" ")),
                Unsound::Empty("reason of being command only"),
            ),
            (
                changed(dark, |person| person.admitted_by = Admission::Record(" ")),
                Unsound::Empty("admission"),
            ),
            (
                changed(dark, |person| person.serves = Serves::Record("")),
                Unsound::Empty("record it serves"),
            ),
            (
                changed(dark, |person| {
                    person.admitted_by = Admission::Gnome {
                        schema: "org.gnome.desktop.interface",
                        key: "",
                    };
                }),
                Unsound::Empty("admission"),
            ),
            (
                changed(dark, |person| {
                    person.admitted_by = Admission::Gnome {
                        schema: "",
                        key: "color-scheme",
                    };
                }),
                Unsound::Empty("admission"),
            ),
        ];
        for (declared, fault) in cases {
            assert_eq!(declared.faults(), [fault], "{declared:?}");
        }
    }

    /// A kind whose bounds hold no value, or pass the file's, is unsound;
    /// one at the file's bounds is sound.
    ///
    /// Verifies: REQ-PREFERENCES-1, REQ-PREFERENCES-4. Technique: boundary. Oracle: specification.
    #[test]
    fn bounds_that_hold_nothing_or_pass_the_file_s_are_unsound() {
        let unsound = [
            Kind::Integer {
                minimum: 1,
                maximum: 0,
            },
            Kind::Unsigned {
                minimum: 1,
                maximum: 0,
            },
            Kind::Float {
                minimum: 0.0,
                maximum: f64::INFINITY,
            },
            Kind::Float {
                minimum: 1.0,
                maximum: 0.0,
            },
            Kind::Text {
                length: TEXT_BOUND + 1,
            },
            Kind::TextList {
                items: LIST_BOUND + 1,
                length: 1,
            },
            Kind::TextList {
                items: 1,
                length: TEXT_BOUND + 1,
            },
        ];
        for kind in unsound {
            assert_eq!(kind.sound(), Err(Unsound::Bounds), "{kind:?}");
        }
        for kind in [
            Kind::Text { length: TEXT_BOUND },
            Kind::TextList {
                items: LIST_BOUND,
                length: TEXT_BOUND,
            },
            Kind::Float {
                minimum: -1.0,
                maximum: -1.0,
            },
        ] {
            assert_eq!(kind.sound(), Ok(()), "{kind:?}");
        }
    }

    /// Choices and a record's fields are distinct words, a field of a plain
    /// kind.
    ///
    /// Verifies: REQ-PREFERENCES-1. Technique: partition. Oracle: specification.
    #[test]
    fn choices_and_fields_are_distinct_words_of_plain_kinds() {
        static NESTED: Kind = Kind::Picture;
        static TWICE: [Field; 2] = [
            Field {
                name: "side",
                kind: &Kind::Boolean,
            },
            Field {
                name: "side",
                kind: &Kind::Boolean,
            },
        ];
        static PICTURED: [Field; 1] = [Field {
            name: "picture",
            kind: &NESTED,
        }];
        static UNSOUND: [Field; 1] = [Field {
            name: "count",
            kind: &Kind::Unsigned {
                minimum: 2,
                maximum: 1,
            },
        }];
        for choices in [&[][..], &["a", "a"], &["A"]] {
            assert_eq!(Kind::Choice { choices }.sound(), Err(Unsound::Choices));
        }
        for fields in [&[][..], &TWICE, &PICTURED, &UNSOUND] {
            assert_eq!(Kind::Record { fields }.sound(), Err(Unsound::Fields));
        }
        assert!(is_word("lock_delay2"));
        assert!(!is_word("2fa"));
        assert!(!is_word("lock-delay"));
    }

    /// A standard and the reasons are held as a person's initial value is.
    ///
    /// Verifies: REQ-PREFERENCES-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_standard_a_project_s_value_and_a_machine_s_decision_are_held() {
        let ciphers = definition("strict_ciphers");
        let DecidedBy::Product(product) = ciphers.decided_by else {
            panic!("the fixture's ciphers are fixed by atomos");
        };
        let unsound = Definition {
            decided_by: DecidedBy::Product(Product {
                standard: Constant::Float(f64::NAN),
                reason: "",
                ..product
            }),
            ..*ciphers
        };
        assert_eq!(
            unsound.faults(),
            [Unsound::Value("standard"), Unsound::Empty("reason")]
        );
        let channel = Definition {
            decided_by: DecidedBy::Project(Project {
                initial: Some(Constant::Choice("nightly")),
            }),
            ..*definition("channel")
        };
        assert_eq!(channel.faults(), [Unsound::Value("initial value")]);
        let keyboard = Definition {
            decided_by: DecidedBy::Machine(Machine {
                bound: super::Bound::Tzdata,
                admitted_by: "",
            }),
            ..*definition("keyboard")
        };
        assert_eq!(keyboard.faults(), [Unsound::Empty("admitting decision")]);
        let source = Evidence::measurement(35);
        assert_eq!(source.measured(), Some(35));
    }

    /// A setting a program executes never travels, a private one neither,
    /// and a reason of staying is what the setting is (the owner, 2026-12-29 22:01).
    ///
    /// Verifies: REQ-PREFERENCES-18. Technique: decision table over travels, private and executes. Oracle: specification.
    #[test]
    fn a_setting_travels_only_where_it_may_and_stays_for_its_own_reason() {
        let dark = definition("dark");
        let table = [
            (Travels::Yes, false, false, true),
            (Travels::Yes, true, false, false),
            (Travels::Yes, false, true, false),
            (Travels::No(Stays::Executed), false, true, true),
            (Travels::No(Stays::Executed), false, false, false),
            (Travels::No(Stays::Private), true, false, true),
            (Travels::No(Stays::Private), false, false, false),
            (Travels::No(Stays::Private), true, true, false),
            (
                Travels::No(Stays::DeviceFact("The panel's resolution.")),
                false,
                false,
                true,
            ),
            (
                Travels::No(Stays::DeviceFact("The panel's resolution.")),
                true,
                false,
                false,
            ),
        ];
        for (travels, private, executes, sound) in table {
            let declared = changed(dark, |person| {
                person.travels = travels;
                person.private = private;
                person.executes = executes;
            });
            let expected: &[Unsound] = if sound { &[] } else { &[Unsound::Travels] };
            assert_eq!(
                declared.faults(),
                expected,
                "{travels:?} {private} {executes}"
            );
        }
        let unsaid = changed(dark, |person| {
            person.travels = Travels::No(Stays::DeviceFact(""));
        });
        assert_eq!(unsaid.faults(), [Unsound::Empty("fact of the device")]);
    }

    /// Each kind names its type at run time as in a constant, and a
    /// declaration of an unsound kind is unsound by its bounds.
    ///
    /// Verifies: REQ-PREFERENCES-1. Technique: partition, every kind. Oracle: specification.
    #[test]
    fn each_kind_names_its_type_and_an_unsound_kind_is_found() {
        static FIELDS: [Field; 1] = [Field {
            name: "side",
            kind: &Kind::Boolean,
        }];
        let kinds = [
            (Kind::Boolean, Type::Boolean),
            (
                Kind::Integer {
                    minimum: 0,
                    maximum: 1,
                },
                Type::Integer,
            ),
            (
                Kind::Unsigned {
                    minimum: 0,
                    maximum: 1,
                },
                Type::Unsigned,
            ),
            (
                Kind::Float {
                    minimum: 0.0,
                    maximum: 1.0,
                },
                Type::Float,
            ),
            (Kind::Text { length: 1 }, Type::Text),
            (Kind::Choice { choices: &["a"] }, Type::Choice),
            (
                Kind::TextList {
                    items: 1,
                    length: 1,
                },
                Type::TextList,
            ),
            (Kind::Record { fields: &FIELDS }, Type::Record),
            (Kind::Picture, Type::Picture),
        ];
        for (kind, expected) in kinds {
            assert_eq!(std::hint::black_box(kind).type_of(), expected);
        }
        let unsound = Definition {
            kind: Kind::Integer {
                minimum: 2,
                maximum: 1,
            },
            ..*definition("offset")
        };
        assert!(unsound.faults().contains(&Unsound::Bounds));
    }

    /// Verifies: REQ-PREFERENCES-20. Technique: exhaustive. Oracle: specification (the desktop's rulebook, R1.8's list, read whole).
    ///
    /// Each way a setting serves says its word, R1.8's, once and in R1.8's
    /// order: the rulebook's list in full is the words of [`Way::ALL`].
    #[test]
    fn each_way_says_r1_8_s_word_in_its_order() {
        assert_eq!(
            Way::ALL.map(Way::word),
            [
                "language",
                "keyboard",
                "accessibility",
                "hardware",
                "privacy",
                "work",
                "state"
            ]
        );
        let rulebook = include_str!("../../../docs/desktop/rules.md")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let list = Way::ALL.map(|way| format!("`{}`", way.word())).join(", ");
        assert!(
            rulebook.contains(&format!("The list in full: {list}.")),
            "R1.8 names {list} in full"
        );
    }
}
