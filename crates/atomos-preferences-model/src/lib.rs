// SPDX-License-Identifier: Apache-2.0

//! Every setting of an atomos program declared once, typed, with who
//! decides its value (decisions 0398 and 0410; D-20261226-2224-2,
//! D-20261228-0305-9): the definitions, the values a person set, the two
//! files that hold what the person and the project decided, and the one
//! resolution of a value and its source.
//!
//! **A setting is a [`Definition`]**: its name, its [`Kind`] with its
//! bounds, a one-line summary, when a change applies, and its deciding
//! level ([`DecidedBy`]), one of four, each its own type:
//!
//! - [`Product`]: fixed by atomos, a standard with its source
//!   ([`Evidence`]) and its reason -- the normal case (D-20261228-0320);
//! - [`Project`]: the project's, computed by its module at build;
//! - [`Machine`]: an administrator's selection at the machine, within a
//!   bound the image carries, one of a closed list the owner admits;
//! - [`Person`]: a person's preference, with its initial value and that
//!   value's source, whether it travels to the person's other devices,
//!   whether it is private.
//!
//! What a level forbids has no field to be written in, and no handle: a
//! program reads every setting through a [`Setting`], and changes one
//! through a [`Preference`], which only a person's setting makes. A value's
//! type is sealed ([`Typed`]): no secret is a setting.
//!
//! **The files.** The person's file ([`person_file`]) holds the values the
//! person set, read without losing what an older or a newer version of the
//! program wrote; the image's settings file ([`image_file`]) the project's
//! presets, locks, offers and values. Both are RFC 8949's deterministic
//! CBOR, through atomos-cbor.
//!
//! **The resolution** ([`resolve`]) gives each value with its [`Source`],
//! and says what of the person's or the machine's own is kept unread.
//!
//! The crate does no input or output, so that the table of programs, which
//! every program and the CI's driver link (decision 0200), declares the
//! settings beside each program, the build's compiler writes the image's
//! file by the same rules, and a program reads both: the file on disk, its
//! lock and its watch are atomos-preferences'.
//!
//! ```
//! use atomos_gettext::Message;
//! use atomos_preferences_model::{
//!     Admission, Applies, Constant, DecidedBy, Definition, Evidence, Kind, Person, Serves,
//!     Source, Travels, Value, Way,
//!     image_file::{Entry, Holder, Image, Layer},
//!     resolve,
//! };
//!
//! static DEFINITIONS: [Definition; 1] = [Definition {
//!     name: "dark",
//!     kind: Kind::Boolean,
//!     summary: Message::new("Dark appearance"),
//!     decided_by: DecidedBy::Person(Person {
//!         initial: Constant::Boolean(false),
//!         source: Evidence::gnome("50"),
//!         travels: Travels::Yes,
//!         serves: Serves::Way(Way::Work),
//!         admitted_by: Admission::Record("0410"),
//!         private: false,
//!         executes: false,
//!         command_only: None,
//!         offer: None,
//!     }),
//!     applies: Applies::Live,
//! }];
//!
//! let holder = Holder::of(Some("Example Office"), &[]).ok_or("a holder")?;
//! let mut image = Image::new(holder.clone(), &DEFINITIONS);
//! image.set("dark", Entry { layer: Some(Layer::Locked(Value::Boolean(true))), offer: None })?;
//!
//! let resolved = resolve(&DEFINITIONS[0], &image, Some(&Value::Boolean(false)))?;
//! assert_eq!(resolved.value, Value::Boolean(true));
//! assert_eq!(resolved.source, Source::Locked(holder));
//! assert_eq!(resolved.source.to_string(), "Set by Example Office");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod checked;
mod definition;
mod encoding;
mod evidence;
pub mod image_file;
pub mod person_file;
mod resolution;
mod value;

pub use checked::{Refused, Values};
pub use definition::{
    Admission, Applies, Bound, Constant, DecidedBy, Definition, Field, Kind, LIST_BOUND, Machine,
    Person, Product, Project, Serves, Stays, TEXT_BOUND, Travels, Type, Unsound, Way, is_word,
};
pub use evidence::Evidence;
pub use resolution::{Resolved, Source, Unread, Unresolved, resolve};
pub use value::{
    Fields, ObjectName, Picture, Preference, Refusal, Setting, Typed, Value, Word, refusal,
};

#[cfg(test)]
mod tests {
    //! The fixture every module's tests read: one setting of each kind and
    //! level, declared as a program declares its own.

    use atomos_gettext::Message;

    use crate::{
        Admission, Applies, Bound, Constant, DecidedBy, Definition, Evidence, Field, Kind, Machine,
        Person, Product, Project, Serves, Stays, Travels, Way,
    };

    /// A person's setting that travels, of `kind`, starting at `initial`.
    pub(crate) const fn person(
        name: &'static str,
        kind: Kind,
        initial: Constant,
        offer: Option<&'static str>,
    ) -> Definition {
        Definition {
            name,
            kind,
            summary: Message::new("A fixture's setting"),
            decided_by: DecidedBy::Person(Person {
                initial,
                source: Evidence::gnome("50"),
                travels: Travels::Yes,
                serves: Serves::Way(Way::Work),
                admitted_by: Admission::Record("0410"),
                private: false,
                executes: false,
                command_only: None,
                offer,
            }),
            applies: Applies::Live,
        }
    }

    /// A record's two fields.
    pub(crate) static SIZE: [Field; 2] = [
        Field {
            name: "width",
            kind: &Kind::Unsigned {
                minimum: 1,
                maximum: 10_000,
            },
        },
        Field {
            name: "height",
            kind: &Kind::Unsigned {
                minimum: 1,
                maximum: 10_000,
            },
        },
    ];

    /// One setting of each kind and of each level.
    pub(crate) static DEFINITIONS: [Definition; 16] = [
        person("dark", Kind::Boolean, Constant::Boolean(false), None),
        person(
            "offset",
            Kind::Integer {
                minimum: -10,
                maximum: 10,
            },
            Constant::Integer(0),
            None,
        ),
        person(
            "repeat_delay",
            Kind::Unsigned {
                minimum: 100,
                maximum: 2000,
            },
            Constant::Unsigned(500),
            None,
        ),
        person(
            "text_scale",
            Kind::Float {
                minimum: 0.5,
                maximum: 3.0,
            },
            Constant::Float(1.0),
            None,
        ),
        person(
            "greeting",
            Kind::Text { length: 16 },
            Constant::Text("hello"),
            None,
        ),
        person(
            "accent",
            Kind::Choice {
                choices: &["blue", "teal", "green"],
            },
            Constant::Choice("blue"),
            None,
        ),
        person(
            "recent",
            Kind::TextList {
                items: 4,
                length: 32,
            },
            Constant::TextList(&[]),
            None,
        ),
        person(
            "window",
            Kind::Record { fields: &SIZE },
            Constant::Record(&[Constant::Unsigned(800), Constant::Unsigned(600)]),
            None,
        ),
        person("background", Kind::Picture, Constant::NoPicture, None),
        person(
            "layout",
            Kind::Text { length: 32 },
            Constant::Text("us"),
            Some("keyboards"),
        ),
        Definition {
            name: "camera",
            kind: Kind::Boolean,
            summary: Message::new("Whether apps may ask for the camera"),
            decided_by: DecidedBy::Person(Person {
                initial: Constant::Boolean(false),
                source: Evidence::norm("GDPR", "Article 25(2)", "2016/679"),
                travels: Travels::No(Stays::Private),
                serves: Serves::Way(Way::Work),
                admitted_by: Admission::Record("0410"),
                private: true,
                executes: false,
                command_only: None,
                offer: None,
            }),
            applies: Applies::Live,
        },
        Definition {
            name: "at_start",
            kind: Kind::Text { length: 256 },
            summary: Message::new("The command run when the session starts"),
            decided_by: DecidedBy::Person(Person {
                initial: Constant::Text(""),
                source: Evidence::upstream("GNOME Session", "50"),
                travels: Travels::No(Stays::Executed),
                serves: Serves::Way(Way::Work),
                admitted_by: Admission::Record("0410"),
                private: false,
                executes: true,
                command_only: Some("A command is no choice a page offers."),
                offer: None,
            }),
            applies: Applies::ProgramStart,
        },
        Definition {
            name: "strict_ciphers",
            kind: Kind::Boolean,
            summary: Message::new("Only the strict ciphers"),
            decided_by: DecidedBy::Product(Product {
                standard: Constant::Boolean(true),
                source: Evidence::cryptography("TLS 1.3 only"),
                reason: "Every peer atomos speaks to has TLS 1.3.",
            }),
            applies: Applies::ProgramStart,
        },
        Definition {
            name: "channel",
            kind: Kind::Choice {
                choices: &["stable", "testing"],
            },
            summary: Message::new("The channel updates come from"),
            decided_by: DecidedBy::Project(Project {
                initial: Some(Constant::Choice("stable")),
            }),
            applies: Applies::MachineStart,
        },
        Definition {
            name: "time_zone",
            kind: Kind::Text { length: 64 },
            summary: Message::new("The machine's time zone"),
            decided_by: DecidedBy::Machine(Machine {
                bound: Bound::Tzdata,
                admitted_by: "D-20261228-0305-9",
            }),
            applies: Applies::Live,
        },
        Definition {
            name: "keyboard",
            kind: Kind::Text { length: 32 },
            summary: Message::new("The machine's keyboard layout"),
            decided_by: DecidedBy::Machine(Machine {
                bound: Bound::Offer("keyboards"),
                admitted_by: "D-20261228-0305-9",
            }),
            applies: Applies::Live,
        },
    ];

    /// The fixture's definition named `name`.
    pub(crate) fn definition(name: &str) -> &'static Definition {
        DEFINITIONS
            .iter()
            .find(|definition| definition.name == name)
            .unwrap_or_else(|| panic!("the fixture declares {name}"))
    }

    /// Every fixture's declaration is sound.
    ///
    /// Verifies: REQ-PREFERENCES-1. Technique: partition, one setting of each kind and level. Oracle: specification.
    #[test]
    fn every_kind_and_level_is_declared_soundly() {
        for definition in &DEFINITIONS {
            assert_eq!(definition.faults(), [], "{}", definition.name);
        }
    }
}
