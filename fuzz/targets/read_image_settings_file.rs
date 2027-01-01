// SPDX-License-Identifier: Apache-2.0

//! The image's settings file as atomos-preferences-model reads it
//! (roadmap M22.617; D-20261228-0305-9): what the build's compiler wrote of
//! a program's presets, locks, offers and values. Whatever reads keeps
//! every rule of its level -- no entry for a setting fixed by atomos, no
//! preset or lock for a private one, a machine's offer and its one preset
//! or lock -- so that written again it reads back as itself and is the
//! very input, which the reader takes only in the deterministic form; a
//! refusal is never a panic.
//!
//! Verifies: REQ-PREFERENCES-6. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none.

use atomos_gettext::Message;
use atomos_preferences_model::image_file::{read, write};
use atomos_preferences_model::{
    Admission, Applies, Bound, Constant, DecidedBy, Definition, Evidence, Kind, Machine, Person,
    Product, Project, Serves, Stays, Travels, Way,
};

/// A person's setting, private where `private`, bounded by an offer where
/// `offer`.
const fn person(name: &'static str, private: bool, offer: Option<&'static str>) -> Definition {
    Definition {
        name,
        kind: Kind::Text { length: 8 },
        summary: Message::new("A fuzzed setting"),
        decided_by: DecidedBy::Person(Person {
            initial: Constant::Text(""),
            source: Evidence::gnome("50"),
            travels: if private {
                Travels::No(Stays::Private)
            } else {
                Travels::Yes
            },
            serves: Serves::Way(Way::Work),
            admitted_by: Admission::Record("0410"),
            private,
            executes: false,
            command_only: None,
            offer,
        }),
        applies: Applies::Live,
    }
}

/// A machine's setting bound by `bound`.
const fn machine(name: &'static str, bound: Bound) -> Definition {
    Definition {
        name,
        kind: Kind::Text { length: 8 },
        summary: Message::new("A fuzzed machine setting"),
        decided_by: DecidedBy::Machine(Machine {
            bound,
            admitted_by: "D-20261228-0305-9",
        }),
        applies: Applies::Live,
    }
}

/// A setting of each level, a private one and a bounded one.
static DEFINITIONS: [Definition; 7] = [
    person("a", false, None),
    person("o", false, Some("keyboards")),
    person("q", true, None),
    machine("k", Bound::Offer("keyboards")),
    machine("z", Bound::Tzdata),
    Definition {
        name: "v",
        kind: Kind::Unsigned {
            minimum: 0,
            maximum: 9,
        },
        summary: Message::new("A project's value"),
        decided_by: DecidedBy::Project(Project { initial: None }),
        applies: Applies::Live,
    },
    Definition {
        name: "s",
        kind: Kind::Boolean,
        summary: Message::new("A fixed setting"),
        decided_by: DecidedBy::Product(Product {
            standard: Constant::Boolean(true),
            source: Evidence::cryptography("TLS 1.3 only"),
            reason: "Fixed.",
        }),
        applies: Applies::Live,
    },
];

/// One run.
fn exercise(data: &[u8]) {
    let Ok(image) = read(data, &DEFINITIONS) else {
        return;
    };
    assert!(image.entry("s").is_none());
    let written = write(&image).expect("an image read is written");
    assert_eq!(written, data);
    assert_eq!(read(&written, &DEFINITIONS).ok(), Some(image));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
