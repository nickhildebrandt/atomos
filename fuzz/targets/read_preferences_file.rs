// SPDX-License-Identifier: Apache-2.0

//! A person's preferences file as atomos-preferences-model reads it
//! (roadmap M22.617; D-20261226-2224-2): every file in a person's home,
//! which any process of the person's may write. Whatever reads is held to
//! its definitions -- each value within its kind's bounds --, and what is
//! not understood is kept: writing the values and the kept entries again
//! and reading that gives the same values, the same entries kept and the
//! same dropped, and writing those once more gives the same bytes. A file
//! that is no map is refused, never a panic.
//!
//! Verifies: REQ-PREFERENCES-4, REQ-PREFERENCES-5. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none.

use atomos_gettext::Message;
use atomos_preferences_model::person_file::{read, write};
use atomos_preferences_model::{
    Admission, Applies, Constant, DecidedBy, Definition, Evidence, Field, Kind, Person, Product,
    Serves, Travels, Way, refusal,
};

/// A person's setting of `kind`.
const fn person(name: &'static str, kind: Kind, initial: Constant) -> Definition {
    Definition {
        name,
        kind,
        summary: Message::new("A fuzzed setting"),
        decided_by: DecidedBy::Person(Person {
            initial,
            source: Evidence::gnome("50"),
            travels: Travels::Yes,
            serves: Serves::Way(Way::Work),
            admitted_by: Admission::Record("0410"),
            private: false,
            executes: false,
            command_only: None,
            offer: None,
        }),
        applies: Applies::Live,
    }
}

/// A record's fields.
static FIELDS: [Field; 2] = [
    Field {
        name: "a",
        kind: &Kind::Integer {
            minimum: -5,
            maximum: 5,
        },
    },
    Field {
        name: "b",
        kind: &Kind::Boolean,
    },
];

/// One setting of each kind, and one fixed by atomos.
static DEFINITIONS: [Definition; 10] = [
    person("b", Kind::Boolean, Constant::Boolean(false)),
    person(
        "i",
        Kind::Integer {
            minimum: -8,
            maximum: 8,
        },
        Constant::Integer(0),
    ),
    person(
        "u",
        Kind::Unsigned {
            minimum: 0,
            maximum: 300,
        },
        Constant::Unsigned(0),
    ),
    person(
        "f",
        Kind::Float {
            minimum: -1.0,
            maximum: 1.0,
        },
        Constant::Float(0.0),
    ),
    person("t", Kind::Text { length: 8 }, Constant::Text("")),
    person(
        "c",
        Kind::Choice {
            choices: &["x", "y"],
        },
        Constant::Choice("x"),
    ),
    person(
        "l",
        Kind::TextList {
            items: 3,
            length: 4,
        },
        Constant::TextList(&[]),
    ),
    person(
        "r",
        Kind::Record { fields: &FIELDS },
        Constant::Record(&[Constant::Integer(0), Constant::Boolean(false)]),
    ),
    person("p", Kind::Picture, Constant::NoPicture),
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
    let Ok(first) = read(data, &DEFINITIONS) else {
        return;
    };
    for (definition, value) in first.values.iter() {
        assert_eq!(
            refusal(&definition.kind, value),
            None,
            "{}",
            definition.name
        );
    }
    assert_eq!(first.dropped.len(), first.kept.len());
    let Ok(written) = write(&first.values, &first.kept) else {
        return;
    };
    let again = read(&written, &DEFINITIONS).expect("what is written reads");
    assert_eq!(again, first);
    assert_eq!(write(&again.values, &again.kept).ok(), Some(written));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
