// SPDX-License-Identifier: Apache-2.0

//! The chord's grammar, held to its examples and to its laws: what is
//! written reads back as itself, and what is read is written as it was
//! read -- one form, no other (equivalence partitioning over the examples,
//! round-trip properties over the whole space of chords and of texts).

use atomos_kiosk_options::{Chord, LAST_FUNCTION_KEY, MODIFIERS, Malformed};
use proptest::prelude::*;

#[test]
fn a_chord_is_two_modifiers_or_more_in_their_order_and_a_function_key() {
    for (written, held, function) in [
        ("Ctrl+Alt+F12", [true, true, false, false], 12),
        ("Ctrl+Alt+Shift+Super+F1", [true; 4], 1),
        ("Alt+Super+F7", [false, true, false, true], 7),
        ("Shift+Super+F10", [false, false, true, true], 10),
    ] {
        let chord = Chord::read(written).expect(written);
        assert_eq!(chord.held(), held, "{written}");
        assert_eq!(chord.function(), function, "{written}");
        assert_eq!(chord.to_string(), written);
        assert_eq!(
            chord.modifiers().collect::<Vec<_>>(),
            MODIFIERS
                .into_iter()
                .zip(held)
                .filter_map(|(name, held)| held.then_some(name))
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn anything_else_is_refused_and_said_with_what_a_chord_is() {
    // One modifier, none, a letter, a key past F12, F0, a leading zero,
    // another order, a modifier twice, another spelling, lower case, an
    // empty part, no key, nothing.
    for written in [
        "Ctrl+F12",
        "F12",
        "Ctrl+Alt+K",
        "Ctrl+Alt+F13",
        "Ctrl+Alt+F0",
        "Ctrl+Alt+F012",
        "Ctrl+Alt+F256",
        "Alt+Ctrl+F12",
        "Ctrl+Ctrl+F12",
        "Control+Alt+F12",
        "ctrl+alt+f12",
        "Ctrl+Alt+",
        "Ctrl++F12",
        "+Ctrl+Alt+F12",
        "",
    ] {
        let error = Chord::read(written).expect_err(written);
        assert_eq!(
            error,
            Malformed {
                written: written.to_owned()
            }
        );
        assert_eq!(
            error.to_string(),
            format!("{written:?} is not {}", Chord::EXPECTED)
        );
    }
}

/// Verifies: REQ-ARG-6. Technique: partition -- a chord, a word that is
/// none, bytes that are no UTF-8. Oracle: specification (the chord's
/// grammar, [`Chord::read`]; a refusal says what a chord is).
#[test]
fn a_command_line_s_word_is_read_by_the_chord_s_grammar() {
    use std::os::unix::ffi::OsStrExt as _;

    use atomos_arguments::{FromArgument as _, Unreadable};

    assert_eq!(
        Chord::from_argument(std::ffi::OsStr::new("Ctrl+Alt+F12")),
        Ok(Chord::read("Ctrl+Alt+F12").expect("a chord"))
    );
    let refused = Unreadable::because(format!("not {}", Chord::EXPECTED));
    for word in [
        std::ffi::OsStr::new("Ctrl+F2"),
        std::ffi::OsStr::new(""),
        std::ffi::OsStr::from_bytes(b"Ctrl+Alt+F1\xff"),
    ] {
        assert_eq!(Chord::from_argument(word), Err(refused.clone()), "{word:?}");
    }
}

#[test]
fn a_chord_is_made_of_two_modifiers_or_more_and_a_key_from_f1_to_f12() {
    assert!(Chord::new([true, false, false, false], 1).is_none());
    assert!(Chord::new([false; 4], 1).is_none());
    assert!(Chord::new([true, true, false, false], 0).is_none());
    assert!(Chord::new([true, true, false, false], LAST_FUNCTION_KEY + 1).is_none());
    let chord = Chord::new([false, false, true, true], LAST_FUNCTION_KEY).expect("a chord");
    assert_eq!(chord.to_string(), "Shift+Super+F12");
}

/// Every chord there is.
fn chords() -> impl Strategy<Value = Chord> {
    (any::<[bool; 4]>(), 1..=LAST_FUNCTION_KEY)
        .prop_filter_map("two modifiers or more", |(held, function)| {
            Chord::new(held, function)
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_chord_reads_back_as_itself(chord in chords()) {
        prop_assert_eq!(Chord::read(&chord.to_string()), Ok(chord));
    }

    #[test]
    fn a_text_read_as_a_chord_is_the_text_the_chord_writes(
        written in "((Ctrl|Alt|Shift|Super|Control|ctrl|)\\+){0,5}(F[0-9]{0,3}|K|f12)?",
    ) {
        if let Ok(chord) = Chord::read(&written) {
            prop_assert_eq!(chord.to_string(), written);
        }
    }

    #[test]
    fn any_text_is_read_or_refused_and_never_more(written in "\\PC{0,40}") {
        match Chord::read(&written) {
            Ok(chord) => prop_assert_eq!(chord.to_string(), written),
            Err(error) => prop_assert_eq!(error.written, written),
        }
    }
}
