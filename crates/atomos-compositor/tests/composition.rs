// SPDX-License-Identifier: GPL-3.0-or-later

//! The seat's one composer (`atomos_compositor::input::composition`): every
//! compose sequence of the locale's table gives its text, dead keys and
//! the compose key compose and show their preedit as GTK did, a key that
//! breaks a sequence keeps what was typed, and Unicode entry by
//! Ctrl+Shift+U gives the code point's character.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_compositor::input::composition::{
    self, COMMON_LOCALE, ComposeTable, Composed, TextComposer, dead_key_shown, locale_directory,
    session_locale,
};
use atomos_compositor::input::keyboard::Resolution;
use atomos_wayland_protocols::atomos_keys::server::atomos_keyboard_v1::{Handling, Modifier};
use proptest::prelude::*;
use xkbcommon::xkb;
use xkbcommon::xkb::keysyms;

/// The table of the tests' locale: `en_US.UTF-8`'s.
fn table() -> ComposeTable {
    ComposeTable::for_locale(Path::new(composition::LOCALE_DATA), "C.UTF-8")
        .expect("the compose table")
}

/// A press of the key giving `raw` with `modifiers` in effect, none
/// consumed: its text the keysym's character, as a plain key types it, and
/// its hexadecimal digit the keysym's, where it is one.
fn key(raw: u32, modifiers: Modifier) -> Resolution {
    let keysym = xkb::Keysym::new(raw);
    let text = char::from_u32(xkb::keysym_to_utf32(keysym))
        .filter(|character| *character != '\0' && !character.is_control())
        .map_or_else(String::new, String::from);
    Resolution {
        keysym,
        latin_keysym: keysym,
        modifiers,
        consumed: Modifier::empty(),
        text,
        hex_digit: char::from_u32(xkb::keysym_to_utf32(keysym))
            .filter(char::is_ascii_hexdigit)
            .map(|character| character.to_ascii_lowercase()),
    }
}

/// A press of the key giving `raw`, no modifier in effect.
fn plain(raw: u32) -> Resolution {
    key(raw, Modifier::empty())
}

/// What `composer` made of the presses of `keys`, each pressed and let go
/// in turn as key 10 upwards; the releases' handling checked to be their
/// presses'.
fn composed_of(composer: &mut TextComposer, keys: &[Resolution]) -> Vec<Composed> {
    keys.iter()
        .zip(10..)
        .map(|(resolution, code)| {
            let pressed = composer.key(code, true, resolution);
            let released = composer.key(code, false, resolution);
            assert_eq!(
                released,
                Composed {
                    handling: pressed.handling,
                    text: String::new(),
                    composing: None,
                },
                "a release is its press's"
            );
            pressed
        })
        .collect()
}

/// A key the composer took, typing `text`, leaving `composing` pending
/// where it changed.
fn by_composer(text: &str, composing: Option<&str>) -> Composed {
    Composed {
        handling: Handling::Composer,
        text: text.to_owned(),
        composing: composing.map(str::to_owned),
    }
}

/// A key that is the client's, typing `text`.
fn by_client(text: &str, composing: Option<&str>) -> Composed {
    Composed {
        handling: Handling::Client,
        text: text.to_owned(),
        composing: composing.map(str::to_owned),
    }
}

#[test]
fn a_dead_key_composes_with_the_next_and_shows_its_spacing_character_meanwhile() {
    let mut composer = TextComposer::new(Some(&table()));
    assert_eq!(
        composed_of(
            &mut composer,
            &[plain(keysyms::KEY_dead_circumflex), plain(keysyms::KEY_e)]
        ),
        [by_composer("", Some("^")), by_composer("\u{ea}", Some(""))]
    );
    assert!(!composer.is_pending());
    // Two dead keys in a row are a sequence of the table: a with a
    // circumflex and an acute.
    assert_eq!(
        composed_of(
            &mut composer,
            &[
                plain(keysyms::KEY_dead_circumflex),
                plain(keysyms::KEY_dead_acute),
                plain(keysyms::KEY_a),
            ]
        ),
        [
            by_composer("", Some("^")),
            by_composer("", Some("^\u{b4}")),
            by_composer("\u{1ea5}", Some(""))
        ]
    );
}

#[test]
fn a_dead_key_followed_by_a_key_it_does_not_compose_with_types_both() {
    let mut composer = TextComposer::new(Some(&table()));
    assert_eq!(
        composed_of(
            &mut composer,
            &[plain(keysyms::KEY_dead_acute), plain(keysyms::KEY_q)]
        ),
        [
            by_composer("", Some("\u{b4}")),
            by_client("\u{b4}q", Some(""))
        ]
    );
    // A key that types nothing of its own -- an arrow -- types what was
    // pending, and is the client's to act on.
    assert_eq!(
        composed_of(
            &mut composer,
            &[plain(keysyms::KEY_dead_grave), plain(keysyms::KEY_Left)]
        ),
        [by_composer("", Some("`")), by_client("`", Some(""))]
    );
}

#[test]
fn the_compose_key_shows_as_a_middle_dot_until_a_key_follows_it() {
    let mut composer = TextComposer::new(Some(&table()));
    assert_eq!(
        composed_of(
            &mut composer,
            &[
                plain(keysyms::KEY_Multi_key),
                plain(keysyms::KEY_a),
                plain(keysyms::KEY_e),
            ]
        ),
        [
            by_composer("", Some("\u{b7}")),
            by_composer("", Some("a")),
            by_composer("\u{e6}", Some(""))
        ]
    );
    // Broken by a key it does not compose with, the compose key types
    // nothing of its own: the key is the field's.
    assert_eq!(
        composed_of(
            &mut composer,
            &[plain(keysyms::KEY_Multi_key), plain(keysyms::KEY_Left)]
        ),
        [by_composer("", Some("\u{b7}")), by_client("", Some(""))]
    );
}

#[test]
fn escape_cancels_a_sequence_and_backspace_takes_back_its_last_key() {
    let mut composer = TextComposer::new(Some(&table()));
    let made = composed_of(
        &mut composer,
        &[
            plain(keysyms::KEY_Multi_key),
            plain(keysyms::KEY_o),
            plain(keysyms::KEY_BackSpace),
            plain(keysyms::KEY_a),
            plain(keysyms::KEY_BackSpace),
            plain(keysyms::KEY_BackSpace),
            plain(keysyms::KEY_BackSpace),
        ],
    );
    assert_eq!(
        made,
        [
            by_composer("", Some("\u{b7}")),
            by_composer("", Some("o")),
            by_composer("", Some("\u{b7}")),
            by_composer("", Some("a")),
            by_composer("", Some("\u{b7}")),
            by_composer("", Some("")),
            // Nothing pending: Backspace is the field's again.
            by_client("", None),
        ]
    );
    assert_eq!(
        composed_of(
            &mut composer,
            &[
                plain(keysyms::KEY_dead_tilde),
                plain(keysyms::KEY_Escape),
                plain(keysyms::KEY_n),
            ]
        ),
        [
            by_composer("", Some("~")),
            by_composer("", Some("")),
            by_client("n", None)
        ]
    );
}

#[test]
fn a_shortcut_and_a_modifier_pass_the_composer_and_leave_a_sequence_pending() {
    let mut composer = TextComposer::new(Some(&table()));
    let control = key(keysyms::KEY_c, Modifier::CONTROL);
    assert_eq!(
        composed_of(
            &mut composer,
            &[
                plain(keysyms::KEY_dead_diaeresis),
                control,
                plain(keysyms::KEY_Shift_L),
                key(keysyms::KEY_U, Modifier::SHIFT),
            ]
        ),
        [
            by_composer("", Some("\u{a8}")),
            by_client("", None),
            by_client("", None),
            by_composer("\u{dc}", Some("")),
        ]
    );
}

#[test]
fn ctrl_shift_u_and_hexadecimal_digits_give_the_code_point_s_character() {
    let mut composer = TextComposer::new(Some(&table()));
    let both = Modifier::CONTROL | Modifier::SHIFT;
    let made = composed_of(
        &mut composer,
        &[
            key(keysyms::KEY_U, both),
            plain(keysyms::KEY_1),
            plain(keysyms::KEY_f),
            plain(keysyms::KEY_KP_6),
            // Held Shift and Control type the digits too, as GTK takes them.
            key(keysyms::KEY_0, both),
            key(keysyms::KEY_0, both),
            plain(keysyms::KEY_space),
        ],
    );
    assert_eq!(
        made,
        [
            by_composer("", Some("u")),
            by_composer("", Some("u1")),
            by_composer("", Some("u1f")),
            by_composer("", Some("u1f6")),
            by_composer("", Some("u1f60")),
            by_composer("", Some("u1f600")),
            by_composer("\u{1f600}", Some("")),
        ]
    );
}

#[test]
fn unicode_entry_refuses_what_names_no_character_and_ends_as_asked() {
    let mut composer = TextComposer::new(None);
    let start = key(keysyms::KEY_u, Modifier::CONTROL | Modifier::SHIFT);
    // Past U+10FFFF a digit is refused; another key is taken and does
    // nothing; Backspace takes a digit back, and Return ends it.
    let made = composed_of(
        &mut composer,
        &[
            start.clone(),
            plain(keysyms::KEY_1),
            plain(keysyms::KEY_0),
            plain(keysyms::KEY_f),
            plain(keysyms::KEY_f),
            plain(keysyms::KEY_f),
            plain(keysyms::KEY_f),
            plain(keysyms::KEY_0),
            plain(keysyms::KEY_g),
            plain(keysyms::KEY_BackSpace),
            plain(keysyms::KEY_Return),
        ],
    );
    assert_eq!(
        made,
        [
            by_composer("", Some("u")),
            by_composer("", Some("u1")),
            by_composer("", Some("u10")),
            by_composer("", Some("u10f")),
            by_composer("", Some("u10ff")),
            by_composer("", Some("u10fff")),
            by_composer("", Some("u10ffff")),
            by_composer("", None),
            by_composer("", None),
            by_composer("", Some("u10fff")),
            by_composer("\u{10fff}", Some("")),
        ]
    );
    // A surrogate, and a control character, type nothing.
    let surrogate: &[u32] = &[
        keysyms::KEY_d,
        keysyms::KEY_8,
        keysyms::KEY_0,
        keysyms::KEY_0,
    ];
    let delete: &[u32] = &[keysyms::KEY_7, keysyms::KEY_f];
    for digits in [surrogate, delete] {
        let keys: Vec<Resolution> = std::iter::once(start.clone())
            .chain(digits.iter().map(|raw| plain(*raw)))
            .chain(std::iter::once(plain(keysyms::KEY_KP_Enter)))
            .collect();
        let last = composed_of(&mut composer, &keys).pop().expect("the end");
        assert_eq!(last, by_composer("", Some("")));
    }
    // Escape cancels; Backspace with no digit ends the entry.
    let made = composed_of(
        &mut composer,
        &[
            start.clone(),
            plain(keysyms::KEY_a),
            plain(keysyms::KEY_Escape),
            start,
            plain(keysyms::KEY_BackSpace),
            plain(keysyms::KEY_a),
        ],
    );
    assert_eq!(
        made,
        [
            by_composer("", Some("u")),
            by_composer("", Some("ua")),
            by_composer("", Some("")),
            by_composer("", Some("u")),
            by_composer("", Some("")),
            by_client("a", None),
        ]
    );
}

#[test]
fn unicode_entry_reads_a_key_s_digit_wherever_the_key_has_one() {
    let mut composer = TextComposer::new(None);
    // On a Cyrillic layout, the keys of U, A and B give Cyrillic letters:
    // U is found by the Latin layout, the digits by the key's levels.
    let cyrillic = |raw: u32, latin: u32, digit: Option<char>| Resolution {
        latin_keysym: xkb::Keysym::new(latin),
        hex_digit: digit,
        ..key(raw, Modifier::empty())
    };
    let made = composed_of(
        &mut composer,
        &[
            Resolution {
                modifiers: Modifier::CONTROL | Modifier::SHIFT,
                ..cyrillic(keysyms::KEY_Cyrillic_GHE, keysyms::KEY_U, None)
            },
            cyrillic(keysyms::KEY_Cyrillic_ef, keysyms::KEY_a, Some('a')),
            cyrillic(keysyms::KEY_Cyrillic_i, keysyms::KEY_b, Some('b')),
            plain(keysyms::KEY_space),
        ],
    );
    assert_eq!(made.last(), Some(&by_composer("\u{ab}", Some(""))));
}

#[test]
fn unicode_entry_takes_digits_with_control_and_shift_held_and_ends_where_they_go_up() {
    let mut composer = TextComposer::new(None);
    let held = Modifier::CONTROL | Modifier::SHIFT;
    // The keys of 2 and 0 with Shift held give their symbols, which stand
    // for the digits of their keys.
    let shifted = |raw: u32, digit: char| Resolution {
        hex_digit: Some(digit),
        ..key(raw, held)
    };
    let pressed: Vec<Composed> = [
        (22, key(keysyms::KEY_U, held)),
        (3, shifted(keysyms::KEY_at, '2')),
        (11, shifted(keysyms::KEY_parenright, '0')),
        (30, key(keysyms::KEY_A, held)),
        (30, key(keysyms::KEY_C, held)),
    ]
    .iter()
    .map(|(code, resolution)| {
        let made = composer.key(*code, true, resolution);
        let _released = composer.key(*code, false, resolution);
        made
    })
    .collect();
    assert_eq!(
        pressed,
        [
            by_composer("", Some("u")),
            by_composer("", Some("u2")),
            by_composer("", Some("u20")),
            by_composer("", Some("u20a")),
            by_composer("", Some("u20ac")),
        ]
    );
    // Shift let go: the entry ends with its character, as GTK ends it.
    assert_eq!(
        composer.key(42, false, &key(keysyms::KEY_Shift_L, Modifier::CONTROL)),
        by_composer("\u{20ac}", Some(""))
    );
    assert!(!composer.is_pending());
    // Control let go after it is no entry's end.
    assert_eq!(
        composer.key(29, false, &key(keysyms::KEY_Control_L, Modifier::empty())),
        by_client("", None)
    );
    // Let go before a digit, Control and Shift leave the entry pending.
    let _ = composer.key(22, true, &key(keysyms::KEY_U, held));
    assert_eq!(
        composer.key(42, false, &key(keysyms::KEY_Shift_L, Modifier::CONTROL)),
        by_client("", None)
    );
    assert_eq!(composer.preedit(), "u");
}

#[test]
fn a_second_dead_key_types_the_first_and_begins_a_sequence_of_its_own() {
    let mut composer = TextComposer::new(Some(&table()));
    let made = composed_of(
        &mut composer,
        &[
            plain(keysyms::KEY_dead_acute),
            plain(keysyms::KEY_dead_grave),
            plain(keysyms::KEY_a),
        ],
    );
    assert_eq!(
        made,
        [
            by_composer("", Some("\u{b4}")),
            by_composer("\u{b4}", Some("`")),
            by_composer("\u{e0}", Some("")),
        ]
    );
}

#[test]
fn starting_anew_drops_what_is_pending_and_a_key_taken_stays_taken_until_let_go() {
    let mut composer = TextComposer::new(Some(&table()));
    let pressed = composer.key(5, true, &plain(keysyms::KEY_dead_acute));
    assert_eq!(pressed, by_composer("", Some("\u{b4}")));
    assert!(composer.reset());
    assert!(!composer.reset());
    assert_eq!(composer.preedit(), "");
    // The dead key's release is still the composer's.
    assert_eq!(
        composer.key(5, false, &plain(keysyms::KEY_dead_acute)),
        by_composer("", None)
    );
    let _pressed = composer.key(6, true, &plain(keysyms::KEY_dead_acute));
    composer.forget_keys();
    assert_eq!(
        composer.key(6, false, &plain(keysyms::KEY_dead_acute)),
        by_client("", None)
    );
    // A composer without a table composes no dead key: it is the field's.
    let mut bare = TextComposer::new(None);
    let dead = bare.key(7, true, &plain(keysyms::KEY_dead_acute));
    assert_eq!((dead.handling, dead.composing), (Handling::Client, None));
    assert!(format!("{bare:?}").contains("composes: false"));
}

#[test]
fn dead_keys_are_shown_by_their_spacing_character_or_their_mark() {
    // Each dead key the composer names: its spacing character where
    // Unicode has one, else its combining mark.
    for (raw, shown) in [
        (keysyms::KEY_dead_grave, '`'),
        (keysyms::KEY_dead_acute, '\u{b4}'),
        (keysyms::KEY_dead_circumflex, '^'),
        (keysyms::KEY_dead_tilde, '~'),
        (keysyms::KEY_dead_macron, '\u{af}'),
        (keysyms::KEY_dead_breve, '\u{2d8}'),
        (keysyms::KEY_dead_abovedot, '\u{2d9}'),
        (keysyms::KEY_dead_diaeresis, '\u{a8}'),
        (keysyms::KEY_dead_abovering, '\u{2da}'),
        (keysyms::KEY_dead_doubleacute, '\u{2dd}'),
        (keysyms::KEY_dead_caron, '\u{2c7}'),
        (keysyms::KEY_dead_cedilla, '\u{b8}'),
        (keysyms::KEY_dead_ogonek, '\u{2db}'),
        (keysyms::KEY_dead_iota, '\u{37a}'),
        (keysyms::KEY_dead_voiced_sound, '\u{309b}'),
        (keysyms::KEY_dead_semivoiced_sound, '\u{309c}'),
        (keysyms::KEY_dead_belowdot, '\u{323}'),
        (keysyms::KEY_dead_hook, '\u{309}'),
        (keysyms::KEY_dead_horn, '\u{31b}'),
        (keysyms::KEY_dead_stroke, '/'),
        (keysyms::KEY_dead_abovecomma, '\u{313}'),
        (keysyms::KEY_dead_abovereversedcomma, '\u{314}'),
        (keysyms::KEY_dead_doublegrave, '\u{30f}'),
        (keysyms::KEY_dead_belowring, '\u{325}'),
        (keysyms::KEY_dead_belowmacron, '\u{331}'),
        (keysyms::KEY_dead_belowcircumflex, '\u{32d}'),
        (keysyms::KEY_dead_belowtilde, '\u{330}'),
        (keysyms::KEY_dead_belowbreve, '\u{32e}'),
        (keysyms::KEY_dead_belowdiaeresis, '\u{324}'),
        (keysyms::KEY_dead_invertedbreve, '\u{311}'),
        (keysyms::KEY_dead_belowcomma, '\u{326}'),
        (keysyms::KEY_dead_currency, '\u{a4}'),
    ] {
        assert_eq!(
            dead_key_shown(xkb::Keysym::new(raw)),
            Some(shown),
            "{raw:#x}"
        );
    }
    assert_eq!(dead_key_shown(xkb::Keysym::new(keysyms::KEY_a)), None);
    // A dead key that names no character, as the Greek dead key or the
    // hamza (0xfe8d, which the binding does not name), is shown pending as
    // a middle dot.
    let hamza: u32 = 0xfe8d;
    for raw in [keysyms::KEY_dead_greek, hamza] {
        assert_eq!(dead_key_shown(xkb::Keysym::new(raw)), None);
        let mut composer = TextComposer::new(Some(&table()));
        let pending = composer.key(4, true, &plain(raw));
        assert_eq!(pending, by_composer("", Some("\u{b7}")), "{raw:#x}");
    }
}

#[test]
fn a_locale_composes_by_its_own_table_where_it_has_one_else_by_the_common_one() {
    assert_eq!(
        locale_directory("de_DE.UTF-8").as_deref(),
        Some("de_DE.UTF-8")
    );
    assert_eq!(
        locale_directory("pt_BR.utf8").as_deref(),
        Some("pt_BR.UTF-8")
    );
    assert_eq!(
        locale_directory("sr_RS.UTF-8@latin").as_deref(),
        Some("sr_RS.UTF-8")
    );
    for refused in [
        "C",
        "POSIX",
        "de_DE",
        "de_DE.ISO-8859-1",
        "../x.UTF-8",
        ".UTF-8",
    ] {
        assert_eq!(locale_directory(refused), None, "{refused}");
    }
    let data = Path::new(composition::LOCALE_DATA);
    let common = data.join(COMMON_LOCALE).join("Compose");
    for locale in ["C", "de_DE.UTF-8", "../../etc.UTF-8"] {
        let table = ComposeTable::for_locale(data, locale).expect("a table");
        assert_eq!(table.path(), common, "{locale}");
    }
    let greek = ComposeTable::for_locale(data, "el_GR.UTF-8").expect("Greek's table");
    assert_eq!(greek.path(), data.join("el_GR.UTF-8").join("Compose"));
    assert!(format!("{greek:?}").contains("el_GR.UTF-8"));
}

#[test]
fn a_table_that_cannot_be_had_is_refused_with_its_place() {
    let directory = tempfile::tempdir().expect("a directory");
    let missing = ComposeTable::for_locale(directory.path(), "C").expect_err("refused");
    assert!(
        matches!(&missing, composition::Error::Read(path, _) if path.ends_with("en_US.UTF-8/Compose")),
        "{missing:?}"
    );
    let own = directory.path().join(COMMON_LOCALE);
    std::fs::create_dir(&own).expect("its directory");
    std::fs::write(own.join("Compose"), "<a> <b> : \"c\"\n").expect("a table");
    let table = ComposeTable::for_locale(directory.path(), "C").expect("a table");
    let mut composer = TextComposer::new(Some(&table));
    assert_eq!(
        composed_of(
            &mut composer,
            &[plain(keysyms::KEY_a), plain(keysyms::KEY_b)]
        )
        .pop()
        .map(|made| made.text),
        Some(String::from("c"))
    );
    // A table of more errors than libxkbcommon passes over (ten) fails to
    // compile at its first key, and its keys type their own text.
    std::fs::write(own.join("Compose"), "\"c\"\n".repeat(20)).expect("a broken table");
    let broken = ComposeTable::for_locale(directory.path(), "C").expect("found");
    let mut uncomposed = TextComposer::new(Some(&broken));
    assert_eq!(
        composed_of(
            &mut uncomposed,
            &[plain(keysyms::KEY_a), plain(keysyms::KEY_b)]
        ),
        [by_client("a", None), by_client("b", None)]
    );
    assert!(!broken.is_compiled(), "{broken:?}");
    let large = vec![b'#'; usize::try_from(composition::TABLE_BYTES).expect("a size") + 1];
    std::fs::write(own.join("Compose"), large).expect("a large table");
    let refused = ComposeTable::for_locale(directory.path(), "C").expect_err("refused");
    assert!(
        matches!(refused, composition::Error::Large(_)),
        "{refused:?}"
    );
    // A directory where the table should be is no table.
    std::fs::remove_file(own.join("Compose")).expect("the large table gone");
    std::fs::create_dir(own.join("Compose")).expect("a directory in its place");
    let unread = ComposeTable::for_locale(directory.path(), "C").expect_err("refused");
    assert!(
        matches!(&unread, composition::Error::Kind(path) if path.ends_with("en_US.UTF-8/Compose")),
        "{unread:?}"
    );
    assert!(
        refused
            .to_string()
            .ends_with("is larger than 4194304 bytes")
    );
}

#[test]
fn a_table_changed_after_it_was_found_compiles_to_nothing_and_its_keys_type_their_own_text() {
    let directory = tempfile::tempdir().expect("a directory");
    let own = directory.path().join(COMMON_LOCALE);
    std::fs::create_dir(&own).expect("its directory");
    std::fs::write(own.join("Compose"), "<a> <b> : \"c\"\n").expect("a table");
    let typed = [by_client("a", None), by_client("b", None)];
    // Grown past the bound between its finding and its first key: what is
    // read is bounded all the same.
    let grown = ComposeTable::for_locale(directory.path(), "C").expect("found");
    let large = vec![b'#'; usize::try_from(composition::TABLE_BYTES).expect("a size") + 1];
    std::fs::write(own.join("Compose"), large).expect("the table grown");
    let mut by_grown = TextComposer::new(Some(&grown));
    assert_eq!(
        composed_of(
            &mut by_grown,
            &[plain(keysyms::KEY_a), plain(keysyms::KEY_b)]
        ),
        typed
    );
    assert!(!grown.is_compiled(), "{grown:?}");
    // Replaced by a directory, which opens but cannot be read.
    std::fs::write(own.join("Compose"), "<a> <b> : \"c\"\n").expect("a table again");
    let replaced = ComposeTable::for_locale(directory.path(), "C").expect("found");
    std::fs::remove_file(own.join("Compose")).expect("the table gone");
    std::fs::create_dir(own.join("Compose")).expect("a directory in its place");
    let mut by_replaced = TextComposer::new(Some(&replaced));
    assert_eq!(
        composed_of(
            &mut by_replaced,
            &[plain(keysyms::KEY_a), plain(keysyms::KEY_b)]
        ),
        typed
    );
    assert!(!replaced.is_compiled(), "{replaced:?}");
}

#[test]
fn the_table_is_compiled_at_the_first_key_handed_to_it_and_not_before() {
    let table = table();
    assert!(!table.is_compiled(), "found at start alone");
    let mut composer = TextComposer::new(Some(&table));
    // Shift, a shortcut and Unicode entry hand the table nothing.
    let held = Modifier::CONTROL | Modifier::SHIFT;
    let _typed = composed_of(
        &mut composer,
        &[
            plain(keysyms::KEY_Shift_L),
            key(keysyms::KEY_c, Modifier::CONTROL),
            key(keysyms::KEY_U, held),
            plain(keysyms::KEY_e),
            plain(keysyms::KEY_9),
            plain(keysyms::KEY_space),
        ],
    );
    assert!(!table.is_compiled(), "no key needed it: {composer:?}");
    assert_eq!(
        composed_of(&mut composer, &[plain(keysyms::KEY_a)]),
        [by_client("a", None)]
    );
    assert!(table.is_compiled(), "the first key needed it");
    // A composer made after, as where the focus moves, composes by the
    // table compiled.
    let mut after = TextComposer::new(Some(&table));
    assert_eq!(
        composed_of(
            &mut after,
            &[plain(keysyms::KEY_dead_acute), plain(keysyms::KEY_e)]
        )
        .pop(),
        Some(by_composer("\u{e9}", Some("")))
    );
}

/// The environment of `set` alone: a variable absent is unset.
fn environment(set: Vec<(&'static str, &'static str)>) -> impl Fn(&str) -> Option<String> {
    move |name: &str| {
        set.iter()
            .find(|(held, _)| *held == name)
            .map(|(_, value)| (*value).to_owned())
    }
}

/// The character type's locale is asked of the desktop's one resolver by
/// both of its users, the compositor's composer and the portal's direction
/// of the session's language (decision 0331): in each of the 27
/// environments of `LC_ALL`, `LC_CTYPE` and `LANG` unset, empty or set,
/// each set apart from the others (and `LC_MESSAGES` set apart beside them,
/// which is never the character type's), both answer what
/// `atomos_textdomain::locale_of` answers, the compositor `C` and the
/// portal left to right where it answers none. The polkit agent, the
/// resolver's user for the messages, is held to the same table in its own
/// tests: a program's library links into no other program's (§5d rule 4).
#[test]
fn the_session_s_locale_is_the_c_library_s_for_characters() {
    use atomos_portal_interface::Direction;
    use atomos_textdomain::{Category, locale_of};
    const STATES: [Option<&str>; 3] = [None, Some(""), Some("set")];
    // Each set apart, and the two written either way apart from the third.
    let named = |state: Option<&str>, value: &'static str| {
        state.map(|state| if state.is_empty() { "" } else { value })
    };
    for all in STATES {
        for own in STATES {
            for lang in STATES {
                let set: Vec<(&'static str, &'static str)> = [
                    ("LC_ALL", named(all, "ar_EG.UTF-8")),
                    ("LC_CTYPE", named(own, "de_DE.UTF-8")),
                    ("LANG", named(lang, "fa_IR.UTF-8")),
                    ("LC_MESSAGES", Some("he_IL.UTF-8")),
                ]
                .into_iter()
                .filter_map(|(name, value)| value.map(|value| (name, value)))
                .collect();
                let expected = [
                    (all, "ar_EG.UTF-8"),
                    (own, "de_DE.UTF-8"),
                    (lang, "fa_IR.UTF-8"),
                ]
                .into_iter()
                .find(|(state, _)| state.is_some_and(|state| !state.is_empty()))
                .map(|(_, value)| value.to_owned());
                let case = format!("LC_ALL {all:?}, LC_CTYPE {own:?}, LANG {lang:?}");
                assert_eq!(
                    locale_of(Category::CharacterType, environment(set.clone())),
                    expected,
                    "{case}"
                );
                assert_eq!(
                    session_locale(environment(set.clone())),
                    expected.clone().unwrap_or_else(|| "C".to_owned()),
                    "{case}"
                );
                assert_eq!(
                    Direction::of_environment(environment(set)),
                    expected
                        .as_deref()
                        .map_or(Direction::LeftToRight, Direction::of_locale),
                    "{case}"
                );
            }
        }
    }
}

/// One sequence of a compose file: its keysyms and what it gives.
type Sequence = (Vec<u32>, String);

/// The sequences of the compose file at `path` and of the files it
/// includes, as libxkbcommon keeps them: a later sequence replaces an equal
/// one and one it continues, and is skipped where it begins a longer one
/// (libxkbcommon's `parser.c`, `add_production`). Each line is
/// `<keysym>... : "text" [keysym]`, the text's `\"` and `\\` escaped, or
/// `: keysym` alone, whose text is the keysym's character.
fn sequences(path: &Path, kept: &mut BTreeMap<Vec<u32>, String>) {
    let text = std::fs::read_to_string(path).expect("the compose file");
    for line in text.lines() {
        let line = line.trim();
        if let Some(included) = line.strip_prefix("include ") {
            sequences(Path::new(included.trim().trim_matches('"')), kept);
            continue;
        }
        if !line.starts_with('<') {
            continue;
        }
        let Some((keys, given)) = parsed(line) else {
            continue;
        };
        if kept
            .keys()
            .any(|other| other.len() > keys.len() && other.starts_with(&keys))
        {
            continue;
        }
        kept.retain(|other, _| !(other.len() < keys.len() && keys.starts_with(other)));
        kept.insert(keys, given);
    }
}

/// A line of a compose file read: its keysyms and its text.
fn parsed(line: &str) -> Option<Sequence> {
    let mut keys = Vec::new();
    let mut rest = line;
    while let Some(after) = rest.trim_start().strip_prefix('<') {
        let (name, tail) = after.split_once('>')?;
        let keysym = xkb::keysym_from_name(name, xkb::KEYSYM_NO_FLAGS);
        if keysym.raw() == keysyms::KEY_NoSymbol {
            return None;
        }
        keys.push(keysym.raw());
        rest = tail;
    }
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let given = if let Some(quoted) = rest.strip_prefix('"') {
        let mut text = String::new();
        let mut characters = quoted.chars();
        loop {
            match characters.next()? {
                '"' => break,
                '\\' => text.push(characters.next()?),
                character => text.push(character),
            }
        }
        text
    } else {
        let name = rest.split_whitespace().next()?;
        let keysym = xkb::keysym_from_name(name, xkb::KEYSYM_NO_FLAGS);
        char::from_u32(xkb::keysym_to_utf32(keysym))?.to_string()
    };
    Some((keys, given))
}

#[test]
fn every_sequence_of_the_locale_s_table_gives_its_text() {
    let table = table();
    let mut kept = BTreeMap::new();
    sequences(table.path(), &mut kept);
    assert!(kept.len() > 4000, "{} sequences", kept.len());
    let mut composer = TextComposer::new(Some(&table));
    for (keys, given) in kept {
        let presses: Vec<Resolution> = keys.iter().map(|raw| plain(*raw)).collect();
        let made = composed_of(&mut composer, &presses);
        let (last, before) = made.split_last().expect("a key");
        assert!(
            before
                .iter()
                .all(|made| made.handling == Handling::Composer && made.text.is_empty()),
            "{keys:x?}: {made:?}"
        );
        // What the table gives, but a control character, which no key types.
        let expected = if given.chars().any(char::is_control) {
            String::new()
        } else {
            given
        };
        // The composition shown ends with it -- where one was shown: a
        // sequence of one key (the digraph keysyms') showed none.
        let ended = (!before.is_empty()).then_some("");
        assert_eq!(
            (last.handling, last.text.as_str(), last.composing.as_deref()),
            (Handling::Composer, expected.as_str(), ended),
            "{keys:x?}"
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Whatever is typed, the composer types no control character and
    /// leaves nothing pending once it starts anew.
    #[test]
    fn any_keys_type_no_control_character_and_a_reset_leaves_nothing(
        raws in proptest::collection::vec(
            prop_oneof![
                Just(keysyms::KEY_Multi_key),
                Just(keysyms::KEY_dead_acute),
                Just(keysyms::KEY_dead_circumflex),
                Just(keysyms::KEY_BackSpace),
                Just(keysyms::KEY_Escape),
                Just(keysyms::KEY_space),
                Just(keysyms::KEY_Return),
                0x20_u32..0x7f,
            ],
            0..16,
        ),
        unicode in proptest::bool::ANY,
    ) {
        let mut composer = TextComposer::new(Some(&table()));
        let mut keys: Vec<Resolution> = raws.iter().map(|raw| plain(*raw)).collect();
        if unicode {
            keys.insert(0, key(keysyms::KEY_U, Modifier::CONTROL | Modifier::SHIFT));
        }
        for made in composed_of(&mut composer, &keys) {
            prop_assert!(!made.text.chars().any(char::is_control), "{made:?}");
        }
        let _pending = composer.reset();
        prop_assert_eq!(composer.preedit(), "");
        prop_assert!(!composer.is_pending());
    }

    /// Any code point but a surrogate or a control character, entered by
    /// its hexadecimal digits, is typed.
    #[test]
    fn any_character_is_entered_by_its_code_point(character in proptest::char::any()) {
        prop_assume!(!character.is_control());
        let mut composer = TextComposer::new(None);
        let mut keys = vec![key(keysyms::KEY_u, Modifier::CONTROL | Modifier::SHIFT)];
        keys.extend(format!("{:x}", u32::from(character)).chars().map(|digit| plain(u32::from(digit))));
        keys.push(plain(keysyms::KEY_space));
        let last = composed_of(&mut composer, &keys).pop().expect("the end");
        prop_assert_eq!(last.text, character.to_string());
    }
}
