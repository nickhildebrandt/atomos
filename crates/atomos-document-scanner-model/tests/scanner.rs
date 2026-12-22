// SPDX-License-Identifier: GPL-3.0-or-later

//! The scan service's records: each word as the interface writes it and
//! read back by it, and a scanner's name as a dialog shows it.

use atomos_document_scanner_model::scanner::{Condition, Input, Mode, Scanner};

#[test]
fn every_record_s_word_is_the_interface_s_own_and_names_it_back() {
    assert_eq!(Input::Platen.word(), "platen");
    assert_eq!(Input::Feeder.word(), "feeder");
    for input in [Input::Platen, Input::Feeder] {
        assert_eq!(Input::of(input.word()), Some(input));
    }
    assert_eq!(Input::of("adf"), None);
    for mode in Mode::ALL {
        assert_eq!(Mode::of(mode.word()), Some(mode));
    }
    assert_eq!(Mode::of("rgb32"), None);
    let modes: Vec<&str> = Mode::ALL.iter().map(|mode| mode.word()).collect();
    assert_eq!(
        modes,
        [
            "blackAndWhite1",
            "greyscale8",
            "greyscale16",
            "rgb24",
            "rgb48"
        ]
    );
    let conditions: Vec<&str> = Condition::ALL
        .iter()
        .map(|condition| condition.word())
        .collect();
    assert_eq!(
        conditions,
        [
            "busy",
            "feederEmpty",
            "feederJammed",
            "feederOpen",
            "feederMispick",
            "calibrating",
            "stopped",
            "down"
        ]
    );
}

#[test]
fn a_scanner_s_name_is_shown_without_what_moves_or_breaks_the_text_around_it() {
    let scanner = |name: &str| Scanner {
        id: "office".to_owned(),
        name: name.to_owned(),
        address: "192.0.2.7:443".to_owned(),
        secure: true,
        key_confirmed: false,
    };
    assert_eq!(scanner("Office Scanner").shown_name(), "Office Scanner");
    assert_eq!(
        scanner(
            "Office\u{2028}Certificate (SHA-256): 00\u{202E}\u{200B}\u{FEFF}\u{2066}\u{061C}\n"
        )
        .shown_name(),
        "OfficeCertificate (SHA-256): 00"
    );
    assert_eq!(
        scanner("B\u{fc}ro \u{2013} Etage 2").shown_name(),
        "B\u{fc}ro \u{2013} Etage 2"
    );
}
