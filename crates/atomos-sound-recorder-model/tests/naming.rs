// SPDX-License-Identifier: GPL-3.0-or-later

//! A recording's name: the names a new recording is offered, and the check
//! of a name a person typed, for every refusal and for any text.

use atomos_sound_recorder_model::naming::{
    self, CANDIDATES, LONGEST, Refusal, candidates, checked,
};
use proptest::prelude::*;

#[test]
fn a_new_recording_is_offered_the_numbers_in_order() {
    let offered: Vec<String> = candidates("Recording %d").take(3).collect();
    assert_eq!(offered, ["Recording 1", "Recording 2", "Recording 3"]);
    // A translation that moves the number keeps it.
    let german: Vec<String> = candidates("Aufnahme %d").skip(9).take(1).collect();
    assert_eq!(german, ["Aufnahme 10"]);
    assert_eq!(
        candidates("Recording %d").last().as_deref(),
        Some(format!("Recording {CANDIDATES}").as_str())
    );
}

#[test]
fn a_translation_that_makes_no_file_name_offers_none() {
    assert_eq!(candidates("Recording/%d").count(), 0);
    assert_eq!(candidates("").count(), 0);
    // Without a number the one name is offered once, not a million times.
    assert_eq!(candidates("Recording").collect::<Vec<_>>(), ["Recording"]);
    // The numbers end where the name grows too long.
    let long = format!("{}%d", "a".repeat(LONGEST - 1));
    assert_eq!(candidates(&long).count(), 9);
}

#[test]
fn every_refusal_is_said_with_its_reason() {
    assert_eq!(checked("Interview"), Ok("Interview"));
    assert_eq!(checked(""), Err(Refusal::Empty));
    assert_eq!(checked("a/b"), Err(Refusal::Character('/')));
    assert_eq!(checked("a\0b"), Err(Refusal::Character('\0')));
    assert_eq!(checked("."), Err(Refusal::Dots));
    assert_eq!(checked(".."), Err(Refusal::Dots));
    assert_eq!(checked(".hidden"), Ok(".hidden"));
    assert_eq!(checked(&"\u{e9}".repeat(128)), Err(Refusal::Long));
    assert_eq!(checked(&"a".repeat(LONGEST)).map(str::len), Ok(LONGEST));
    let said: Vec<String> = [
        Refusal::Empty,
        Refusal::Character('/'),
        Refusal::Character('\0'),
        Refusal::Dots,
        Refusal::Long,
    ]
    .into_iter()
    .map(|refusal| {
        assert!(naming::messages().contains(&refusal.text().message));
        format!("{} | {}", refusal.text(), refusal)
    })
    .collect();
    assert_eq!(
        said,
        [
            "The name cannot be empty | the name is empty",
            "The name cannot contain \u{201c}/\u{201d} | the name holds '/', which no file name may",
            "The name cannot contain \u{201c}\\u{0}\u{201d} | the name holds '\\0', which no file name may",
            "The name cannot be \u{201c}.\u{201d} or \u{201c}..\u{201d} | the name is a directory's own",
            "The name is too long | the name is longer than 255 bytes",
        ]
    );
}

proptest! {
    #[test]
    fn a_name_that_passes_is_one_file_name(name in any::<String>()) {
        if let Ok(passed) = checked(&name) {
            prop_assert_eq!(passed, name.as_str());
            prop_assert!(!passed.is_empty() && passed.len() <= LONGEST);
            prop_assert!(!passed.contains('/') && !passed.contains('\0'));
            prop_assert!(passed != "." && passed != "..");
        }
    }
}
