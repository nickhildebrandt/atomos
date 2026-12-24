// SPDX-License-Identifier: GPL-3.0-or-later

//! A recording's name: the names a new recording is offered, and the check
//! of a name a person typed, for every refusal and for any text.

use atomos_sound_recorder_model::naming::{
    self, CANDIDATES, EXTENSIONS, LONGEST, Refusal, candidates, checked, file_name, free, shown,
    taken,
};
use proptest::prelude::*;

#[test]
fn a_new_recording_is_offered_the_numbers_in_order() {
    let offered: Vec<String> = candidates("Recording %d", Some("opus")).take(3).collect();
    assert_eq!(
        offered,
        ["Recording 1.opus", "Recording 2.opus", "Recording 3.opus"]
    );
    // A translation that moves the number keeps it.
    let german: Vec<String> = candidates("Aufnahme %d", Some("flac"))
        .skip(9)
        .take(1)
        .collect();
    assert_eq!(german, ["Aufnahme 10.flac"]);
    assert_eq!(
        candidates("Recording %d", None).last().as_deref(),
        Some(format!("Recording {CANDIDATES}").as_str())
    );
}

#[test]
fn a_translation_that_makes_no_file_name_offers_none() {
    assert_eq!(candidates("Recording/%d", Some("opus")).count(), 0);
    assert_eq!(candidates("", None).count(), 0);
    // Without a number the one name is offered once, not a million times.
    assert_eq!(
        candidates("Recording", Some("mp3")).collect::<Vec<_>>(),
        ["Recording.mp3"]
    );
    // The numbers end where the name grows too long, its extension
    // counted.
    let long = format!("{}%d", "a".repeat(LONGEST - 1));
    assert_eq!(candidates(&long, None).count(), 9);
    let long = format!("{}%d", "a".repeat(LONGEST - 5));
    assert_eq!(candidates(&long, Some("opus")).count(), 0);
    let long = format!("{}%d", "a".repeat(LONGEST - 6));
    assert_eq!(candidates(&long, Some("opus")).count(), 9);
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

#[test]
fn a_file_carries_its_extension_and_is_shown_without_it() {
    assert_eq!(
        file_name("Interview", Some("opus")).as_deref(),
        Ok("Interview.opus")
    );
    assert_eq!(file_name("Interview", None).as_deref(), Ok("Interview"));
    assert_eq!(file_name("a/b", Some("ogg")), Err(Refusal::Character('/')));
    assert_eq!(
        file_name(&"a".repeat(LONGEST - 4), Some("mp3")).map(|file| file.len()),
        Ok(LONGEST)
    );
    assert_eq!(
        file_name(&"a".repeat(LONGEST - 3), Some("mp3")),
        Err(Refusal::Long)
    );
    assert_eq!(shown("Interview.opus"), ("Interview", Some("opus")));
    assert_eq!(shown("v1.2.flac"), ("v1.2", Some("flac")));
    assert_eq!(shown("Old.oga"), ("Old", Some("oga")));
    // Upstream's files, without an extension, and a name that only looks
    // like one, are shown whole.
    assert_eq!(shown("Recording 1"), ("Recording 1", None));
    assert_eq!(shown("notes.v2"), ("notes.v2", None));
    assert_eq!(shown("song.wav"), ("song.wav", None));
    assert_eq!(shown(".opus"), (".opus", None));
    assert_eq!(EXTENSIONS, ["ogg", "opus", "flac", "mp3", "oga"]);
}

#[test]
fn a_new_recording_takes_no_name_another_format_shows() {
    let files = [
        "Recording 1.ogg",
        "Recording 2",
        "Recording 4.flac",
        "notes.txt",
    ];
    let offered: Vec<String> = free("Recording %d", Some("opus"), &files).take(2).collect();
    assert_eq!(offered, ["Recording 3.opus", "Recording 5.opus"]);
    let none: [&str; 0] = [];
    assert_eq!(
        free("Recording %d", Some("mp3"), &none).next().as_deref(),
        Some("Recording 1.mp3")
    );
}

#[test]
fn a_name_another_file_shows_is_taken() {
    let files = ["Lecture.ogg", "Interview.flac", "notes.v2"];
    assert!(
        taken("Interview", "Lecture.ogg", &files),
        "another format's"
    );
    assert!(!taken("Lecture", "Lecture.ogg", &files), "its own file");
    assert!(taken("notes.v2", "Lecture.ogg", &files), "shown whole");
    assert!(!taken("Talk", "Lecture.ogg", &files));
    let none: [&str; 0] = [];
    assert!(!taken("Lecture", "Lecture.ogg", &none));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_free_name_is_no_file_s_shown_name(
        taken in proptest::collection::vec(1_u32..20, 0..10),
        extension in proptest::sample::select(EXTENSIONS.to_vec()),
    ) {
        let files: Vec<String> = taken
            .iter()
            .zip(EXTENSIONS.iter().cycle())
            .map(|(number, other)| format!("Take {number}.{other}"))
            .collect();
        let offered = free("Take %d", Some(extension), &files)
            .next()
            .unwrap_or_else(|| panic!("a free name"));
        let (name, _) = shown(&offered);
        prop_assert!(files.iter().all(|file| shown(file).0 != name));
        let first = (1..=21).find(|number| !taken.contains(number)).unwrap_or_default();
        prop_assert_eq!(offered, format!("Take {first}.{extension}"));
    }

    #[test]
    fn a_file_name_is_shown_as_the_name_it_was_made_of(
        name in "[^/\\x00]{1,40}",
        extension in proptest::sample::select(EXTENSIONS.to_vec()),
    ) {
        if let Ok(file) = file_name(&name, Some(extension)) {
            prop_assert_eq!(shown(&file), (name.as_str(), Some(extension)));
        }
    }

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
