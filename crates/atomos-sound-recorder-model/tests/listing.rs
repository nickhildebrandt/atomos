// SPDX-License-Identifier: GPL-3.0-or-later

//! The list: which files it shows, its order -- a recording goes before
//! the first that is not newer, so the list stays newest first -- and what
//! a search finds.

use atomos_sound_recorder_model::listing::{found, listed, place};
use proptest::prelude::*;

#[test]
fn only_a_regular_file_of_sound_is_listed() {
    assert!(listed("Interview.opus", true, Some("audio/x-opus+ogg")));
    assert!(listed("Recording 1", true, Some("audio/x-vorbis+ogg")));
    assert!(listed("song.wav", true, Some("audio/x-wav")));
    assert!(!listed("notes.txt", true, Some("text/plain")), "D9");
    assert!(!listed("cover.png", true, Some("image/png")));
    assert!(
        !listed("Folder", false, Some("audio/x-opus+ogg")),
        "a directory"
    );
    assert!(
        !listed(".partial.opus", true, Some("audio/x-opus+ogg")),
        "hidden"
    );
    assert!(!listed("Unknown", true, None));
    assert!(
        !listed("Recording 2.opus", true, Some("application/x-zerosize")),
        "a file still empty"
    );
}

#[test]
fn a_recording_goes_before_the_first_not_newer() {
    assert_eq!(place([], 5), 0);
    assert_eq!(place([9, 7, 3], 8), 1);
    assert_eq!(
        place([9, 7, 3], 7),
        1,
        "before one of its own time, as upstream"
    );
    assert_eq!(place([9, 7, 3], 1), 3);
    assert_eq!(place([9, 7, 3], 10), 0);
}

#[test]
fn a_search_finds_a_name_that_holds_its_words_case_and_accents_aside() {
    assert!(found("Interview with Anna", "anna"));
    assert!(found("Interview with Anna", "VIEW W"));
    assert!(found("\u{c4}rztin", "\u{e4}rzt"), "letters beyond ASCII");
    assert!(found("Lecture", ""));
    assert!(found("Lecture", "  "), "white space alone finds all");
    assert!(
        found("Lecture", " lec "),
        "the query's own space is trimmed"
    );
    assert!(!found("Lecture", "interview"));
    // Every word, in any order, by the desktop's one matching (decision
    // 0205): accents and the full case folding aside, either way round.
    assert!(found("Interview with Anna", "anna interview"));
    assert!(!found("Interview with Anna", "anna lecture"));
    assert!(found("Caf\u{e9} talk", "cafe"));
    assert!(found("Cafe talk", "caf\u{e9}"));
    assert!(found("Stra\u{df}enmusik", "STRASSE"));
    assert!(found("Lecture", "\u{301}"), "a mark alone is no word");
}

proptest! {
    #[test]
    fn inserting_keeps_the_list_newest_first(times in proptest::collection::vec(any::<i64>(), 0..50)) {
        let mut list: Vec<i64> = Vec::new();
        for time in times {
            let at = place(list.iter().copied(), time);
            list.insert(usize::try_from(at).unwrap_or(usize::MAX), time);
            prop_assert!(list.windows(2).all(|pair| pair[0] >= pair[1]));
        }
    }

    #[test]
    fn every_part_of_a_name_finds_it_in_either_case(
        name in "[a-zA-Z0-9 \u{e4}\u{f6}\u{fc}\u{c4}\u{d6}\u{dc}]{0,30}",
        start in 0_usize..30,
        length in 0_usize..30,
    ) {
        let characters: Vec<char> = name.chars().collect();
        let start = start.min(characters.len());
        let end = (start + length).min(characters.len());
        let part: String = characters[start..end].iter().collect();
        prop_assert!(found(&name, &part));
        prop_assert!(found(&name, &part.to_uppercase()));
        prop_assert!(found(&name, &part.to_lowercase()));
    }
}
