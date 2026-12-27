// SPDX-License-Identifier: Apache-2.0

//! The one description of a choice's effect (D-20261224-0145-3): every
//! choice has its sentence, the sentences are listed once each for an
//! app's translation template, and the facts' line says the size and the
//! work in the app's own words, apart by a middle dot.

use std::collections::BTreeSet;

use atomos_encoding::codec::{SoundCodec, VideoCodec};
use atomos_encoding::explanation::{
    self, AUTOMATIC, Explanation, SIZE_MINUTE, SIZE_PICTURE, Size, VIDEO_STANDARD, Work, messages,
    note, picture_format, sound_codec, step, step_label, video_codec,
};
use atomos_encoding::picture::PictureFormat;
use atomos_encoding::step::{Kind, Step};
use atomos_gettext::Message;

/// A translation that marks every message it looks up.
fn marked(message: Message) -> String {
    format!("<{}>", message.identifier)
}

/// A size as a locale writes it.
fn megabytes(bytes: u64) -> String {
    format!("{} MB", bytes / 1_000_000)
}

#[test]
fn the_facts_line_says_the_size_then_the_work_apart_by_a_middle_dot() {
    let full = Explanation {
        effect: VIDEO_STANDARD,
        size: Some(Size::Minute(45_000_000)),
        work: Some(Work::Graphics),
    };
    assert_eq!(
        full.facts(marked, megabytes).as_deref(),
        Some(
            "<About 45 MB a minute> \u{b7} <The graphics card does the work, which saves battery>"
        )
    );
    let picture = Explanation {
        effect: VIDEO_STANDARD,
        size: Some(Size::Picture(2_000_000)),
        work: None,
    };
    assert_eq!(
        picture.facts(marked, megabytes).as_deref(),
        Some("<About 2 MB a picture>")
    );
    let worked = Explanation {
        effect: VIDEO_STANDARD,
        size: None,
        work: Some(Work::Heavy),
    };
    assert_eq!(
        worked
            .facts(|message| message.identifier.to_owned(), megabytes)
            .as_deref(),
        Some("The processor does the work: a heavy load that drains the battery faster")
    );
    let bare = Explanation {
        effect: VIDEO_STANDARD,
        size: None,
        work: None,
    };
    assert_eq!(bare.facts(marked, megabytes), None);
}

#[test]
fn every_choice_has_a_sentence_of_its_own_listed_for_translation() {
    let listed: BTreeSet<Message> = messages().into_iter().collect();
    assert_eq!(listed.len(), messages().len(), "a message is listed twice");
    let mut sentences = Vec::new();
    for codec in VideoCodec::ALL {
        sentences.push(video_codec(codec));
    }
    for codec in SoundCodec::ALL {
        sentences.push(sound_codec(codec));
    }
    for kind in Kind::ALL {
        for each in Step::ALL {
            sentences.push(step(kind, each));
        }
    }
    for format in PictureFormat::ALL {
        sentences.push(picture_format(format));
    }
    let distinct: BTreeSet<Message> = sentences.iter().copied().collect();
    assert_eq!(
        distinct.len(),
        sentences.len(),
        "two choices share a sentence"
    );
    let labels: Vec<Message> = Step::ALL.into_iter().map(step_label).collect();
    let works = [Work::Graphics, Work::Light, Work::Moderate, Work::Heavy].map(Work::message);
    for message in
        sentences
            .iter()
            .chain(&labels)
            .chain(&works)
            .chain(&[AUTOMATIC, SIZE_MINUTE, SIZE_PICTURE])
    {
        assert!(
            listed.contains(message),
            "{} is not listed",
            message.identifier
        );
    }
    assert_eq!(
        listed.len(),
        sentences.len() + labels.len() + works.len() + 3,
        "a message is listed that no choice says"
    );
}

#[test]
fn the_labels_of_the_steps_are_translated_in_their_own_context() {
    assert_eq!(
        Step::ALL.map(|each| step_label(each).identifier),
        ["Smallest", "Small", "Standard", "High", "Best"]
    );
    for each in Step::ALL {
        assert_eq!(step_label(each).context, Some("quality step"));
    }
    assert_eq!(AUTOMATIC.identifier, "Automatic (recommended)");
}

#[test]
fn a_sentence_names_no_codec_in_its_first_line() {
    // The person's words: a codec's name stands on the label, never in
    // the sentence (the brief, item 3).
    let names: Vec<&str> = VideoCodec::ALL
        .iter()
        .map(|codec| codec.named())
        .chain(["AAC", "Opus", "MP3", "FLAC", "Vorbis", "JPEG", "PNG"])
        .collect();
    for message in messages() {
        for name in &names {
            assert!(
                !message.identifier.contains(name),
                "{} names {name}",
                message.identifier
            );
        }
    }
}

#[test]
fn the_placeholders_carry_a_translator_s_note() {
    assert!(note(SIZE_MINUTE).is_some_and(|said| said.contains("%s")));
    assert!(note(SIZE_PICTURE).is_some_and(|said| said.contains("%s")));
    assert!(note(AUTOMATIC).is_some());
    assert_eq!(note(explanation::VIDEO_AV1), None);
}
