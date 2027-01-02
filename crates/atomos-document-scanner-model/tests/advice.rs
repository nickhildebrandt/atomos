// SPDX-License-Identifier: GPL-3.0-or-later

//! Every failure of a scan or a save said as a heading and what to do: each
//! refusal and condition of the service, each
//! choice the scanner lacks, each page the app cannot take and each save
//! that failed -- and a scan the person stopped, which is no failure. The
//! messages are listed whole for the translation template, and filled as a
//! translation is.

use std::collections::BTreeSet;

use atomos_document_scanner_model::advice::{self, Advice};
use atomos_document_scanner_model::export;
use atomos_document_scanner_model::options::Unoffered;
use atomos_document_scanner_model::pixels::{Format, Undecodable};
use atomos_document_scanner_model::scanner::{Condition, Input, Key, Refusal};
use atomos_document_scanner_model::text::{self, Text};
use atomos_gettext::Message;
use atomos_pdf_write::image::Unwritten;
use atomos_picture::protocol::{self, Sides};

/// The heading and advice of `advice`, as messages.
fn said(advice: &Advice) -> (Message, Message) {
    (advice.heading.message, advice.advice.message)
}

/// A key, for the refusals about one.
fn shown_key() -> Key {
    Key {
        fingerprint: "SHA256:k".to_owned(),
        key_sha256: "AA".to_owned(),
        certificate_sha256: "BB".to_owned(),
    }
}

#[test]
fn every_refusal_of_the_service_says_what_to_do_but_a_scan_the_person_stopped() {
    let unsupported = |setting: &str| Refusal::Unsupported {
        setting: setting.to_owned(),
    };
    for (refusal, expected) in [
        (
            Refusal::NoSuchScanner,
            (advice::UNABLE_TO_CONNECT, advice::NO_SUCH_SCANNER),
        ),
        (
            Refusal::Busy { user: 1001 },
            (advice::UNABLE_TO_START, advice::BUSY_USER),
        ),
        (
            Refusal::KeyUnconfirmed(shown_key()),
            (advice::UNABLE_TO_CONNECT, advice::KEY_UNCONFIRMED),
        ),
        (
            Refusal::KeyChanged {
                shown: shown_key(),
                confirmed: "SHA256:old".to_owned(),
            },
            (advice::UNABLE_TO_CONNECT, advice::KEY_CHANGED),
        ),
        (
            Refusal::Unencrypted,
            (advice::UNABLE_TO_CONNECT, advice::UNENCRYPTED),
        ),
        (
            Refusal::Unreachable,
            (advice::UNABLE_TO_CONNECT, advice::UNREACHABLE),
        ),
        (
            Refusal::DeviceFailed,
            (advice::ERROR_COMMUNICATING, advice::DEVICE_FAILED),
        ),
        (
            unsupported("input"),
            (advice::UNABLE_TO_START, advice::UNSUPPORTED_INPUT),
        ),
        (
            unsupported("duplex"),
            (advice::UNABLE_TO_START, advice::UNSUPPORTED_DUPLEX),
        ),
        (
            unsupported("region"),
            (advice::UNABLE_TO_START, advice::UNSUPPORTED_REGION),
        ),
        (
            unsupported("format"),
            (advice::UNABLE_TO_START, advice::UNSUPPORTED_FORMAT),
        ),
        (
            unsupported("mode"),
            (advice::UNABLE_TO_START, advice::UNSUPPORTED_SETTINGS),
        ),
        (
            unsupported("resolution"),
            (advice::UNABLE_TO_START, advice::UNSUPPORTED_SETTINGS),
        ),
        (
            Refusal::Condition(Some(Condition::FeederEmpty)),
            (advice::FEEDER_EMPTY, advice::CONDITION_FEEDER_EMPTY),
        ),
        (
            Refusal::ReaderStalled,
            (advice::FAILED_TO_SCAN, advice::READER_STALLED),
        ),
        (
            Refusal::KeysUnavailable,
            (advice::UNABLE_TO_CONNECT, advice::KEYS_UNAVAILABLE),
        ),
        (
            Refusal::Other {
                error: "de.ts13.atomos.Scanner.Newer".to_owned(),
            },
            (advice::ERROR_COMMUNICATING, advice::SERVICE_FAILED),
        ),
    ] {
        let advice = advice::of_refusal(&refusal).expect("advice");
        assert_eq!(said(&advice), expected, "{refusal:?}");
    }
    assert_eq!(advice::of_refusal(&Refusal::Cancelled), None);
}

#[test]
fn every_condition_of_the_scanner_says_what_to_do_and_one_unnamed_is_a_fault() {
    for (condition, expected) in [
        (
            Some(Condition::Busy),
            (advice::UNABLE_TO_START, advice::CONDITION_BUSY),
        ),
        (
            Some(Condition::FeederEmpty),
            (advice::FEEDER_EMPTY, advice::CONDITION_FEEDER_EMPTY),
        ),
        (
            Some(Condition::FeederJammed),
            (advice::FAILED_TO_SCAN, advice::CONDITION_FEEDER_JAMMED),
        ),
        (
            Some(Condition::FeederOpen),
            (advice::UNABLE_TO_START, advice::CONDITION_FEEDER_OPEN),
        ),
        (
            Some(Condition::FeederMispick),
            (advice::FAILED_TO_SCAN, advice::CONDITION_FEEDER_MISPICK),
        ),
        (
            Some(Condition::Calibrating),
            (advice::UNABLE_TO_START, advice::CONDITION_CALIBRATING),
        ),
        (
            Some(Condition::Stopped),
            (advice::FAILED_TO_SCAN, advice::CONDITION_STOPPED),
        ),
        (
            Some(Condition::Down),
            (advice::FAILED_TO_SCAN, advice::CONDITION_DOWN),
        ),
        (None, (advice::FAILED_TO_SCAN, advice::CONDITION_DOWN)),
    ] {
        assert_eq!(
            said(&advice::of_condition(condition)),
            expected,
            "{condition:?}"
        );
    }
}

#[test]
fn a_choice_the_scanner_lacks_says_what_to_choose() {
    for input in [Input::Platen, Input::Feeder] {
        assert_eq!(
            said(&advice::of_unoffered(Unoffered::Input(input))),
            (advice::UNABLE_TO_START, advice::UNSUPPORTED_INPUT)
        );
        assert_eq!(
            said(&advice::of_unoffered(Unoffered::Settings(input))),
            (advice::UNABLE_TO_START, advice::UNSUPPORTED_SETTINGS)
        );
    }
}

/// Verifies: a page in a format outside PNG and JPEG is said by its media
/// type; a page past one of the decode helper's bounds as too large to
/// keep, with a lower resolution to choose, named where the refusal names
/// the page's sides -- one at which the page is taken, whatever its colour
/// depth (the coordinator's ruling of 2026-12-31 on the interdiff review's
/// decision 1) --; any other refusal, a page of
/// another format than it says and a failed helper as a damaged page to
/// scan again (decision 0246 as amended 2026-12-30). Technique:
/// equivalence classes, every kind of `Undecodable` and every refusal of
/// the protocol, a page of 70,000 by 10 scanned at 300 dpi. Oracle: the
/// catalogue's messages, and the advice filled as a translation is: 280
/// dpi, at which its longer side is 65,333 pixels, within 65,535.
#[test]
fn a_page_the_app_cannot_take_says_why_and_names_its_media_type() {
    let format = advice::of_page(
        &Undecodable::Format {
            media: "image/tiff".to_owned(),
        },
        300,
    );
    assert_eq!(said(&format), (advice::FAILED_TO_SCAN, advice::PAGE_FORMAT));
    assert_eq!(
        format.advice.to_string(),
        "The scanner sent the page as image/tiff, which Document Scanner cannot show yet. Use another scanner."
    );
    assert_eq!(format.advice.arguments, ["image/tiff"]);
    // Past one of the helper's bounds: a side, the pixels in all, or the
    // file's length.
    let sides = Sides {
        width: 70_000,
        height: 10,
    };
    for refusal in [
        protocol::Refusal::SideTooLong(sides),
        protocol::Refusal::TooManyPixels(Some(sides)),
    ] {
        let told = advice::of_page(
            &Undecodable::Refused {
                format: Format::Png,
                refusal,
            },
            300,
        );
        assert_eq!(
            said(&told),
            (advice::FAILED_TO_SCAN, advice::PAGE_TOO_LARGE_AT),
            "{refusal:?}"
        );
        assert_eq!(
            told.advice.to_string(),
            "The page is too large to keep. Scan it again at 280 dpi or lower, chosen in Preferences.",
            "{refusal:?}"
        );
    }
    // Past a bound with no sides to go by: a lower resolution, unnamed.
    for refusal in [
        protocol::Refusal::TooManyPixels(None),
        protocol::Refusal::TooLarge,
    ] {
        assert_eq!(
            said(&advice::of_page(
                &Undecodable::Refused {
                    format: Format::Png,
                    refusal
                },
                300
            )),
            (advice::FAILED_TO_SCAN, advice::PAGE_TOO_LARGE),
            "{refusal:?}"
        );
    }
    // Anything else the helper refused, a page that is not what it says,
    // and a helper that failed: a page to scan again.
    for refusal in [
        protocol::Refusal::Unreadable,
        protocol::Refusal::Unsupported,
        protocol::Refusal::Corrupt,
        protocol::Refusal::Colour,
        protocol::Refusal::Memory,
        protocol::Refusal::Region,
    ] {
        assert_eq!(
            said(&advice::of_page(
                &Undecodable::Refused {
                    format: Format::Jpeg,
                    refusal
                },
                300
            )),
            (advice::FAILED_TO_SCAN, advice::PAGE_CORRUPT),
            "{refusal:?}"
        );
    }
    assert_eq!(
        said(&advice::of_page(
            &Undecodable::Mislabelled {
                format: Format::Jpeg
            },
            300
        )),
        (advice::FAILED_TO_SCAN, advice::PAGE_CORRUPT)
    );
    assert_eq!(
        said(&advice::of_page(
            &Undecodable::Helper {
                format: Format::Png,
                source: std::sync::Arc::new(atomos_picture::client::Error::Memory(
                    std::io::Error::other("the memory is gone")
                )),
            },
            300
        )),
        (advice::FAILED_TO_SCAN, advice::PAGE_CORRUPT)
    );
}

/// Verifies: a save that failed says what to do and names the page -- a
/// page the helper refused as a damaged page, an encoding and a write as
/// theirs (decision 0246). Technique: equivalence classes, one of each
/// kind of `export::Error`. Oracle: the catalogue's messages, filled as a
/// translation is.
#[test]
fn a_save_that_failed_says_what_to_do_and_names_the_page() {
    let corrupt = export::Error::Page {
        page: 2,
        resolution: 300,
        source: Undecodable::Refused {
            format: Format::Jpeg,
            refusal: protocol::Refusal::Corrupt,
        },
    };
    assert_eq!(
        said(&advice::of_saving(&corrupt)),
        (advice::FAILED_TO_SCAN, advice::PAGE_CORRUPT)
    );
    let encoding = advice::of_saving(&export::Error::Encoding {
        page: 3,
        source: std::io::ErrorKind::Other.into(),
    });
    assert_eq!(
        said(&encoding),
        (advice::UNABLE_TO_ENCODE, advice::ENCODE_FAILED)
    );
    assert_eq!(encoding.heading.to_string(), "Unable to encode page 3");
    assert_eq!(
        said(&advice::of_saving(&export::Error::Write(
            std::io::ErrorKind::StorageFull.into()
        ))),
        (advice::FAILED_TO_SAVE, advice::WRITE_FAILED)
    );
    // A page PDF/A cannot hold: another format can.
    let small = advice::of_saving(&export::Error::Pdf(Unwritten::Size { page: 5 }));
    assert_eq!(
        said(&small),
        (advice::UNABLE_TO_ENCODE, advice::ENCODE_FAILED)
    );
    assert_eq!(small.heading.to_string(), "Unable to encode page 5");
    assert_eq!(
        said(&advice::of_saving(&export::Error::Pdf(
            Unwritten::Compressed(std::io::ErrorKind::OutOfMemory.into())
        ))),
        (advice::FAILED_TO_SAVE, advice::WRITE_FAILED)
    );
    assert_eq!(
        said(&advice::of_saving(&export::Error::Empty)),
        (advice::FAILED_TO_SAVE, advice::NOTHING_TO_SAVE)
    );
}

#[test]
fn every_message_is_listed_once_and_a_translator_is_told_of_its_placeholders() {
    let messages = text::messages();
    assert_eq!(messages, advice::messages());
    let identifiers: BTreeSet<&str> = messages
        .iter()
        .map(|message| message.english(None))
        .collect();
    assert_eq!(identifiers.len(), messages.len(), "each once");
    assert_eq!(messages.len(), 43);
    for message in [
        advice::FAILED_TO_SCAN,
        advice::NO_SUCH_SCANNER,
        advice::CONDITION_DOWN,
        advice::NOTHING_TO_SAVE,
        advice::DRAFT_HELD,
        advice::DRAFT_HELD_KEPT,
        advice::DRAFT_UNREAD,
        advice::DRAFT_UNREAD_KEPT,
    ] {
        assert!(messages.contains(&message), "{}", message.english(None));
    }
    for message in &messages {
        let text = message.english(None);
        assert!(text.is_ascii(), "{text}");
        let placeholders = text.matches('%').count();
        assert_eq!(
            text::note(*message).is_some(),
            placeholders > 0,
            "a note for each message with a placeholder: {text}"
        );
        assert_eq!(advice::note(*message), text::note(*message));
    }
    assert_eq!(
        text::note(advice::UNABLE_TO_ENCODE),
        Some("Translators: %i is the number of a page, counted from one.")
    );
    assert_eq!(
        text::note(advice::PAGE_FORMAT),
        Some("Translators: %s is a media type the scanner names, such as image/tiff.")
    );
}

#[test]
fn a_text_is_its_message_filled_with_its_arguments() {
    let plain = Text::of(advice::FAILED_TO_SAVE);
    assert_eq!(plain.arguments, Vec::<String>::new());
    assert_eq!(plain.to_string(), "Failed to save file");
    let filled = Text::with(advice::UNABLE_TO_ENCODE, &["12"]);
    assert_eq!(filled.message, advice::UNABLE_TO_ENCODE);
    assert_eq!(filled.to_string(), "Unable to encode page 12");
}
