// SPDX-License-Identifier: GPL-3.0-or-later

//! What a scan asks, from the person's choices and the scanner's
//! capabilities: the input of the scan type, the mode of the document type
//! or the nearest the source has, the scanner's own resolution nearest the
//! person's -- the finer of two as near -- both sides where the feeder
//! turns the sheet, and the paper's region where it is smaller than the
//! whole.

use atomos_document_scanner_model::options::{
    self, Choices, DocumentType, PageSide, ScanType, Unoffered,
};
use atomos_document_scanner_model::scanner::{Capabilities, Input, Mode, Region, Request, Source};
use proptest::prelude::{prop, prop_assert, prop_assert_eq, proptest};

/// A source of `input`, of `modes` and `resolutions`, up to A4 at the
/// most -- 2480 by 3508 in 1/300 inch -- and at least 16 by 16.
fn source(input: Input, duplex: bool, modes: &[Mode], resolutions: &[u32]) -> Source {
    Source {
        input,
        duplex,
        modes: modes.to_vec(),
        resolutions: resolutions.to_vec(),
        min_width: 16,
        max_width: 2480,
        min_height: 16,
        max_height: 3508,
        formats: vec!["image/png".to_owned()],
        lossless: true,
    }
}

/// A scanner of `sources`.
fn scanner_of(sources: Vec<Source>) -> Capabilities {
    Capabilities {
        make_and_model: "Scanner".to_owned(),
        sources,
    }
}

/// The person's choices: `scan_type` and `document_type`, text at 150 dpi
/// and images at 300, the front side, no paper.
fn chosen(scan_type: ScanType, document_type: DocumentType) -> Choices {
    Choices {
        scan_type,
        document_type,
        text_resolution: 150,
        photo_resolution: 300,
        page_side: PageSide::Front,
        paper: None,
    }
}

#[test]
fn the_choices_are_written_with_upstream_s_words() {
    for (kind, word, input) in [
        (ScanType::Single, "single", Input::Platen),
        (ScanType::Feeder, "adf", Input::Feeder),
        (ScanType::Batch, "batch", Input::Platen),
    ] {
        assert_eq!(kind.word(), word);
        assert_eq!(ScanType::of(word), Some(kind));
        assert_eq!(kind.input(), input);
    }
    assert_eq!(ScanType::ALL.len(), 3);
    assert_eq!(ScanType::of("duplex"), None);
    for (kind, word) in [(DocumentType::Text, "text"), (DocumentType::Photo, "photo")] {
        assert_eq!(kind.word(), word);
        assert_eq!(DocumentType::of(word), Some(kind));
    }
    assert_eq!(DocumentType::of("drawing"), None);
    for (side, word) in [(PageSide::Front, "front"), (PageSide::Both, "both")] {
        assert_eq!(side.word(), word);
        assert_eq!(PageSide::of(word), Some(side));
    }
    assert_eq!(PageSide::of("back"), None);
}

#[test]
fn text_is_asked_in_grey_and_an_image_in_colour_at_their_resolutions() {
    let capabilities = scanner_of(vec![source(
        Input::Platen,
        false,
        &[Mode::BlackAndWhite1, Mode::Greyscale8, Mode::Rgb24],
        &[75, 150, 300, 600],
    )]);
    assert_eq!(
        options::request(
            "uuid:1",
            &capabilities,
            &chosen(ScanType::Single, DocumentType::Text)
        ),
        Ok(Request {
            scanner: "uuid:1".to_owned(),
            input: Input::Platen,
            duplex: None,
            mode: Some(Mode::Greyscale8),
            resolution: Some(150),
            region: None,
        })
    );
    let photo = options::request(
        "uuid:1",
        &capabilities,
        &chosen(ScanType::Batch, DocumentType::Photo),
    )
    .expect("a request");
    assert_eq!(
        (photo.input, photo.mode, photo.resolution),
        (Input::Platen, Some(Mode::Rgb24), Some(300))
    );
}

#[test]
fn a_mode_the_source_lacks_is_replaced_by_the_nearest_it_has() {
    for (modes, text, photo) in [
        (
            &[Mode::Greyscale16, Mode::Rgb48][..],
            Mode::Greyscale16,
            Mode::Rgb48,
        ),
        (&[Mode::Rgb24][..], Mode::Rgb24, Mode::Rgb24),
        (&[Mode::Greyscale8][..], Mode::Greyscale8, Mode::Greyscale8),
        (&[Mode::Rgb48][..], Mode::Rgb48, Mode::Rgb48),
        (
            &[Mode::BlackAndWhite1][..],
            Mode::BlackAndWhite1,
            Mode::BlackAndWhite1,
        ),
    ] {
        let capabilities = scanner_of(vec![source(Input::Platen, false, modes, &[300])]);
        for (document_type, expected) in [(DocumentType::Text, text), (DocumentType::Photo, photo)]
        {
            let request =
                options::request("s", &capabilities, &chosen(ScanType::Single, document_type))
                    .expect("a request");
            assert_eq!(request.mode, Some(expected), "{modes:?} {document_type:?}");
        }
    }
}

#[test]
fn a_scanner_without_the_input_or_its_settings_is_said_to_lack_them() {
    let platen = scanner_of(vec![source(Input::Platen, false, &[Mode::Rgb24], &[300])]);
    assert_eq!(
        options::request("s", &platen, &chosen(ScanType::Feeder, DocumentType::Text)),
        Err(Unoffered::Input(Input::Feeder))
    );
    let no_modes = scanner_of(vec![source(Input::Platen, false, &[], &[300])]);
    assert_eq!(
        options::request(
            "s",
            &no_modes,
            &chosen(ScanType::Single, DocumentType::Text)
        ),
        Err(Unoffered::Settings(Input::Platen))
    );
    let no_resolutions = scanner_of(vec![source(Input::Feeder, false, &[Mode::Rgb24], &[])]);
    assert_eq!(
        options::request(
            "s",
            &no_resolutions,
            &chosen(ScanType::Feeder, DocumentType::Photo)
        ),
        Err(Unoffered::Settings(Input::Feeder))
    );
    assert_eq!(
        Unoffered::Input(Input::Feeder).to_string(),
        "the scanner has no feeder to scan from"
    );
    assert_eq!(
        Unoffered::Settings(Input::Platen).to_string(),
        "the scanner names no colour mode or resolution for its platen"
    );
}

#[test]
fn both_sides_are_asked_of_a_feeder_that_turns_the_sheet_alone() {
    let both = Choices {
        page_side: PageSide::Both,
        ..chosen(ScanType::Feeder, DocumentType::Text)
    };
    let front = chosen(ScanType::Feeder, DocumentType::Text);
    // One source for both, as a scanner may say it.
    let turning = scanner_of(vec![source(
        Input::Feeder,
        true,
        &[Mode::Greyscale8],
        &[300],
    )]);
    let asked = |capabilities: &Capabilities, choices: &Choices| {
        options::request("s", capabilities, choices)
            .expect("a request")
            .duplex
    };
    assert_eq!(asked(&turning, &both), Some(true));
    assert_eq!(asked(&turning, &front), Some(false));
    // The service's way: a source for one side, and another for both.
    let service = scanner_of(vec![
        source(Input::Feeder, false, &[Mode::Greyscale8], &[300]),
        source(Input::Feeder, true, &[Mode::Greyscale8], &[300]),
    ]);
    assert_eq!(asked(&service, &both), Some(true));
    assert_eq!(asked(&service, &front), Some(false));
    // Both sides of the duplex source's own settings.
    let differing = scanner_of(vec![
        source(Input::Feeder, false, &[Mode::Greyscale8], &[600]),
        source(Input::Feeder, true, &[Mode::Rgb24], &[200]),
    ]);
    let request = options::request("s", &differing, &both).expect("a request");
    assert_eq!(
        (request.mode, request.resolution),
        (Some(Mode::Rgb24), Some(200))
    );
    let request = options::request("s", &differing, &front).expect("a request");
    assert_eq!(
        (request.mode, request.resolution),
        (Some(Mode::Greyscale8), Some(600))
    );
    let one_side = scanner_of(vec![source(
        Input::Feeder,
        false,
        &[Mode::Greyscale8],
        &[300],
    )]);
    assert_eq!(asked(&one_side, &both), None);
    // The platen has no other side.
    let platen = scanner_of(vec![source(
        Input::Platen,
        true,
        &[Mode::Greyscale8],
        &[300],
    )]);
    let single = Choices {
        page_side: PageSide::Both,
        ..chosen(ScanType::Single, DocumentType::Text)
    };
    assert_eq!(asked(&platen, &single), None);
}

#[test]
fn a_paper_smaller_than_the_whole_is_asked_as_its_region_at_the_top_left() {
    let capabilities = scanner_of(vec![source(Input::Platen, false, &[Mode::Rgb24], &[300])]);
    let with_paper = |paper| Choices {
        paper: Some(paper),
        ..chosen(ScanType::Single, DocumentType::Photo)
    };
    let region = |paper| {
        options::request("s", &capabilities, &with_paper(paper))
            .expect("a request")
            .region
    };
    // A5, 148 by 210 mm: 1748 by 2480 in 1/300 inch, rounded.
    assert_eq!(
        region((1480, 2100)),
        Some(Region {
            x: 0,
            y: 0,
            width: 1748,
            height: 2480
        })
    );
    // US Letter, 215.9 by 279.4 mm: wider than the source, cut to it.
    assert_eq!(
        region((2159, 2794)),
        Some(Region {
            x: 0,
            y: 0,
            width: 2480,
            height: 3300
        })
    );
    // A4 is the whole; A3 is more than the whole.
    assert_eq!(region((2100, 2970)), None);
    assert_eq!(region((2970, 4200)), None);
    // Smaller than the source scans.
    assert_eq!(region((10, 2000)), None);
    assert_eq!(region((2000, 10)), None);
    // A length beyond what 32 bits hold is no smaller.
    assert_eq!(region((u32::MAX, u32::MAX)), None);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_nearest_resolution_is_offered_and_none_offered_is_nearer_or_as_near_and_finer(
        offered in prop::collection::vec(1..=9600_u32, 0..8),
        preferred in 0..=10_000_u32,
    ) {
        let nearest = options::nearest(&offered, preferred);
        let Some(nearest) = nearest else {
            prop_assert!(offered.is_empty());
            return Ok(());
        };
        prop_assert!(offered.contains(&nearest));
        let distance = nearest.abs_diff(preferred);
        for resolution in &offered {
            let other = resolution.abs_diff(preferred);
            prop_assert!(other > distance || (other == distance && *resolution <= nearest),
                "{resolution} beats {nearest} for {preferred}");
        }
    }

    #[test]
    fn a_request_asks_only_what_the_source_offers(
        modes in prop::collection::vec(prop::sample::select(Mode::ALL.to_vec()), 1..5),
        resolutions in prop::collection::vec(1..=9600_u32, 1..6),
        text_resolution in 1..=9600_u32,
        photo_resolution in 1..=9600_u32,
        paper in prop::option::of((1..=5000_u32, 1..=5000_u32)),
        photo in proptest::bool::ANY,
    ) {
        let capabilities = scanner_of(vec![source(Input::Platen, false, &modes, &resolutions)]);
        let choices = Choices {
            scan_type: ScanType::Single,
            document_type: if photo { DocumentType::Photo } else { DocumentType::Text },
            text_resolution,
            photo_resolution,
            page_side: PageSide::Both,
            paper,
        };
        let request = options::request("s", &capabilities, &choices).expect("a request");
        prop_assert!(modes.contains(&request.mode.expect("a mode")));
        prop_assert!(resolutions.contains(&request.resolution.expect("a resolution")));
        prop_assert_eq!(request.duplex, None);
        if let Some(region) = request.region {
            prop_assert_eq!((region.x, region.y), (0, 0));
            prop_assert!(region.width >= 16 && region.width <= 2480);
            prop_assert!(region.height >= 16 && region.height <= 3508);
            prop_assert!(region.width < 2480 || region.height < 3508);
        }
    }
}
