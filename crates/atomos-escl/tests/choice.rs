// SPDX-License-Identifier: Apache-2.0

//! The settings an app's request comes to (SC-11): lossless where the
//! scanner offers it, then the least compressed JPEG, then PDF; what is
//! asked for taken as asked or refused; what is not, chosen.

use atomos_escl::capabilities::{Capabilities, Compression, Input, Mode, Source};
use atomos_escl::choice::{Chosen, Request, Unsupported, chosen, lossless};
use atomos_escl::settings::Region;
use proptest::prelude::*;

/// A source of `input` offering `formats`, colour and grey, 150 to 1200
/// dpi, from an inch square to A4.
fn source(input: Input, formats: &[&str]) -> Source {
    Source {
        input,
        min_width: 300,
        max_width: 2480,
        min_height: 300,
        max_height: 3508,
        modes: vec![Mode::Greyscale8, Mode::Rgb24],
        formats: formats.iter().map(|format| (*format).to_owned()).collect(),
        resolutions: vec![150, 300, 600, 1200],
        intents: Vec::new(),
    }
}

/// A scanner with `sources`, compressing from 10 to 90.
fn scanner(sources: Vec<Source>) -> Capabilities {
    Capabilities {
        version: "2.6".to_owned(),
        make_and_model: "Test".to_owned(),
        serial_number: None,
        uuid: None,
        sources,
        compression: Some(Compression {
            min: 10,
            max: 90,
            normal: 50,
            step: 10,
        }),
    }
}

fn asked(input: Input) -> Request {
    Request {
        input,
        mode: None,
        resolution: None,
        region: None,
    }
}

fn chosen_well(capabilities: &Capabilities, request: &Request) -> Chosen {
    chosen(capabilities, request).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn the_format_is_lossless_where_offered_then_the_least_compressed_jpeg_then_pdf() {
    // Each set of formats, the one chosen, whether it is lossy, and the
    // compression asked for.
    for (formats, format, lossy, compression) in [
        (
            &["image/jpeg", "image/png", "image/tiff"][..],
            "image/png",
            false,
            None,
        ),
        (
            &["application/pdf", "image/tiff", "image/jpeg"][..],
            "image/tiff",
            false,
            None,
        ),
        (
            &["application/pdf", "image/jpeg"][..],
            "image/jpeg",
            true,
            Some(10),
        ),
        (
            &["application/pdf", "image/heic"][..],
            "application/pdf",
            true,
            Some(10),
        ),
    ] {
        let capabilities = scanner(vec![source(Input::Platen, formats)]);
        let chosen = chosen_well(&capabilities, &asked(Input::Platen));
        assert_eq!(
            (
                chosen.settings.format.as_str(),
                chosen.lossy,
                chosen.settings.compression
            ),
            (format, lossy, compression),
            "{formats:?}"
        );
        assert_eq!(lossless(&capabilities.sources[0]), !lossy, "{formats:?}");
    }
    // A scanner that names no compression is asked for none.
    let silent = Capabilities {
        compression: None,
        ..scanner(vec![source(Input::Platen, &["image/jpeg"])])
    };
    assert_eq!(
        chosen_well(&silent, &asked(Input::Platen))
            .settings
            .compression,
        None
    );
    assert_eq!(
        chosen(
            &scanner(vec![source(Input::Platen, &["image/heic"])]),
            &asked(Input::Platen)
        ),
        Err(Unsupported::Format)
    );
}

#[test]
fn what_is_not_asked_for_is_chosen() {
    let capabilities = scanner(vec![
        source(Input::Platen, &["image/png"]),
        source(Input::FeederDuplex, &["image/png"]),
    ]);
    let settings = chosen_well(&capabilities, &asked(Input::Platen)).settings;
    assert_eq!(settings.version, "2.6");
    assert_eq!((settings.input, settings.duplex), (Input::Platen, false));
    assert_eq!(settings.mode, Mode::Rgb24);
    assert_eq!(settings.resolution, 300);
    assert_eq!(
        settings.region,
        Region {
            x: 0,
            y: 0,
            width: 2480,
            height: 3508
        }
    );
    let duplex = chosen_well(&capabilities, &asked(Input::FeederDuplex)).settings;
    assert_eq!((duplex.input, duplex.duplex), (Input::FeederDuplex, true));
    // No colour: the first mode. No 300 dpi: the nearest above, else the
    // highest.
    for (modes, resolutions, mode, resolution) in [
        (
            vec![Mode::Greyscale16, Mode::BlackAndWhite1],
            vec![75, 400, 600],
            Mode::Greyscale16,
            400,
        ),
        (
            vec![Mode::BlackAndWhite1],
            vec![75, 100, 200],
            Mode::BlackAndWhite1,
            200,
        ),
    ] {
        let mut odd = source(Input::Platen, &["image/png"]);
        odd.modes = modes;
        odd.resolutions = resolutions;
        let settings = chosen_well(&scanner(vec![odd]), &asked(Input::Platen)).settings;
        assert_eq!((settings.mode, settings.resolution), (mode, resolution));
    }
    // A source of no mode or no resolution has none to choose.
    let mut modeless = source(Input::Platen, &["image/png"]);
    modeless.modes.clear();
    assert_eq!(
        chosen(&scanner(vec![modeless]), &asked(Input::Platen)),
        Err(Unsupported::Mode)
    );
    let mut unresolved = source(Input::Platen, &["image/png"]);
    unresolved.resolutions.clear();
    assert_eq!(
        chosen(&scanner(vec![unresolved]), &asked(Input::Platen)),
        Err(Unsupported::Resolution)
    );
}

#[test]
fn what_is_asked_for_is_taken_as_asked_or_refused() {
    let capabilities = scanner(vec![source(Input::Platen, &["image/png"])]);
    let request = Request {
        input: Input::Platen,
        mode: Some(Mode::Greyscale8),
        resolution: Some(1200),
        region: Some(Region {
            x: 100,
            y: 200,
            width: 2380,
            height: 300,
        }),
    };
    let settings = chosen_well(&capabilities, &request).settings;
    assert_eq!(settings.mode, Mode::Greyscale8);
    assert_eq!(settings.resolution, 1200);
    assert_eq!(settings.region, request.region.expect("asked"));
    assert_eq!(
        chosen(&capabilities, &asked(Input::Feeder)),
        Err(Unsupported::Input)
    );
    let refused = |request: Request| chosen(&capabilities, &request).expect_err("refused");
    assert_eq!(
        refused(Request {
            mode: Some(Mode::Rgb48),
            ..request
        }),
        Unsupported::Mode
    );
    assert_eq!(
        refused(Request {
            resolution: Some(299),
            ..request
        }),
        Unsupported::Resolution
    );
    for (x, y, width, height) in [
        (0, 0, 299, 300),
        (0, 0, 300, 299),
        (0, 0, 2481, 300),
        (0, 0, 300, 3509),
        (2181, 0, 300, 300),
        (0, 3209, 300, 300),
        (u32::MAX, 0, 300, 300),
        (0, u32::MAX, 300, 300),
    ] {
        assert_eq!(
            refused(Request {
                region: Some(Region {
                    x,
                    y,
                    width,
                    height
                }),
                ..request
            }),
            Unsupported::Region,
            "{x} {y} {width} {height}"
        );
    }
}

#[test]
fn every_refusal_says_what_the_scanner_does_not_offer() {
    for (unsupported, said) in [
        (
            Unsupported::Input,
            "the scanner has no such source of paper",
        ),
        (
            Unsupported::Mode,
            "the scanner does not scan in that colour mode from this source",
        ),
        (
            Unsupported::Resolution,
            "the scanner does not scan at that resolution from this source",
        ),
        (
            Unsupported::Region,
            "the region lies outside what the scanner scans from this source",
        ),
        (
            Unsupported::Format,
            "the scanner offers no format of PNG, TIFF, JPEG and PDF from this source",
        ),
    ] {
        assert_eq!(unsupported.to_string(), said);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_choice_is_always_one_the_source_offers(
        resolution in proptest::option::of(0..2000_u32),
        mode in proptest::option::of(0..5_usize),
        region in proptest::option::of(any::<[u32; 4]>().prop_map(|[x, y, width, height]| Region { x: x % 3000, y: y % 4000, width: width % 3000, height: height % 4000 })),
    ) {
        let capabilities = scanner(vec![source(Input::Platen, &["image/jpeg"])]);
        let source = &capabilities.sources[0];
        let mode = mode.map(|mode| [Mode::BlackAndWhite1, Mode::Greyscale8, Mode::Greyscale16, Mode::Rgb24, Mode::Rgb48][mode]);
        let request = Request { input: Input::Platen, mode, resolution, region };
        if let Ok(chosen) = chosen(&capabilities, &request) {
            let settings = chosen.settings;
            prop_assert!(source.modes.contains(&settings.mode));
            prop_assert!(source.resolutions.contains(&settings.resolution));
            prop_assert!(settings.region.x + settings.region.width <= source.max_width);
            prop_assert!(settings.region.y + settings.region.height <= source.max_height);
            prop_assert!(mode.is_none_or(|mode| mode == settings.mode));
            prop_assert!(resolution.is_none_or(|resolution| resolution == settings.resolution));
        }
    }
}
