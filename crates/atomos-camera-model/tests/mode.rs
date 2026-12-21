// SPDX-License-Identifier: GPL-3.0-or-later

//! The mode a camera is read in: upstream's choice of a size and its bit
//! rate (`aperture/src/utils.rs`'s tests, ported as rows with their
//! lines), the port's order of rates and formats, and the choice held to
//! the set of offers whatever their order.

use std::collections::HashSet;

use atomos_camera_model::mode::{
    self, Choice, Encoding, FLUENT_RATE, MAXIMUM_RATE, Offer, PREFERRED_FORMATS, Rate, bitrate,
    chosen,
};
use proptest::prelude::*;

/// A rate of `numerator` frames a second.
fn per_second(numerator: u32) -> Rate {
    Rate::new(numerator, 1).unwrap_or_else(|| panic!("{numerator}/1 is a rate"))
}

/// A raw offer in I420 at thirty frames a second.
fn raw(width: u32, height: u32) -> Offer {
    offer(
        Encoding::Raw,
        Some("I420"),
        width,
        height,
        &[per_second(30)],
    )
}

fn offer(
    encoding: Encoding,
    format: Option<&str>,
    width: u32,
    height: u32,
    rates: &[Rate],
) -> Offer {
    Offer {
        encoding,
        format: format.map(str::to_owned),
        width,
        height,
        rates: rates.to_vec(),
    }
}

/// The size `chosen` takes among `offers`.
fn size_of(offers: &[Offer]) -> Option<(u32, u32)> {
    chosen(offers).map(|choice| (choice.width, choice.height))
}

/// A row of upstream's sizes: its line, the sizes offered, the one chosen.
type Row = (u32, &'static [(u32, u32)], (u32, u32));

#[test]
fn upstream_s_best_sizes_are_chosen_as_upstream_chose_them() {
    // utils.rs:331-484, test_best_height: each row the modes and the size.
    let rows: [Row; 13] = [
        (335, &[(1920, 1080)], (1920, 1080)),
        (339, &[(1920, 1080), (1920, 1081)], (1920, 1080)),
        (351, &[(1920, 1079), (1920, 1080)], (1920, 1080)),
        (363, &[(2160, 1080), (1920, 1080)], (1920, 1080)),
        (378, &[(1280, 720)], (1280, 720)),
        (382, &[(1280, 720), (1280, 1081)], (1280, 720)),
        (394, &[(1280, 720), (1280, 1080)], (1280, 720)),
        (409, &[(3840, 2160)], (3840, 2160)),
        // Upstream's fallback is the first mode listed, 4K here and 360p
        // in the row after; here the height nearest 1080 lines is taken,
        // whatever the order (F, the module's second point).
        (413, &[(3840, 2160), (640, 360)], (640, 360)),
        (428, &[(640, 360)], (640, 360)),
        (432, &[(640, 360), (3840, 2160)], (640, 360)),
        // The port's own: inside the bounds, the larger size of a ratio
        // other than 16:9 where none is 16:9.
        (0, &[(640, 480), (1440, 1080)], (1440, 1080)),
        // A size inside the bounds before any outside them.
        (0, &[(3840, 2160), (640, 480)], (640, 480)),
    ];
    for (line, sizes, expected) in rows {
        let offers: Vec<Offer> = sizes
            .iter()
            .map(|(width, height)| raw(*width, *height))
            .collect();
        assert_eq!(size_of(&offers), Some(expected), "utils.rs:{line}");
    }
}

#[test]
fn outside_the_bounds_the_smaller_of_two_equally_near_heights_wins() {
    let offers = [raw(5000, 1500), raw(4000, 1500)];
    assert_eq!(size_of(&offers), Some((4000, 1500)));
}

#[test]
fn a_bit_rate_is_a_tenth_of_a_bit_per_pixel_of_every_frame() {
    // utils.rs:269-297, test_recording_bitrate: upstream's kibibits, here
    // the bits a second they stand for.
    let choice = |width, height, rate: Rate| Choice {
        encoding: Encoding::Raw,
        format: None,
        width,
        height,
        rate,
    };
    // utils.rs:282: 2700 kibibits.
    assert_eq!(bitrate(&choice(1280, 720, per_second(30))), 2_764_800);
    // utils.rs:286: 11881 kibibits, rounded there.
    assert_eq!(bitrate(&choice(2320, 1748, per_second(30))), 12_166_080);
    // utils.rs:290: a rate of nothing has no bit rate.
    let still = Rate {
        numerator: 0,
        denominator: 1,
    };
    assert_eq!(bitrate(&choice(1920, 1080, still)), 0);
    let nowhere = Rate {
        numerator: 30,
        denominator: 0,
    };
    assert_eq!(bitrate(&choice(1920, 1080, nowhere)), 0);
    // Rounded to the nearest bit: 1 by 1 at 5 frames is half a bit.
    assert_eq!(bitrate(&choice(1, 1, per_second(5))), 1);
    assert_eq!(bitrate(&choice(1, 1, per_second(4))), 0);
    assert_eq!(
        bitrate(&choice(u32::MAX, u32::MAX, per_second(30))),
        u32::MAX
    );
}

#[test]
fn no_rate_above_thirty_frames_a_second_is_taken() {
    // utils.rs:299-328, test_limit_fps: thirty is taken, thirty-one not.
    assert_eq!(
        chosen(&[offer(
            Encoding::Raw,
            Some("I420"),
            1280,
            720,
            &[MAXIMUM_RATE]
        )])
        .map(|choice| choice.rate),
        Some(MAXIMUM_RATE)
    );
    assert_eq!(
        chosen(&[offer(
            Encoding::Raw,
            Some("I420"),
            1280,
            720,
            &[per_second(31)]
        )]),
        None
    );
    // Upstream keeps a variable rate, `0/1`; no camera PipeWire lists
    // offers one, and here it is no candidate.
    let variable = Rate {
        numerator: 0,
        denominator: 1,
    };
    let broken = Rate {
        numerator: 30,
        denominator: 0,
    };
    assert_eq!(
        chosen(&[offer(
            Encoding::Raw,
            Some("I420"),
            1280,
            720,
            &[variable, broken]
        )]),
        None
    );
    // Of a mode's rates, the highest that is taken.
    let rates = [per_second(60), per_second(15), per_second(30)];
    assert_eq!(
        chosen(&[offer(Encoding::Raw, Some("I420"), 1280, 720, &rates)]).map(|choice| choice.rate),
        Some(per_second(30))
    );
    assert_eq!(chosen(&[]), None);
}

#[test]
fn a_fluent_rate_comes_before_any_size() {
    let offers = [
        offer(Encoding::Raw, Some("YUY2"), 1920, 1080, &[per_second(5)]),
        offer(Encoding::Raw, Some("YUY2"), 640, 480, &[per_second(30)]),
    ];
    assert_eq!(size_of(&offers), Some((640, 480)));
    // Two slow modes: the size decides.
    let offers = [
        offer(Encoding::Raw, Some("YUY2"), 1920, 1080, &[per_second(5)]),
        offer(Encoding::Raw, Some("YUY2"), 640, 480, &[per_second(10)]),
    ];
    assert_eq!(size_of(&offers), Some((1920, 1080)));
    assert_eq!(FLUENT_RATE, per_second(24));
}

#[test]
fn of_one_size_and_rate_the_preferred_raw_format_wins_then_other_raw_then_jpeg() {
    let at = |encoding, format| offer(encoding, format, 1280, 720, &[per_second(30)]);
    let format_of = |offers: &[Offer]| chosen(offers).and_then(|choice| choice.format);
    for (place, preferred) in PREFERRED_FORMATS.iter().enumerate() {
        let mut offers = vec![
            at(Encoding::Jpeg, None),
            at(Encoding::Raw, Some("YUY2")),
            at(Encoding::Raw, Some(preferred)),
        ];
        offers.extend(
            PREFERRED_FORMATS[place + 1..]
                .iter()
                .map(|later| at(Encoding::Raw, Some(later))),
        );
        assert_eq!(format_of(&offers).as_deref(), Some(*preferred));
    }
    let offers = [
        at(Encoding::Jpeg, None),
        at(Encoding::Raw, Some("YUY2")),
        at(Encoding::Raw, Some("NV12")),
    ];
    assert_eq!(format_of(&offers).as_deref(), Some("NV12"));
    let offers = [at(Encoding::Jpeg, None), at(Encoding::Raw, None)];
    assert_eq!(
        chosen(&offers).map(|choice| choice.encoding),
        Some(Encoding::Raw)
    );
    let jpeg = chosen(&[at(Encoding::Jpeg, None)]);
    assert_eq!(
        jpeg,
        Some(Choice {
            encoding: Encoding::Jpeg,
            format: None,
            width: 1280,
            height: 720,
            rate: per_second(30),
        })
    );
    // A larger JPEG mode wins over a smaller raw one: the size first.
    let offers = [
        offer(Encoding::Raw, Some("YUY2"), 640, 480, &[per_second(30)]),
        offer(Encoding::Jpeg, None, 1920, 1080, &[per_second(30)]),
    ];
    assert_eq!(size_of(&offers), Some((1920, 1080)));
}

#[test]
fn an_encoding_is_read_by_its_media_type_and_nothing_else() {
    for encoding in Encoding::ALL {
        assert_eq!(encoding.word().parse::<Encoding>(), Ok(encoding));
    }
    assert_eq!(Encoding::Raw.word(), "video/x-raw");
    assert_eq!(Encoding::Jpeg.word(), "image/jpeg");
    let error = "video/x-h264"
        .parse::<Encoding>()
        .expect_err("H.264 is no encoding a mode is chosen from");
    assert_eq!(error.written, "video/x-h264");
    assert_eq!(
        atomos_journal::said(&error),
        "video/x-h264 is no encoding a camera's mode is chosen from: only video/x-raw and image/jpeg are"
    );
}

#[test]
fn a_rate_is_compared_and_hashed_by_its_value() {
    let half = Rate::new(60, 2).unwrap_or_else(|| panic!("60/2 is a rate"));
    assert_eq!(half, MAXIMUM_RATE);
    assert!(Rate::new(30_000, 1001).unwrap_or_else(|| panic!("NTSC is a rate")) < MAXIMUM_RATE);
    assert!(per_second(31) > MAXIMUM_RATE);
    assert_eq!(Rate::new(0, 1), None);
    assert_eq!(Rate::new(1, 0), None);
    let set: HashSet<Rate> = [half, MAXIMUM_RATE, per_second(15)].into_iter().collect();
    assert_eq!(set.len(), 2);
    // A rate of two zeros, which only a record makes, hashes as one.
    let nothing = Rate {
        numerator: 0,
        denominator: 0,
    };
    assert_eq!(
        [nothing, nothing]
            .into_iter()
            .collect::<HashSet<Rate>>()
            .len(),
        1
    );
    assert_eq!(MAXIMUM_RATE.to_string(), "30/1");
    assert_eq!(
        half.partial_cmp(&MAXIMUM_RATE),
        Some(std::cmp::Ordering::Equal)
    );
}

#[test]
fn a_rate_counts_the_frames_of_some_seconds_rounded_up() {
    assert_eq!(per_second(30).frames_in(2), Some(60));
    let ntsc = Rate::new(30_000, 1001).unwrap_or_else(|| panic!("NTSC is a rate"));
    assert_eq!(ntsc.frames_in(2), Some(60));
    assert_eq!(
        Rate::new(1, 3).and_then(|third| third.frames_in(2)),
        Some(1)
    );
    let nowhere = Rate {
        numerator: 1,
        denominator: 0,
    };
    assert_eq!(nowhere.frames_in(2), None);
}

/// Any offer: a size of a camera, some rates, an encoding and a format.
fn any_offer() -> impl Strategy<Value = Offer> {
    let format = prop::option::of(prop::sample::select(vec![
        "I420", "BGRx", "YUY2", "NV12", "GRAY8", "xRGB",
    ]));
    let rate = (1_u32..=120, 1_u32..=2).prop_map(|(numerator, denominator)| Rate {
        numerator,
        denominator,
    });
    (
        prop::sample::select(Encoding::ALL.to_vec()),
        format,
        prop::sample::select(vec![320_u32, 640, 853, 1280, 1440, 1920, 2160, 3840]),
        prop::sample::select(vec![240_u32, 360, 480, 720, 1079, 1080, 1081, 2160]),
        prop::collection::vec(rate, 0..4),
    )
        .prop_map(|(encoding, format, width, height, rates)| Offer {
            encoding,
            format: format.map(str::to_owned),
            width,
            height,
            rates,
        })
}

proptest! {
    #[test]
    fn the_choice_is_the_same_in_every_order_of_the_offers(
        (offers, shuffled) in prop::collection::vec(any_offer(), 0..8)
            .prop_flat_map(|offers| (Just(offers.clone()), Just(offers).prop_shuffle()))
    ) {
        prop_assert_eq!(chosen(&offers), chosen(&shuffled));
    }

    #[test]
    fn the_choice_is_an_offered_mode_at_an_offered_rate_of_at_most_thirty(
        offers in prop::collection::vec(any_offer(), 0..8)
    ) {
        match chosen(&offers) {
            None => prop_assert!(offers.iter().all(|offer| offer.rates.iter().all(|rate| *rate > mode::MAXIMUM_RATE))),
            Some(choice) => {
                prop_assert!(choice.rate <= MAXIMUM_RATE);
                prop_assert!(offers.iter().any(|offer| offer.encoding == choice.encoding
                    && offer.format == choice.format
                    && offer.width == choice.width
                    && offer.height == choice.height
                    && offer.rates.contains(&choice.rate)));
            }
        }
    }
}
