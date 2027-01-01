// SPDX-License-Identifier: Apache-2.0

//! The fuel of a decode (`atomos_pdf_image::fuel`): what the work a decode
//! may spend is reckoned from -- the work its image asks for, by its
//! samples, each row counted as a few samples more -- and the decodes of
//! images one sample wide and 2^20 high, which it bounds.

mod common;

use atomos_budget::{Limits, Resource};
use atomos_pdf_image::{
    FUEL_FLOOR, FUEL_PER_CODED_BYTE, FUEL_PER_KIB_OF_SAMPLES, ImageAttributes, ROW_SAMPLES, Work,
    fuel,
};
use atomos_testkit::own_time::own_time;
use atomos_testkit::timeout::Timeout;

use common::{context_with, decode_inline, fixture, picture, segment};

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
/// The floor alone for nothing; a unit's worth of each term at its
/// boundary -- 1,024 samples and one more, rows of no sample, counted as
/// [`ROW_SAMPLES`] samples each, a coded byte; and no overflow at the
/// largest counts, the fuel then the largest there is.
#[test]
fn the_fuel_is_the_floor_and_each_term_s_units() {
    assert_eq!(fuel(Work::default()), FUEL_FLOOR);
    let samples = |samples| Work {
        samples,
        ..Work::default()
    };
    assert_eq!(fuel(samples(1)), FUEL_FLOOR + FUEL_PER_KIB_OF_SAMPLES);
    assert_eq!(fuel(samples(1024)), FUEL_FLOOR + FUEL_PER_KIB_OF_SAMPLES);
    assert_eq!(
        fuel(samples(1025)),
        FUEL_FLOOR + 2 * FUEL_PER_KIB_OF_SAMPLES
    );
    assert_eq!(
        fuel(Work {
            rows: 3,
            coded_bytes: 5,
            ..Work::default()
        }),
        FUEL_FLOOR + FUEL_PER_KIB_OF_SAMPLES + 5 * FUEL_PER_CODED_BYTE
    );
    let rows = |rows| Work {
        rows,
        ..Work::default()
    };
    assert_eq!(
        fuel(rows(1024 / ROW_SAMPLES)),
        FUEL_FLOOR + FUEL_PER_KIB_OF_SAMPLES
    );
    assert_eq!(
        fuel(rows(1024 / ROW_SAMPLES + 1)),
        FUEL_FLOOR + 2 * FUEL_PER_KIB_OF_SAMPLES
    );
    assert_eq!(
        fuel(Work {
            samples: u64::MAX,
            rows: u64::MAX,
            coded_bytes: u64::MAX,
        }),
        u64::MAX
    );
}

/// The rows of the tall images: 2^20.
const TALL: u32 = 1 << 20;

/// Verifies: REQ-PDF-18. Technique: boundary (an image one sample wide and
/// 2^20 rows high, and one of the same samples 1,024 wide). Oracle:
/// specification (one rule for every codec: the fuel is the work the image
/// asks for, its samples and 16 more a row, so the tall image buys 17 times
/// its samples' work, 557,056 units beyond the floor -- some 5 s at the 9
/// us of the dearest unit measured -- where it bought 128 units a row,
/// 134,217,728, whatever its width; the wide image buys 1,040 of its
/// samples' kibibytes, 33,280 units, where its rows bought 131,072 of the
/// 163,840 before: the rows' share is now their own work, 16 samples each,
/// and what a wide image's codec spends is its samples').
#[test]
fn a_tall_image_buys_the_work_of_its_samples_and_not_of_its_rows() {
    let tall = Work {
        samples: u64::from(TALL),
        rows: u64::from(TALL),
        coded_bytes: 0,
    };
    assert_eq!(fuel(tall), FUEL_FLOOR + 557_056);
    let wide = Work {
        samples: u64::from(TALL),
        rows: 1024,
        coded_bytes: 0,
    };
    assert_eq!(fuel(wide), FUEL_FLOOR + 1_040 * FUEL_PER_KIB_OF_SAMPLES);
}

/// The data of a JBIG2 page one pixel wide and [`TALL`] high holding one
/// immediate generic region of the page's size, coded arithmetically with
/// template 0 at its nominal adaptive pixels, of no byte: its decoder reads
/// past its end as T.88 Annex E.3.4 has it, every row decoded.
fn tall_jbig2_page() -> Vec<u8> {
    let mut information = Vec::new();
    information.extend_from_slice(&1_u32.to_be_bytes());
    information.extend_from_slice(&TALL.to_be_bytes());
    information.extend_from_slice(&[0; 11]);
    let mut region = Vec::new();
    region.extend_from_slice(&1_u32.to_be_bytes());
    region.extend_from_slice(&TALL.to_be_bytes());
    region.extend_from_slice(&[0; 9]);
    region.push(0x00);
    region.extend_from_slice(&[0x03, 0xFF, 0xFD, 0xFF, 0x02, 0xFE, 0xFE, 0xFE]);
    // The page's information (type 48), the region (38), the page's end
    // (49).
    let mut data = segment(0, 48, &information);
    data.extend(segment(1, 38, &region));
    data.extend(segment(2, 49, &[]));
    data
}

/// Verifies: REQ-PDF-18. Technique: fault-injection (an image one sample
/// wide and some 2^20 rows high as JPEG 2000 -- archreview-r184's probe
/// j2k-tall-64, 1,048,832 rows --, as a Group 4 fax of a vertical code of
/// nought a row, and as a JBIG2 page of one generic region). Oracle:
/// invariant (each decodes whole, no code said, on a document's budget of
/// no work limit of its own: the fuel of its samples and rows is the
/// decode's only bound on work, is enough for every row, and buys no more
/// than the half minute of its thread's own time; the JPEG 2000 one ran 350
/// s of the test build's own time when a row bought 128 units).
#[test]
fn a_tall_image_one_sample_wide_ends_within_its_fuel() {
    let rows = usize::try_from(TALL).expect("a count fits");
    let cases: [(&str, String, Vec<u8>, ImageAttributes); 3] = [
        (
            "JPEG 2000",
            "/F /JPXDecode".to_owned(),
            fixture("heap/tall-1-by-1048832.j2k"),
            ImageAttributes {
                width: 1,
                height: 1_048_832,
                ..ImageAttributes::default()
            },
        ),
        (
            "CCITT",
            format!("/F /CCF /DP << /K -1 /Columns 1 /Rows {TALL} >>"),
            vec![0xFF; rows / 8],
            picture(1, TALL, 1, 1),
        ),
        (
            "JBIG2",
            "/F /JBIG2Decode".to_owned(),
            tall_jbig2_page(),
            picture(1, TALL, 1, 1),
        ),
    ];
    for (name, entries, data, attributes) in cases {
        let context = context_with(Limits {
            bytes: 256 << 20,
            work: u64::MAX,
        });
        let ((decoded, codes), took) =
            own_time(|| decode_inline(&context, &entries, &data, attributes, None));
        assert!(decoded.into_image().is_ok(), "{name}: {codes:?}");
        assert!(codes.is_empty(), "{name}: {codes:?}");
        let bound = fuel(Work {
            samples: u64::from(attributes.height),
            rows: u64::from(attributes.height),
            coded_bytes: u64::try_from(data.len()).expect("a length fits"),
        });
        let spent = context.budget().drawn(Resource::Work);
        assert!(spent <= bound, "{name}: {spent} units of {bound}");
        assert!(took < Timeout::Answer.duration(), "{name}: {took:?}");
    }
}
