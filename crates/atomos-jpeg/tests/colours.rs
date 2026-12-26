// SPDX-License-Identifier: Apache-2.0

//! Each coding of a JPEG's components read from its header, and decoded
//! in each output: for a screen, and as its components with and without
//! the encoder's colour transform. The JPEGs were written by Pillow from
//! pictures the tests draw again (`data/pictures/README.md`), so
//! the oracle is the picture each was written from, carried through
//! ITU-T T.871's equations and Adobe's inversion where the output asks for
//! them -- never this decoder.

mod common;

use atomos_jpeg::{Coding, Damage, Jpeg, Output, Size};

use common::{
    close, decoded, fixture, rgb_of, scaled, source, stored_inks, unlimited, with_adobe, ycbcr,
};

/// The size of the pictures of blocks.
const SIDE: (u32, u32) = (32, 24);

/// The samples of the fixture `name` in `output`, whole.
fn samples(data: &[u8], output: Output) -> Vec<u8> {
    let decoded = decoded(data, output, Size::Whole).expect("decoded");
    assert_eq!((decoded.width, decoded.height), SIDE);
    decoded.samples
}

/// The picture's RGB samples.
fn rgb() -> Vec<u8> {
    source(SIDE.0, SIDE.1, 3)
}

/// The CMYK samples Pillow stores for the picture: Adobe's, inverted --
/// the picture's R, G and B, and 255.
fn stored_cmyk() -> Vec<u8> {
    source(SIDE.0, SIDE.1, 4)
        .iter()
        .map(|sample| 255 - sample)
        .collect()
}

/// Verifies: REQ-FORMAT-256, REQ-FORMAT-257. Technique: decision-table.
/// Oracle: specification. The coding a header says, by libjpeg-turbo's
/// rules: one component grey; three YCbCr under JFIF, RGB under an Adobe
/// marker of transform 0, YCbCr where that marker says 1; four CMYK under
/// transform 0 or without a marker, YCCK under 1 or 2 -- each with the
/// marker's code as it stands, or none.
#[test]
fn the_coding_is_the_header_s_and_the_adobe_marker_s_code_its_own() {
    let cmyk = fixture("cmyk.jpg");
    let stored = fixture("rgb-stored.jpg");
    for (data, components, coding, adobe) in [
        (fixture("grey.jpg"), 1, Coding::Grey, None),
        (fixture("rgb.jpg"), 3, Coding::YCbCr, None),
        (fixture("progressive.jpg"), 3, Coding::YCbCr, None),
        (stored.clone(), 3, Coding::Rgb, Some(0)),
        (with_adobe(stored, Some(1)), 3, Coding::YCbCr, Some(1)),
        (cmyk.clone(), 4, Coding::Cmyk, Some(0)),
        (with_adobe(cmyk.clone(), None), 4, Coding::Cmyk, None),
        (with_adobe(cmyk.clone(), Some(1)), 4, Coding::Ycck, Some(1)),
        (with_adobe(cmyk, Some(2)), 4, Coding::Ycck, Some(2)),
    ] {
        let jpeg = Jpeg::read(&data, Damage::Refused, &unlimited()).expect("read");
        assert_eq!(
            (
                jpeg.width(),
                jpeg.height(),
                jpeg.components(),
                jpeg.coding(),
                jpeg.adobe_transform()
            ),
            (SIDE.0, SIDE.1, components, coding, adobe)
        );
        assert_eq!(
            format!("{jpeg:?}"),
            format!(
                "Jpeg {{ width: 32, height: 24, components: {components}, coding: {coding:?}, adobe: {adobe:?}, .. }}"
            )
        );
    }
}

/// Verifies: REQ-FORMAT-256. Technique: partition. Oracle: specification.
/// For a screen: a grey JPEG as grey; YCbCr, baseline and progressive, as
/// RGB by T.871's equations; RGB stored as it is; CMYK, stored inverted as
/// Adobe stores it, as the picture it was written from (R = C x K / 255 of
/// the stored samples, K stored 255).
#[test]
fn a_jpeg_for_a_screen_is_grey_or_rgb_whatever_its_coding() {
    let grey = samples(&fixture("grey.jpg"), Output::Screen);
    assert!(close(&grey, &source(SIDE.0, SIDE.1, 1)));
    for name in ["rgb.jpg", "progressive.jpg", "rgb-stored.jpg", "cmyk.jpg"] {
        assert!(
            close(&samples(&fixture(name), Output::Screen), &rgb()),
            "{name}"
        );
    }
}

/// Verifies: REQ-FORMAT-256. Technique: partition. Oracle: specification.
/// A YCCK JPEG for a screen: its stored Y, Cb and Cr turned to RGB by
/// T.871's equations, each the complement of an ink, and multiplied by its
/// K, stored 255 -- so the complement of the YCC's RGB. The fixture is
/// Pillow's CMYK JPEG with its marker's transform set to 2, so its stored
/// components are read as Y, Cb, Cr and K.
#[test]
fn a_ycck_jpeg_for_a_screen_is_its_inks_complements() {
    let decoded = samples(&with_adobe(fixture("cmyk.jpg"), Some(2)), Output::Screen);
    let expected: Vec<u8> = stored_cmyk()
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|ycck| rgb_of([ycck[0], ycck[1], ycck[2]]).map(|ink| 255 - ink))
        .collect();
    assert!(close(&decoded, &expected));
}

/// Verifies: REQ-FORMAT-257. Technique: decision-table. Oracle:
/// specification. As its components: grey as grey either way; three
/// components of YCbCr kept as YCbCr where no transform is said -- the
/// picture by T.871's equations -- and turned to RGB where one is; RGB
/// stored as it is either way, the header's coding deciding; CMYK as
/// stored, inverted, where none is said.
#[test]
fn a_jpeg_as_its_components_is_as_stored_or_untransformed_as_said() {
    let kept = Output::Components { transformed: false };
    let untransformed = Output::Components { transformed: true };
    for output in [kept, untransformed] {
        let grey = samples(&fixture("grey.jpg"), output);
        assert!(close(&grey, &source(SIDE.0, SIDE.1, 1)), "{output:?}");
        let stored = samples(&fixture("rgb-stored.jpg"), output);
        assert!(close(&stored, &rgb()), "{output:?}");
    }
    let as_ycbcr: Vec<u8> = rgb()
        .as_chunks::<3>()
        .0
        .iter()
        .flat_map(|rgb| ycbcr(*rgb))
        .collect();
    assert!(close(&samples(&fixture("rgb.jpg"), kept), &as_ycbcr));
    assert!(close(&samples(&fixture("rgb.jpg"), untransformed), &rgb()));
    assert!(close(&samples(&fixture("cmyk.jpg"), kept), &stored_cmyk()));
}

/// Verifies: REQ-FORMAT-256, REQ-FORMAT-257. Technique: partition.
/// Oracle: specification. Inks of every level of K, stored inverted as
/// Adobe stores them (`cmyk-inks.jpg`): for a screen, CMYK is each stored
/// ink times the stored K over 255 -- so a K ignored, or not inverted,
/// shows -- and YCCK each stored Y, Cb and Cr turned to RGB by T.871's
/// equations, subtracted from white and times the stored K; as their
/// components, CMYK as stored, and YCCK turned to CMYK by pdf.js's
/// formula, K kept as stored.
#[test]
fn inks_of_every_black_are_multiplied_by_it_for_a_screen_and_kept_as_components() {
    let cmyk = fixture("cmyk-inks.jpg");
    let ycck = with_adobe(cmyk.clone(), Some(2));
    let stored = stored_inks(SIDE.0, SIDE.1);
    let quadruples = stored.as_chunks::<4>().0;
    let cmyk_screen: Vec<u8> = quadruples
        .iter()
        .flat_map(|ink| [ink[0], ink[1], ink[2]].map(|value| scaled(value, ink[3])))
        .collect();
    assert!(close(&samples(&cmyk, Output::Screen), &cmyk_screen));
    let ycck_screen: Vec<u8> = quadruples
        .iter()
        .flat_map(|ink| rgb_of([ink[0], ink[1], ink[2]]).map(|value| scaled(255 - value, ink[3])))
        .collect();
    assert!(close(&samples(&ycck, Output::Screen), &ycck_screen));
    let kept = Output::Components { transformed: false };
    assert!(close(&samples(&cmyk, kept), &stored));
    assert!(close(&samples(&ycck, kept), &stored));
    let ycck_cmyk: Vec<u8> = quadruples
        .iter()
        .flat_map(|ink| {
            let [cyan, magenta, yellow] = rgb_of([ink[0], ink[1], ink[2]]).map(|value| 255 - value);
            [cyan, magenta, yellow, ink[3]]
        })
        .collect();
    assert!(close(
        &samples(&ycck, Output::Components { transformed: true }),
        &ycck_cmyk
    ));
}

/// Verifies: REQ-FORMAT-257. Technique: decision-table. Oracle:
/// specification. Four components untransformed are YCCK turned to CMYK
/// by pdf.js's formula -- the YCC's RGB by T.871's equations, each
/// subtracted from white, K kept -- whatever the header says: under an
/// Adobe marker of transform 2 and without a marker alike; kept as
/// stored, a YCCK JPEG gives its Y, Cb, Cr and K as they are.
#[test]
fn four_components_untransformed_are_ycck_turned_to_cmyk_whatever_the_header_says() {
    let cmyk = fixture("cmyk.jpg");
    let expected: Vec<u8> = stored_cmyk()
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|ycck| {
            let [cyan, magenta, yellow] =
                rgb_of([ycck[0], ycck[1], ycck[2]]).map(|value| 255 - value);
            [cyan, magenta, yellow, ycck[3]]
        })
        .collect();
    let untransformed = Output::Components { transformed: true };
    for data in [
        with_adobe(cmyk.clone(), Some(2)),
        with_adobe(cmyk.clone(), None),
        cmyk.clone(),
    ] {
        assert!(close(&samples(&data, untransformed), &expected));
    }
    let kept = samples(
        &with_adobe(cmyk, Some(2)),
        Output::Components { transformed: false },
    );
    assert!(close(&kept, &stored_cmyk()));
}

/// Verifies: REQ-FORMAT-256, REQ-FORMAT-257. Technique: partition. Oracle:
/// specification. The ICC profile a JPEG's `APP2` segments carry, their
/// chunks joined in their order (ICC.1 Annex B.4); none where it carries
/// none.
#[test]
fn the_profile_is_the_app2_segments_joined_in_their_order() {
    let data = fixture("rgb.jpg");
    assert_eq!(
        Jpeg::read(&data, Damage::Refused, &unlimited())
            .expect("read")
            .icc_profile(),
        None
    );
    let profile: Vec<u8> = (0..=255).cycle().take(1000).collect();
    let mut carrying = data[..2].to_vec();
    for (index, chunk) in profile.chunks(600).enumerate() {
        let mut body = b"ICC_PROFILE\0".to_vec();
        body.extend([u8::try_from(index + 1).expect("small"), 2]);
        body.extend_from_slice(chunk);
        carrying.extend([0xFF, 0xE2]);
        carrying.extend(u16::try_from(body.len() + 2).expect("small").to_be_bytes());
        carrying.extend(body);
    }
    carrying.extend_from_slice(&data[2..]);
    let jpeg = Jpeg::read(&carrying, Damage::Refused, &unlimited()).expect("read");
    assert_eq!(jpeg.icc_profile(), Some(profile));
}

/// Verifies: REQ-FORMAT-257, REQ-FORMAT-259. Technique: partition.
/// Oracle: specification. Two bands of no colour model, as their
/// components: as stored whether a transform is said or not, whole and
/// at an eighth -- every block one DC coefficient, so each band's every
/// sample is that coefficient's by T.81's inverse DCT (A.3.3): 128 +
/// 576 / 8 and 128 - 704 / 8 (`data/pictures/README.md`).
#[test]
fn bands_are_given_as_stored_whatever_the_transform() {
    let data = fixture("two-bands.jpg");
    for transformed in [false, true] {
        for (size, side) in [
            (Size::Whole, 8),
            (
                Size::AtLeast {
                    width: 1,
                    height: 1,
                },
                1,
            ),
        ] {
            let decoded = Jpeg::read(&data, Damage::Concealed, &unlimited())
                .expect("read")
                .decode(Output::Components { transformed }, size, &unlimited())
                .expect("decoded");
            assert_eq!(
                (decoded.width, decoded.height, decoded.components),
                (side, side, 2)
            );
            let pixels = usize::try_from(side * side).expect("small");
            assert_eq!(decoded.samples, [200, 40].repeat(pixels));
        }
    }
}

/// Verifies: REQ-FORMAT-256, REQ-FORMAT-257. Technique: partition. Oracle:
/// specification. Of two Adobe markers before the scan the last is read,
/// as libjpeg reads it: its code is the transform said, and the coding
/// follows it.
#[test]
fn the_last_adobe_marker_is_the_one_read() {
    let cmyk = fixture("cmyk.jpg");
    let adobe = cmyk
        .windows(5)
        .position(|window| window == b"Adobe")
        .expect("Pillow's CMYK JPEG carries an Adobe marker");
    // The marker (2 bytes) and its length (2), which counts itself.
    let length = usize::from(u16::from_be_bytes([cmyk[adobe - 2], cmyk[adobe - 1]]));
    let segment = cmyk[adobe - 4..adobe - 2 + length].to_vec();
    for (first, last, coding) in [(0, 2, Coding::Ycck), (2, 0, Coding::Cmyk)] {
        let mut data = with_adobe(cmyk.clone(), Some(first));
        let mut second = segment.clone();
        // The marker and length (4 bytes), "Adobe" (5), the version (2) and
        // two flag words (4) before the code.
        second[15] = last;
        let end = adobe - 2 + length;
        data.splice(end..end, second);
        let jpeg = Jpeg::read(&data, Damage::Refused, &unlimited()).expect("read");
        assert_eq!(
            (jpeg.adobe_transform(), jpeg.coding()),
            (Some(last), coding)
        );
    }
}
