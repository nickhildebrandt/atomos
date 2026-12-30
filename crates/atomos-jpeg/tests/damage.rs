// SPDX-License-Identifier: Apache-2.0

//! A JPEG that breaks the standard, or whose data end early: refused, or
//! decoded as far as its data go, as the caller asks.

mod common;

use atomos_jpeg::{Coding, Damage, Error, Jpeg, Output, Size};

use common::{close, fixture, marker, source, unlimited};

/// `data` read with `damage` and decoded for a screen, whole.
fn attempt(data: &[u8], damage: Damage) -> Result<atomos_jpeg::Decoded, Error> {
    let budget = unlimited();
    Jpeg::read(data, damage, &budget)?.decode(Output::Screen, Size::Whole, &budget)
}

/// Verifies: REQ-FORMAT-258, REQ-PDF-25. Technique: partition,
/// fault-injection. Oracle: specification. Data that is no JPEG, a JPEG
/// cut before its frame, one cut inside its frame's header and one cut
/// before its scan are refused as broken whatever damage is allowed, the
/// decoder's words beneath.
#[test]
fn data_that_is_no_jpeg_or_ends_in_its_header_is_refused() {
    let data = fixture("rgb.jpg");
    let frame = marker(&data, 0xC0);
    let scan = marker(&data, 0xDA);
    for broken in [
        &b"no jpeg at all"[..],
        &data[..20],
        &data[..frame + 6],
        &data[..scan],
    ] {
        for damage in [Damage::Refused, Damage::Concealed] {
            let refusal = attempt(broken, damage).expect_err("broken");
            assert!(
                matches!(refusal, Error::Broken(_)),
                "{damage:?}: {refusal:?}"
            );
            let said = atomos_error::said(&refusal);
            assert!(
                said.starts_with("the data are no JPEG the decoder reads: "),
                "{said}"
            );
        }
    }
}

/// Verifies: REQ-FORMAT-258, REQ-PDF-25. Technique: partition,
/// fault-injection. Oracle: specification. A JPEG whose scan's data end
/// early is refused where damage is refused, so that no picture is shown
/// as something the file is not; where it is concealed, the decode gives
/// the whole frame, its first row of blocks the picture the fixture was
/// written from, within the fixtures' tolerance, and says where its data
/// ended: the rows before are the whole data's, row by row. Whole data,
/// the white space a PDF stream's length takes in after their end-of-image
/// marker among them, end nowhere.
#[test]
fn a_scan_cut_short_is_refused_or_concealed_as_asked() {
    let data = fixture("rgb-64.jpg");
    let cut = &data[..data.len() * 2 / 3];
    assert!(matches!(
        attempt(cut, Damage::Refused),
        Err(Error::Broken(_))
    ));
    let concealed = attempt(cut, Damage::Concealed).expect("concealed");
    assert_eq!((concealed.width, concealed.height), (64, 64));
    let rows = 64 * 3 * 8;
    assert!(close(
        &concealed.samples[..rows],
        &source(64, 64, 3)[..rows]
    ));
    let whole = attempt(&data, Damage::Concealed).expect("whole");
    assert_eq!(whole.ended_at, None);
    let ended_at = concealed.ended_at.expect("the data end inside the scan");
    assert!(ended_at > 0 && ended_at < 64, "{ended_at} rows");
    let standing = usize::try_from(ended_at).expect("rows fit") * 64 * 3;
    assert_eq!(concealed.samples[..standing], whole.samples[..standing]);
    let padded = [&data[..], b"\r\n\0 "].concat();
    assert!(matches!(
        attempt(&padded, Damage::Concealed).map(|decoded| decoded.ended_at),
        Ok(None)
    ));
}

/// Verifies: REQ-FORMAT-258. Technique: partition. Oracle: specification.
/// A frame of two components, bands of no colour model: refused as
/// broken where damage is refused, as libjpeg-turbo's rules give no
/// colour model fewer components; read as bands where it is concealed,
/// and refused for a screen, which has no picture of them.
#[test]
fn a_frame_of_two_components_is_bands_no_screen_shows() {
    let data = fixture("two-bands.jpg");
    assert!(matches!(
        Jpeg::read(&data, Damage::Refused, &unlimited()),
        Err(Error::Broken(_))
    ));
    let jpeg = Jpeg::read(&data, Damage::Concealed, &unlimited()).expect("read");
    assert_eq!((jpeg.components(), jpeg.coding()), (2, Coding::Bands));
    let refusal = jpeg
        .decode(Output::Screen, Size::Whole, &unlimited())
        .expect_err("refused");
    assert!(matches!(refusal, Error::Components(2)), "{refusal:?}");
    assert_eq!(
        refusal.to_string(),
        "a frame of 2 components of no colour model has no picture for a screen"
    );
}

/// `rgb.jpg` with the height its frame states set to nought: a height a
/// DNL marker would state after the first scan (T.81 B.2.5), which this
/// JPEG lacks.
fn heightless() -> Vec<u8> {
    let mut data = fixture("rgb.jpg");
    let frame = marker(&data, 0xC0);
    data[frame + 5] = 0;
    data[frame + 6] = 0;
    data
}

/// Verifies: REQ-FORMAT-258, REQ-PDF-17. Technique: boundary. Oracle:
/// specification. A frame that states no height before its scan has no
/// size a decode could reserve for: it is said to have none, and its
/// decode is refused before anything is reserved.
#[test]
fn a_frame_without_a_height_has_no_size_and_is_not_decoded() {
    let data = heightless();
    let jpeg = Jpeg::read(&data, Damage::Concealed, &unlimited()).expect("read");
    assert_eq!((jpeg.width(), jpeg.height()), (32, 0));
    assert_eq!(jpeg.size_at(Size::Whole), None);
    let budget = unlimited();
    let refusal = jpeg
        .decode(Output::Screen, Size::Whole, &budget)
        .expect_err("unsized");
    assert!(matches!(refusal, Error::Unsized));
    assert_eq!(
        refusal.to_string(),
        "the frame states no size before its scan"
    );
    assert_eq!(budget.most_held(), 0);
}
