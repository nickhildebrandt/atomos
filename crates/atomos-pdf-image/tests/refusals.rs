// SPDX-License-Identifier: Apache-2.0

//! The condition an image is refused for, read back as the kind of its
//! refusal: one stream per codec cut before its first row, through the
//! crate's codec as the syntax calls it.

mod common;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_image::{Decoder, ImageAttributes};
use atomos_pdf_syntax::filter::{ImageCodec, ImageFilter, ImageRefusal};
use atomos_pdf_syntax::object::Dictionary;

use common::{context, fixture};

/// Verifies: REQ-PDF-140. Technique: partition (one cut stream per codec:
/// a JPEG inside its first marker segments, a JPEG 2000 codestream inside
/// its SIZ, a JBIG2 page inside its first segment's header, a fax stream
/// of no byte). Oracle: specification. Each is refused, and its refusal's
/// kind is the condition, the same for every codec: truncated, with the
/// codec's own sentence saying that its data end.
#[test]
fn a_stream_cut_before_its_first_row_is_refused_as_truncated_by_every_codec() {
    let jpeg = std::fs::read(format!(
        "{}/../atomos-jpeg/data/pictures/rgb.jpg",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a fixture");
    let jpx = fixture("jpx/rgb.j2k");
    let jbig2 = fixture("jbig2/generic_template0.page");
    let attributes = |components| ImageAttributes {
        width: 32,
        height: 24,
        bits_per_component: Some(8),
        components,
        ..ImageAttributes::default()
    };
    let context = context();
    let budget = Budget::new(BudgetLimits::UNLIMITED);
    for (filter, cut, components) in [
        (ImageFilter::Dct, &jpeg[..20], None),
        (ImageFilter::Jpx, &jpx[..20], Some(3)),
        (ImageFilter::Jbig2, &jbig2[..5], None),
        (ImageFilter::CcittFax, &[][..], None),
    ] {
        let decoder = Decoder::new(&context, attributes(components));
        let refusal = decoder
            .decode(filter, cut, &Dictionary::empty(), &budget)
            .err();
        // The kind is the condition; the sentence the codec's own words.
        let Some(ImageRefusal::Truncated(sentence)) = refusal else {
            panic!("{filter:?} refused for another condition: {refusal:?}");
        };
        assert!(sentence.contains("data end"), "{filter:?}: {sentence}");
    }
}

/// Verifies: REQ-PDF-140. Technique: partition (a coding T.81 defines and
/// the decoder does not decode: an extended sequential frame of arithmetic
/// coding, SOF9 of T.81 Table B.1). Oracle: specification. The stream is
/// refused as unsupported, not as broken.
#[test]
fn a_jpeg_of_arithmetic_coding_is_refused_as_unsupported() {
    // SOI; SOF9: 8-bit samples, 8 by 8, one component sampled 1 by 1 by
    // table 0; EOI.
    let jpeg = [
        0xFF, 0xD8, 0xFF, 0xC9, 0x00, 0x0B, 0x08, 0x00, 0x08, 0x00, 0x08, 0x01, 0x01, 0x11, 0x00,
        0xFF, 0xD9,
    ];
    let context = context();
    let decoder = Decoder::new(
        &context,
        ImageAttributes {
            width: 8,
            height: 8,
            bits_per_component: Some(8),
            components: Some(1),
            ..ImageAttributes::default()
        },
    );
    let refusal = decoder
        .decode(
            ImageFilter::Dct,
            &jpeg,
            &Dictionary::empty(),
            &Budget::new(BudgetLimits::UNLIMITED),
        )
        .err();
    let Some(ImageRefusal::Unsupported(sentence)) = refusal else {
        panic!("refused for another condition: {refusal:?}");
    };
    assert!(sentence.contains("coding"), "{sentence}");
}

/// A JPEG 2000 codestream (ITU-T T.800 Annex A) of one pixel in
/// `components` 8-bit components: one tile, no decomposition, an empty
/// packet for each component.
fn codestream_of(components: u16) -> Vec<u8> {
    let mut data = vec![0xFF, 0x4F, 0xFF, 0x51];
    data.extend_from_slice(&(38 + 3 * components).to_be_bytes());
    data.extend_from_slice(&[0x00, 0x00]);
    // The image's and the tile's sides and offsets.
    for value in [1_u32, 1, 0, 0, 1, 1, 0, 0] {
        data.extend_from_slice(&value.to_be_bytes());
    }
    data.extend_from_slice(&components.to_be_bytes());
    for _ in 0..components {
        data.extend_from_slice(&[0x07, 0x01, 0x01]);
    }
    // COD: LRCP, one layer, no transform, no levels, code-blocks of 64,
    // the 5-3 wavelet; QCD: no quantisation, the LL band's exponent 8.
    data.extend_from_slice(&[
        0xFF, 0x52, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x04, 0x04, 0x00, 0x01,
    ]);
    data.extend_from_slice(&[0xFF, 0x5C, 0x00, 0x04, 0x40, 0x40]);
    // SOT of the one tile-part, its length to EOC; SOD, the packets, EOC.
    data.extend_from_slice(&[0xFF, 0x90, 0x00, 0x0A, 0x00, 0x00]);
    data.extend_from_slice(&(14 + u32::from(components)).to_be_bytes());
    data.extend_from_slice(&[0x00, 0x01, 0xFF, 0x93]);
    data.extend(std::iter::repeat_n(0x00, usize::from(components)));
    data.extend_from_slice(&[0xFF, 0xD9]);
    data
}

/// Verifies: REQ-PDF-140. Technique: boundary (a raw codestream of 256
/// components under an RGB colour space: one channel more than the
/// layout's byte counts; 255 of them decode). Oracle: specification
/// (T.800 A.5.1 allows 16,384 components). The image is refused as past
/// the codec's bound, as the codec refuses a file of as many channels.
#[test]
fn a_codestream_of_more_colour_channels_than_a_byte_counts_is_too_large() {
    let context = context();
    let decoder = Decoder::new(
        &context,
        ImageAttributes {
            width: 1,
            height: 1,
            components: Some(3),
            ..ImageAttributes::default()
        },
    );
    let budget = Budget::new(BudgetLimits::UNLIMITED);
    let decode = |components| {
        decoder.decode(
            ImageFilter::Jpx,
            &codestream_of(components),
            &Dictionary::empty(),
            &budget,
        )
    };
    let channels = decode(255).map(|image| image.description.layout.components);
    assert!(matches!(channels, Ok(255)), "{channels:?}");
    let refusal = decode(256).err();
    let Some(ImageRefusal::TooLarge(sentence)) = refusal else {
        panic!("refused for another condition: {refusal:?}");
    };
    assert!(sentence.contains("colour channels"), "{sentence}");
}
