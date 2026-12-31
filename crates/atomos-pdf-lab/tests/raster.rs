// SPDX-License-Identifier: Apache-2.0

//! A drawn page read: from its pixels, and from each kind of PNG file an
//! engine writes -- colour and grey, each with and without alpha, eight
//! and sixteen bits, a palette -- and refused where it is no page.

mod common;

use atomos_pdf_lab::raster::{Error, Raster};

use common::png;

/// Verifies: REQ-PDF-30. Technique: equivalence partitioning.
/// Oracle: the pixels as written, red, green and blue a pixel.
#[test]
fn every_kind_of_png_file_reads_as_red_green_and_blue() {
    let rgb = png(
        2,
        1,
        png::ColorType::Rgb,
        png::BitDepth::Eight,
        &[1, 2, 3, 4, 5, 6],
        None,
    );
    assert_eq!(
        Raster::from_png(&rgb).expect("a page").pixels(),
        &[[1, 2, 3], [4, 5, 6]]
    );
    let rgba = png(
        2,
        1,
        png::ColorType::Rgba,
        png::BitDepth::Eight,
        &[1, 2, 3, 255, 9, 9, 9, 0],
        None,
    );
    assert_eq!(
        Raster::from_png(&rgba).expect("a page").pixels(),
        &[[1, 2, 3], [255, 255, 255]]
    );
    let grey = png(
        2,
        1,
        png::ColorType::Grayscale,
        png::BitDepth::Eight,
        &[7, 200],
        None,
    );
    assert_eq!(
        Raster::from_png(&grey).expect("a page").pixels(),
        &[[7; 3], [200; 3]]
    );
    let grey_alpha = png(
        1,
        1,
        png::ColorType::GrayscaleAlpha,
        png::BitDepth::Eight,
        &[0, 128],
        None,
    );
    assert_eq!(
        Raster::from_png(&grey_alpha).expect("a page").pixels(),
        &[[127; 3]]
    );
    let deep = png(
        1,
        1,
        png::ColorType::Rgb,
        png::BitDepth::Sixteen,
        &[1, 2, 3, 4, 5, 6],
        None,
    );
    assert_eq!(
        Raster::from_png(&deep).expect("a page").pixels(),
        &[[1, 3, 5]]
    );
    let indexed = png(
        2,
        1,
        png::ColorType::Indexed,
        png::BitDepth::Eight,
        &[1, 0],
        Some(&[10, 20, 30, 40, 50, 60]),
    );
    let read = Raster::from_png(&indexed).expect("a page");
    assert_eq!((read.width(), read.height()), (2, 1));
    assert_eq!(read.pixels(), &[[40, 50, 60], [10, 20, 30]]);
}

/// Verifies: REQ-PDF-30. Technique: equivalence partitioning.
/// Oracle: the pixels as written: a page whose file describes its colours
/// as BT.2020's with PQ's transfer (`cICP`), which a reader that managed
/// colours would move by far, reads as its samples are, neither
/// converted nor resized -- the page the engine drew, as it wrote it.
#[test]
fn a_page_reads_as_its_samples_whatever_its_colours_say() {
    let samples = [1, 2, 3, 250, 128, 7, 0, 255, 64, 33, 99, 180];
    let mut file = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut file, 2, 2);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().expect("a header");
        writer
            .write_chunk(png::chunk::ChunkType(*b"cICP"), &[9, 16, 0, 1])
            .expect("the code points");
        writer.write_image_data(&samples).expect("the samples");
    }
    let read = Raster::from_png(&file).expect("a page");
    assert_eq!((read.width(), read.height()), (2, 2));
    assert_eq!(
        read.pixels(),
        &[[1, 2, 3], [250, 128, 7], [0, 255, 64], [33, 99, 180]]
    );
}

/// Verifies: REQ-PDF-30. Technique: equivalence partitioning.
/// Oracle: the PNG specification -- a file without its signature is
/// none.
#[test]
fn what_is_no_png_file_is_refused() {
    assert!(matches!(
        Raster::from_png(b"no png file"),
        Err(Error::Decoding(_))
    ));
}

/// Verifies: REQ-PDF-30. Technique: boundary value analysis.
/// Oracle: the bound of the one reader of PNG, 2^28 pixels: a header that
/// claims 20,000 by 20,000 pixels (400 million) is refused before its
/// pixels are read.
#[test]
fn a_page_larger_than_the_bound_is_refused_before_its_pixels() {
    let mut file = png(
        1,
        1,
        png::ColorType::Rgb,
        png::BitDepth::Eight,
        &[0, 0, 0],
        None,
    );
    // The header, the first chunk after the signature (8 bytes), put in
    // place by one of the same picture 20,000 pixels a side, framed by the
    // one PNG header.
    let large = atomos_png::Header::new(
        20_000,
        20_000,
        8,
        atomos_png::ColourType::Rgb,
        atomos_png::Interlace::None,
    )
    .expect("a header PNG allows");
    file[8..33].copy_from_slice(&large.framed());
    let read = Raster::from_png(&file);
    assert!(matches!(read, Err(Error::Large)), "{read:?}");
}

/// Verifies: REQ-PDF-30. Technique: equivalence partitioning.
/// Oracle: a page's definition -- as many pixels as its sides make, and
/// at least one.
#[test]
fn a_page_has_as_many_pixels_as_its_sides_make() {
    assert!(matches!(
        Raster::new(2, 2, vec![[0; 3]; 3]),
        Err(Error::Count {
            width: 2,
            height: 2,
            expected: 4,
            given: 3
        })
    ));
    assert!(matches!(
        Raster::new(0, 5, Vec::new()),
        Err(Error::Empty {
            width: 0,
            height: 5
        })
    ));
    assert!(matches!(
        Raster::filled(3, 0, [0; 3]),
        Err(Error::Empty { .. })
    ));
    let page = Raster::filled(3, 2, [9; 3]).expect("a page");
    assert_eq!(page.pixel(2, 1), Some([9; 3]));
    assert_eq!(page.pixel(3, 1), None);
    assert_eq!(page.pixel(0, 2), None);
    let cropped = page.cropped(2, 5);
    assert_eq!((cropped.width(), cropped.height()), (2, 2));
}
