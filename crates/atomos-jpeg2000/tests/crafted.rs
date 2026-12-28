// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Codestreams and JP2 files written here, marker by marker and box by
//! box, for what upstream's fixtures do not show: a quantisation without
//! step sizes, PPM beside PPT, a reserved marker, EOC and a short Psot in
//! a tile-part header, an empty progression order change, a component
//! transform over components of differing wavelets; a raw codestream
//! read with each colour-channel count PDF gives; colour specifications
//! that do not fit the components; more channels than a colour space
//! names; an image whose bytes no `u64` sums; and the work of what a
//! header repeats for a few bytes each -- quantisations over every
//! component, progression changes, packets named again.
//!
//! Each codestream is of one tile, no decomposition level and one layer,
//! and each of its packets is empty (a zero bit, then padding), so that
//! it decodes to samples of 128, the level shift of a zero coefficient.

use atomos_budget::{Budget, Exhausted, Limits, Resource, Stop};
use atomos_jpeg2000::{ColourSpace, Error, Image, Settings};

/// What a written codestream has.
#[derive(Debug, Clone)]
struct Parts {
    width: u32,
    height: u32,
    /// The tiles' size; none for one tile of the image's.
    tile_size: Option<(u32, u32)>,
    components: u16,
    /// Ssiz: the precision less one.
    depth: u8,
    /// `SGcod`'s multiple component transformation.
    transform: u8,
    /// The QCD marker segment.
    quantisation: Vec<u8>,
    /// Marker segments after QCD in the main header.
    main: Vec<u8>,
    /// Marker segments of the tile-part header.
    tile: Vec<u8>,
    /// Whether the tile-part header ends with SOD.
    data_start: bool,
    /// Psot; none for the tile-part's length.
    length: Option<u32>,
}

impl Default for Parts {
    fn default() -> Self {
        Self {
            width: 5,
            height: 3,
            tile_size: None,
            components: 1,
            depth: 7,
            transform: 0,
            // Sqcd: no quantisation, two guard bits; the LL band's
            // exponent 8.
            quantisation: vec![0xFF, 0x5C, 0x00, 0x04, 0x40, 0x40],
            main: Vec::new(),
            tile: Vec::new(),
            data_start: true,
            length: None,
        }
    }
}

/// The codestream of `parts`: SOC, SIZ, COD, QCD, the main header's
/// other segments, SOT, the tile-part header, SOD and an empty packet
/// for each component where the header ends with SOD, and EOC.
fn codestream(parts: &Parts) -> Vec<u8> {
    let mut data = vec![0xFF, 0x4F, 0xFF, 0x51];
    data.extend_from_slice(&(38 + 3 * parts.components).to_be_bytes());
    data.extend_from_slice(&[0x00, 0x00]);
    let (tile_width, tile_height) = parts.tile_size.unwrap_or((parts.width, parts.height));
    for value in [
        parts.width,
        parts.height,
        0,
        0,
        tile_width,
        tile_height,
        0,
        0,
    ] {
        data.extend_from_slice(&value.to_be_bytes());
    }
    data.extend_from_slice(&parts.components.to_be_bytes());
    for _ in 0..parts.components {
        data.extend_from_slice(&[parts.depth, 0x01, 0x01]);
    }
    // COD: LRCP, one layer, no levels, 64 by 64 code-blocks, the 5-3.
    data.extend_from_slice(&[0xFF, 0x52, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x01]);
    data.extend_from_slice(&[parts.transform, 0x00, 0x04, 0x04, 0x00, 0x01]);
    data.extend_from_slice(&parts.quantisation);
    data.extend_from_slice(&parts.main);
    let (start, packets) = if parts.data_start {
        (2, usize::from(parts.components))
    } else {
        (0, 0)
    };
    let length = parts.length.unwrap_or_else(|| {
        u32::try_from(12 + parts.tile.len() + start + packets).expect("a length fits")
    });
    data.extend_from_slice(&[0xFF, 0x90, 0x00, 0x0A, 0x00, 0x00]);
    data.extend_from_slice(&length.to_be_bytes());
    data.extend_from_slice(&[0x00, 0x01]);
    data.extend_from_slice(&parts.tile);
    if parts.data_start {
        data.extend_from_slice(&[0xFF, 0x93]);
    }
    data.extend(std::iter::repeat_n(0x00, packets));
    data.extend_from_slice(&[0xFF, 0xD9]);
    data
}

/// A box of `kind` holding `content`.
fn jp2_box(kind: [u8; 4], content: &[u8]) -> Vec<u8> {
    let length = u32::try_from(8 + content.len()).expect("a length fits");
    let mut data = length.to_be_bytes().to_vec();
    data.extend_from_slice(&kind);
    data.extend_from_slice(content);
    data
}

/// A JP2 file of `codestream`, its header box naming the enumerated
/// colour space `colour` (T.800 Table I.10) where there is one.
fn jp2(codestream: &[u8], parts: &Parts, colour: Option<u32>) -> Vec<u8> {
    jp2_with_parameters(codestream, parts, colour, &[])
}

/// A JP2 file as [`jp2`] writes it, the enumerated colour space followed
/// by `parameters` (T.801 M.11.7.4).
fn jp2_with_parameters(
    codestream: &[u8],
    parts: &Parts,
    colour: Option<u32>,
    parameters: &[u32],
) -> Vec<u8> {
    let mut data = jp2_box(*b"jP  ", &[0x0D, 0x0A, 0x87, 0x0A]);
    data.extend(jp2_box(*b"ftyp", b"jp2 \x00\x00\x00\x00jp2 "));
    let mut header = Vec::new();
    for value in [parts.height, parts.width] {
        header.extend_from_slice(&value.to_be_bytes());
    }
    header.extend_from_slice(&parts.components.to_be_bytes());
    header.extend_from_slice(&[parts.depth, 7, 0, 0]);
    let mut boxes = jp2_box(*b"ihdr", &header);
    if let Some(colour) = colour {
        let mut specification = vec![1, 0, 0];
        specification.extend_from_slice(&colour.to_be_bytes());
        for parameter in parameters {
            specification.extend_from_slice(&parameter.to_be_bytes());
        }
        boxes.extend(jp2_box(*b"colr", &specification));
    }
    data.extend(jp2_box(*b"jp2h", &boxes));
    data.extend(jp2_box(*b"jp2c", codestream));
    data
}

/// A budget with no limit of its own.
fn unlimited() -> Budget {
    Budget::new(Limits::UNLIMITED)
}

/// `data` read and decoded: its size, channels and samples.
fn decode(data: &[u8]) -> Result<(u32, u32, usize, Vec<u8>), Error> {
    let budget = unlimited();
    let image = Image::read(data, &Settings::default(), &budget)?;
    let decoded = image.decode(&budget)?;
    Ok((
        decoded.width(),
        decoded.height(),
        decoded.channels(),
        decoded.samples().to_vec(),
    ))
}

/// Asserts that `parts` decodes to a grey picture of 128 throughout.
fn assert_mid_grey(parts: &Parts) {
    assert_eq!(
        decode(&codestream(parts)),
        Ok((
            parts.width,
            parts.height,
            1,
            vec![128; usize::try_from(parts.width * parts.height).expect("fits")]
        ))
    );
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: specification.
/// (The written codestream itself: empty packets decode to 128.)
#[test]
fn a_codestream_of_empty_packets_decodes_to_the_level_shift() {
    assert_mid_grey(&Parts::default());
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: specification.
/// (T.800 A.6.4: a QCD of only its Sqcd.)
#[test]
fn a_quantisation_without_step_sizes_is_refused() {
    let parts = Parts {
        quantisation: vec![0xFF, 0x5C, 0x00, 0x03, 0x40],
        ..Parts::default()
    };
    assert_eq!(decode(&codestream(&parts)), Err(Error::NoStepSizes));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: specification.
/// (T.800 A.7.4: packet headers in the main header's PPM and a tile's
/// PPT at once.)
#[test]
fn packet_headers_in_both_ppm_and_ppt_are_refused() {
    let parts = Parts {
        main: vec![0xFF, 0x60, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00],
        tile: vec![0xFF, 0x61, 0x00, 0x04, 0x00, 0x00],
        ..Parts::default()
    };
    assert_eq!(decode(&codestream(&parts)), Err(Error::PpmBesidePpt));
}

/// Verifies: REQ-PDF-19. Technique: syntax. Oracle: specification.
/// (T.800 A.1.4: a marker of 0xFF30 to 0xFF3F has no segment.)
#[test]
fn a_reserved_marker_in_a_tile_part_header_is_read_past() {
    assert_mid_grey(&Parts {
        tile: vec![0xFF, 0x30, 0xFF, 0x3F],
        ..Parts::default()
    });
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: specification.
/// (A tile-part header that meets EOC before any SOD: what follows is
/// its data, and the decode reads what it can of it.)
#[test]
fn an_eoc_in_a_tile_part_header_ends_it() {
    let parts = Parts {
        data_start: false,
        length: Some(0),
        ..Parts::default()
    };
    let (width, height, channels, samples) =
        decode(&codestream(&parts)).expect("the codestream decodes");
    assert_eq!((width, height, channels, samples.len()), (5, 3, 1, 15));
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: specification.
/// (A Psot of 13: the header's SOD alone passes it, so the tile-part
/// has no data and the tile no packets.)
#[test]
fn a_tile_part_header_longer_than_its_psot_leaves_no_data() {
    assert_mid_grey(&Parts {
        length: Some(13),
        ..Parts::default()
    });
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: specification.
/// (A progression order change from resolution 1 to before 1: no packet
/// at all.)
#[test]
fn an_empty_progression_order_change_names_no_packet() {
    assert_mid_grey(&Parts {
        tile: vec![
            0xFF, 0x5F, 0x00, 0x09, 0x01, 0x00, 0x00, 0x01, 0x01, 0x01, 0x00,
        ],
        ..Parts::default()
    });
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: specification.
/// (T.800 G.1: the transform needs one wavelet for its three
/// components; a COC gives the second the 9-7.)
#[test]
fn a_component_transform_over_differing_wavelets_is_refused() {
    let parts = Parts {
        components: 3,
        transform: 1,
        main: vec![
            0xFF, 0x53, 0x00, 0x09, 0x01, 0x00, 0x00, 0x04, 0x04, 0x00, 0x00,
        ],
        ..Parts::default()
    };
    assert_eq!(
        decode(&codestream(&parts)),
        Err(Error::ComponentTransformImpossible)
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
/// (Neither a JP2 file nor a codestream; and a JP2 file read as a raw
/// codestream.)
#[test]
fn data_of_neither_signature_are_refused() {
    let budget = unlimited();
    assert_eq!(
        Image::read(b"GIF89a", &Settings::default(), &budget).map(|image| image.width()),
        Err(Error::NoSignature)
    );
    let parts = Parts::default();
    let file = jp2(&codestream(&parts), &parts, Some(16));
    assert_eq!(
        Image::read_codestream(&file, 3, &Settings::default(), &budget).map(|image| image.width()),
        Err(Error::NoSignature)
    );
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: specification.
/// (ISO 32000-2 7.4.9: the colour space's channels PDF gives for a
/// codestream of three components: one, three, four, or two with the
/// third component its alpha.)
#[test]
fn a_raw_codestream_takes_the_colour_channels_pdf_gives() {
    let parts = Parts {
        components: 3,
        ..Parts::default()
    };
    let data = codestream(&parts);
    let budget = unlimited();
    for (channels, colour_space, alpha) in [
        (1, ColourSpace::Grey, false),
        (3, ColourSpace::Rgb, false),
        (4, ColourSpace::Cmyk, false),
        (2, ColourSpace::Unknown { channels: 2 }, true),
    ] {
        let image = Image::read_codestream(&data, channels, &Settings::default(), &budget)
            .expect("the codestream reads");
        assert_eq!(image.colour_space(), &colour_space, "{channels}");
        assert_eq!(image.has_alpha(), alpha, "{channels}");
        assert_eq!(image.component_count(), 3);
        assert_eq!(image.bit_depth(), 8);
        assert_eq!(image.colour_space().channels(), channels);
    }
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: specification.
/// (A colour specification of greyscale over three and four components,
/// neither one more than it names: the components' count decides, RGB
/// and CMYK, no alpha.)
#[test]
fn a_colour_space_the_components_do_not_fit_is_taken_from_their_count() {
    let budget = unlimited();
    for (components, colour_space) in [(3, ColourSpace::Rgb), (4, ColourSpace::Cmyk)] {
        let parts = Parts {
            components,
            ..Parts::default()
        };
        let file = jp2(&codestream(&parts), &parts, Some(17));
        let image = Image::read(&file, &Settings::default(), &budget).expect("the file reads");
        assert_eq!(image.colour_space(), &colour_space, "{components}");
        assert!(!image.has_alpha());
    }
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: specification.
/// (sYCC, 18, and `CIELab`, 14, need three components; `CIELab` four bits
/// each at least.)
#[test]
fn colour_spaces_the_components_cannot_be_converted_from_are_refused() {
    let grey = Parts::default();
    assert_eq!(
        decode(&jp2(&codestream(&grey), &grey, Some(18))),
        Err(Error::YcbcrUnconvertible)
    );
    assert_eq!(
        decode(&jp2(&codestream(&grey), &grey, Some(14))),
        Err(Error::LabUnconvertible)
    );
    let shallow = Parts {
        components: 3,
        depth: 2,
        ..Parts::default()
    };
    assert_eq!(
        decode(&jp2(&codestream(&shallow), &shallow, Some(14))),
        Err(Error::LabUnconvertible)
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: specification.
/// (257 components: more channels than a colour space's count holds,
/// with no colour specification and with sRGB's.)
#[test]
fn more_channels_than_a_colour_space_counts_are_refused() {
    let parts = Parts {
        components: 257,
        ..Parts::default()
    };
    let data = codestream(&parts);
    let budget = unlimited();
    for colour in [None, Some(16)] {
        assert_eq!(
            Image::read(&jp2(&data, &parts, colour), &Settings::default(), &budget)
                .map(|image| image.width()),
            Err(Error::TooManyChannels),
            "{colour:?}"
        );
    }
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// (Two billion samples a side, one component: its plane's bytes fit a
/// `u64` and so do its output's, but not their sum; refused as asked
/// `u64::MAX`, nothing allocated.)
#[test]
fn an_image_whose_bytes_no_u64_sums_is_refused() {
    let parts = Parts {
        width: 2_000_000_000,
        height: 2_000_000_000,
        ..Parts::default()
    };
    let data = codestream(&parts);
    let budget = Budget::new(Limits {
        bytes: 1 << 30,
        work: u64::MAX,
    });
    let image = Image::read(&data, &Settings::default(), &budget).expect("the header reads");
    let header = budget.drawn(Resource::Bytes);
    match image.decode(&budget) {
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Bytes,
            asked,
            ..
        }))) => assert_eq!(asked, u64::MAX),
        other => panic!("{other:?}"),
    }
    assert_eq!(budget.drawn(Resource::Bytes), header);
}

/// Verifies: REQ-PDF-19. Technique: metamorphic. Oracle: relation.
/// (T.801 M.11.7.4: `CIELab`'s ranges and offsets given as their
/// defaults for 8 bits -- 100 and 0, 170 and 128, 200 and 96 -- decode as
/// the box without them; an offset of L* other than the default does
/// not.)
#[test]
fn cielab_parameters_given_as_the_defaults_decode_as_none_given() {
    let parts = Parts {
        components: 3,
        ..Parts::default()
    };
    let data = codestream(&parts);
    let without = decode(&jp2(&data, &parts, Some(14))).expect("the file decodes");
    let defaults = [100, 0, 170, 128, 200, 96];
    let given =
        decode(&jp2_with_parameters(&data, &parts, Some(14), &defaults)).expect("the file decodes");
    assert_eq!(given, without);
    let other = [100, 50, 170, 128, 200, 96];
    let changed =
        decode(&jp2_with_parameters(&data, &parts, Some(14), &other)).expect("the file decodes");
    assert_ne!(changed, without);
}

/// Verifies: REQ-PDF-17, REQ-PDF-18. Technique: boundary. Oracle: specification.
/// (T.800 A.4.2: Isot runs from 0 to 65,534, so a codestream addresses
/// 65,535 tiles. A grid of 65,535 tiles of one sample is read; one of
/// 65,536 is refused, and so is hayro's grid of 2^32 - 1 a side in tiles
/// of 65,537, 65,535 tiles each way, whose count of 4.29e9 a u32 still
/// holds.)
#[test]
fn a_grid_of_more_tiles_than_a_tile_part_can_name_is_refused() {
    let budget = unlimited();
    let read = |width: u32, height: u32, tile_size: (u32, u32)| {
        let parts = Parts {
            width,
            height,
            tile_size: Some(tile_size),
            ..Parts::default()
        };
        Image::read(&codestream(&parts), &Settings::default(), &budget).map(|image| image.width())
    };
    assert_eq!(read(65_535, 1, (1, 1)), Ok(65_535));
    assert_eq!(read(65_536, 1, (1, 1)), Err(Error::TooManyTiles));
    assert_eq!(read(256, 256, (1, 1)), Err(Error::TooManyTiles));
    assert_eq!(
        read(u32::MAX, u32::MAX, (65_537, 65_537)),
        Err(Error::TooManyTiles)
    );
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// The work units `data` spends, read and decoded without a limit,
/// whether it decodes or not.
fn work_spent(data: &[u8]) -> u64 {
    let budget = unlimited();
    if let Ok(image) = Image::read(data, &Settings::default(), &budget) {
        drop(image.decode(&budget));
    }
    budget.drawn(Resource::Work)
}

/// A POC marker segment of `count` copies of `change`: `RSpoc`, `CSpoc`,
/// `LYEpoc` (two bytes), `REpoc`, `CEpoc` and `Ppoc`, components named by a byte
/// (T.800 A.6.6).
fn poc(change: [u8; 7], count: usize) -> Vec<u8> {
    let mut data = vec![0xFF, 0x5F];
    data.extend_from_slice(
        &u16::try_from(2 + 7 * count)
            .expect("a length fits")
            .to_be_bytes(),
    );
    for _ in 0..count {
        data.extend_from_slice(&change);
    }
    data
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
/// (A COD or QCD of a tile-part header sets every component's: ten more
/// QCDs of seven bytes over 64 components cost ten times a unit for the
/// marker and one per component -- a header could repeat them over
/// 65,535 components for free.)
#[test]
fn a_tile_part_s_quantisation_costs_a_unit_per_component() {
    let quantisation = Parts::default().quantisation;
    let parts = |copies: usize| Parts {
        components: 64,
        tile: quantisation.repeat(copies),
        ..Parts::default()
    };
    assert_eq!(
        work_spent(&codestream(&parts(20))) - work_spent(&codestream(&parts(10))),
        10 * (1 + 64)
    );
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
/// (Each progression order change walks the tile's components twice,
/// whatever range it names: ten more changes of no component, over 64
/// components, cost ten times 128 units for the walks and one for their
/// empty space.)
#[test]
fn each_progression_change_pays_for_its_walk_of_the_components() {
    let parts = |changes: usize| Parts {
        components: 64,
        tile: poc([0, 1, 0, 1, 1, 1, 0], changes),
        ..Parts::default()
    };
    assert_eq!(
        work_spent(&codestream(&parts(20))) - work_spent(&codestream(&parts(10))),
        10 * (2 * 64 + 1)
    );
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
/// (A packet named again by a change is skipped and costs a unit, as a
/// packet read does: ten more changes naming the first component's one
/// packet, over two components, cost ten times four units for the walks,
/// one for the space and one for the skip.)
#[test]
fn a_packet_named_again_costs_a_unit_as_one_read() {
    let parts = |changes: usize| Parts {
        components: 2,
        tile: poc([0, 0, 0, 1, 1, 1, 0], changes),
        ..Parts::default()
    };
    assert_eq!(
        work_spent(&codestream(&parts(20))) - work_spent(&codestream(&parts(10))),
        10 * (2 * 2 + 1 + 1)
    );
}
