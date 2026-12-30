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
//! component, progression changes, packets named again, code-blocks
//! visited by packets of a bit or two.
//!
//! Each codestream is of one tile and no decomposition level, of one
//! layer and empty packets (a zero bit, then padding), so that it decodes
//! to samples of 128, the level shift of a zero coefficient -- unless a
//! test gives it other layers, code-blocks or packets: up to 65,535
//! layers, 65,536 code-blocks of 4 by 4, a code-block of 31 or 32
//! bit-planes, a precision past 31 bits.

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
    /// `SGcod`'s layers.
    layers: u16,
    /// `SPcod`'s code-block width and height exponents, each less 2.
    code_block: u8,
    /// The tile-part's packets; none for an empty packet of each
    /// component.
    packets: Option<Vec<u8>>,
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
            layers: 1,
            code_block: 4,
            packets: None,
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
    // COD: LRCP, the layers, no levels, the code-blocks, the 5-3.
    data.extend_from_slice(&[0xFF, 0x52, 0x00, 0x0C, 0x00, 0x00]);
    data.extend_from_slice(&parts.layers.to_be_bytes());
    data.extend_from_slice(&[
        parts.transform,
        0x00,
        parts.code_block,
        parts.code_block,
        0x00,
        0x01,
    ]);
    data.extend_from_slice(&parts.quantisation);
    data.extend_from_slice(&parts.main);
    let empty = vec![0x00; usize::from(parts.components)];
    let (start, packets) = if parts.data_start {
        (2, parts.packets.clone().unwrap_or(empty))
    } else {
        (0, Vec::new())
    };
    let length = parts.length.unwrap_or_else(|| {
        u32::try_from(12 + parts.tile.len() + start + packets.len()).expect("a length fits")
    });
    data.extend_from_slice(&[0xFF, 0x90, 0x00, 0x0A, 0x00, 0x00]);
    data.extend_from_slice(&length.to_be_bytes());
    data.extend_from_slice(&[0x00, 0x01]);
    data.extend_from_slice(&parts.tile);
    if parts.data_start {
        data.extend_from_slice(&[0xFF, 0x93]);
    }
    data.extend_from_slice(&packets);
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
/// (T.800 A.7.2: PLM, the packets' lengths in the main header, which the
/// decoder does not need, is read past -- it was refused as a marker this
/// decoder does not know; one cut by the data's end is truncated.)
#[test]
fn a_packet_length_marker_in_the_main_header_is_read_past() {
    let parts = Parts {
        main: vec![0xFF, 0x57, 0x00, 0x04, 0x00, 0x01],
        ..Parts::default()
    };
    assert_mid_grey(&parts);
    let data = codestream(&parts);
    let plm = data
        .windows(2)
        .position(|pair| pair == [0xFF, 0x57])
        .expect("the PLM is there");
    assert_eq!(
        decode(&data[..plm + 5]),
        Err(Error::Truncated("inside a PLM marker segment"))
    );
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

/// `data` read and decoded: its samples and whether the decode is
/// complete.
fn decode_whole(data: &[u8]) -> Result<(Vec<u8>, bool), Error> {
    let budget = unlimited();
    let image = Image::read(data, &Settings::default(), &budget)?;
    let decoded = image.decode(&budget)?;
    Ok((decoded.samples().to_vec(), decoded.complete()))
}

/// One sample of 31 bits whose code-block's sub-band states the bit-planes
/// `Sqcd` (T.800 Table A.28: its guard bits) and an exponent of 31 give
/// (equation E-2: guard bits + 31 - 1), and whose one packet `packet`
/// holds: its header, then two bytes of a codeword whose clean-up pass
/// makes the sample significant and positive in the top bit-plane it uses.
fn top_bit_plane(sqcd: u8, packet: &[u8]) -> Parts {
    let mut packets = packet.to_vec();
    packets.extend_from_slice(&[0x00, 0x00]);
    Parts {
        width: 1,
        height: 1,
        depth: 30,
        quantisation: vec![0xFF, 0x5C, 0x00, 0x04, sqcd, 31 << 3],
        packets: Some(packets),
        ..Parts::default()
    }
}

/// The header of a packet including the one code-block with `zero`
/// bit-planes missing, one coding pass and a segment of two bytes (T.800
/// B.10), its bits from the first: 1 (not empty), 1 (included), the zero
/// bit-planes' tag tree -- `zero` zeros, then a one --, 0 (one pass), 0
/// (Lblock stays 3), 010 (two bytes); padded with zeros to a byte.
fn packet_header(zero: usize) -> Vec<u8> {
    let mut bits: Vec<u8> = vec![1, 1];
    bits.extend(std::iter::repeat_n(0, zero));
    bits.extend([1, 0, 0, 0, 1, 0]);
    bits.chunks(8)
        .map(|chunk| {
            chunk
                .iter()
                .enumerate()
                .fold(0_u8, |byte, (place, bit)| byte | (bit << (7 - place)))
        })
        .collect()
}

/// Verifies: REQ-PDF-19, REQ-PDF-25. Technique: boundary. Oracle:
/// specification (T.800 equation E-2 as hayro-jpeg2000 pull request 2209
/// cites it: a
/// coefficient holds 31 bits of magnitude beside its sign; the base
/// decoded the 32-plane block to 128, its top bit in the sign, where the
/// 31-plane twin gives 255 -- j2k-1.log). A code-block using 31 bit-planes
/// decodes its top bit to the sample's top value; one using 32 is refused;
/// one whose sub-band states 32, or 33, but which has one, or two, zero
/// bit-planes uses 31 and decodes as the first.
#[test]
fn a_code_block_using_more_than_31_bit_planes_is_refused() {
    assert_eq!(packet_header(0), [0b1110_0010]);
    let whole = Ok((vec![255], true));
    let thirty_one = top_bit_plane(1 << 5, &packet_header(0));
    assert_eq!(decode_whole(&codestream(&thirty_one)), whole);
    let thirty_two = top_bit_plane(2 << 5, &packet_header(0));
    assert_eq!(
        decode_whole(&codestream(&thirty_two)),
        Err(Error::TooManyBitplanes)
    );
    for (guard_bits, zero) in [(2, 1), (3, 2)] {
        let stated = top_bit_plane(guard_bits << 5, &packet_header(zero));
        assert_eq!(decode_whole(&codestream(&stated)), whole, "{guard_bits}");
    }
}

/// A codestream of `layers` quality layers whose tile-part holds an empty
/// packet for each of the first `packets` of them.
fn layered(layers: u16, packets: usize) -> Vec<u8> {
    codestream(&Parts {
        layers,
        packets: Some(vec![0x00; packets]),
        ..Parts::default()
    })
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: specification
/// (T.800 Table A.14: a coding style states 1 to 65,535 layers; `OpenJPEG`
/// reads 33 and 40 where this decoder refused more than 32 as a broken
/// COD -- archreview-r103 strand Q2, run 3). 32, 33 and 65,535 layers,
/// each with its every packet, decode whole; no layer is a COD that says
/// what cannot be.
#[test]
fn every_count_of_quality_layers_t800_allows_is_decoded() {
    for layers in [1, 32, 33, 65_535] {
        let packets = usize::from(layers);
        assert_eq!(
            decode_whole(&layered(layers, packets)),
            Ok((vec![128; 15], true)),
            "{layers}"
        );
    }
    assert_eq!(
        decode_whole(&layered(0, 1)),
        Err(Error::BrokenMarker("COD"))
    );
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification
/// (REQ-PDF-18: a unit a packet and one a code-block, and one per 1,024
/// places of a progression's space). 65,535 layers of an empty packet
/// each cost a unit a packet read and 63 for the walk of the progression's
/// space, 62 more than one layer's; stated but not in the data, they cost
/// the walk alone -- no unit for a layer the data do not hold. A packet
/// that is not empty visits the one code-block, a unit more each: 1 (not
/// empty), then 0, which raises the inclusion tag tree past the layer.
#[test]
fn quality_layers_cost_a_unit_a_packet_read_and_none_unread() {
    let one = work_spent(&layered(1, 1));
    assert_eq!(work_spent(&layered(65_535, 65_535)) - one, 65_534 + 62);
    assert_eq!(work_spent(&layered(65_535, 1)) - one, 62);
    let (_, complete) = decode_whole(&layered(65_535, 1)).expect("the stream decodes");
    assert!(!complete, "the packets of 65,534 layers are missing");
    let visiting = codestream(&Parts {
        layers: 65_535,
        packets: Some(vec![0x80; 65_535]),
        ..Parts::default()
    });
    assert_eq!(
        decode_whole(&visiting),
        Ok((vec![128; 15], true)),
        "no code-block is included"
    );
    assert_eq!(
        work_spent(&visiting) - work_spent(&layered(65_535, 65_535)),
        65_535
    );
}

/// A codestream of `side` by `side` samples in code-blocks of 4 by 4, all
/// in one precinct, and `layers` layers whose packets are each `packet`.
fn code_blocks_of_four(side: u32, layers: u16, packet: u8) -> Vec<u8> {
    codestream(&Parts {
        width: side,
        height: side,
        code_block: 0,
        layers,
        packets: Some(vec![packet; usize::from(layers)]),
        ..Parts::default()
    })
}

/// Verifies: REQ-PDF-18, REQ-PDF-25. Technique: boundary. Oracle:
/// specification (REQ-PDF-18: at least a unit per code-block; T.800
/// B.10.4: a code-block not yet included reads no bit of the inclusion
/// tag tree once the root's value passes the layer). Packets of the
/// byte 0x80 -- 1 (not empty), 0 (the root past the layer) -- visit each
/// of 4,096 code-blocks for one byte: each costs a unit per code-block
/// more than an empty packet, where the base spent one per 1,024. The
/// review's case -- 65,536 code-blocks, 65,535 such packets, about 2^32
/// visits for 64 KiB -- is stopped by the 2^20 units of work of the fuzz
/// targets' budget within 16 packets, its bytes unbounded (the fuzz
/// targets' 16 MiB stop it before), where the base spent 64 units a
/// packet and went on for some 2^30 visits.
#[test]
fn each_packet_costs_a_unit_per_code_block_it_visits() {
    let visited = work_spent(&code_blocks_of_four(256, 64, 0x80));
    let empty = work_spent(&code_blocks_of_four(256, 64, 0x00));
    assert_eq!(visited - empty, 64 * 4_096);
    let data = code_blocks_of_four(1_024, 65_535, 0x80);
    let budget = Budget::new(Limits {
        bytes: u64::MAX,
        work: 1 << 20,
    });
    let decoded = Image::read(&data, &Settings::default(), &budget)
        .and_then(|image| image.decode(&budget).map(|decoded| decoded.complete()));
    assert!(
        matches!(
            decoded,
            Err(Error::Stopped(Stop::Exhausted(Exhausted {
                resource: Resource::Work,
                ..
            })))
        ),
        "{decoded:?}"
    );
}

/// Verifies: REQ-PDF-19. Technique: boundary. Oracle: specification
/// (T.800 Table A.11 allows 38 bits a sample; this decoder holds 31, as
/// `OpenJPEG` does -- a stated subset). 31 bits decode; 32 and 38 are
/// refused as unsupported; 39, which no Ssiz states, is a SIZ that says
/// what cannot be.
#[test]
fn a_precision_past_31_bits_is_unsupported() {
    let precision = |bits: u8| {
        decode(&codestream(&Parts {
            depth: bits - 1,
            ..Parts::default()
        }))
        .map(|(width, height, channels, _)| (width, height, channels))
    };
    assert_eq!(precision(31), Ok((5, 3, 1)));
    assert_eq!(precision(32), Err(Error::UnsupportedPrecision));
    assert_eq!(precision(38), Err(Error::UnsupportedPrecision));
    assert_eq!(precision(39), Err(Error::BrokenMarker("SIZ")));
    // A component of 32 bits before one of 40, which no Ssiz states: the
    // segment is broken, whatever comes first.
    let mut mixed = codestream(&Parts {
        components: 2,
        ..Parts::default()
    });
    mixed[42] = 31;
    mixed[45] = 39;
    assert_eq!(decode(&mixed), Err(Error::BrokenMarker("SIZ")));
}

/// Verifies: REQ-PDF-19, REQ-PDF-25. Technique: boundary. Oracle:
/// specification (T.800 A.5.1: SIZ's fields are Lsiz's bytes). A SIZ whose
/// Lsiz is 2, its data present, says what cannot be where its eight sizes
/// or its Csiz run past the data -- not a cut, since the data hold what
/// Lsiz states.
#[test]
fn a_siz_shorter_than_its_fields_is_broken() {
    let whole = codestream(&Parts::default());
    let mut short = whole[..4].to_vec();
    short.extend_from_slice(&[0x00, 0x02]);
    short.extend_from_slice(&whole[6..]);
    for end in [20, 40] {
        assert_eq!(
            decode(&short[..end]),
            Err(Error::BrokenMarker("SIZ")),
            "{end}"
        );
    }
}

/// Verifies: REQ-PDF-25. Technique: boundary. Oracle: specification
/// (T.800 Table B.4: a packet adds at most 164 coding passes to a
/// code-block). Two layers adding 164 passes each sum to 328, past the
/// 255 a code-block's count holds: the decode is refused by that bound's
/// name; the first alone decodes whole. The headers, bit by bit with the stuffed 0 after each
/// 0xFF (B.10.1): 1 (not empty), 1 (included), 1 (no zero bit-plane),
/// nine ones and 127 (164 passes), 0 (Lblock 3), and ten bits of length
/// 1; then 1, 1 (included again), 164 passes and 0.
#[test]
fn coding_passes_past_255_in_sum_are_refused_by_name() {
    let first = [0xFF, 0x7F, 0xF0, 0x02, 0x00];
    let parts = |layers: u16, packets: &[u8]| Parts {
        layers,
        packets: Some(packets.to_vec()),
        ..Parts::default()
    };
    let (samples, complete) = decode_whole(&codestream(&parts(1, &first))).expect("one layer");
    assert_eq!((samples.len(), complete), (15, true));
    let mut both = first.to_vec();
    both.extend_from_slice(&[0xFF, 0x7F, 0xE0]);
    assert_eq!(
        decode_whole(&codestream(&parts(2, &both))),
        Err(Error::TooManyCodingPasses)
    );
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification
/// (REQ-PDF-18: the read spends a unit per box). Two units of work: the
/// JP2 header box takes one and its image header box another, so the read
/// stops inside the header box -- as the budget's stop, never as a box
/// cut short.
#[test]
fn a_stop_inside_the_jp2_header_box_is_the_budget_s() {
    let parts = Parts::default();
    let file = jp2(&codestream(&parts), &parts, Some(17));
    let budget = Budget::new(Limits {
        bytes: u64::MAX,
        work: 2,
    });
    assert!(matches!(
        Image::read(&file, &Settings::default(), &budget).map(|image| image.width()),
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Work,
            ..
        })))
    ));
}

/// A JP2 file of `codestream` whose header box holds `children` alone.
fn jp2_of_children(codestream: &[u8], children: &[u8]) -> Vec<u8> {
    let mut data = jp2_box(*b"jP  ", &[0x0D, 0x0A, 0x87, 0x0A]);
    data.extend(jp2_box(*b"ftyp", b"jp2 \x00\x00\x00\x00jp2 "));
    data.extend(jp2_box(*b"jp2h", children));
    data.extend(jp2_box(*b"jp2c", codestream));
    data
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: specification
/// (T.800 I.4: a box is its length, type and contents). In a whole JP2
/// header box, a child whose header passes the header box's end, a colour
/// specification of one byte, and one whose length passes the header box's
/// end, are boxes that say what cannot be -- not data cut short, since the
/// file goes on.
#[test]
fn a_broken_child_of_a_whole_jp2_header_box_is_broken() {
    let data = codestream(&Parts::default());
    let cut_header = jp2_of_children(&data, &[0x00, 0x00, 0x00]);
    assert_eq!(decode(&cut_header), Err(Error::BrokenBox));
    let short_colour = jp2_of_children(&data, &jp2_box(*b"colr", &[1]));
    assert_eq!(decode(&short_colour), Err(Error::BrokenBox));
    let long_colour = jp2_of_children(&data, &[0, 0, 0, 100, b'c', b'o', b'l', b'r', 1]);
    assert_eq!(decode(&long_colour), Err(Error::BrokenBox));
}
