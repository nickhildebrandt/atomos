// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The JPEG 2000 decoder held to OpenJPEG's (decision 0254,
//! REQ-PDF-154): the crate's own streams decoded by `opj_decompress` to
//! the samples the crate decodes them to, and codestreams `opj_compress`
//! writes of pictures the test draws -- reversible and irreversible, of
//! one to four components, tiled or not, in every progression order, of
//! several layers, with SOP and EPH markers -- decoded by both, at the
//! full resolution and at a reduced one: equal sample for sample where the
//! coding is reversible, and within a stated error where it is not
//! (`IRREVERSIBLE_PEAK`, `IRREVERSIBLE_MEAN_SQUARE`). OpenJPEG is
//! Debian's, pinned (decision 0077), and independent of the crate's
//! origin, hayro-jpeg2000.
//!
//! `opj_decompress` writes each component as a PGX file -- its sign,
//! precision and size in its header -- with OpenJPEG's own colour steps
//! done first; a component is brought to 8 bits as the crate brings it
//! (`Image::decode`: shifted by half its range where signed, scaled by
//! 255 over its largest value). A stream whose colour the two decoders
//! convert otherwise is named with the reason.

mod common;

use std::path::Path;

use atomos_jpeg2000::{Image, Settings};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

use common::unlimited;

/// The largest difference of a sample of an irreversibly coded component
/// from OpenJPEG's, in 8-bit steps. The bound is this block's own, not
/// T.803's: T.803's tolerances for irreversibly coded (9/7) codestreams
/// could not be read here and are still to be checked against it. Its
/// reason: the two decoders compute the 9/7 transform in floating point,
/// in different orders, and round at different steps, so a sample may
/// part by a rounding step of the transform and one of the
/// dequantisation. Run with `ATOMOS_PROPTEST_CASES=1500`, the property
/// below drew 777 irreversible codings, of which 110 parted, none by more
/// than 1; the crate's irreversibly coded fixtures part by at most 1.
const IRREVERSIBLE_PEAK: u8 = 2;

/// The largest mean squared error of an irreversibly coded component
/// against OpenJPEG's, in 8-bit steps squared: half of 1, the error of a
/// component whose every sample parts by one step -- about every other
/// sample may part by one, fewer where some part by two. As
/// `IRREVERSIBLE_PEAK`, this block's own and to be checked against
/// T.803's. In the same run, the largest was 0.063; on the crate's
/// irreversibly coded fixtures 0.008, on its sYCC ones, which the colour
/// step parts, 0.487.
const IRREVERSIBLE_MEAN_SQUARE: f64 = 0.5;

/// A place of the test's own (§5d rule 31).
fn place() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-jpeg2000-openjpeg-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// OpenJPEG's `program`, Debian's pinned (decision 0077), run in `place`
/// with `arguments`: whether it succeeded, and what it said.
fn openjpeg(program: &str, place: &Path, arguments: &[&str]) -> (bool, String) {
    let words = atomos_testkit_oracles::oracle::words(program);
    let output = Run::new(&words[0])
        .args(&words[1..])
        .args(arguments)
        .current_dir(place)
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{program} {arguments:?}: {}", atomos_error::said(&error)));
    (
        output.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

/// A component as `opj_decompress` writes it: its width, height,
/// precision and sign, and its samples.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Component {
    /// Its width.
    width: usize,
    /// Its height.
    height: usize,
    /// Its bits.
    precision: u32,
    /// Whether its samples are signed.
    signed: bool,
    /// Its samples, row by row.
    samples: Vec<i64>,
}

/// The component of the PGX file `bytes` (OpenJPEG's own format: `PG`,
/// the byte order, the sign, the precision, the width and the height,
/// then each sample in the fewest whole bytes its precision fills).
fn pgx(bytes: &[u8]) -> Component {
    let end = bytes
        .iter()
        .position(|&byte| byte == b'\n')
        .expect("a PGX header");
    let header = String::from_utf8_lossy(&bytes[..end])
        .replace('+', " + ")
        .replace('-', " - ");
    let fields: Vec<&str> = header.split_whitespace().collect();
    let [_, order, sign, precision, width, height] = fields[..] else {
        panic!("a PGX header of six fields: {header}");
    };
    let number = |field: &str| field.parse::<usize>().expect("a PGX number");
    let (precision, width, height) = (number(precision), number(width), number(height));
    let signed = sign == "-";
    let size = precision.div_ceil(8).next_power_of_two();
    let samples = bytes[end + 1..]
        .chunks_exact(size)
        .take(width * height)
        .map(|chunk| {
            let mut value = 0_u32;
            for index in 0..size {
                let byte = if order == "ML" {
                    chunk[index]
                } else {
                    chunk[size - 1 - index]
                };
                value = (value << 8) | u32::from(byte);
            }
            let bits = 8 * size;
            if signed && value >> (bits - 1) != 0 {
                i64::from(value) - (1_i64 << bits)
            } else {
                i64::from(value)
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(samples.len(), width * height, "a PGX file's samples");
    Component {
        width,
        height,
        precision: u32::try_from(precision).expect("a precision fits"),
        signed,
        samples,
    }
}

/// `input` decoded by `opj_decompress` at the full resolution or `reduced`
/// levels below it: its components, or what it said where it refused.
fn decoded_by_openjpeg(place: &Path, input: &Path, reduced: u8) -> Result<Vec<Component>, String> {
    let output = place.join("decoded.pgx");
    let reduce = reduced.to_string();
    let mut arguments = vec![
        "-i".to_owned(),
        input.to_string_lossy().into_owned(),
        "-o".to_owned(),
        output.to_string_lossy().into_owned(),
    ];
    if reduced > 0 {
        arguments.extend(["-r".to_owned(), reduce]);
    }
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let (decoded, said) = openjpeg("opj_decompress", place, &arguments);
    let mut components = Vec::new();
    for index in 0.. {
        let path = place.join(format!("decoded_{index}.pgx"));
        let Ok(bytes) = std::fs::read(&path) else {
            break;
        };
        components.push(pgx(&bytes));
        std::fs::remove_file(&path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    if decoded && !components.is_empty() {
        Ok(components)
    } else {
        Err(said)
    }
}

/// A component's sample brought to 8 bits as the crate brings it
/// (`Image::decode`): shifted up by half its range where signed, scaled
/// by 255 over its largest value, rounded and held to 0 to 255.
fn eight_bits(sample: i64, component: &Component) -> u8 {
    let offset = if component.signed {
        f64::from(1_u32 << (component.precision - 1))
    } else {
        0.0
    };
    let largest = f64::from(u32::MAX >> (32 - component.precision));
    #[expect(
        clippy::cast_precision_loss,
        reason = "a sample of at most 38 bits (T.800 A.5.1) is exact in a double"
    )]
    let sample = sample as f64;
    let scaled = ((sample + offset) * 255.0 / largest).round();
    // Held to 0 to 255 before it is cast.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the value is held to 0 to 255 first"
    )]
    let byte = scaled.clamp(0.0, 255.0) as u8;
    byte
}

/// How OpenJPEG's decode of a stream stands to the crate's.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Reading {
    /// Every sample of every channel equal.
    Equal,
    /// The same channels, each within the irreversible coding's bounds:
    /// the largest difference of a sample and the largest mean squared
    /// error of a channel.
    Within(u8, f64),
    /// The same channels, some beyond them: the largest difference and
    /// mean squared error as `Within`.
    Beyond(u8, f64),
    /// Channels of other counts or sizes: the crate's width, height and
    /// channels, and OpenJPEG's smallest component's width and height and
    /// its count of components.
    Shaped([usize; 3], [usize; 3]),
    /// The crate decodes it, OpenJPEG refuses it.
    OursAlone,
    /// OpenJPEG decodes it, the crate refuses it.
    TheirsAlone,
    /// Both refuse it.
    Neither,
}

/// The crate's decode of `data` with `settings`: its width, height,
/// channels and samples, or its refusal.
fn ours(data: &[u8], settings: &Settings) -> Result<(usize, usize, usize, Vec<u8>), String> {
    let budget = unlimited();
    let said = |error: atomos_jpeg2000::Error| atomos_error::said(&error);
    let image = Image::read(data, settings, &budget).map_err(said)?;
    let decoded = image.decode(&budget).map_err(said)?;
    let size = |value: u32| usize::try_from(value).expect("a size fits");
    Ok((
        size(decoded.width()),
        size(decoded.height()),
        decoded.channels(),
        decoded.samples().to_vec(),
    ))
}

/// How `theirs` stands to `ours`.
fn reading(
    ours: &Result<(usize, usize, usize, Vec<u8>), String>,
    theirs: &Result<Vec<Component>, String>,
) -> Reading {
    let (ours, theirs) = match (ours, theirs) {
        (Ok(ours), Ok(theirs)) => (ours, theirs),
        (Ok(_), Err(_)) => return Reading::OursAlone,
        (Err(_), Ok(_)) => return Reading::TheirsAlone,
        (Err(_), Err(_)) => return Reading::Neither,
    };
    let (width, height, channels, samples) = ours;
    if theirs.len() != *channels
        || theirs
            .iter()
            .any(|component| (component.width, component.height) != (*width, *height))
    {
        let smallest = |side: fn(&Component) -> usize| theirs.iter().map(side).min();
        return Reading::Shaped(
            [*width, *height, *channels],
            [
                smallest(|component| component.width).unwrap_or(0),
                smallest(|component| component.height).unwrap_or(0),
                theirs.len(),
            ],
        );
    }
    let (mut peak, mut mean_square) = (0_u8, 0.0_f64);
    for (channel, component) in theirs.iter().enumerate() {
        let mut squares = 0_u64;
        for (index, sample) in component.samples.iter().enumerate() {
            let difference =
                samples[index * channels + channel].abs_diff(eight_bits(*sample, component));
            peak = peak.max(difference);
            squares += u64::from(difference) * u64::from(difference);
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "a sum of squares of a picture of the tests is far below 2^52"
        )]
        let mean = squares as f64 / (width * height).max(1) as f64;
        mean_square = mean_square.max(mean);
    }
    // To four places, as `READ_OTHERWISE` holds it.
    let mean_square = (mean_square * 10_000.0).round() / 10_000.0;
    if peak == 0 {
        Reading::Equal
    } else if peak <= IRREVERSIBLE_PEAK && mean_square <= IRREVERSIBLE_MEAN_SQUARE {
        Reading::Within(peak, mean_square)
    } else {
        Reading::Beyond(peak, mean_square)
    }
}

/// Why a stream coded irreversibly differs.
const IRREVERSIBLE: &str = "coded irreversibly (9/7): within the stated error";

/// Why a stream of subsampled components is shaped otherwise.
const SUBSAMPLED: &str = "a component subsampled: the crate brings every component to the \
     image's grid, as PDF takes a sample of each a pixel; opj_decompress writes each at its own size";

/// Why a damaged or cut stream is the crate's alone.
const LENIENT: &str = "damaged or cut: the crate decodes what the data hold, as PDF readers \
     do; opj_decompress refuses it without -allow-partial";

/// Why an sYCC stream differs.
const SYCC: &str = "sYCC: both turn it to RGB by the same matrix, and no sample parts by \
     more than 1, but nearly every other one by 1, the mean squared error about 0.5: the \
     mark of one decoder cutting its result off where the other rounds it; free by the \
     standard: turning sYCC into RGB is the JP2 reader's colour step (T.800 I.5.3.3, value 18, \
     names the space by IEC 61966-2-1 Amd. 1), and T.803 G.4.3 (Table G.1) allows a reader's \
     sRGB a peak error of 4 against the reference";

/// The crate's streams OpenJPEG 2.5.3 reads otherwise -- `(stream,
/// reading, why)` -- every other stream equal sample for sample. Each is
/// held to its reading and its figures: a reading that changes on either
/// side fails, and asks for its reason to be read again.
const READ_OTHERWISE: &[(&str, Reading, &str)] = &[
    (
        "codestream_coc_wavelet_per_component",
        Reading::Within(1, 0.0014),
        IRREVERSIBLE,
    ),
    (
        "codestream_components_5_subsampled",
        Reading::Shaped([128, 96, 5], [64, 48, 5]),
        SUBSAMPLED,
    ),
    (
        "codestream_subsampling_1x2",
        Reading::Shaped([128, 96, 2], [128, 48, 2]),
        SUBSAMPLED,
    ),
    (
        "codestream_subsampling_2x1",
        Reading::Shaped([128, 96, 2], [64, 96, 2]),
        SUBSAMPLED,
    ),
    (
        "codestream_subsampling_2x2",
        Reading::Shaped([128, 96, 2], [64, 48, 2]),
        SUBSAMPLED,
    ),
    (
        "codestream_subsampling_4x1",
        Reading::Shaped([128, 96, 2], [32, 96, 2]),
        SUBSAMPLED,
    ),
    (
        "codestream_subsampling_4x4",
        Reading::Shaped([128, 96, 2], [32, 24, 2]),
        SUBSAMPLED,
    ),
    (
        "codestream_subsampling_odd_factors",
        Reading::Shaped([128, 96, 3], [10, 16, 3]),
        SUBSAMPLED,
    ),
    (
        "codestream_subsampling_per_component",
        Reading::Shaped([128, 96, 4], [64, 48, 4]),
        SUBSAMPLED,
    ),
    (
        "codestream_tall_narrow_subsampled_offset",
        Reading::Shaped([5, 96, 2], [2, 96, 2]),
        SUBSAMPLED,
    ),
    (
        "errors_jp2_invalid_codestream",
        Reading::Neither,
        "no codestream either reads",
    ),
    (
        "errors_palette_column_too_deep",
        Reading::Shaped([128, 96, 1], [128, 96, 3]),
        "a palette column deeper than 8 bits: the crate ignores the palette and gives the indices (its palette test); OpenJPEG gives other channels",
    ),
    (
        "errors_palette_empty_cmap",
        Reading::Neither,
        "a component mapping that maps nothing: refused by both",
    ),
    (
        "errors_too_few_exponents",
        Reading::TheirsAlone,
        "fewer quantisation exponents than sub-bands: the crate refuses what T.800 A.6.4 asks one a sub-band for, OpenJPEG takes the last for the rest",
    ),
    (
        "integration_cmyk",
        Reading::Shaped([128, 96, 4], [128, 96, 3]),
        "CMYK: the crate keeps four channels, as PDF's /DeviceCMYK takes them; opj_decompress turns CMYK to RGB",
    ),
    (
        "integration_cmyk_alpha",
        Reading::Shaped([128, 96, 5], [128, 96, 4]),
        "CMYK and alpha: as integration_cmyk",
    ),
    (
        "integration_colr_cielab",
        Reading::Beyond(205, 17627.3698),
        "CIELab: the crate brings the values to its Lab profile's ranges for the PDF engine's colour management; opj_decompress converts to sRGB through lcms2",
    ),
    (
        "integration_colr_cielab_16bit",
        Reading::Beyond(200, 17626.9241),
        "CIELab: as integration_colr_cielab",
    ),
    (
        "integration_colr_cielab_31bit",
        Reading::Beyond(77, 5929.0),
        "CIELab: as integration_colr_cielab",
    ),
    (
        "integration_colr_cielab_alpha",
        Reading::Beyond(53, 1323.9483),
        "CIELab: as integration_colr_cielab",
    ),
    (
        "integration_colr_cielab_signed",
        Reading::Beyond(202, 20046.9242),
        "CIELab: as integration_colr_cielab",
    ),
    (
        "integration_icc_gray",
        Reading::Shaped([128, 96, 1], [128, 96, 3]),
        "an ICC profile: the crate hands the samples on with the profile, opj_decompress applies it through lcms2",
    ),
    (
        "integration_icc_rgb",
        Reading::Beyond(137, 2543.3982),
        "an ICC profile: as integration_icc_gray",
    ),
    ("jp2_cdef_reversed_sycc", Reading::Within(1, 0.4853), SYCC),
    ("jp2_colr_first_wins", Reading::Within(1, 0.4853), SYCC),
    ("jp2_colr_sycc_420", Reading::Within(1, 0.4867), SYCC),
    ("jp2_colr_sycc_422", Reading::Beyond(1, 0.5142), SYCC),
    ("jp2_colr_sycc_444", Reading::Beyond(1, 0.5409), SYCC),
    (
        "jp2_colr_sycc_mixed_precision",
        Reading::Beyond(254, 24220.8793),
        "sYCC of mixed precisions: T.800 I.5.3.3 maps each channel by its own bit depth, d = Lmin + (Lmax - Lmin) x / (2^(BPC + 1) - 1), as the crate does before the matrix; OpenJPEG 2.5.3 parts from that by up to 254, beyond the peak error of 4 that T.803 G.4.3 allows a reader: OpenJPEG's reading",
    ),
    (
        "jp2_colr_sycc_signed_chroma",
        Reading::Beyond(233, 9412.2259),
        "sYCC with signed chroma: T.800 I.5.3.3 (value 18) uses sYCC with channels carrying unsigned values only: a stream outside the standard, free by it; the crate makes the chroma unsigned before the matrix, as every signed channel it converts",
    ),
    (
        "jp2_colr_ycck",
        Reading::Beyond(255, 11957.7675),
        "YCCK (T.801 Table M.25, value 13: CMYK's C, M and Y inverted and turned into YCbCr, K kept): the crate undoes it into CMYK, as PDF takes it; OpenJPEG's four channels are not CMYK's; free by the standard: what a reader makes of the colour space is its own colour step, which T.803 G.3 c) lets it take to its device's space",
    ),
    (
        "jp2_colr_ycck_signed_chroma",
        Reading::Beyond(255, 11957.7675),
        "YCCK: as jp2_colr_ycck",
    ),
    ("mct_ict", Reading::Within(1, 0.0017), IRREVERSIBLE),
    (
        "mct_raw_ycbcr_guess",
        Reading::Within(1, 0.4542),
        "a raw codestream of three components, chroma subsampled: the crate guesses sYCC and converts, as opj_decompress does, each by its own rounding",
    ),
    (
        "mct_tile_cod_wavelet",
        Reading::Within(1, 0.0007),
        IRREVERSIBLE,
    ),
    (
        "packets_components_256",
        Reading::TheirsAlone,
        "256 components: more channels than a colour space names, the PDF caller's bound",
    ),
    ("packets_invalid_stuff_bit", Reading::OursAlone, LENIENT),
    (
        "packets_poc_clamped_values",
        Reading::Beyond(255, 37998.0121),
        "its POC's CEpoc is 0, which the crate reads as 256, as T.800 Table A.32 says ('0 is interpreted as 256'), and OpenJPEG 2.5.3 as no component: OpenJPEG's reading; the test below rewrites it as 3 and OpenJPEG then decodes the crate's samples",
    ),
    (
        "packets_poc_main_header_tile_override",
        Reading::Beyond(255, 9248.0081),
        "tiles 0 and 3 have a POC of their own besides the main header's: the crate takes the tile's alone, as T.800 A.6.6 orders it ('Tile-part POC > Main POC'), OpenJPEG 2.5.3 the main header's progressions and the tile's after them: OpenJPEG's reading; the test below moves the main header's POC into the tiles without one and OpenJPEG then decodes the crate's samples",
    ),
    (
        "packets_poc_start_256",
        Reading::TheirsAlone,
        "256 components: as packets_components_256",
    ),
    (
        "packets_poc_subsampled",
        Reading::Shaped([128, 96, 3], [64, 48, 3]),
        SUBSAMPLED,
    ),
    (
        "quantization_irreversible",
        Reading::Within(1, 0.0016),
        IRREVERSIBLE,
    ),
    (
        "quantization_irreversible_12bit",
        Reading::Within(1, 0.0081),
        IRREVERSIBLE,
    ),
    (
        "quantization_irreversible_16bit",
        Reading::Within(1, 0.0022),
        IRREVERSIBLE,
    ),
    (
        "quantization_irreversible_offset_large",
        Reading::Within(1, 0.0011),
        IRREVERSIBLE,
    ),
    (
        "quantization_irreversible_rate",
        Reading::Within(1, 0.0012),
        IRREVERSIBLE,
    ),
    (
        "quantization_irreversible_tiles_offset",
        Reading::Within(1, 0.0007),
        IRREVERSIBLE,
    ),
    (
        "quantization_lossy_layers",
        Reading::Within(1, 0.0015),
        IRREVERSIBLE,
    ),
    (
        "quantization_scalar_derived",
        Reading::Within(1, 0.0007),
        IRREVERSIBLE,
    ),
    ("roi_irreversible", Reading::Within(1, 0.0017), IRREVERSIBLE),
    ("tile_parts_garbage_before_eoc", Reading::OursAlone, LENIENT),
    ("tile_parts_index_overflow", Reading::OursAlone, LENIENT),
    ("tile_parts_missing_eoc", Reading::OursAlone, LENIENT),
    ("tile_parts_sot_only_tile_part", Reading::OursAlone, LENIENT),
    ("tile_parts_truncated_end", Reading::OursAlone, LENIENT),
    (
        "tile_parts_truncated_in_packet_body",
        Reading::OursAlone,
        LENIENT,
    ),
    (
        "tile_parts_truncated_in_packet_header",
        Reading::OursAlone,
        LENIENT,
    ),
    ("tile_parts_truncated_layers", Reading::OursAlone, LENIENT),
    (
        "wavelet_reduced_precinct_limited",
        Reading::Shaped([8, 12, 2], [2, 12, 2]),
        SUBSAMPLED,
    ),
];

/// Verifies: REQ-PDF-154, REQ-PDF-19. Technique: differential, partition.
/// Oracle: reference -- OpenJPEG's `opj_decompress`, Debian's pinned
/// (decision 0077): every stream of the crate decoded to the samples the
/// crate decodes it to, but those `READ_OTHERWISE` names, each read as it
/// says.
#[test]
#[ignore = "an oracle: needs the pinned opj_decompress, and unshare, and the mechanism stage runs it"]
fn openjpeg_decodes_the_crate_s_streams_to_its_samples_but_the_named() {
    let place = place();
    let streams = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/streams");
    let mut names: Vec<_> = std::fs::read_dir(&streams)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| {
            Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "j2k" || extension == "jp2")
        })
        .collect();
    names.sort();
    let (mut found, mut unexpected) = (Vec::new(), Vec::new());
    for name in &names {
        let path = streams.join(name);
        let data =
            std::fs::read(&path).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let ours = ours(&data, &Settings::default());
        let theirs = decoded_by_openjpeg(place.path(), &path, 0);
        let stem = name.trim_end_matches(".j2k").trim_end_matches(".jp2");
        let found_reading = reading(&ours, &theirs);
        let wanted = READ_OTHERWISE
            .iter()
            .find(|(listed, _, _)| *listed == stem)
            .map_or(Reading::Equal, |(_, wanted, _)| *wanted);
        if found_reading != Reading::Equal {
            found.push(format!("(\"{stem}\", Reading::{found_reading:?}),"));
        }
        if found_reading != wanted {
            unexpected.push(format!(
                "{stem}: {wanted:?} expected, {found_reading:?} found"
            ));
        }
    }
    let unknown: Vec<&str> = READ_OTHERWISE
        .iter()
        .map(|(name, _, _)| *name)
        .filter(|name| {
            !names.iter().any(|stream| {
                Path::new(stream)
                    .file_stem()
                    .is_some_and(|stem| stem == *name)
            })
        })
        .collect();
    assert!(
        unexpected.is_empty() && unknown.is_empty(),
        "{}\nno such stream: {unknown:?}\nevery reading that is not equal:\n{}",
        unexpected.join("\n"),
        found.join("\n")
    );
}

/// A codestream for `opj_compress` to write: the picture, and how it is
/// coded.
#[derive(Debug, Clone)]
struct Coding {
    /// The picture's width.
    width: u32,
    /// Its height.
    height: u32,
    /// Its components.
    components: u32,
    /// Its samples, a component after another, each row by row.
    samples: Vec<u8>,
    /// The resolutions: one more than the decomposition levels.
    resolutions: u32,
    /// The code-block's width and height, as powers of two.
    block: (u32, u32),
    /// The progression order.
    order: &'static str,
    /// The quality layers.
    layers: u32,
    /// The tiles' width and height, where the picture is tiled.
    tiles: Option<(u32, u32)>,
    /// Whether each packet starts with an SOP marker and its header ends
    /// with an EPH marker.
    markers: (bool, bool),
    /// The compression ratio of the last layer, where the coding is
    /// irreversible (9/7); none for the reversible (5/3) and lossless.
    irreversible: Option<u32>,
    /// The resolution levels the decode discards.
    reduced: u32,
}

impl Coding {
    /// `opj_compress`'s arguments that write it from `input` to `output`.
    fn arguments(&self, input: &str, output: &str) -> Vec<String> {
        let mut arguments = vec![
            "-i".to_owned(),
            input.to_owned(),
            "-o".to_owned(),
            output.to_owned(),
            "-F".to_owned(),
            format!("{},{},{},8,u", self.width, self.height, self.components),
            "-n".to_owned(),
            self.resolutions.to_string(),
            "-b".to_owned(),
            format!("{},{}", 1 << self.block.0, 1 << self.block.1),
            "-p".to_owned(),
            self.order.to_owned(),
        ];
        // Each layer twice the compression ratio of the next, the last at
        // the coding's own: lossless, ratio 1, where it is reversible.
        let rates: Vec<String> = (0..self.layers)
            .map(|layer| {
                let above = self.layers - 1 - layer;
                match self.irreversible {
                    Some(last) => last << above,
                    None if above == 0 => 1,
                    None => 2 << above,
                }
                .to_string()
            })
            .collect();
        arguments.extend(["-r".to_owned(), rates.join(",")]);
        if self.irreversible.is_some() {
            arguments.push("-I".to_owned());
        }
        if let Some((width, height)) = self.tiles {
            arguments.extend(["-t".to_owned(), format!("{width},{height}")]);
        }
        if self.markers.0 {
            arguments.push("-SOP".to_owned());
        }
        if self.markers.1 {
            arguments.push("-EPH".to_owned());
        }
        arguments
    }
}

/// The resolutions `opj_compress` allows a picture or tile of `width` by
/// `height`, at most six: as many as halve its smaller side to a pixel.
fn resolutions_of(width: u32, height: u32) -> u32 {
    (width.min(height).ilog2() + 1).min(6)
}

/// The smaller side of the smallest tile of a picture of `width` by
/// `height` in tiles of `tiles`: a full one's, or the last column's or
/// row's where the picture leaves it narrower. OpenJPEG's irreversible
/// encoder aborts on a tile with more resolutions than this side halves
/// to a pixel ("dn + sn > 1", dwt.c).
fn smallest_side(width: u32, height: u32, (across, down): (u32, u32)) -> (u32, u32) {
    let last = |side: u32, tile: u32| match side % tile {
        0 => tile,
        rest => rest,
    };
    (last(width, across), last(height, down))
}

/// Codestreams to write: pictures of 8 to 96 pixels a side, of one to four
/// components -- smooth gradients with a little noise or noise alone --
/// coded reversibly or not, in one of the five progression orders, of one
/// to four layers, with code-blocks of 4 to 64 a side, tiled or not, with
/// or without SOP and EPH markers, decoded at the full resolution or a
/// reduced one.
fn codings() -> impl Strategy<Value = Coding> {
    (8..=96_u32, 8..=96_u32, 1..=4_u32)
        .prop_flat_map(|(width, height, components)| {
            let count = usize::try_from(width * height * components).expect("a count fits");
            (
                Just((width, height, components)),
                prop::collection::vec(any::<u8>(), count),
                (0..=255_u8, 0..=8_u32, 0..=8_u32),
                prop::option::of((8..=width, 8..=height)),
                (0..6_u32, 2..=6_u32, 2..=6_u32),
                prop::sample::select(vec!["LRCP", "RLCP", "RPCL", "PCRL", "CPRL"]),
                (1..=4_u32, any::<(bool, bool)>()),
                (prop::option::of(4..=40_u32), any::<u32>()),
            )
        })
        .prop_map(
            |(
                (width, height, components),
                noise,
                (mask, across, down),
                tiles,
                (resolutions, block_width, block_height),
                order,
                (layers, markers),
                (irreversible, reduced),
            )| {
                // A gradient across and down each component, a little noise
                // over it -- the bits `mask` keeps of each random byte.
                let samples = noise
                    .iter()
                    .enumerate()
                    .map(|(index, noise)| {
                        let index = u32::try_from(index).expect("an index fits");
                        let (x, y, component) = (
                            index % width,
                            index / width % height,
                            index / (width * height),
                        );
                        let ramp = (x * across + y * down + component * 40) % 256;
                        u8::try_from(ramp).expect("below 256") ^ (noise & mask)
                    })
                    .collect();
                let (tile_width, tile_height) =
                    smallest_side(width, height, tiles.unwrap_or((width, height)));
                let resolutions = 1 + resolutions % resolutions_of(tile_width, tile_height);
                // A code-block holds 4,096 samples at most (T.800 A.6.1),
                // which sides of 4 to 64 keep.
                let block = (block_width, block_height);
                Coding {
                    width,
                    height,
                    components,
                    samples,
                    resolutions,
                    block,
                    order,
                    layers,
                    tiles,
                    markers,
                    irreversible,
                    reduced: reduced % resolutions,
                }
            },
        )
}

/// The codestream `coding` says, as `opj_compress` writes it from its
/// samples, in `place`; none where OpenJPEG's encoder cannot hold a
/// layer's packets -- their headers and SOP markers -- within the bytes
/// its compression ratio leaves, which it refuses ("remaining in output
/// buffer"): no codestream to decode. Any other refusal fails the test.
fn written_by_openjpeg(place: &Path, coding: &Coding) -> Option<Vec<u8>> {
    std::fs::write(place.join("drawn.raw"), &coding.samples)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let arguments = coding.arguments("drawn.raw", "coded.j2k");
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let (written, said) = openjpeg("opj_compress", place, &arguments);
    if !written && said.contains("remaining in output buffer") {
        return None;
    }
    assert!(written, "opj_compress {arguments:?}: {said}");
    Some(
        std::fs::read(place.join("coded.j2k"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-154, REQ-PDF-19, REQ-PDF-23. Technique:
    /// differential, property. Oracle: reference -- OpenJPEG's
    /// `opj_compress`, which writes the codestream, and `opj_decompress`,
    /// which decodes it at the same resolution, Debian's pinned (decision
    /// 0077): equal sample for sample where the coding is reversible,
    /// within `IRREVERSIBLE_PEAK` and `IRREVERSIBLE_MEAN_SQUARE` where it
    /// is not; and a reversible picture at its full resolution is the
    /// picture drawn.
    #[test]
    #[ignore = "an oracle: needs the pinned opj_compress and opj_decompress, and unshare, and the mechanism stage runs it"]
    fn codestreams_openjpeg_writes_decode_to_its_samples(coding in codings()) {
        let place = place();
        let data = written_by_openjpeg(place.path(), &coding);
        prop_assume!(data.is_some(), "opj_compress cannot write it");
        let data = data.unwrap_or_default();
        let reduced = u8::try_from(coding.reduced).expect("at most five levels");
        let size = |side: u32| side.div_ceil(1 << coding.reduced);
        let settings = Settings {
            resolve_palette_indices: true,
            target_size: Some((size(coding.width), size(coding.height))),
        };
        let ours = ours(&data, &settings);
        let theirs = decoded_by_openjpeg(place.path(), &place.path().join("coded.j2k"), reduced);
        let found = reading(&ours, &theirs);
        if coding.irreversible.is_some() {
            prop_assert!(matches!(found, Reading::Equal | Reading::Within(..)), "{found:?}");
        } else {
            prop_assert_eq!(found, Reading::Equal);
            if coding.reduced == 0 {
                let (_, _, channels, samples) = ours.clone().unwrap_or_else(|why| panic!("{why}"));
                let drawn: Vec<u8> = (0..samples.len())
                    .map(|index| {
                        let pixels = samples.len() / channels;
                        coding.samples[index % channels * pixels + index / channels]
                    })
                    .collect();
                prop_assert_eq!(samples, drawn);
            }
        }
    }
}

/// A marker segment of a codestream: where its marker starts, the
/// marker's second byte, and where the segment ends.
type Segment = (usize, u8, usize);

/// The marker segments of a codestream's main header, after SOC, and of
/// each tile-part's header, after its SOT, up to SOD: the main header's,
/// then each tile-part's place and its own (T.800 A.4).
fn headers(data: &[u8]) -> (Vec<Segment>, Vec<(usize, Vec<Segment>)>) {
    let length = |at: usize| usize::from(u16::from_be_bytes([data[at + 2], data[at + 3]]));
    let mut at = 2;
    let mut main = Vec::new();
    while data[at + 1] != 0x90 {
        main.push((at, data[at + 1], at + 2 + length(at)));
        at += 2 + length(at);
    }
    let mut parts = Vec::new();
    // Each tile-part's SOT names its length from its own first byte.
    while data[at..].starts_with(&[0xFF, 0x90]) {
        let part = usize::try_from(u32::from_be_bytes([
            data[at + 6],
            data[at + 7],
            data[at + 8],
            data[at + 9],
        ]))
        .expect("a length fits");
        // A Psot of 0 says the tile-part runs to the codestream's end
        // (T.800 A.4.2); none of the streams read here says it.
        assert_ne!(part, 0, "a tile-part of a stated length");
        let mut segments = Vec::new();
        let mut inner = at + 12;
        while data[inner + 1] != 0x93 {
            segments.push((inner, data[inner + 1], inner + 2 + length(inner)));
            inner += 2 + length(inner);
        }
        parts.push((at, segments));
        at += part;
    }
    (main, parts)
}

/// The second byte of the POC marker (T.800 A.6.6).
const POC: u8 = 0x5F;

/// `data` with the `CEpoc` of the first progression of its first tile-part's
/// POC marker segment -- one byte, as the image has fewer than 257
/// components -- set to `end`.
fn component_end_set(data: &[u8], end: u8) -> Vec<u8> {
    let (_, parts) = headers(data);
    let (start, _, _) = parts[0]
        .1
        .iter()
        .copied()
        .find(|(_, marker, _)| *marker == POC)
        .expect("a tile-part's POC");
    let mut changed = data.to_vec();
    // The marker, its length, RSpoc, CSpoc, two bytes of LYEpoc, REpoc.
    changed[start + 4 + 5] = end;
    changed
}

/// `data` with its main header's POC marker segment moved into the header
/// of every tile's first tile-part that has none of its own, each
/// tile-part's length grown by it (T.800 A.4.2).
fn main_poc_moved_into_the_tiles(data: &[u8]) -> Vec<u8> {
    let (main, parts) = headers(data);
    let (start, _, end) = main
        .iter()
        .copied()
        .find(|(_, marker, _)| *marker == POC)
        .expect("a main header's POC");
    // A TLM marker (0x55) would name the tile-parts' old lengths.
    assert!(
        !main.iter().any(|(_, marker, _)| *marker == 0x55),
        "no tile-part lengths to set again"
    );
    let poc = &data[start..end];
    let mut moved = data[..start].to_vec();
    moved.extend_from_slice(&data[end..parts[0].0]);
    let mut after = parts[0].0;
    for (at, segments) in &parts {
        let length = u32::from_be_bytes([data[at + 6], data[at + 7], data[at + 8], data[at + 9]]);
        after = at + usize::try_from(length).expect("a length fits");
        let mut part = data[*at..at + 12].to_vec();
        // TPsot 0: the tile's first tile-part, where a tile's POC is read.
        if data[at + 10] == 0 && !segments.iter().any(|(_, marker, _)| *marker == POC) {
            part.extend_from_slice(poc);
        }
        part.extend_from_slice(&data[at + 12..after]);
        let grown = u32::try_from(part.len()).expect("a length fits");
        part[6..10].copy_from_slice(&grown.to_be_bytes());
        moved.extend_from_slice(&part);
    }
    moved.extend_from_slice(&data[after..]);
    moved
}

/// A codestream said again another way.
type Rewrite = fn(&[u8]) -> Vec<u8>;

/// Verifies: REQ-PDF-154, REQ-PDF-19. Technique: differential. Oracle:
/// reference -- OpenJPEG's `opj_decompress`, Debian's pinned (decision
/// 0077). (The two progression changes `READ_OTHERWISE` names, each said
/// again in the form both decoders read alike -- the `CEpoc` of 0 written as
/// 3, the image's components; the main header's POC moved into each tile
/// that has none of its own -- decode in the crate to the samples the
/// stream as it is decodes to, and in OpenJPEG to the crate's samples: the
/// difference is that one field's reading.)
#[test]
#[ignore = "an oracle: needs the pinned opj_decompress, and unshare, and the mechanism stage runs it"]
fn the_progression_changes_openjpeg_reads_otherwise_it_reads_alike_once_said_plainly() {
    let place = place();
    let said_plainly: [(&str, Rewrite); 2] = [
        ("packets_poc_clamped_values", |data| {
            component_end_set(data, 3)
        }),
        (
            "packets_poc_main_header_tile_override",
            main_poc_moved_into_the_tiles,
        ),
    ];
    for (name, plainly) in said_plainly {
        let data = common::stream(name);
        let as_it_is = ours(&data, &Settings::default());
        let plain = plainly(&data);
        assert_ne!(plain, data, "{name}: said otherwise");
        assert_eq!(
            ours(&plain, &Settings::default()),
            as_it_is,
            "{name}: the crate reads both alike"
        );
        let path = place.path().join(format!("{name}.j2k"));
        std::fs::write(&path, &plain)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let theirs = decoded_by_openjpeg(place.path(), &path, 0);
        assert_eq!(reading(&as_it_is, &theirs), Reading::Equal, "{name}");
    }
}
