// SPDX-License-Identifier: GPL-3.0-or-later

//! The pictures the tests hand the helper, each made here by the test that
//! needs it, none of anybody's (rules R22.56):
//!
//! - JPEGs written by a baseline encoder of the tests' own -- a real
//!   forward DCT, the quantisation tables of ITU-T T.81's Annex K scaled
//!   to a quality as libjpeg scales them, chroma subsampled 4:2:0, every
//!   coefficient entropy-coded -- so that a decoder does a photo's work on
//!   them, the 24-megapixel picture of the first frame's budget among
//!   them; grey ones too; and EXIF and ICC segments put into them;
//! - PNGs of eight and sixteen bits, grey, grey and alpha, RGB and RGBA,
//!   their rows stored in uncompressed deflate blocks, and `iCCP`, `cICP`
//!   and `eXIf` chunks put into them; and black ones of any size, their
//!   rows deflated as one run of noughts;
//! - the broken forms of each.

use atomos_colour::MOST_PROFILE_BYTES;
use atomos_syscall_process::random::Seeded;

/// The colour of a photo-like picture of `width` by `height` at `x`, `y`:
/// a sky's gradient above a ground's, broad shapes, and noise of a few
/// steps drawn from `noise` -- every block of eight carries coefficients,
/// as a camera's do.
pub(crate) fn photo_pixel(x: u32, y: u32, width: u32, height: u32, noise: &mut Seeded) -> [u8; 3] {
    let (fx, fy) = (
        f64::from(x) / f64::from(width),
        f64::from(y) / f64::from(height),
    );
    let wave = (fx * 37.0).sin() * (fy * 23.0).cos() * 40.0;
    let base = if fy < 0.45 {
        [90.0 + 100.0 * fy, 140.0 + 80.0 * fy, 220.0 - 30.0 * fx]
    } else {
        [110.0 + 60.0 * fx, 90.0 + 50.0 * fy, 50.0 + 30.0 * fx]
    };
    let mut pixel = [0; 3];
    for (channel, value) in base.into_iter().enumerate() {
        let jitter = f64::from(noise.draw().to_be_bytes()[0]) / 255.0 * 24.0 - 12.0;
        #[expect(clippy::cast_possible_truncation, reason = "clamped to 0 to 255")]
        #[expect(clippy::cast_sign_loss, reason = "clamped to 0 to 255")]
        let sample = (value + wave + jitter).round().clamp(0.0, 255.0) as u8;
        pixel[channel] = sample;
    }
    pixel
}

/// The pixels of a photo-like picture, RGB, rows packed.
pub(crate) fn photo(width: u32, height: u32) -> Vec<u8> {
    let mut noise = Seeded::new(u64::from(width) << 32 | u64::from(height));
    let mut pixels = Vec::with_capacity(usize::try_from(width * height * 3).expect("a size"));
    for y in 0..height {
        for x in 0..width {
            pixels.extend(photo_pixel(x, y, width, height, &mut noise));
        }
    }
    pixels
}

// ---------------------------------------------------------------------------
// JPEG
// ---------------------------------------------------------------------------

/// The luminance quantisation table of T.81 Annex K.1, in natural order.
const LUMINANCE: [u16; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113,
    92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
];

/// The chrominance quantisation table of T.81 Annex K.1, in natural order.
const CHROMINANCE: [u16; 64] = [
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
];

/// The zigzag order: the natural index of each coefficient in turn.
const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

/// `table` scaled to `quality`, 1 to 100, as libjpeg's `jpeg_quality_scaling`
/// does, each step 1 to 255.
fn scaled(table: &[u16; 64], quality: u32) -> [u16; 64] {
    let factor = if quality < 50 {
        5000 / quality
    } else {
        200 - 2 * quality
    };
    table.map(|step| {
        let step = (u32::from(step) * factor + 50) / 100;
        u16::try_from(step.clamp(1, 255)).expect("a step")
    })
}

/// The JPEG segment of `marker` and `data`, appended to `jpeg`.
pub(crate) fn segment(jpeg: &mut Vec<u8>, marker: u8, data: &[u8]) {
    jpeg.extend([0xff, marker]);
    let length = u16::try_from(data.len() + 2).expect("a segment");
    jpeg.extend(length.to_be_bytes());
    jpeg.extend_from_slice(data);
}

/// A JPEG's entropy-coded data, its bits highest first, a byte of 0xff
/// followed by a nought.
#[derive(Default)]
struct Entropy {
    bytes: Vec<u8>,
    byte: u32,
    used: u32,
}

impl Entropy {
    /// The `count` lowest bits of `value`, its highest first.
    fn put(&mut self, value: u32, count: u32) {
        for bit in (0..count).rev() {
            self.byte = (self.byte << 1) | ((value >> bit) & 1);
            self.used += 1;
            if self.used == 8 {
                let byte = u8::try_from(self.byte).expect("a byte");
                self.bytes.push(byte);
                if byte == 0xff {
                    self.bytes.push(0);
                }
                (self.byte, self.used) = (0, 0);
            }
        }
    }

    /// The bytes, the last filled with ones.
    fn finished(mut self) -> Vec<u8> {
        if self.used > 0 {
            self.put(u32::MAX, 8 - self.used);
        }
        self.bytes
    }
}

/// The bits a coefficient's magnitude takes: its category.
fn category(value: i32) -> u32 {
    32 - value.unsigned_abs().leading_zeros()
}

/// `value`'s bits in its category, a negative one in ones' complement.
fn magnitude(value: i32) -> u32 {
    let bits = if value < 0 {
        value + (1 << category(value)) - 1
    } else {
        value
    };
    u32::try_from(bits).expect("non-negative")
}

/// The AC symbols in the order their codes are given: the end of a block,
/// sixteen noughts, then each run of noughts and size.
fn ac_symbols() -> Vec<u8> {
    let mut symbols = vec![0x00, 0xf0];
    for run in 0..16_u8 {
        for size in 1..=10_u8 {
            symbols.push(run << 4 | size);
        }
    }
    symbols
}

/// A cosine table of the DCT: `C(u) cos((2x + 1) u pi / 16) / 2` at
/// `[u][x]`.
fn cosines() -> [[f64; 8]; 8] {
    let mut table = [[0.0; 8]; 8];
    for (u, row) in table.iter_mut().enumerate() {
        let scale = if u == 0 { 1.0 / 2.0_f64.sqrt() } else { 1.0 };
        for (x, value) in row.iter_mut().enumerate() {
            #[expect(clippy::cast_precision_loss, reason = "indices below eight")]
            let angle = (2.0 * x as f64 + 1.0) * u as f64 * std::f64::consts::PI / 16.0;
            *value = scale * angle.cos() / 2.0;
        }
    }
    table
}

/// The quantised coefficients of an eight-by-eight block of `samples`,
/// level-shifted, in zigzag order.
fn quantised(samples: &[f64; 64], table: &[u16; 64], cosines: &[[f64; 8]; 8]) -> [i32; 64] {
    let mut rows = [0.0; 64];
    for y in 0..8 {
        for u in 0..8 {
            rows[y * 8 + u] = (0..8)
                .map(|x| (samples[y * 8 + x] - 128.0) * cosines[u][x])
                .sum();
        }
    }
    let mut coefficients = [0; 64];
    for (order, &natural) in ZIGZAG.iter().enumerate() {
        let (v, u) = (natural / 8, natural % 8);
        let value: f64 = (0..8).map(|y| rows[y * 8 + u] * cosines[v][y]).sum();
        #[expect(clippy::cast_possible_truncation, reason = "within -2048 and 2048")]
        let quantised = (value / f64::from(table[natural])).round() as i32;
        coefficients[order] = quantised;
    }
    coefficients
}

/// The planes of `pixels`, each at full size: Y, then Cb and Cr where the
/// picture is colour (JFIF's conversion).
fn planes(pixels: &[u8], count: usize, grey: bool) -> Vec<Vec<f64>> {
    if grey {
        return vec![pixels.iter().map(|&sample| f64::from(sample)).collect()];
    }
    let mut planes = vec![vec![0.0_f64; count]; 3];
    for (index, pixel) in pixels.as_chunks::<3>().0.iter().enumerate() {
        let [red, green, blue] = pixel.map(f64::from);
        planes[0][index] = 0.299 * red + 0.587 * green + 0.114 * blue;
        planes[1][index] = 128.0 - 0.168_736 * red - 0.331_264 * green + 0.5 * blue;
        planes[2][index] = 128.0 + 0.5 * red - 0.418_688 * green - 0.081_312 * blue;
    }
    planes
}

/// A JPEG's start and its segments up to its scan's data: the tables of
/// quantisation, the frame, the Huffman tables -- every DC category a code
/// of four bits, every AC symbol one of eight -- and the scan's header.
fn headers(
    width: u32,
    height: u32,
    channels: u8,
    tables: [&[u16; 64]; 2],
    symbols: &[u8],
) -> Vec<u8> {
    let mut jpeg = vec![0xff, 0xd8];
    let mut quantisation = Vec::new();
    for (id, table) in tables.into_iter().enumerate() {
        quantisation.push(u8::try_from(id).expect("an id"));
        quantisation.extend(
            ZIGZAG
                .iter()
                .map(|&at| u8::try_from(table[at]).expect("a step")),
        );
    }
    segment(&mut jpeg, 0xdb, &quantisation);
    let [high, low] = u16::try_from(height).expect("a height").to_be_bytes();
    let [wide, narrow] = u16::try_from(width).expect("a width").to_be_bytes();
    let mut frame = vec![8, high, low, wide, narrow, channels];
    if channels == 1 {
        frame.extend([1, 0x11, 0]);
    } else {
        frame.extend([1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    }
    segment(&mut jpeg, 0xc0, &frame);
    let mut huffman = vec![0x00, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    huffman.extend(0..12);
    huffman.extend([0x10, 0, 0, 0, 0, 0, 0, 0, 162, 0, 0, 0, 0, 0, 0, 0, 0]);
    huffman.extend(symbols);
    segment(&mut jpeg, 0xc4, &huffman);
    let mut scan = vec![channels];
    for component in 1..=channels {
        scan.extend([component, 0x00]);
    }
    scan.extend([0, 63, 0]);
    segment(&mut jpeg, 0xda, &scan);
    jpeg
}

/// A block's coefficients entropy-coded into `bits`: the DC's difference
/// from `predicted`, which it then becomes, and each AC run.
fn coded(bits: &mut Entropy, coefficients: &[i32; 64], predicted: &mut i32, codes: &[u8]) {
    let code = |symbol: u8| -> u32 {
        u32::try_from(
            codes
                .iter()
                .position(|&known| known == symbol)
                .expect("a symbol"),
        )
        .expect("a code")
    };
    let difference = coefficients[0] - *predicted;
    *predicted = coefficients[0];
    bits.put(category(difference), 4);
    bits.put(magnitude(difference), category(difference));
    let mut run = 0_u8;
    for &value in &coefficients[1..] {
        if value == 0 {
            run += 1;
            continue;
        }
        while run >= 16 {
            bits.put(code(0xf0), 8);
            run -= 16;
        }
        let size = u8::try_from(category(value)).expect("a size");
        bits.put(code(run << 4 | size), 8);
        bits.put(magnitude(value), category(value));
        run = 0;
    }
    if run > 0 {
        bits.put(code(0x00), 8);
    }
}

/// A baseline JPEG of `width` by `height` of `pixels` -- RGB, or grey
/// where `grey` -- at `quality`, colour subsampled 4:2:0: valid, if larger
/// than an optimised file, and every coefficient decoded as a camera's
/// are.
pub(crate) fn jpeg(width: u32, height: u32, pixels: &[u8], grey: bool, quality: u32) -> Vec<u8> {
    let cosines = cosines();
    let luminance = scaled(&LUMINANCE, quality);
    let chrominance = scaled(&CHROMINANCE, quality);
    let (w, h) = (
        usize::try_from(width).expect("a width"),
        usize::try_from(height).expect("a height"),
    );
    let planes = planes(pixels, w * h, grey);
    let symbols = ac_symbols();
    let channels = u8::try_from(planes.len()).expect("1 or 3");
    let mut jpeg = headers(
        width,
        height,
        channels,
        [&luminance, &chrominance],
        &symbols,
    );
    let mut bits = Entropy::default();
    let mut predicted = [0_i32; 3];
    let sample = |plane: &[f64], x: usize, y: usize| plane[y.min(h - 1) * w + x.min(w - 1)];
    let unit = if grey { 8 } else { 16 };
    let luma: &[(usize, usize)] = if grey {
        &[(0, 0)]
    } else {
        &[(0, 0), (0, 8), (8, 0), (8, 8)]
    };
    for top in (0..h).step_by(unit) {
        for left in (0..w).step_by(unit) {
            for &(dy, dx) in luma {
                let mut samples = [0.0; 64];
                for (at, value) in samples.iter_mut().enumerate() {
                    *value = sample(&planes[0], left + dx + at % 8, top + dy + at / 8);
                }
                let coefficients = quantised(&samples, &luminance, &cosines);
                coded(&mut bits, &coefficients, &mut predicted[0], &symbols);
            }
            for (component, plane) in planes.iter().enumerate().skip(1) {
                let mut samples = [0.0; 64];
                for (at, value) in samples.iter_mut().enumerate() {
                    let (x, y) = (left + 2 * (at % 8), top + 2 * (at / 8));
                    *value = (sample(plane, x, y)
                        + sample(plane, x + 1, y)
                        + sample(plane, x, y + 1)
                        + sample(plane, x + 1, y + 1))
                        / 4.0;
                }
                let coefficients = quantised(&samples, &chrominance, &cosines);
                coded(
                    &mut bits,
                    &coefficients,
                    &mut predicted[component],
                    &symbols,
                );
            }
        }
    }
    jpeg.extend(bits.finished());
    jpeg.extend([0xff, 0xd9]);
    jpeg
}

/// A photo-like JPEG of `width` by `height`, at quality 90.
pub(crate) fn photo_jpeg(width: u32, height: u32) -> Vec<u8> {
    jpeg(width, height, &photo(width, height), false, 90)
}

/// A grey JPEG of `width` by `height`: the photo's green.
pub(crate) fn grey_jpeg(width: u32, height: u32) -> Vec<u8> {
    let grey: Vec<u8> = photo(width, height)
        .as_chunks::<3>()
        .0
        .iter()
        .map(|pixel| pixel[1])
        .collect();
    jpeg(width, height, &grey, true, 90)
}

/// `jpeg` with a segment of `marker` and `data` after its start.
pub(crate) fn with_segment(jpeg: &[u8], marker: u8, data: &[u8]) -> Vec<u8> {
    let mut changed = jpeg[..2].to_vec();
    segment(&mut changed, marker, data);
    changed.extend_from_slice(&jpeg[2..]);
    changed
}

/// `jpeg` with `exif` in an `APP1` segment.
pub(crate) fn with_exif(jpeg: &[u8], exif: &[u8]) -> Vec<u8> {
    with_segment(jpeg, 0xe1, &[b"Exif\0\0".as_slice(), exif].concat())
}

/// An XMP packet (ISO 16684-1) of one description holding the orientation
/// `turned` and nothing else: `tiff:Orientation`, the form XMP Part 2's
/// TIFF namespace gives EXIF's tag, as a program that keeps XMP alone
/// writes it.
pub(crate) fn xmp(turned: u16) -> Vec<u8> {
    format!(
        "<?xpacket begin=\"\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\
         <x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
         <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
         <rdf:Description rdf:about=\"\" xmlns:tiff=\"http://ns.adobe.com/tiff/1.0/\">\
         <tiff:Orientation>{turned}</tiff:Orientation>\
         </rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end=\"w\"?>"
    )
    .into_bytes()
}

/// `jpeg` with the XMP `packet` in an `APP1` segment under XMP's namespace
/// (XMP Part 3, 1.1.3).
pub(crate) fn with_xmp(jpeg: &[u8], packet: &[u8]) -> Vec<u8> {
    with_segment(
        jpeg,
        0xe1,
        &[b"http://ns.adobe.com/xap/1.0/\0".as_slice(), packet].concat(),
    )
}

/// `jpeg` with the ICC `profile` in one `APP2` segment, as ICC.1's Annex B
/// puts one: the signature, its number 1 of 1, then the profile.
pub(crate) fn with_profile(jpeg: &[u8], profile: &[u8]) -> Vec<u8> {
    with_segment(
        jpeg,
        0xe2,
        &[b"ICC_PROFILE\0\x01\x01".as_slice(), profile].concat(),
    )
}

/// `jpeg` with the ICC `profile` in as many `APP2` segments as it takes,
/// each a piece of at most 65,519 bytes numbered from one, as ICC.1's Annex
/// B lays a profile longer than one segment holds.
pub(crate) fn with_pieces(jpeg: &[u8], profile: &[u8]) -> Vec<u8> {
    let pieces: Vec<&[u8]> = profile.chunks(65_519).collect();
    let count = u8::try_from(pieces.len()).expect("at most 255 pieces");
    let mut changed = jpeg[..2].to_vec();
    for (number, piece) in (1..=count).zip(pieces) {
        let identifier = [b"ICC_PROFILE\0".as_slice(), &[number, count]].concat();
        segment(&mut changed, 0xe2, &[identifier.as_slice(), piece].concat());
    }
    changed.extend_from_slice(&jpeg[2..]);
    changed
}

/// `jpeg` with the size its frame declares changed to `width` by `height`.
pub(crate) fn declaring(jpeg: &[u8], width: u16, height: u16) -> Vec<u8> {
    let mut changed = jpeg.to_vec();
    let frame = changed
        .windows(2)
        .position(|pair| pair == [0xff, 0xc0])
        .expect("a baseline frame");
    changed[frame + 5..frame + 7].copy_from_slice(&height.to_be_bytes());
    changed[frame + 7..frame + 9].copy_from_slice(&width.to_be_bytes());
    changed
}

/// EXIF data, from its TIFF header on, little-endian, whose first
/// directory holds the orientation `turned` and the camera's make `make`.
pub(crate) fn exif(turned: u16, make: &str) -> Vec<u8> {
    let mut tiff = b"II".to_vec();
    tiff.extend(42_u16.to_le_bytes());
    tiff.extend(8_u32.to_le_bytes());
    let text = [make.as_bytes(), &[0]].concat();
    // Two entries, then no next directory, then the make's text.
    let values = 8 + 2 + 2 * 12 + 4;
    tiff.extend(2_u16.to_le_bytes());
    tiff.extend(0x010f_u16.to_le_bytes());
    tiff.extend(2_u16.to_le_bytes());
    tiff.extend(u32::try_from(text.len()).expect("a count").to_le_bytes());
    tiff.extend(u32::try_from(values).expect("an offset").to_le_bytes());
    tiff.extend(0x0112_u16.to_le_bytes());
    tiff.extend(3_u16.to_le_bytes());
    tiff.extend(1_u32.to_le_bytes());
    tiff.extend(turned.to_le_bytes());
    tiff.extend([0, 0]);
    tiff.extend(0_u32.to_le_bytes());
    tiff.extend(text);
    tiff
}

// ---------------------------------------------------------------------------
// PNG
// ---------------------------------------------------------------------------

/// The kinds of pixel a PNG's header names.
pub(crate) const GREY: u8 = 0;
/// RGB.
pub(crate) const RGB: u8 = 2;
/// A palette.
pub(crate) const PALETTE: u8 = 3;
/// Grey and alpha.
pub(crate) const GREY_ALPHA: u8 = 4;
/// RGBA.
pub(crate) const RGBA: u8 = 6;

/// A PNG chunk of `kind` and `data`, appended to `png`: framed by the one
/// writer of a PNG's framing, its CRC-32 atomos-checksum's (decisions 0251 and
/// 0234).
pub(crate) fn chunk(png: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
    png.extend(atomos_png::framed(kind, data).expect("a chunk of four letters and a short length"));
}

/// `data` as a zlib stream of stored deflate blocks.
pub(crate) fn zlib(data: &[u8]) -> Vec<u8> {
    let mut stream = vec![0x78, 0x01];
    let blocks = data.chunks(0xffff).count().max(1);
    if data.is_empty() {
        stream.extend([1, 0, 0, 0xff, 0xff]);
    }
    for (index, block) in data.chunks(0xffff).enumerate() {
        stream.push(u8::from(index + 1 == blocks));
        let length = u16::try_from(block.len()).expect("a block");
        stream.extend(length.to_le_bytes());
        stream.extend((!length).to_le_bytes());
        stream.extend_from_slice(block);
    }
    let (mut first, mut second) = (1_u32, 0_u32);
    for &byte in data {
        first = (first + u32::from(byte)) % 65_521;
        second = (second + first) % 65_521;
    }
    stream.extend(((second << 16) | first).to_be_bytes());
    stream
}

/// A PNG of `side` by `side` RGBA pixels of `depth` bits a sample, every
/// sample nought, its data a few megabytes ([`zeros_zlib`]) in chunks
/// of a mebibyte; with `cicp`, a `cICP` chunk of BT.2020's primaries and
/// PQ's transfer, full range, which asks for its colours to be converted
/// before it is resized. attack-r30-1's picture: a small file whose
/// pixels, decoded, are gibibytes.
pub(crate) fn noughts_png(side: u32, depth: u8, cicp: bool) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend(side.to_be_bytes());
    header.extend(side.to_be_bytes());
    header.extend([depth, RGBA, 0, 0, 0]);
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    chunk(&mut png, *b"IHDR", &header);
    if cicp {
        chunk(&mut png, *b"cICP", &[9, 16, 0, 1]);
    }
    let row = 1 + u64::from(side) * 4 * u64::from(depth) / 8;
    for data in zeros_zlib(row * u64::from(side)).chunks(1 << 20) {
        chunk(&mut png, *b"IDAT", data);
    }
    chunk(&mut png, *b"IEND", &[]);
    png
}

/// A PNG of `width` by `height` of pixels of `kind` at `depth` bits a
/// sample, `data` its samples row by row (sixteen-bit ones big-endian),
/// each row unfiltered; `chunks` put after its header.
pub(crate) fn png(
    width: u32,
    height: u32,
    kind: u8,
    depth: u8,
    data: &[u8],
    chunks: &[([u8; 4], Vec<u8>)],
) -> Vec<u8> {
    let rows = usize::try_from(height).expect("a height");
    let row = data.len() / rows;
    let mut raw = Vec::with_capacity(data.len() + rows);
    for line in data.chunks_exact(row) {
        raw.push(0);
        raw.extend_from_slice(line);
    }
    let mut header = Vec::new();
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[depth, kind, 0, 0, 0]);
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    chunk(&mut png, *b"IHDR", &header);
    for (kind, data) in chunks {
        chunk(&mut png, *kind, data);
    }
    chunk(&mut png, *b"IDAT", &zlib(&raw));
    chunk(&mut png, *b"IEND", &[]);
    png
}

/// A PNG whose header declares `width` by `height` grey pixels of eight
/// bits and whose data holds a single row of them: what a decoder reads up
/// to its first `IDAT` is a picture of that size.
pub(crate) fn declared_png(width: u32, height: u32) -> Vec<u8> {
    declaring_png(width, height, GREY, 8)
}

/// A PNG whose header declares `width` by `height` pixels of `kind` at
/// `depth` bits a sample and whose data holds a single row of them, as
/// [`declared_png`]'s.
pub(crate) fn declaring_png(width: u32, height: u32, kind: u8, depth: u8) -> Vec<u8> {
    let samples = match kind {
        RGB => 3,
        RGBA => 4,
        GREY_ALPHA => 2,
        _ => 1,
    };
    let row = (usize::try_from(width).expect("a width") * samples * usize::from(depth)).div_ceil(8);
    let mut png = png(width, 1, kind, depth, &vec![0; row], &[]);
    png[20..24].copy_from_slice(&height.to_be_bytes());
    // The header's checksum over its kind and data, as the framing writes
    // it: its chunk framed again with the height declared.
    let mut header = Vec::new();
    header.extend_from_slice(&png[16..29]);
    let framed = atomos_png::framed(*b"IHDR", &header).expect("a header's chunk");
    png[8..8 + framed.len()].copy_from_slice(&framed);
    png
}

/// Deflate's bits, the lowest of each byte first (RFC 1951 §3.1.1).
#[derive(Default)]
struct Deflated {
    bytes: Vec<u8>,
    byte: u8,
    used: u8,
}

impl Deflated {
    /// The lowest bit of `bit`.
    fn bit(&mut self, bit: u32) {
        if bit & 1 == 1 {
            self.byte |= 1 << self.used;
        }
        self.used += 1;
        if self.used == 8 {
            self.bytes.push(self.byte);
            (self.byte, self.used) = (0, 0);
        }
    }

    /// The `count` lowest bits of `value`, its lowest first: a block's
    /// header, as a number is packed.
    fn number(&mut self, value: u32, count: u32) {
        for at in 0..count {
            self.bit(value >> at);
        }
    }

    /// The Huffman code `code` of `count` bits, its highest first, as a
    /// code is packed.
    fn code(&mut self, code: u32, count: u32) {
        for at in (0..count).rev() {
            self.bit(code >> at);
        }
    }

    /// The bytes, the last filled with noughts.
    fn finished(mut self) -> Vec<u8> {
        if self.used > 0 {
            self.bytes.push(self.byte);
        }
        self.bytes
    }
}

/// `length` noughts as a zlib stream of one deflate block of the fixed
/// codes (RFC 1951 §3.2.6): a literal nought, then copies of 258 bytes at
/// a distance of one -- the length's code 285 of eight bits, 0xc5, without
/// extra bits, and the distance's code nought of five -- then the rest as
/// literals, each 0x30 of eight bits, and the block's end, nought of seven.
/// Some thirteen bits for 258 bytes: 2^28 noughts take under 2 MB.
pub(crate) fn zlib_of_noughts(length: u64) -> Vec<u8> {
    let mut bits = Deflated::default();
    // The last block, of the fixed codes.
    bits.number(1, 1);
    bits.number(1, 2);
    if length > 0 {
        bits.code(0x30, 8);
        let rest = length - 1;
        for _ in 0..rest / 258 {
            bits.code(0xc5, 8);
            bits.code(0, 5);
        }
        for _ in 0..rest % 258 {
            bits.code(0x30, 8);
        }
    }
    bits.code(0, 7);
    let mut stream = vec![0x78, 0x01];
    stream.extend(bits.finished());
    // Adler-32 of noughts (RFC 1950 §8.2): the first sum stays one, the
    // second gains one a byte.
    let second = u32::try_from(length % 65_521).expect("below the modulus");
    stream.extend(((second << 16) | 1).to_be_bytes());
    stream
}

/// A grey PNG of `width` by `height` at eight bits, every pixel black: its
/// rows -- each the filter byte nought and its samples -- all noughts, and
/// deflated as one run ([`zlib_of_noughts`]), so that a picture of the most
/// pixels a picture may have is a file of under 2 MB.
pub(crate) fn black_png(width: u32, height: u32) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, GREY, 0, 0, 0]);
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    chunk(&mut png, *b"IHDR", &header);
    let rows = (u64::from(width) + 1) * u64::from(height);
    chunk(&mut png, *b"IDAT", &zlib_of_noughts(rows));
    chunk(&mut png, *b"IEND", &[]);
    png
}

/// The `iCCP` chunk's data for `profile`: a name, the method nought, the
/// profile deflated.
pub(crate) fn iccp(profile: &[u8]) -> Vec<u8> {
    [b"profile\0\0".as_slice(), &zlib(profile)].concat()
}

/// Bits written as deflate packs them: each value's low bit first, into
/// the low bits of each byte first (RFC 1951, 3.1.1).
struct Bits {
    bytes: Vec<u8>,
    filled: u32,
}

impl Bits {
    /// `count` bits of `value`, its low bit first.
    fn put(&mut self, value: u32, count: u32) {
        for bit in 0..count {
            if self.filled == 0 {
                self.bytes.push(0);
            }
            if (value >> bit) & 1 == 1 {
                *self.bytes.last_mut().expect("a byte") |= 1 << self.filled;
            }
            self.filled = (self.filled + 1) % 8;
        }
    }

    /// The Huffman code `code` of `length` bits, its high bit first, as
    /// deflate writes a code (RFC 1951, 3.1.1).
    fn code(&mut self, code: u32, length: u32) {
        self.put(code.reverse_bits() >> (32 - length), length);
    }

    /// The fixed code of the literal or length symbol `symbol` (RFC 1951,
    /// 3.2.6).
    fn symbol(&mut self, symbol: u32) {
        match symbol {
            0..=143 => self.code(0x30 + symbol, 8),
            256..=279 => self.code(symbol - 256, 7),
            _ => self.code(0xc0 + symbol - 280, 8),
        }
    }
}

/// `length` bytes of nought as a zlib stream of one block of deflate's
/// fixed codes (RFC 1950, RFC 1951 3.2.6): a literal nought, then matches
/// at distance one, 258 bytes each and the rest -- some thirteen bits for
/// every 258 bytes, so that hundreds of MiB lie in a few MiB of a picture.
pub(crate) fn zeros_zlib(length: u64) -> Vec<u8> {
    // Each length symbol's base and its extra bits (RFC 1951, 3.2.5).
    const BASES: [u32; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    let extra = |index: usize| match index {
        0..=7 | 28 => 0,
        _ => u32::try_from((index - 4) / 4).expect("a few bits"),
    };
    let mut bits = Bits {
        bytes: vec![0x78, 0x01],
        filled: 0,
    };
    // The last block, of fixed codes.
    bits.put(1, 1);
    bits.put(1, 2);
    let mut left = length;
    if left > 0 {
        bits.symbol(0);
        left -= 1;
    }
    while left > 0 {
        if left < 3 {
            bits.symbol(0);
            left -= 1;
            continue;
        }
        let run = u32::try_from(left.min(258)).expect("at most 258");
        let index = BASES
            .iter()
            .rposition(|&base| base <= run)
            .expect("a base at or below");
        bits.symbol(257 + u32::try_from(index).expect("a symbol"));
        bits.put(run - BASES[index], extra(index));
        // The distance one: code nought of five bits.
        bits.code(0, 5);
        left -= u64::from(run);
    }
    bits.symbol(256);
    let mut stream = bits.bytes;
    // Adler-32 of noughts: its first sum stays one, its second counts them.
    let second = u32::try_from(length % 65_521).expect("below the modulus");
    stream.extend(((second << 16) | 1).to_be_bytes());
    stream
}

/// One `mft2` of 96 points a side, three channels in and out, named as
/// `A2B0` by as many entries as a profile of [`MOST_PROFILE_BYTES`] holds
/// beside it, 431,428 -- attack-r74-1's `tags96`, of codequality-r19-1's
/// shape -- under sRGB's header as the engine writes it.
pub(crate) fn one_table_for_every_entry() -> Vec<u8> {
    let mut table = b"mft2\0\0\0\0\x03\x03\x60\0".to_vec();
    for row in 0..3 {
        for column in 0..3 {
            let one: i32 = if row == column { 0x1_0000 } else { 0 };
            table.extend(one.to_be_bytes());
        }
    }
    table.extend([0, 2, 0, 2]);
    let ramp = [0, 0, 0xff, 0xff].repeat(3);
    table.extend(&ramp);
    table.resize(table.len() + 96 * 96 * 96 * 3 * 2, 0);
    table.extend(&ramp);
    let entries = (MOST_PROFILE_BYTES - 132 - table.len()) / 12;
    let at = u32::try_from(132 + 12 * entries).expect("an offset");
    let size = u32::try_from(table.len()).expect("a size");
    let mut profile = moxcms::ColorProfile::new_srgb()
        .encode()
        .expect("an ICC profile")[..128]
        .to_vec();
    profile.extend(u32::try_from(entries).expect("a count").to_be_bytes());
    for _ in 0..entries {
        profile.extend(b"A2B0");
        profile.extend(at.to_be_bytes());
        profile.extend(size.to_be_bytes());
    }
    profile.extend(table);
    let length = u32::try_from(profile.len()).expect("a length");
    profile[..4].copy_from_slice(&length.to_be_bytes());
    profile
}

/// The first `bytes` of a picture: one whose data ends early.
pub(crate) fn cut(picture: &[u8], bytes: usize) -> Vec<u8> {
    picture[..bytes].to_vec()
}
