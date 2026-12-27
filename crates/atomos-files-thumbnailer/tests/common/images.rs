// SPDX-License-Identifier: GPL-3.0-or-later

//! The images the tests hand the thumbnailer, each made by the test that
//! needs it, none of anybody's (rules R22.56): PNGs of four coloured
//! quarters written here, their rows stored uncompressed; JPEGs of the
//! same written here, each block of eight by eight its mean
//! alone; a PNG of grey nought written here byte by byte, of any size, its
//! pixels a few hundred kilobytes deflated; and the broken forms of each.

/// The four quarters' colours, left to right and top to bottom: red, green,
/// blue, and white half transparent where the image has alpha.
pub(crate) const QUARTERS: [[u8; 4]; 4] = [
    [255, 0, 0, 255],
    [0, 255, 0, 255],
    [0, 0, 255, 255],
    [255, 255, 255, 128],
];

/// The RGBA pixels of an image of `width` by `height` in four quarters.
fn quartered(width: u32, height: u32) -> Vec<[u8; 4]> {
    let mut pixels = Vec::new();
    for y in 0..height {
        for x in 0..width {
            let quarter = usize::from(x >= width / 2) + 2 * usize::from(y >= height / 2);
            pixels.push(QUARTERS[quarter]);
        }
    }
    pixels
}

/// The kinds of pixel a PNG's header names: grey and alpha, RGB, RGBA.
pub(crate) const GREY_ALPHA: u8 = 4;
/// RGB.
pub(crate) const RGB: u8 = 2;
/// RGBA.
pub(crate) const RGBA: u8 = 6;

/// A PNG of `width` by `height` of eight-bit pixels of `kind`, its samples
/// `data`, written here: each row unfiltered, the rows in stored deflate
/// blocks, uncompressed.
pub(crate) fn encoded(width: u32, height: u32, kind: u8, data: &[u8]) -> Vec<u8> {
    encoded_with(width, height, kind, data, None)
}

/// An indexed PNG of 4 by 4 pixels, every one the palette's first entry,
/// whose palette chunk holds `palette`.
pub(crate) fn indexed(palette: &[u8]) -> Vec<u8> {
    encoded_with(4, 4, 3, &[0; 16], Some(palette))
}

/// [`encoded`], with a palette chunk of `palette` before its data where
/// there is one.
fn encoded_with(width: u32, height: u32, kind: u8, data: &[u8], palette: Option<&[u8]>) -> Vec<u8> {
    let rows = usize::try_from(height).expect("a height");
    let row = data.len() / rows;
    let mut raw = Vec::with_capacity(data.len() + rows);
    for line in data.chunks_exact(row) {
        raw.push(0);
        raw.extend_from_slice(line);
    }
    let mut stream = vec![0x78, 0x01];
    let blocks = raw.chunks(0xffff).count();
    for (index, block) in raw.chunks(0xffff).enumerate() {
        stream.push(u8::from(index + 1 == blocks));
        let length = u16::try_from(block.len()).expect("a block");
        stream.extend(length.to_le_bytes());
        stream.extend((!length).to_le_bytes());
        stream.extend_from_slice(block);
    }
    let (mut first, mut second) = (1_u32, 0_u32);
    for &byte in &raw {
        first = (first + u32::from(byte)) % 65_521;
        second = (second + first) % 65_521;
    }
    stream.extend(((second << 16) | first).to_be_bytes());
    let mut header = Vec::new();
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, kind, 0, 0, 0]);
    let mut png = atomos_png::SIGNATURE.to_vec();
    chunk(&mut png, *b"IHDR", &header);
    if let Some(palette) = palette {
        chunk(&mut png, *b"PLTE", palette);
    }
    chunk(&mut png, *b"IDAT", &stream);
    chunk(&mut png, *b"IEND", &[]);
    png
}

/// A PNG of `width` by `height` in four quarters, with alpha.
pub(crate) fn png(width: u32, height: u32) -> Vec<u8> {
    let data: Vec<u8> = quartered(width, height).into_iter().flatten().collect();
    encoded(width, height, RGBA, &data)
}

/// A PNG of every pixel one colour, `[red, green, blue, alpha]`.
pub(crate) fn uniform_png(width: u32, height: u32, colour: [u8; 4]) -> Vec<u8> {
    let count = usize::try_from(width * height).expect("a count");
    encoded(width, height, RGBA, &colour.repeat(count))
}

/// A JPEG of `width` by `height` in four quarters, opaque: baseline, its
/// three components YCbCr unsampled, every table of quantisation one, and
/// each block only its mean -- the DC coefficient, no AC -- so that a
/// block within a quarter is its colour but for rounding.
pub(crate) fn jpeg(width: u32, height: u32) -> Vec<u8> {
    let pixels = quartered(width, height);
    let mut jpeg = vec![0xff, 0xd8];
    // One table of quantisation, every step one.
    segment(&mut jpeg, 0xdb, &[[0].as_slice(), &[1; 64]].concat());
    let [high, low] = u16::try_from(height).expect("a height").to_be_bytes();
    let [wide, narrow] = u16::try_from(width).expect("a width").to_be_bytes();
    segment(
        &mut jpeg,
        0xc0,
        &[
            8, high, low, wide, narrow, 3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0,
        ],
    );
    // The DC table: the twelve categories, codes of four bits; the AC
    // table: the end of a block alone, a code of one bit.
    let mut tables = vec![0x00, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    tables.extend(0..12);
    tables.extend([0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    segment(&mut jpeg, 0xc4, &tables);
    segment(&mut jpeg, 0xda, &[3, 1, 0, 2, 0, 3, 0, 0, 63, 0]);
    let mut bits = Entropy::default();
    let mut predicted = [0_i32; 3];
    for top in (0..height).step_by(8) {
        for left in (0..width).step_by(8) {
            let mut sums = [0.0_f64; 3];
            let mut count = 0.0;
            for y in top..(top + 8).min(height) {
                for x in left..(left + 8).min(width) {
                    let [red, green, blue, _] =
                        pixels[usize::try_from(y * width + x).expect("an index")].map(f64::from);
                    sums[0] += 0.299 * red + 0.587 * green + 0.114 * blue;
                    sums[1] += 128.0 - 0.168_736 * red - 0.331_264 * green + 0.5 * blue;
                    sums[2] += 128.0 + 0.5 * red - 0.418_688 * green - 0.081_312 * blue;
                    count += 1.0;
                }
            }
            for (component, sum) in sums.into_iter().enumerate() {
                #[expect(clippy::cast_possible_truncation, reason = "within -1024 and 1024")]
                let dc = (8.0 * (sum / count - 128.0)).round() as i32;
                bits.coefficient(dc - predicted[component]);
                predicted[component] = dc;
                // The end of the block.
                bits.put(0, 1);
            }
        }
    }
    jpeg.extend(bits.finished());
    jpeg.extend([0xff, 0xd9]);
    jpeg
}

/// A JPEG segment of `marker` and `data`, appended to `jpeg`.
fn segment(jpeg: &mut Vec<u8>, marker: u8, data: &[u8]) {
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
    byte: u8,
    used: u32,
}

impl Entropy {
    /// The `count` lowest bits of `value`, its highest first.
    fn put(&mut self, value: u32, count: u32) {
        for bit in (0..count).rev() {
            self.byte = (self.byte << 1) | u8::from((value >> bit) & 1 == 1);
            self.used += 1;
            if self.used == 8 {
                self.bytes.push(self.byte);
                if self.byte == 0xff {
                    self.bytes.push(0);
                }
                (self.byte, self.used) = (0, 0);
            }
        }
    }

    /// A DC difference: its category's code of four bits, then its bits.
    fn coefficient(&mut self, difference: i32) {
        let category = 32 - difference.unsigned_abs().leading_zeros();
        self.put(category, 4);
        let bits = if difference < 0 {
            difference + (1 << category) - 1
        } else {
            difference
        };
        self.put(u32::try_from(bits).expect("non-negative"), category);
    }

    /// The bytes, the last filled with ones.
    fn finished(mut self) -> Vec<u8> {
        if self.used > 0 {
            self.put(u32::MAX, 8 - self.used);
        }
        self.bytes
    }
}

/// Exif data, from its TIFF header on, in the byte order `little` or big,
/// whose first directory holds the orientation tag alone, of `turned`.
pub(crate) fn exif(little: bool, turned: u16) -> Vec<u8> {
    exif_entries(little, &[Tagged::short(turned)])
}

/// An orientation tag's entry as it may be written: its type (3 a SHORT, 4
/// a LONG), its count and its first value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tagged {
    /// The entry's type.
    pub(crate) kind: u16,
    /// The values it counts.
    pub(crate) count: u32,
    /// Its first value, the rest nought.
    pub(crate) value: u16,
}

impl Tagged {
    /// One SHORT of `value`: an orientation as the standard writes it.
    pub(crate) fn short(value: u16) -> Self {
        Self {
            kind: 3,
            count: 1,
            value,
        }
    }
}

/// Exif data, from its TIFF header on, in the byte order `little` or big,
/// whose first directory holds an orientation tag's entry for each of
/// `entries`, in their order, each value in its four bytes of the field.
pub(crate) fn exif_entries(little: bool, entries: &[Tagged]) -> Vec<u8> {
    let short = |value: u16| {
        if little {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        }
    };
    let long = |value: u32| {
        if little {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        }
    };
    let mut tiff = if little {
        b"II".to_vec()
    } else {
        b"MM".to_vec()
    };
    tiff.extend(short(42));
    tiff.extend(long(8));
    tiff.extend(short(u16::try_from(entries.len()).expect("a few entries")));
    for entry in entries {
        tiff.extend(short(0x0112));
        tiff.extend(short(entry.kind));
        tiff.extend(long(entry.count));
        if entry.kind == 4 {
            tiff.extend(long(u32::from(entry.value)));
        } else {
            tiff.extend(short(entry.value));
            tiff.extend([0, 0]);
        }
    }
    // No next directory.
    tiff.extend(long(0));
    tiff
}

/// `jpeg` with `exif` in an APP1 segment after its start.
pub(crate) fn with_exif(jpeg: &[u8], exif: &[u8]) -> Vec<u8> {
    let mut changed = jpeg[..2].to_vec();
    segment(&mut changed, 0xe1, &[b"Exif\0\0".as_slice(), exif].concat());
    changed.extend_from_slice(&jpeg[2..]);
    changed
}

/// `png` with an eXIf chunk of `exif` after its header.
pub(crate) fn with_exif_chunk(png: &[u8], exif: &[u8]) -> Vec<u8> {
    let mut changed = png[..33].to_vec();
    chunk(&mut changed, *b"eXIf", exif);
    changed.extend_from_slice(&png[33..]);
    changed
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

/// `jpeg` with the XMP `packet` in an APP1 segment under XMP's namespace
/// (XMP Part 3, 1.1.3), after its start.
pub(crate) fn with_xmp(jpeg: &[u8], packet: &[u8]) -> Vec<u8> {
    let mut changed = jpeg[..2].to_vec();
    segment(
        &mut changed,
        0xe1,
        &[b"http://ns.adobe.com/xap/1.0/\0".as_slice(), packet].concat(),
    );
    changed.extend_from_slice(&jpeg[2..]);
    changed
}

/// `png` with the XMP `packet` in an uncompressed `iTXt` chunk keyed
/// `XML:com.adobe.xmp` (XMP Part 3, 1.1.5), after its header.
pub(crate) fn with_xmp_chunk(png: &[u8], packet: &[u8]) -> Vec<u8> {
    let mut changed = png[..33].to_vec();
    // The keyword, uncompressed, no language and no translated keyword.
    let data = [b"XML:com.adobe.xmp\0\0\0\0\0".as_slice(), packet].concat();
    chunk(&mut changed, *b"iTXt", &data);
    changed.extend_from_slice(&png[33..]);
    changed
}

/// `jpeg` with the size its frame declares changed to `width` by `height`.
pub(crate) fn declaring(jpeg: &[u8], width: u16, height: u16) -> Vec<u8> {
    let mut changed = jpeg.to_vec();
    // The baseline frame's marker, then its length (2), precision (1),
    // height (2) and width (2).
    let frame = changed
        .windows(2)
        .position(|pair| pair == [0xff, 0xc0])
        .expect("a baseline frame");
    changed[frame + 5..frame + 7].copy_from_slice(&height.to_be_bytes());
    changed[frame + 7..frame + 9].copy_from_slice(&width.to_be_bytes());
    changed
}

/// The first `bytes` of an image: one whose data ends early.
pub(crate) fn cut(image: &[u8], bytes: usize) -> Vec<u8> {
    image[..bytes].to_vec()
}

/// `png` with its header's checksum broken: a PNG the decoder refuses.
pub(crate) fn broken(png: &[u8]) -> Vec<u8> {
    let mut broken = png.to_vec();
    // The signature (8), the header's length and kind (8) and its 13
    // bytes: the checksum follows.
    broken[29] ^= 0xff;
    broken
}

/// A PNG of `width` by `height` grey pixels of nought, eight bits each,
/// written here: its data one fixed-Huffman deflate block of a nought and
/// matches of 258 more, so that a PNG at the thumbnailer's limit of pixels
/// is a few hundred kilobytes.
pub(crate) fn grey_png(width: u32, height: u32) -> Vec<u8> {
    // A row is its filter's byte, nought, and its pixels.
    let data = u64::from(height) * (u64::from(width) + 1);
    let mut stream = vec![0x78, 0x01];
    stream.extend(noughts_deflated(data));
    // Adler-32 of noughts: its first sum stays 1, its second counts them.
    let adler = ((data % 65_521) << 16) | 1;
    stream.extend_from_slice(&u32::try_from(adler).expect("32 bits").to_be_bytes());
    let mut header = Vec::new();
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    // Eight bits, grey, deflate, the adaptive filters, no interlacing.
    header.extend_from_slice(&[8, 0, 0, 0, 0]);
    let mut png = atomos_png::SIGNATURE.to_vec();
    chunk(&mut png, *b"IHDR", &header);
    chunk(&mut png, *b"IDAT", &stream);
    chunk(&mut png, *b"IEND", &[]);
    png
}

/// A PNG chunk of `kind` and `data`, appended to `png`.
fn chunk(png: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
    png.extend(atomos_png::framed(kind, data).expect("a chunk"));
}

/// Bits written as deflate packs them: from each byte's lowest.
#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    used: u32,
}

impl Bits {
    /// `count` bits of `value`, its lowest first: a header's field.
    fn value(&mut self, value: u32, count: u32) {
        for bit in 0..count {
            self.bit((value >> bit) & 1);
        }
    }

    /// The `count` bits of a Huffman `code`, its highest first.
    fn code(&mut self, code: u32, count: u32) {
        for bit in (0..count).rev() {
            self.bit((code >> bit) & 1);
        }
    }

    fn bit(&mut self, bit: u32) {
        if self.used.is_multiple_of(8) {
            self.bytes.push(0);
        }
        if bit == 1 {
            *self.bytes.last_mut().expect("a byte") |= 1 << (self.used % 8);
        }
        self.used += 1;
    }
}

/// `count` noughts deflated, one final block of the fixed codes.
fn noughts_deflated(count: u64) -> Vec<u8> {
    let mut bits = Bits::default();
    // The last block, of the fixed codes.
    bits.value(1, 1);
    bits.value(1, 2);
    // The literal nought: codes 0x30 and up, eight bits.
    let literal = |bits: &mut Bits| bits.code(0x30, 8);
    literal(&mut bits);
    let mut left = count - 1;
    while left >= 258 {
        // A length of 258, code 285 (eight bits from 0xc0 for 280), and a
        // distance of 1, code 0 in five bits.
        bits.code(0xc0 + 5, 8);
        bits.code(0, 5);
        left -= 258;
    }
    for _ in 0..left {
        literal(&mut bits);
    }
    // The end of the block, code 256: seven bits of nought.
    bits.code(0, 7);
    bits.bytes
}
