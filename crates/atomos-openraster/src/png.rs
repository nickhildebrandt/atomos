// SPDX-License-Identifier: Apache-2.0

//! A PNG's framing, read before a byte of it is decoded: its chunks, as
//! the one reader of a PNG's framing walks them (`atomos-png`, decision
//! 0251) -- each held to its length, its letters and its CRC-32 -- and,
//! on top of that walk, what a layer's PNG must be, read a chunk at a time
//! so that it is refused before anything is allocated for it: its header,
//! which says how large the picture is and so what decoding it would cost
//! (W3C PNG, third edition, section 5), the chunks' order, the palette, no
//! critical chunk PNG does not define, no animation, nothing after the end.
//!
//! This is no decoder: a layer's pixels are decoded by the sandboxed
//! picture loaders (the research's E1), not here. It is what a project
//! file's reader asks of each PNG first, so that a picture too large for
//! its budget is refused before anything is allocated for it, and so that
//! every program that opens the file sees one picture: a stream must
//! begin with its header, keep its image data in one run, end with
//! `IEND`, and hold nothing after it -- bytes after the end are how a
//! cropped screenshot kept what it was cropped from (aCropalypse,
//! CVE-2023-21036) -- and no animation, whose frames a viewer and an
//! editor would show differently.
//!
//! A picture's header is read from its first [`HEAD`] bytes alone
//! ([`head`]), before the rest is expanded or walked, and says the most
//! atomos reads the whole file to ([`Header::file_bytes`]): its image
//! data taken twice over, an allowance chosen above what deflate's longest
//! code makes of it, and a stated allowance for the chunks beside it. That
//! is a bound of atomos's, not of PNG's: a PNG valid by its specification
//! may be longer -- empty stored blocks of deflate, image data chunks of
//! no bytes, more than the allowance of text or Exif beside the picture --
//! and is refused as past it. A PNG of one pixel that carries two
//! gibibytes is refused by its size before a byte past its header is
//! read.

/// The largest a side may be: 2^31 - 1 pixels (section 11.2.1).
const LARGEST_SIDE: u32 = 0x7fff_ffff;

/// The bytes a PNG's header ends at: the signature's eight, and the
/// header's chunk, its data's thirteen framed by twelve (sections 5.2,
/// 5.3 and 11.2.1).
pub const HEAD: usize = 8 + 12 + 13;

/// What a PNG may hold beside its image data: 16 MiB, for its signature,
/// its header, its palette and its end, the ancillary chunks -- a colour
/// profile of kilobytes to a few megabytes, text and Exif of a few
/// kilobytes -- and the framing of image data cut into many small chunks.
pub const ALLOWANCE: u64 = 16 << 20;

/// How a PNG's samples make a pixel (section 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Colour {
    /// Grey: colour type 0.
    Grey,
    /// Red, green and blue: colour type 2.
    Rgb,
    /// An index into a palette: colour type 3.
    Indexed,
    /// Grey and alpha: colour type 4.
    GreyAlpha,
    /// Red, green, blue and alpha: colour type 6.
    RgbAlpha,
}

impl Colour {
    /// The samples a pixel of this colour has (section 6.1).
    fn samples(self) -> u32 {
        match self {
            Self::Grey | Self::Indexed => 1,
            Self::GreyAlpha => 2,
            Self::Rgb => 3,
            Self::RgbAlpha => 4,
        }
    }

    /// The colour of the colour type `code`, none for a type PNG has not.
    fn of(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Grey),
            2 => Some(Self::Rgb),
            3 => Some(Self::Indexed),
            4 => Some(Self::GreyAlpha),
            6 => Some(Self::RgbAlpha),
            _ => None,
        }
    }

    /// Whether a sample of this colour may be `depth` bits deep (table
    /// 11.1).
    fn allows(self, depth: u8) -> bool {
        match self {
            Self::Grey => matches!(depth, 1 | 2 | 4 | 8 | 16),
            Self::Indexed => matches!(depth, 1 | 2 | 4 | 8),
            Self::Rgb | Self::GreyAlpha | Self::RgbAlpha => matches!(depth, 8 | 16),
        }
    }
}

/// What a PNG's header says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
    /// How many bits a sample has.
    pub depth: u8,
    /// How its samples make a pixel.
    pub colour: Colour,
    /// Whether it is interlaced (Adam7).
    pub interlaced: bool,
}

impl Header {
    /// The bytes decoding it costs, decoded as a decoder hands it on: four
    /// samples a pixel -- red, green, blue and alpha -- of a byte each, or
    /// of two where its samples have sixteen bits. The largest sides a
    /// header may give cost more than 64 bits count: that is `u64::MAX`,
    /// more than any budget.
    #[must_use]
    pub fn decoded_bytes(&self) -> u64 {
        let sample = if self.depth == 16 { 2 } else { 1 };
        (u64::from(self.width) * u64::from(self.height)).saturating_mul(4 * sample)
    }

    /// The most bytes atomos reads a picture of this header to -- a bound
    /// of atomos's choosing, which a PNG valid by its specification may
    /// pass (empty deflate blocks or image data chunks, ancillary chunks
    /// past [`ALLOWANCE`]): its image data, each scanline's filter byte and
    /// its pixels ([`atomos_png::filtered_bytes`]), taken twice over -- the
    /// allowance chosen for deflating it: every byte a literal of
    /// deflate's longest code, fifteen bits (RFC 1951, section 3.2.7), is
    /// under two bytes, which leaves a sixteenth for the blocks' headers
    /// and the chunks' framing -- and [`ALLOWANCE`] beside it. It
    /// saturates at `u64::MAX`, more than any budget.
    #[must_use]
    pub fn file_bytes(&self) -> u64 {
        let filtered = atomos_png::filtered_bytes(
            self.width,
            self.height,
            u32::from(self.depth) * self.colour.samples(),
            self.interlaced,
        );
        filtered.saturating_mul(2).saturating_add(ALLOWANCE)
    }
}

/// Why a PNG's framing was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Its chunks, refused by the one reader of a PNG's framing: no
    /// signature, a chunk cut short, too long, of a type that is not four
    /// letters or not the CRC-32 it carries.
    #[error(transparent)]
    Framing(#[from] atomos_png::Error),
    /// No header first, or a header that is no header.
    #[error("has no header of its own first: {why}")]
    Header {
        /// What is wrong with it.
        why: &'static str,
    },
    /// A chunk where it may not be.
    #[error("has a chunk `{kind}` out of its place: {why}")]
    Order {
        /// The chunk's type.
        kind: String,
        /// Where it may be.
        why: &'static str,
    },
    /// A critical chunk the format does not define.
    #[error("has a chunk `{kind}` a decoder must understand, which PNG does not define")]
    Critical {
        /// The chunk's type.
        kind: String,
    },
    /// A palette missing, malformed, or where none may be.
    #[error("has a palette that {why}")]
    Palette {
        /// What is wrong with it.
        why: &'static str,
    },
    /// No image data.
    #[error("has no image data")]
    Empty,
    /// An animation.
    #[error("is animated, and a layer is one picture")]
    Animated,
    /// Bytes after its end.
    #[error("goes on after its end, at byte {at}")]
    Trailing {
        /// Where the bytes after the end begin.
        at: usize,
    },
    /// No end.
    #[error("has no end")]
    Unended,
}

/// The walk's refusal `error` of a PNG `length` bytes long, as this reader
/// says it: bytes that end between two chunks, before `IEND`, have no end.
fn walked(error: atomos_png::Error, length: usize) -> Error {
    match error {
        atomos_png::Error::Cut { at } if at == length => Error::Unended,
        error => Error::Framing(error),
    }
}

/// The next chunk of the walk `chunks` over a PNG `length` bytes long.
///
/// While it goes on, the walk hands on a chunk or its refusal -- bytes that
/// end hand on [`atomos_png::Error::Cut`] -- and it ends only after `IEND`
/// or a refusal, at both of which [`read`] stops. So it is never asked once
/// it has ended: an ended walk's `None` cannot reach this reader, and would
/// read as a PNG with no end.
fn next<'a>(
    chunks: &mut atomos_png::Chunks<'a>,
    length: usize,
) -> Result<atomos_png::Chunk<'a>, Error> {
    chunks
        .next()
        .ok_or(Error::Unended)?
        .map_err(|error| walked(error, length))
}

/// The header of the PNG `input` begins with: its signature and its first
/// chunk, which must be its header, read from the walk `chunks` over it.
fn first(chunks: &mut atomos_png::Chunks<'_>, input: &[u8]) -> Result<Header, Error> {
    let first = next(chunks, input.len())?;
    if &first.kind != b"IHDR" {
        return Err(Error::Header {
            why: "its first chunk is not its header",
        });
    }
    header(first.data)
}

/// The header of a PNG whose first bytes are `input` -- [`HEAD`] of them
/// hold it -- read and checked, its chunk's CRC-32 among it, and nothing
/// after it: what a reader judges a picture by before it holds the rest.
///
/// # Errors
///
/// [`Error`], naming what of the signature or the header is wrong; a PNG
/// whose bytes end before its header does has no end.
pub fn head(input: &[u8]) -> Result<Header, Error> {
    first(&mut atomos_png::read(input)?, input)
}

/// The header `data`, an `IHDR` chunk's, says.
fn header(data: &[u8]) -> Result<Header, Error> {
    let refused = |why| Err(Error::Header { why });
    let Ok(fields) = <[u8; 13]>::try_from(data) else {
        return refused("its header is not thirteen bytes");
    };
    let width = u32::from_be_bytes([fields[0], fields[1], fields[2], fields[3]]);
    let height = u32::from_be_bytes([fields[4], fields[5], fields[6], fields[7]]);
    if !(1..=LARGEST_SIDE).contains(&width) || !(1..=LARGEST_SIDE).contains(&height) {
        return refused("its header says a side of no pixels, or of more than 2^31 - 1");
    }
    let Some(colour) = Colour::of(fields[9]) else {
        return refused("its header says a colour type PNG has not");
    };
    let depth = fields[8];
    if !colour.allows(depth) {
        return refused("its header says a depth its colour type has not");
    }
    if fields[10] != 0 || fields[11] != 0 {
        return refused("its header says a compression or a filter method PNG has not");
    }
    let interlaced = match fields[12] {
        0 => false,
        1 => true,
        _ => return refused("its header says an interlace method PNG has not"),
    };
    Ok(Header {
        width,
        height,
        depth,
        colour,
        interlaced,
    })
}

/// The header of the PNG `input`, its framing checked whole, a chunk at a
/// time.
///
/// # Errors
///
/// [`Error`], naming what of the framing is wrong.
pub fn read(input: &[u8]) -> Result<Header, Error> {
    let mut chunks = atomos_png::read(input)?;
    let header = first(&mut chunks, input)?;
    let order = |kind: [u8; 4], why| Error::Order {
        kind: String::from_utf8_lossy(&kind).into_owned(),
        why,
    };
    // Where the image data is: not yet, running, or ended.
    let mut data = Data::Before;
    let mut palette = false;
    loop {
        let chunk = next(&mut chunks, input.len())?;
        if data == Data::Running && &chunk.kind != b"IDAT" {
            data = Data::After;
        }
        match &chunk.kind {
            b"IHDR" => return Err(order(chunk.kind, "a PNG has one header, first")),
            b"PLTE" => {
                if palette || data != Data::Before {
                    return Err(order(
                        chunk.kind,
                        "a palette comes once, before the image data",
                    ));
                }
                if matches!(header.colour, Colour::Grey | Colour::GreyAlpha) {
                    return Err(Error::Palette {
                        why: "a picture of grey may not have",
                    });
                }
                let entries = chunk.data.len() / 3;
                if chunk.data.len() % 3 != 0 || entries == 0 || entries > 256 {
                    return Err(Error::Palette {
                        why: "is not one to 256 entries of three bytes",
                    });
                }
                if header.colour == Colour::Indexed && entries > 1 << header.depth {
                    return Err(Error::Palette {
                        why: "has more entries than its bit depth indexes",
                    });
                }
                palette = true;
            }
            b"IDAT" => {
                if data == Data::After {
                    return Err(order(chunk.kind, "the image data is one run of chunks"));
                }
                if header.colour == Colour::Indexed && !palette {
                    return Err(Error::Palette {
                        why: "an indexed picture lacks before its image data",
                    });
                }
                data = Data::Running;
            }
            b"IEND" => {
                if !chunk.data.is_empty() {
                    return Err(order(chunk.kind, "the end holds no data"));
                }
                if data == Data::Before {
                    return Err(Error::Empty);
                }
                if let Some(after) = chunks.after_end().filter(|after| !after.is_empty()) {
                    return Err(Error::Trailing {
                        at: input.len() - after.len(),
                    });
                }
                return Ok(header);
            }
            b"acTL" => return Err(Error::Animated),
            kind if kind[0].is_ascii_uppercase() => {
                return Err(Error::Critical {
                    kind: String::from_utf8_lossy(kind).into_owned(),
                });
            }
            _ => {}
        }
    }
}

/// Where a PNG's image data is, as its chunks are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Data {
    /// None read yet.
    Before,
    /// The last chunk read was some.
    Running,
    /// A chunk of another kind followed it.
    After,
}

#[cfg(test)]
mod tests {
    use atomos_png::SIGNATURE;

    use super::{ALLOWANCE, Colour, Error, Header, read};

    fn chunk(kind: [u8; 4], data: &[u8]) -> Vec<u8> {
        atomos_png::framed(kind, data).expect("a chunk")
    }

    fn ihdr(width: u32, height: u32, depth: u8, colour: u8, interlace: u8) -> Vec<u8> {
        let mut data = width.to_be_bytes().to_vec();
        data.extend(height.to_be_bytes());
        data.extend([depth, colour, 0, 0, interlace]);
        chunk(*b"IHDR", &data)
    }

    fn png(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut png = SIGNATURE.to_vec();
        for part in chunks {
            png.extend_from_slice(part);
        }
        png
    }

    fn plain(middle: &[Vec<u8>]) -> Vec<u8> {
        let mut chunks = vec![ihdr(3, 2, 8, 6, 0)];
        chunks.extend_from_slice(middle);
        chunks.push(chunk(*b"IDAT", &[1, 2, 3]));
        chunks.push(chunk(*b"IEND", &[]));
        png(&chunks)
    }

    /// Verifies: REQ-FORMAT-316. Technique: equivalence -- each colour
    /// type, at a depth it takes. Oracle: specification -- a picture of
    /// three by two is two scanlines, each a filter byte and its pixels'
    /// bits filled to a byte, taken twice over, beside the allowance.
    #[test]
    fn the_most_a_picture_is_read_to_counts_the_samples_of_its_colour() {
        let most = |colour, depth, interlaced| {
            Header {
                width: 3,
                height: 2,
                depth,
                colour,
                interlaced,
            }
            .file_bytes()
                - ALLOWANCE
        };
        // A row of 3 pixels at 8 bits: 1 + 3 bytes, two rows, twice over.
        assert_eq!(most(Colour::Grey, 8, false), 2 * 2 * (1 + 3));
        // At 4 bits, the row's 12 bits fill 2 bytes.
        assert_eq!(most(Colour::Indexed, 4, false), 2 * 2 * (1 + 2));
        assert_eq!(most(Colour::GreyAlpha, 8, false), 2 * 2 * (1 + 6));
        assert_eq!(most(Colour::GreyAlpha, 16, false), 2 * 2 * (1 + 12));
        assert_eq!(most(Colour::Rgb, 8, false), 2 * 2 * (1 + 9));
        assert_eq!(most(Colour::RgbAlpha, 16, false), 2 * 2 * (1 + 24));
        // Adam7 of 3 by 2: passes 1, 4 and 6 a pixel each, pass 7 a row of
        // three, the rest empty -- four scanlines of four-byte pixels.
        assert_eq!(
            most(Colour::RgbAlpha, 8, true),
            2 * ((1 + 4) + (1 + 4) + (1 + 4) + (1 + 12))
        );
    }

    #[test]
    fn a_png_s_header_is_read_and_what_decoding_it_costs_said() {
        let header =
            read(&plain(&[chunk(*b"sRGB", &[0]), chunk(*b"tEXt", b"a\0b")])).expect("a PNG");
        assert_eq!(
            header,
            Header {
                width: 3,
                height: 2,
                depth: 8,
                colour: Colour::RgbAlpha,
                interlaced: false
            }
        );
        assert_eq!(header.decoded_bytes(), 24);
        let deep = Header {
            depth: 16,
            ..header
        };
        assert_eq!(deep.decoded_bytes(), 48);
        let largest = Header {
            width: 0x7fff_ffff,
            height: 0x7fff_ffff,
            ..deep
        };
        assert_eq!(largest.decoded_bytes(), u64::MAX, "beyond 64 bits");
        let indexed = png(&[
            ihdr(1, 1, 4, 3, 1),
            chunk(*b"PLTE", &[0; 6]),
            chunk(*b"IDAT", &[0]),
            chunk(*b"IDAT", &[0]),
            chunk(*b"IEND", &[]),
        ]);
        let header = read(&indexed).expect("indexed");
        assert_eq!(
            (header.colour, header.depth, header.interlaced),
            (Colour::Indexed, 4, true)
        );
        for (colour, depth, expected) in [
            (0, 1, Colour::Grey),
            (0, 16, Colour::Grey),
            (2, 8, Colour::Rgb),
            (4, 16, Colour::GreyAlpha),
            (6, 16, Colour::RgbAlpha),
        ] {
            let header = read(&png(&[
                ihdr(1, 1, depth, colour, 0),
                chunk(*b"IDAT", &[0]),
                chunk(*b"IEND", &[]),
            ]))
            .expect("a colour");
            assert_eq!((header.colour, header.depth), (expected, depth));
        }
        let largest = read(&png(&[
            ihdr(0x7fff_ffff, 1, 8, 0, 0),
            chunk(*b"IDAT", &[0]),
            chunk(*b"IEND", &[]),
        ]))
        .expect("the largest side");
        assert_eq!(largest.width, 0x7fff_ffff);
    }

    #[test]
    fn a_header_that_is_no_header_is_refused_by_why() {
        let refused = |chunks: &[Vec<u8>]| read(&png(chunks)).expect_err("refused");
        let tail = [chunk(*b"IDAT", &[0]), chunk(*b"IEND", &[])];
        let with = |first: Vec<u8>| {
            let mut chunks = vec![first];
            chunks.extend_from_slice(&tail);
            refused(&chunks)
        };
        let why = |error: Error| match error {
            Error::Header { why } => why,
            other => panic!("not the header: {}", atomos_error::said(&other)),
        };
        assert_eq!(
            why(with(chunk(*b"IDAT", &[0]))),
            "its first chunk is not its header"
        );
        assert_eq!(
            why(with(chunk(*b"IHDR", &[0; 12]))),
            "its header is not thirteen bytes"
        );
        assert!(why(with(ihdr(0, 1, 8, 6, 0))).starts_with("its header says a side"));
        assert!(why(with(ihdr(1, 0x8000_0000, 8, 6, 0))).starts_with("its header says a side"));
        assert_eq!(
            why(with(ihdr(1, 1, 8, 5, 0))),
            "its header says a colour type PNG has not"
        );
        for (depth, colour) in [(3, 0), (16, 3), (4, 2), (1, 4), (2, 6)] {
            assert_eq!(
                why(with(ihdr(1, 1, depth, colour, 0))),
                "its header says a depth its colour type has not"
            );
        }
        let mut odd = ihdr(1, 1, 8, 6, 0);
        let mut fields = odd[8..21].to_vec();
        fields[10] = 1;
        odd = chunk(*b"IHDR", &fields);
        assert!(why(with(odd)).starts_with("its header says a compression"));
        fields[10] = 0;
        fields[11] = 1;
        assert!(why(with(chunk(*b"IHDR", &fields))).starts_with("its header says a compression"));
        assert_eq!(
            why(with(ihdr(1, 1, 8, 6, 2))),
            "its header says an interlace method PNG has not"
        );
    }

    #[test]
    fn a_framing_that_is_broken_is_refused_where_it_breaks() {
        let framing = |error| Err(Error::Framing(error));
        assert_eq!(read(b"GIF89a"), framing(atomos_png::Error::Signature));
        let whole = plain(&[]);
        assert_eq!(
            read(&whole[..12]),
            framing(atomos_png::Error::Cut { at: 8 })
        );
        assert_eq!(
            read(&whole[..30]),
            framing(atomos_png::Error::Cut { at: 8 })
        );
        let mut summed = whole.clone();
        summed[20] ^= 1;
        assert_eq!(
            read(&summed),
            framing(atomos_png::Error::Sum {
                kind: *b"IHDR",
                at: 8
            })
        );
        let mut long = SIGNATURE.to_vec();
        long.extend([0x80, 0, 0, 0]);
        long.extend(b"IHDR");
        assert_eq!(read(&long), framing(atomos_png::Error::Length { at: 8 }));
        let mut unlettered = SIGNATURE.to_vec();
        unlettered.extend([0, 0, 0, 0, b'I', b'H', b'D', b'1']);
        assert_eq!(
            read(&unlettered),
            framing(atomos_png::Error::Kind { at: 8 })
        );
        let mut huge = SIGNATURE.to_vec();
        huge.extend([0x7f, 0xff, 0xff, 0xff]);
        huge.extend(b"IHDR");
        assert_eq!(read(&huge), framing(atomos_png::Error::Cut { at: 8 }));
        // Bytes that end between two chunks, before `IEND` -- after the
        // signature, or after a chunk -- have no end; a chunk cut short
        // within itself is the walk's refusal.
        let unended = &whole[..whole.len() - 12];
        assert_eq!(read(unended), Err(Error::Unended));
        assert_eq!(read(&SIGNATURE), Err(Error::Unended));
        assert_eq!(
            read(&whole[..whole.len() - 1]),
            framing(atomos_png::Error::Cut {
                at: whole.len() - 12
            })
        );
        let mut trailing = whole.clone();
        trailing.extend(b"tail");
        assert_eq!(read(&trailing), Err(Error::Trailing { at: whole.len() }));
    }

    #[test]
    fn chunks_out_of_their_place_are_refused_by_the_rule_they_break() {
        let ordered = |kind: &str, why: &'static str| {
            Err(Error::Order {
                kind: kind.to_owned(),
                why,
            })
        };
        assert_eq!(
            read(&plain(&[ihdr(1, 1, 8, 6, 0)])),
            ordered("IHDR", "a PNG has one header, first")
        );
        let split = png(&[
            ihdr(1, 1, 8, 6, 0),
            chunk(*b"IDAT", &[0]),
            chunk(*b"tEXt", b"a\0b"),
            chunk(*b"IDAT", &[0]),
            chunk(*b"IEND", &[]),
        ]);
        assert_eq!(
            read(&split),
            ordered("IDAT", "the image data is one run of chunks")
        );
        let late = png(&[
            ihdr(1, 1, 8, 2, 0),
            chunk(*b"IDAT", &[0]),
            chunk(*b"PLTE", &[0; 3]),
            chunk(*b"IEND", &[]),
        ]);
        assert_eq!(
            read(&late),
            ordered("PLTE", "a palette comes once, before the image data")
        );
        let twice = plain(&[chunk(*b"PLTE", &[0; 3]), chunk(*b"PLTE", &[0; 3])]);
        assert_eq!(
            read(&twice),
            ordered("PLTE", "a palette comes once, before the image data")
        );
        let full = png(&[
            ihdr(1, 1, 8, 6, 0),
            chunk(*b"IDAT", &[0]),
            chunk(*b"IEND", &[0]),
        ]);
        assert_eq!(read(&full), ordered("IEND", "the end holds no data"));
        let empty = png(&[ihdr(1, 1, 8, 6, 0), chunk(*b"IEND", &[])]);
        assert_eq!(read(&empty), Err(Error::Empty));
        assert_eq!(
            read(&plain(&[chunk(*b"acTL", &[0; 8])])),
            Err(Error::Animated)
        );
        assert_eq!(
            read(&plain(&[chunk(*b"XYZW", &[])])),
            Err(Error::Critical {
                kind: "XYZW".to_owned()
            })
        );
        assert_eq!(
            read(&plain(&[chunk(*b"xyZW", &[1])])).map(|header| header.width),
            Ok(3)
        );
    }

    #[test]
    fn a_palette_is_held_to_its_colour_type_and_its_size() {
        let palette = |colour: u8, entries: &[u8]| {
            read(&png(&[
                ihdr(1, 1, 8, colour, 0),
                chunk(*b"PLTE", entries),
                chunk(*b"IDAT", &[0]),
                chunk(*b"IEND", &[]),
            ]))
        };
        let refused = |why| Err(Error::Palette { why });
        assert_eq!(
            palette(0, &[0; 3]),
            refused("a picture of grey may not have")
        );
        assert_eq!(
            palette(4, &[0; 3]),
            refused("a picture of grey may not have")
        );
        assert_eq!(
            palette(3, &[0; 4]),
            refused("is not one to 256 entries of three bytes")
        );
        assert_eq!(
            palette(3, &[]),
            refused("is not one to 256 entries of three bytes")
        );
        assert_eq!(
            palette(3, &[0; 771]),
            refused("is not one to 256 entries of three bytes")
        );
        assert!(palette(3, &[0; 768]).is_ok());
        let indexed = |depth: u8, entries: usize| {
            read(&png(&[
                ihdr(1, 1, depth, 3, 0),
                chunk(*b"PLTE", &vec![0; entries * 3]),
                chunk(*b"IDAT", &[0]),
                chunk(*b"IEND", &[]),
            ]))
        };
        assert!(indexed(1, 2).is_ok());
        assert_eq!(
            indexed(1, 3),
            refused("has more entries than its bit depth indexes")
        );
        assert!(indexed(4, 16).is_ok());
        assert_eq!(
            indexed(4, 17),
            refused("has more entries than its bit depth indexes")
        );
        assert!(palette(2, &[0; 3]).is_ok());
        assert!(palette(6, &[0; 3]).is_ok());
        let missing = png(&[
            ihdr(1, 1, 8, 3, 0),
            chunk(*b"IDAT", &[0]),
            chunk(*b"IEND", &[]),
        ]);
        assert_eq!(
            read(&missing),
            refused("an indexed picture lacks before its image data")
        );
    }

    #[test]
    fn every_refusal_says_what_it_is_about() {
        let said = [
            (
                Error::Framing(atomos_png::Error::Signature),
                "is no PNG: it does not begin with PNG's signature",
            ),
            (
                Error::Framing(atomos_png::Error::Sum {
                    kind: *b"IDAT",
                    at: 33,
                }),
                "has a chunk `IDAT` at byte 33 that is not the CRC-32 it carries",
            ),
            (Error::Empty, "has no image data"),
            (Error::Animated, "is animated, and a layer is one picture"),
            (
                Error::Trailing { at: 9 },
                "goes on after its end, at byte 9",
            ),
            (Error::Unended, "has no end"),
            (
                Error::Critical {
                    kind: "XYZW".to_owned(),
                },
                "has a chunk `XYZW` a decoder must understand, which PNG does not define",
            ),
        ];
        for (error, text) in said {
            assert_eq!(error.to_string(), text);
        }
    }
}
