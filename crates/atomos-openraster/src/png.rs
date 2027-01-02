// SPDX-License-Identifier: Apache-2.0

//! A PNG's framing, read before a byte of it is decoded: its chunks, as
//! the one reader of a PNG's framing walks them (`atomos-png`, decision
//! 0251) -- each held to its length, its letters and its CRC-32 -- and,
//! on top of that walk, what a layer's PNG must be, read a chunk at a time
//! so that it is refused before anything is allocated for it: its header,
//! read as the one PNG header is (`atomos_png::Header`, decision 0251 as
//! amended 2026-12-31), which says how large the picture is and so what
//! decoding it would cost (W3C PNG, third edition, section 5), the chunks'
//! order, the palette, no critical chunk PNG does not define, no animation,
//! nothing after the end.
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

use atomos_png::{ColourType, Header, Malformed};

/// The bytes decoding the picture of `header` costs, decoded as a decoder
/// hands it on: four samples a pixel -- red, green, blue and alpha -- of a
/// byte each, or of two where its samples have sixteen bits. The largest
/// sides a header may give cost more than 64 bits count: that is
/// `u64::MAX`, more than any budget.
#[must_use]
pub fn decoded_bytes(header: &Header) -> u64 {
    let sample = if header.bit_depth() == 16 { 2 } else { 1 };
    (u64::from(header.width()) * u64::from(header.height())).saturating_mul(4 * sample)
}

atomos_error::error! {
    /// Why a PNG's framing was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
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

/// The refusal of a header the one PNG header refused, `error`, as this
/// reader says it: a sentence for each rule it breaks.
fn malformed(error: Malformed) -> Error {
    let why = match error {
        Malformed::Length { .. } => "its header is not thirteen bytes",
        Malformed::Side { .. } => "its header says a side of no pixels, or of more than 2^31 - 1",
        Malformed::ColourType { .. } => "its header says a colour type PNG has not",
        Malformed::Depth { .. } => "its header says a depth its colour type has not",
        Malformed::Methods { .. } => "its header says a compression or a filter method PNG has not",
        Malformed::Interlace { .. } => "its header says an interlace method PNG has not",
    };
    Error::Header { why }
}

/// The header of the PNG `input`, its framing checked whole, a chunk at a
/// time.
///
/// # Errors
///
/// [`Error`], naming what of the framing is wrong.
pub fn read(input: &[u8]) -> Result<Header, Error> {
    let mut chunks = atomos_png::read(input)?;
    let first = next(&mut chunks, input.len())?;
    if &first.kind != b"IHDR" {
        return Err(Error::Header {
            why: "its first chunk is not its header",
        });
    }
    let header = Header::read(first.data).map_err(malformed)?;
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
                if matches!(
                    header.colour_type(),
                    ColourType::Grey | ColourType::GreyAlpha
                ) {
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
                if header.colour_type() == ColourType::Indexed && entries > 1 << header.bit_depth()
                {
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
                if header.colour_type() == ColourType::Indexed && !palette {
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
    use atomos_png::{ColourType, Header, Interlace, SIGNATURE};

    use super::{Error, decoded_bytes, read};

    fn chunk(kind: [u8; 4], data: &[u8]) -> Vec<u8> {
        atomos_png::framed(kind, data).expect("a chunk")
    }

    /// The header of a picture `width` by `height`, `bit_depth` bits a
    /// sample of `colour_type`, its pixels ordered by `interlace`.
    fn header(
        width: u32,
        height: u32,
        bit_depth: u8,
        colour_type: ColourType,
        interlace: Interlace,
    ) -> Header {
        Header::new(width, height, bit_depth, colour_type, interlace).expect("a header PNG allows")
    }

    /// The chunk of a header of a picture of `width` by `height` pixels,
    /// `bit_depth` bits a sample of `colour_type`, not interlaced.
    fn ihdr(width: u32, height: u32, bit_depth: u8, colour_type: ColourType) -> Vec<u8> {
        header(width, height, bit_depth, colour_type, Interlace::None).framed()
    }

    /// The chunk of a header of a pixel of eight bits of RGB with opacity,
    /// its byte `at` made `byte`: a header PNG may not allow, as no
    /// [`Header`] can be.
    fn broken(at: usize, byte: u8) -> Vec<u8> {
        let mut data = header(1, 1, 8, ColourType::RgbAlpha, Interlace::None).bytes();
        data[at] = byte;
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
        let mut chunks = vec![ihdr(3, 2, 8, ColourType::RgbAlpha)];
        chunks.extend_from_slice(middle);
        chunks.push(chunk(*b"IDAT", &[1, 2, 3]));
        chunks.push(chunk(*b"IEND", &[]));
        png(&chunks)
    }

    #[test]
    fn a_png_s_header_is_read_and_what_decoding_it_costs_said() {
        let read_header =
            read(&plain(&[chunk(*b"sRGB", &[0]), chunk(*b"tEXt", b"a\0b")])).expect("a PNG");
        assert_eq!(
            read_header,
            header(3, 2, 8, ColourType::RgbAlpha, Interlace::None)
        );
        assert_eq!(decoded_bytes(&read_header), 24);
        let deep = header(3, 2, 16, ColourType::RgbAlpha, Interlace::None);
        assert_eq!(decoded_bytes(&deep), 48);
        let largest = header(
            Header::LARGEST_SIDE,
            Header::LARGEST_SIDE,
            16,
            ColourType::RgbAlpha,
            Interlace::None,
        );
        assert_eq!(decoded_bytes(&largest), u64::MAX, "beyond 64 bits");
        let indexed = png(&[
            header(1, 1, 4, ColourType::Indexed, Interlace::Adam7).framed(),
            chunk(*b"PLTE", &[0; 6]),
            chunk(*b"IDAT", &[0]),
            chunk(*b"IDAT", &[0]),
            chunk(*b"IEND", &[]),
        ]);
        assert_eq!(
            read(&indexed),
            Ok(header(1, 1, 4, ColourType::Indexed, Interlace::Adam7))
        );
        for (colour_type, bit_depth) in [
            (ColourType::Grey, 1),
            (ColourType::Grey, 16),
            (ColourType::Rgb, 8),
            (ColourType::GreyAlpha, 16),
            (ColourType::RgbAlpha, 16),
        ] {
            let read_header = read(&png(&[
                ihdr(1, 1, bit_depth, colour_type),
                chunk(*b"IDAT", &[0]),
                chunk(*b"IEND", &[]),
            ]))
            .expect("a colour");
            assert_eq!(
                (read_header.colour_type(), read_header.bit_depth()),
                (colour_type, bit_depth)
            );
        }
        let widest = read(&png(&[
            ihdr(Header::LARGEST_SIDE, 1, 8, ColourType::Grey),
            chunk(*b"IDAT", &[0]),
            chunk(*b"IEND", &[]),
        ]))
        .expect("the largest side");
        assert_eq!(widest.width(), Header::LARGEST_SIDE);
    }

    /// Verifies: REQ-FORMAT-69. Technique: partition. Oracle:
    /// specification -- the header first, and each rule of section 11.2.1
    /// the one PNG header refuses by, handed on as this reader's sentence
    /// for it; which header breaks which rule is `atomos-png`'s to test,
    /// each byte of it (REQ-FORMAT-291).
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
        let side = "its header says a side of no pixels, or of more than 2^31 - 1";
        // The width 0, and the height 2^31 + 1.
        assert_eq!(why(with(broken(3, 0))), side);
        assert_eq!(why(with(broken(4, 0x80))), side);
        assert_eq!(
            why(with(broken(9, 5))),
            "its header says a colour type PNG has not"
        );
        assert_eq!(
            why(with(broken(8, 3))),
            "its header says a depth its colour type has not"
        );
        for method in [10, 11] {
            assert_eq!(
                why(with(broken(method, 1))),
                "its header says a compression or a filter method PNG has not"
            );
        }
        assert_eq!(
            why(with(broken(12, 2))),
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
            read(&plain(&[ihdr(1, 1, 8, ColourType::RgbAlpha)])),
            ordered("IHDR", "a PNG has one header, first")
        );
        let split = png(&[
            ihdr(1, 1, 8, ColourType::RgbAlpha),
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
            ihdr(1, 1, 8, ColourType::Rgb),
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
            ihdr(1, 1, 8, ColourType::RgbAlpha),
            chunk(*b"IDAT", &[0]),
            chunk(*b"IEND", &[0]),
        ]);
        assert_eq!(read(&full), ordered("IEND", "the end holds no data"));
        let empty = png(&[ihdr(1, 1, 8, ColourType::RgbAlpha), chunk(*b"IEND", &[])]);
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
            read(&plain(&[chunk(*b"xyZW", &[1])])).map(|header| header.width()),
            Ok(3)
        );
    }

    #[test]
    fn a_palette_is_held_to_its_colour_type_and_its_size() {
        let palette = |colour_type: ColourType, entries: &[u8]| {
            read(&png(&[
                ihdr(1, 1, 8, colour_type),
                chunk(*b"PLTE", entries),
                chunk(*b"IDAT", &[0]),
                chunk(*b"IEND", &[]),
            ]))
        };
        let refused = |why| Err(Error::Palette { why });
        assert_eq!(
            palette(ColourType::Grey, &[0; 3]),
            refused("a picture of grey may not have")
        );
        assert_eq!(
            palette(ColourType::GreyAlpha, &[0; 3]),
            refused("a picture of grey may not have")
        );
        assert_eq!(
            palette(ColourType::Indexed, &[0; 4]),
            refused("is not one to 256 entries of three bytes")
        );
        assert_eq!(
            palette(ColourType::Indexed, &[]),
            refused("is not one to 256 entries of three bytes")
        );
        assert_eq!(
            palette(ColourType::Indexed, &[0; 771]),
            refused("is not one to 256 entries of three bytes")
        );
        assert!(palette(ColourType::Indexed, &[0; 768]).is_ok());
        let indexed = |depth: u8, entries: usize| {
            read(&png(&[
                ihdr(1, 1, depth, ColourType::Indexed),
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
        assert!(palette(ColourType::Rgb, &[0; 3]).is_ok());
        assert!(palette(ColourType::RgbAlpha, &[0; 3]).is_ok());
        let missing = png(&[
            ihdr(1, 1, 8, ColourType::Indexed),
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
