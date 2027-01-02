// SPDX-License-Identifier: Apache-2.0

//! A PNG's header, the thirteen bytes of its chunk `IHDR`, as one type
//! (W3C PNG Specification, third edition, section 11.2.1; decision 0251 as
//! amended 2026-12-31).
//!
//! The header is the format's grammar, the same for every reader and
//! writer: a width and a height of 1 to 2^31 - 1 pixels, a colour type of
//! 0, 2, 3, 4 or 6 with a bit depth its row of table 11.1 allows,
//! compression method 0, filter method 0 and interlace method 0 or 1. A
//! [`Header`] is made only by [`Header::new`] and [`Header::read`], each of
//! which holds it to all of that, and its fields are private: so every
//! header there is can be written ([`Header::bytes`], [`Header::framed`]),
//! and every one read is one the format allows. What a header means to a
//! reader -- where it must stand, what a picture of its size costs, which
//! depths and colour types the reader takes -- is the reader's own.

/// How a PNG's samples make a pixel: its colour type (section 11.2.1,
/// table 11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColourType {
    /// Grey: colour type 0, of 1, 2, 4, 8 or 16 bits a sample.
    Grey,
    /// Red, green and blue: colour type 2, of 8 or 16 bits a sample.
    Rgb,
    /// An index into a palette: colour type 3, of 1, 2, 4 or 8 bits.
    Indexed,
    /// Grey and opacity: colour type 4, of 8 or 16 bits a sample.
    GreyAlpha,
    /// Red, green, blue and opacity: colour type 6, of 8 or 16 bits a
    /// sample.
    RgbAlpha,
}

impl ColourType {
    /// Every colour type PNG has, in the order of their codes.
    pub const ALL: [Self; 5] = [
        Self::Grey,
        Self::Rgb,
        Self::Indexed,
        Self::GreyAlpha,
        Self::RgbAlpha,
    ];

    /// Its code, the header's tenth byte.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Grey => 0,
            Self::Rgb => 2,
            Self::Indexed => 3,
            Self::GreyAlpha => 4,
            Self::RgbAlpha => 6,
        }
    }

    /// The colour type of the code `code`; none for a code PNG has not.
    #[must_use]
    pub fn of_code(code: u8) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|colour_type| colour_type.code() == code)
    }

    /// Whether a sample of this colour type may be `bit_depth` bits deep
    /// (table 11.1).
    #[must_use]
    pub fn allows(self, bit_depth: u8) -> bool {
        match self {
            Self::Grey => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
            Self::Indexed => matches!(bit_depth, 1 | 2 | 4 | 8),
            Self::Rgb | Self::GreyAlpha | Self::RgbAlpha => matches!(bit_depth, 8 | 16),
        }
    }
}

/// How a PNG's pixels are ordered in its image data (section 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Interlace {
    /// Row after row: interlace method 0.
    None,
    /// In Adam7's seven passes: interlace method 1.
    Adam7,
}

impl Interlace {
    /// Its code, the header's last byte.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Adam7 => 1,
        }
    }

    /// The interlace method of the code `code`; none for a code PNG has
    /// not.
    #[must_use]
    pub fn of_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::None),
            1 => Some(Self::Adam7),
            _ => None,
        }
    }
}

/// What a PNG's header says: a header the format allows, and no other
/// (section 11.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Header {
    width: u32,
    height: u32,
    bit_depth: u8,
    colour_type: ColourType,
    interlace: Interlace,
}

atomos_error::error! {
    /// Why a PNG's header was refused: the first departure from section
    /// 11.2.1 found, reading its bytes in their order -- its length, its sides,
    /// its colour type, the depth that type allows, its methods.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Malformed {
        /// A header that is not thirteen bytes.
        #[error("has a header of {length} bytes, where PNG's is {}", Header::LENGTH)]
        Length {
            /// The bytes it is.
            length: usize,
        },
        /// A side of no pixel, or of more than 2^31 - 1.
        #[error(
            "is {width} by {height} pixels, where a picture is 1 to {} each way",
            Header::LARGEST_SIDE
        )]
        Side {
            /// Its width.
            width: u32,
            /// Its height.
            height: u32,
        },
        /// A colour type PNG has not.
        #[error("names the colour type {code}, which PNG has not")]
        ColourType {
            /// The colour type's code.
            code: u8,
        },
        /// A bit depth its colour type has not (table 11.1).
        #[error(
            "names {bit_depth} bits a sample for the colour type {}, which PNG does not allow",
            colour_type.code()
        )]
        Depth {
            /// The bit depth it names.
            bit_depth: u8,
            /// Its colour type.
            colour_type: ColourType,
        },
        /// A compression or filter method other than 0.
        #[error(
            "names the compression method {compression} and the filter method {filter}, where PNG \
         has method 0 of each alone"
        )]
        Methods {
            /// The compression method it names.
            compression: u8,
            /// The filter method it names.
            filter: u8,
        },
        /// An interlace method other than 0 and 1.
        #[error("names the interlace method {code}, where PNG has 0 and 1 alone")]
        Interlace {
            /// The interlace method's code.
            code: u8,
        },
    }
}

impl Header {
    /// The bytes of a header's data (section 11.2.1).
    pub const LENGTH: usize = 13;

    /// The widest and tallest a PNG may say it is: 2^31 - 1 pixels
    /// (section 11.2.1).
    pub const LARGEST_SIDE: u32 = 0x7fff_ffff;

    /// The header of a picture `width` by `height` pixels, `bit_depth`
    /// bits a sample of `colour_type`, its pixels ordered by `interlace`,
    /// compressed by deflate and filtered by PNG's five filters (methods 0).
    ///
    /// # Errors
    ///
    /// [`Malformed::Side`] for a side of no pixel or more than
    /// [`Header::LARGEST_SIDE`], then [`Malformed::Depth`] for a bit depth
    /// `colour_type` has not.
    pub fn new(
        width: u32,
        height: u32,
        bit_depth: u8,
        colour_type: ColourType,
        interlace: Interlace,
    ) -> Result<Self, Malformed> {
        Self::sides(width, height)?;
        Self::depth(bit_depth, colour_type)?;
        Ok(Self {
            width,
            height,
            bit_depth,
            colour_type,
            interlace,
        })
    }

    /// The header `data` says: the data of a chunk `IHDR`, held to section
    /// 11.2.1 whole.
    ///
    /// # Errors
    ///
    /// The first found, reading the bytes in their order:
    /// [`Malformed::Length`] for data that is not [`Header::LENGTH`] bytes,
    /// [`Malformed::Side`] for a side of no pixel or more than
    /// [`Header::LARGEST_SIDE`], [`Malformed::ColourType`] for a colour type
    /// PNG has not, [`Malformed::Depth`] for a bit depth that type has not,
    /// and [`Malformed::Methods`] and [`Malformed::Interlace`] for a method
    /// PNG has not.
    pub fn read(data: &[u8]) -> Result<Self, Malformed> {
        let fields = <[u8; Self::LENGTH]>::try_from(data)
            .map_err(|_| Malformed::Length { length: data.len() })?;
        let [
            sides @ ..,
            bit_depth,
            colour,
            compression,
            filter,
            interlace,
        ] = fields;
        let [width @ .., _, _, _, _] = sides;
        let [_, _, _, _, height @ ..] = sides;
        let (width, height) = (u32::from_be_bytes(width), u32::from_be_bytes(height));
        Self::sides(width, height)?;
        let colour_type =
            ColourType::of_code(colour).ok_or(Malformed::ColourType { code: colour })?;
        Self::depth(bit_depth, colour_type)?;
        if (compression, filter) != (0, 0) {
            return Err(Malformed::Methods {
                compression,
                filter,
            });
        }
        let interlace =
            Interlace::of_code(interlace).ok_or(Malformed::Interlace { code: interlace })?;
        Ok(Self {
            width,
            height,
            bit_depth,
            colour_type,
            interlace,
        })
    }

    /// Whether `width` and `height` are sides PNG allows.
    ///
    /// # Errors
    ///
    /// [`Malformed::Side`] for a side of no pixel or more than
    /// [`Header::LARGEST_SIDE`].
    fn sides(width: u32, height: u32) -> Result<(), Malformed> {
        let sides = 1..=Self::LARGEST_SIDE;
        if sides.contains(&width) && sides.contains(&height) {
            Ok(())
        } else {
            Err(Malformed::Side { width, height })
        }
    }

    /// Whether `colour_type` allows `bit_depth`.
    ///
    /// # Errors
    ///
    /// [`Malformed::Depth`] for a bit depth `colour_type` has not.
    fn depth(bit_depth: u8, colour_type: ColourType) -> Result<(), Malformed> {
        if colour_type.allows(bit_depth) {
            Ok(())
        } else {
            Err(Malformed::Depth {
                bit_depth,
                colour_type,
            })
        }
    }

    /// Its width in pixels: 1 to [`Header::LARGEST_SIDE`].
    #[must_use]
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Its height in pixels: 1 to [`Header::LARGEST_SIDE`].
    #[must_use]
    pub fn height(&self) -> u32 {
        self.height
    }

    /// How many bits a sample has: one its colour type allows.
    #[must_use]
    pub fn bit_depth(&self) -> u8 {
        self.bit_depth
    }

    /// How its samples make a pixel.
    #[must_use]
    pub fn colour_type(&self) -> ColourType {
        self.colour_type
    }

    /// How its pixels are ordered in its image data.
    #[must_use]
    pub fn interlace(&self) -> Interlace {
        self.interlace
    }

    /// Its thirteen bytes, as a chunk `IHDR` holds them: the width and the
    /// height big-endian, the bit depth, the colour type, the compression
    /// and filter methods 0 and the interlace method.
    #[must_use]
    pub fn bytes(&self) -> [u8; Self::LENGTH] {
        let mut bytes = [0; Self::LENGTH];
        bytes[..4].copy_from_slice(&self.width.to_be_bytes());
        bytes[4..8].copy_from_slice(&self.height.to_be_bytes());
        // The compression and filter methods are 0, as the bytes are made.
        bytes[8] = self.bit_depth;
        bytes[9] = self.colour_type.code();
        bytes[12] = self.interlace.code();
        bytes
    }

    /// Its chunk `IHDR`, framed for writing as [`crate::framed`] frames a
    /// chunk: its length, its type, its [`Header::bytes`] and their CRC-32.
    #[must_use]
    pub fn framed(&self) -> Vec<u8> {
        let mut chunk = Vec::with_capacity(Self::LENGTH + crate::FRAMING);
        crate::frame(&mut chunk, *b"IHDR", &self.bytes());
        chunk
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Strategy, any, prop_assert_eq, proptest};
    use proptest::sample::select;

    use super::{ColourType, Header, Interlace, Malformed};
    use crate::framed;

    /// Section 11.2.1's table 11.1, written out apart from the type it
    /// holds: each colour type's code and the bit depths it allows.
    const TABLE: [(u8, &[u8]); 5] = [
        (0, &[1, 2, 4, 8, 16]),
        (2, &[8, 16]),
        (3, &[1, 2, 4, 8]),
        (4, &[8, 16]),
        (6, &[8, 16]),
    ];

    /// Thirteen bytes of a header, each field as given, the compression
    /// and filter methods `methods`.
    fn fields(
        width: u32,
        height: u32,
        [bit_depth, colour, interlace]: [u8; 3],
        methods: [u8; 2],
    ) -> Vec<u8> {
        let mut data = width.to_be_bytes().to_vec();
        data.extend(height.to_be_bytes());
        data.extend([bit_depth, colour, methods[0], methods[1], interlace]);
        data
    }

    /// Verifies: REQ-FORMAT-291. Technique: partition. Oracle:
    /// specification -- section 11.2.1's field order: the width and the
    /// height big-endian, the bit depth, the colour type, the compression,
    /// filter and interlace methods; and its chunk framed as `IHDR` holding
    /// those bytes.
    #[test]
    fn a_header_is_its_thirteen_bytes_in_the_order_png_writes_them() {
        let header = Header::new(0x0102_0304, 5, 16, ColourType::RgbAlpha, Interlace::Adam7)
            .expect("a header PNG allows");
        assert_eq!(
            (
                header.width(),
                header.height(),
                header.bit_depth(),
                header.colour_type(),
                header.interlace()
            ),
            (0x0102_0304, 5, 16, ColourType::RgbAlpha, Interlace::Adam7)
        );
        assert_eq!(header.bytes(), [1, 2, 3, 4, 0, 0, 0, 5, 16, 6, 0, 0, 1]);
        assert_eq!(
            Some(header.framed()),
            framed(*b"IHDR", &header.bytes()),
            "the chunk the one framing makes"
        );
        assert_eq!(&header.framed()[..8], [0, 0, 0, 13, b'I', b'H', b'D', b'R']);
    }

    /// Verifies: REQ-FORMAT-291. Technique: exhaustive (every pair).
    /// Oracle: specification -- table 11.1, written out in the test: of
    /// every colour type code and every bit depth, those the table names
    /// are read, a code it has not is refused as one, and a depth its
    /// colour type has not as one; and so is every pair given to `new`.
    #[test]
    fn every_colour_type_and_depth_outside_table_11_1_is_refused_by_what_it_is() {
        for code in 0..=u8::MAX {
            let row = TABLE.iter().find(|(listed, _)| *listed == code);
            for bit_depth in 0..=u8::MAX {
                let read = Header::read(&fields(1, 1, [bit_depth, code, 0], [0, 0]));
                match row {
                    None => assert_eq!(read, Err(Malformed::ColourType { code })),
                    Some((_, depths)) => {
                        let colour_type = ColourType::of_code(code).expect("a type the table has");
                        assert_eq!(colour_type.code(), code);
                        let made = Header::new(1, 1, bit_depth, colour_type, Interlace::None);
                        if depths.contains(&bit_depth) {
                            assert_eq!(read.map(|header| header.bit_depth()), Ok(bit_depth));
                            assert_eq!(read, made);
                        } else {
                            let refused = Err(Malformed::Depth {
                                bit_depth,
                                colour_type,
                            });
                            assert_eq!(read, refused, "{bit_depth} bits of {code}");
                            assert_eq!(made, refused);
                        }
                    }
                }
            }
        }
        assert_eq!(
            ColourType::ALL.map(ColourType::code),
            TABLE.map(|(code, _)| code)
        );
    }

    /// Verifies: REQ-FORMAT-291. Technique: partition (each value of each
    /// byte). Oracle: specification -- section 11.2.1: compression method
    /// 0, filter method 0, interlace method 0 (none) or 1 (Adam7); every
    /// other byte of the three refused by which it is.
    #[test]
    fn every_method_png_has_not_is_refused_by_its_byte() {
        let header = |methods, interlace| Header::read(&fields(1, 1, [8, 2, interlace], methods));
        for code in 1..=u8::MAX {
            assert_eq!(
                header([code, 0], 0),
                Err(Malformed::Methods {
                    compression: code,
                    filter: 0
                })
            );
            assert_eq!(
                header([0, code], 0),
                Err(Malformed::Methods {
                    compression: 0,
                    filter: code
                })
            );
            let read = header([0, 0], code).map(|read| read.interlace());
            if code == 1 {
                assert_eq!(read, Ok(Interlace::Adam7));
            } else {
                assert_eq!(read, Err(Malformed::Interlace { code }));
                assert_eq!(Interlace::of_code(code), None);
            }
        }
        assert_eq!(
            header([0, 0], 0).map(|read| read.interlace()),
            Ok(Interlace::None)
        );
        assert_eq!(
            [Interlace::None, Interlace::Adam7].map(Interlace::code),
            [0, 1]
        );
    }

    /// Verifies: REQ-FORMAT-291. Technique: boundary. Oracle:
    /// specification -- section 11.2.1: a side of 1 to 2^31 - 1 pixels,
    /// each way; 0 and 2^31 refused, read or made.
    #[test]
    fn a_side_is_one_to_two_to_the_thirty_one_less_one_pixels() {
        let largest = Header::LARGEST_SIDE;
        assert_eq!(largest, (1 << 31) - 1);
        for (width, height, allowed) in [
            (0, 1, false),
            (1, 0, false),
            (1, 1, true),
            (largest, 1, true),
            (1, largest, true),
            (largest, largest, true),
            (largest + 1, 1, false),
            (1, largest + 1, false),
            (u32::MAX, u32::MAX, false),
        ] {
            let read = Header::read(&fields(width, height, [8, 0, 0], [0, 0]));
            let made = Header::new(width, height, 8, ColourType::Grey, Interlace::None);
            assert_eq!(read, made, "{width} by {height}");
            if allowed {
                let header = read.expect("a side PNG allows");
                assert_eq!((header.width(), header.height()), (width, height));
            } else {
                assert_eq!(read, Err(Malformed::Side { width, height }));
            }
        }
    }

    /// Verifies: REQ-FORMAT-291. Technique: boundary, partition. Oracle:
    /// specification -- a header's data is thirteen bytes (section
    /// 11.2.1); and each refusal says what it found.
    #[test]
    fn a_header_not_thirteen_bytes_is_refused_and_every_refusal_says_what_it_found() {
        let whole = fields(1, 1, [8, 6, 0], [0, 0]);
        for length in [0, 12, 14] {
            let mut data = whole.clone();
            data.resize(length, 0);
            assert_eq!(Header::read(&data), Err(Malformed::Length { length }));
        }
        let said = [
            (
                Malformed::Length { length: 12 },
                "has a header of 12 bytes, where PNG's is 13",
            ),
            (
                Malformed::ColourType { code: 5 },
                "names the colour type 5, which PNG has not",
            ),
            (
                Malformed::Methods {
                    compression: 1,
                    filter: 0,
                },
                "names the compression method 1 and the filter method 0, where PNG has method 0 \
                 of each alone",
            ),
            (
                Malformed::Interlace { code: 2 },
                "names the interlace method 2, where PNG has 0 and 1 alone",
            ),
            (
                Malformed::Side {
                    width: 0,
                    height: 1,
                },
                "is 0 by 1 pixels, where a picture is 1 to 2147483647 each way",
            ),
            (
                Malformed::Depth {
                    bit_depth: 4,
                    colour_type: ColourType::Rgb,
                },
                "names 4 bits a sample for the colour type 2, which PNG does not allow",
            ),
        ];
        for (malformed, text) in said {
            assert_eq!(malformed.to_string(), text);
        }
    }

    /// The fields of the header `data`, as the `png` crate's decoder reads
    /// them from a PNG of it; none where it refuses them.
    fn as_png_reads(data: &[u8]) -> Option<(u32, u32, u8, u8, bool)> {
        let mut file = crate::SIGNATURE.to_vec();
        file.extend(framed(*b"IHDR", data).expect("a chunk"));
        file.extend(framed(*b"IEND", &[]).expect("the end"));
        let mut decoder = png::Decoder::new(std::io::Cursor::new(file));
        let info = decoder.read_header_info().ok()?;
        Some((
            info.width,
            info.height,
            info.bit_depth as u8,
            info.color_type as u8,
            info.interlaced,
        ))
    }

    /// The fields of the header `data`, as [`Header::read`] reads them;
    /// none where it refuses them.
    fn as_read_here(data: &[u8]) -> Option<(u32, u32, u8, u8, bool)> {
        let header = Header::read(data).ok()?;
        Some((
            header.width(),
            header.height(),
            header.bit_depth(),
            header.colour_type().code(),
            header.interlace() == Interlace::Adam7,
        ))
    }

    /// Verifies: REQ-FORMAT-291. Technique: differential. Oracle: reference
    /// -- the `png` crate's decoder (decision 0235), which reads a header
    /// itself: of every colour type and bit depth, every byte of each of
    /// the three methods and the sides of no pixel, one and the largest,
    /// a header is read here where it reads one, as the same fields, and
    /// refused where it refuses one. A side past 2^31 - 1, which it reads
    /// and section 11.2.1 refuses, is held to the section alone (the
    /// boundary test).
    #[test]
    fn a_header_is_read_where_the_png_crate_reads_one_and_as_it_reads_it() {
        let mut read = 0;
        for colour in 0..=u8::MAX {
            for bit_depth in 0..=u8::MAX {
                let data = fields(1, 1, [bit_depth, colour, 0], [0, 0]);
                let here = as_read_here(&data);
                assert_eq!(here, as_png_reads(&data), "{bit_depth} bits of {colour}");
                read += usize::from(here.is_some());
            }
        }
        assert_eq!(read, 15, "the fifteen pairs of table 11.1");
        for byte in 0..=u8::MAX {
            for data in [
                fields(1, 1, [8, 6, 0], [byte, 0]),
                fields(1, 1, [8, 6, 0], [0, byte]),
                fields(1, 1, [8, 6, byte], [0, 0]),
            ] {
                assert_eq!(as_read_here(&data), as_png_reads(&data), "{data:?}");
            }
        }
        let largest = Header::LARGEST_SIDE;
        for (width, height) in [(0, 1), (1, 0), (largest, largest)] {
            let data = fields(width, height, [8, 6, 0], [0, 0]);
            assert_eq!(
                as_read_here(&data),
                as_png_reads(&data),
                "{width} by {height}"
            );
        }
    }

    /// A header PNG allows: any side from 1 to 2^31 - 1, each colour type
    /// with each depth its row of the table names, either interlacing.
    fn any_header() -> impl Strategy<Value = (u32, u32, u8, u8, u8)> {
        (
            1..=Header::LARGEST_SIDE,
            1..=Header::LARGEST_SIDE,
            select(TABLE.to_vec()),
            0..=1_u8,
        )
            .prop_flat_map(|(width, height, (code, depths), interlace)| {
                select(depths.to_vec())
                    .prop_map(move |bit_depth| (width, height, bit_depth, code, interlace))
            })
    }

    /// Whether section 11.2.1 allows the thirteen bytes `data`, as the
    /// section reads, field by field, against [`TABLE`].
    fn allowed(data: &[u8]) -> bool {
        let side = |at: usize| {
            let side = u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
            (1..1_u32 << 31).contains(&side)
        };
        let depth = TABLE
            .iter()
            .any(|(code, depths)| *code == data[9] && depths.contains(&data[8]));
        side(0) && side(4) && depth && data[10] == 0 && data[11] == 0 && data[12] <= 1
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-FORMAT-291. Technique: property. Oracle: relation
        /// -- a round trip over every header PNG allows, drawn from section
        /// 11.2.1's table written out apart from the type: read from its
        /// bytes, it is itself, written as the same bytes and framed as the
        /// one framing frames them.
        #[test]
        fn every_header_png_allows_reads_back_as_itself(
            (width, height, bit_depth, code, interlace) in any_header(),
        ) {
            let data = fields(width, height, [bit_depth, code, interlace], [0, 0]);
            let header = Header::read(&data).expect("a header PNG allows");
            prop_assert_eq!(header.bytes().to_vec(), data.clone());
            prop_assert_eq!(Header::read(&header.bytes()), Ok(header));
            prop_assert_eq!(Some(header.framed()), framed(*b"IHDR", &data));
            let made = Header::new(
                width,
                height,
                bit_depth,
                ColourType::of_code(code).expect("a colour type"),
                Interlace::of_code(interlace).expect("an interlace method"),
            );
            prop_assert_eq!(made, Ok(header));
        }

        /// Verifies: REQ-FORMAT-291. Technique: property. Oracle:
        /// specification -- section 11.2.1 written out apart from the type
        /// (`allowed`): a header PNG allows, any one of its bytes made any
        /// value, is read as those bytes where the section allows them and
        /// refused where it does not.
        #[test]
        fn a_header_with_any_byte_changed_is_read_as_itself_or_refused_as_png_says(
            (width, height, bit_depth, code, interlace) in any_header(),
            at in 0..Header::LENGTH,
            byte in any::<u8>(),
        ) {
            let mut data = fields(width, height, [bit_depth, code, interlace], [0, 0]);
            data[at] = byte;
            let read = Header::read(&data);
            prop_assert_eq!(read.is_ok(), allowed(&data), "{:?}", data);
            if let Ok(header) = read {
                prop_assert_eq!(header.bytes().to_vec(), data);
            }
        }
    }
}
