// SPDX-License-Identifier: Apache-2.0

//! The code points by which a video frame or a picture says how its
//! samples are coded: ITU-T H.273 (V4, 07/2024) -- the colour primaries
//! (clause 8.1, table 2), the transfer characteristics (clause 8.2, table
//! 3), the matrix coefficients (clause 8.3, table 4), the range of the
//! samples (`VideoFullRangeFlag`, clause 8.3) and where the chroma samples
//! lie (clause 8.7, table 8) -- and the subsampling of the chroma planes.
//!
//! A code point's own description -- its number, its words, its offsets,
//! its factors and the refusal of a reserved number -- is its type's; the
//! conversions made of them are `atomos-colour`'s (decision 0421 point 1).

/// A number H.273 reserves: no code point of its kind, refused as such,
/// never taken for an unspecified one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{kind} {code} is reserved: no code point of ITU-T H.273")]
pub struct Reserved {
    /// The kind of code point, in words.
    pub kind: &'static str,
    /// The number.
    pub code: u8,
}

/// H.273's `ColourPrimaries` (table 2): the chromaticities of the three
/// primaries and of the white. Code points 0, 3, 13 to 21 and 23 to 255
/// are reserved, have no variant and are refused by
/// [`ColourPrimaries::from_code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColourPrimaries {
    /// 1: ITU-R BT.709-6, and sRGB's (IEC 61966-2-1).
    Bt709,
    /// 2: unspecified: the application decides.
    Unspecified,
    /// 4: ITU-R BT.470-6 System M.
    Bt470M,
    /// 5: ITU-R BT.470-6 System B, G and BT.601-7 625.
    Bt470Bg,
    /// 6: ITU-R BT.601-7 525 and SMPTE ST 170.
    Smpte170m,
    /// 7: SMPTE ST 240.
    Smpte240m,
    /// 8: generic film, under illuminant C.
    Film,
    /// 9: ITU-R BT.2020-2 and BT.2100-2.
    Bt2020,
    /// 10: SMPTE ST 428-1, CIE 1931 XYZ itself.
    Smpte428,
    /// 11: SMPTE RP 431-2, the cinema's P3.
    Smpte431,
    /// 12: SMPTE EG 432-1, P3 with the white of D65: Display P3's.
    Smpte432,
    /// 22: EBU Tech. 3213-E.
    Ebu3213,
}

impl ColourPrimaries {
    /// Every code point H.273 defines, in the order of their numbers.
    pub const ALL: [Self; 12] = [
        Self::Bt709,
        Self::Unspecified,
        Self::Bt470M,
        Self::Bt470Bg,
        Self::Smpte170m,
        Self::Smpte240m,
        Self::Film,
        Self::Bt2020,
        Self::Smpte428,
        Self::Smpte431,
        Self::Smpte432,
        Self::Ebu3213,
    ];

    /// The code point `code` names.
    ///
    /// # Errors
    ///
    /// [`Reserved`] for 0, 3, 13 to 21 and 23 to 255.
    pub fn from_code(code: u8) -> Result<Self, Reserved> {
        Self::ALL
            .into_iter()
            .find(|primaries| primaries.code() == code)
            .ok_or(Reserved {
                kind: "colour primaries",
                code,
            })
    }

    /// Its number in H.273.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Bt709 => 1,
            Self::Unspecified => 2,
            Self::Bt470M => 4,
            Self::Bt470Bg => 5,
            Self::Smpte170m => 6,
            Self::Smpte240m => 7,
            Self::Film => 8,
            Self::Bt2020 => 9,
            Self::Smpte428 => 10,
            Self::Smpte431 => 11,
            Self::Smpte432 => 12,
            Self::Ebu3213 => 22,
        }
    }

    /// Its name in words, as a message says it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Bt709 => "BT.709",
            Self::Unspecified => "unspecified",
            Self::Bt470M => "BT.470 System M",
            Self::Bt470Bg => "BT.470 System B and G",
            Self::Smpte170m => "SMPTE ST 170",
            Self::Smpte240m => "SMPTE ST 240",
            Self::Film => "generic film",
            Self::Bt2020 => "BT.2020",
            Self::Smpte428 => "SMPTE ST 428",
            Self::Smpte431 => "SMPTE RP 431",
            Self::Smpte432 => "SMPTE EG 432",
            Self::Ebu3213 => "EBU Tech. 3213",
        }
    }
}

/// H.273's `TransferCharacteristics` (table 3): how a sample's code
/// encodes its light. Code points 0, 3 and 19 to 255 are reserved, have no
/// variant and are refused by [`TransferCharacteristics::from_code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransferCharacteristics {
    /// 1: ITU-R BT.709-6.
    Bt709,
    /// 2: unspecified: the application decides.
    Unspecified,
    /// 4: an assumed display gamma of 2.2 (BT.470-6 System M).
    Bt470M,
    /// 5: an assumed display gamma of 2.8 (BT.470-6 System B and G).
    Bt470Bg,
    /// 6: ITU-R BT.601-7 and SMPTE ST 170.
    Smpte170m,
    /// 7: SMPTE ST 240.
    Smpte240m,
    /// 8: linear light.
    Linear,
    /// 9: logarithmic over a range of 100 to 1.
    Logarithmic100,
    /// 10: logarithmic over a range of 100 times the root of ten to 1.
    Logarithmic316,
    /// 11: IEC 61966-2-4, xvYCC.
    Iec61966Part4,
    /// 12: ITU-R BT.1361's extended colour gamut.
    Bt1361,
    /// 13: IEC 61966-2-1, sRGB's and sYCC's.
    Srgb,
    /// 14: ITU-R BT.2020-2 at ten bits.
    Bt2020Ten,
    /// 15: ITU-R BT.2020-2 at twelve bits.
    Bt2020Twelve,
    /// 16: SMPTE ST 2084, the perceptual quantiser of BT.2100.
    Pq,
    /// 17: SMPTE ST 428-1.
    Smpte428,
    /// 18: ARIB STD-B67, the hybrid log-gamma of BT.2100.
    Hlg,
}

impl TransferCharacteristics {
    /// Every code point H.273 defines, in the order of their numbers.
    pub const ALL: [Self; 17] = [
        Self::Bt709,
        Self::Unspecified,
        Self::Bt470M,
        Self::Bt470Bg,
        Self::Smpte170m,
        Self::Smpte240m,
        Self::Linear,
        Self::Logarithmic100,
        Self::Logarithmic316,
        Self::Iec61966Part4,
        Self::Bt1361,
        Self::Srgb,
        Self::Bt2020Ten,
        Self::Bt2020Twelve,
        Self::Pq,
        Self::Smpte428,
        Self::Hlg,
    ];

    /// The code point `code` names.
    ///
    /// # Errors
    ///
    /// [`Reserved`] for 0, 3 and 19 to 255.
    pub fn from_code(code: u8) -> Result<Self, Reserved> {
        Self::ALL
            .into_iter()
            .find(|transfer| transfer.code() == code)
            .ok_or(Reserved {
                kind: "transfer characteristics",
                code,
            })
    }

    /// Its number in H.273.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Bt709 => 1,
            Self::Unspecified => 2,
            Self::Bt470M => 4,
            Self::Bt470Bg => 5,
            Self::Smpte170m => 6,
            Self::Smpte240m => 7,
            Self::Linear => 8,
            Self::Logarithmic100 => 9,
            Self::Logarithmic316 => 10,
            Self::Iec61966Part4 => 11,
            Self::Bt1361 => 12,
            Self::Srgb => 13,
            Self::Bt2020Ten => 14,
            Self::Bt2020Twelve => 15,
            Self::Pq => 16,
            Self::Smpte428 => 17,
            Self::Hlg => 18,
        }
    }

    /// Its name in words, as a message says it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Bt709 => "BT.709",
            Self::Unspecified => "unspecified",
            Self::Bt470M => "a gamma of 2.2",
            Self::Bt470Bg => "a gamma of 2.8",
            Self::Smpte170m => "SMPTE ST 170",
            Self::Smpte240m => "SMPTE ST 240",
            Self::Linear => "linear",
            Self::Logarithmic100 => "logarithmic over 100 to 1",
            Self::Logarithmic316 => "logarithmic over 316 to 1",
            Self::Iec61966Part4 => "IEC 61966-2-4",
            Self::Bt1361 => "BT.1361",
            Self::Srgb => "sRGB",
            Self::Bt2020Ten => "BT.2020 at ten bits",
            Self::Bt2020Twelve => "BT.2020 at twelve bits",
            Self::Pq => "the perceptual quantiser",
            Self::Smpte428 => "SMPTE ST 428",
            Self::Hlg => "hybrid log-gamma",
        }
    }
}

/// H.273's `MatrixCoefficients` (table 4): how Y', Cb and Cr are formed
/// from R', G' and B'. Code point 3 and 18 to 255 are reserved, have no
/// variant and are refused by [`MatrixCoefficients::from_code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MatrixCoefficients {
    /// 0: the identity -- G', B' and R' coded as they are, in the planes
    /// of Y, Cb and Cr (`GBR`; equations 48-50).
    Identity,
    /// 1: ITU-R BT.709-6, KR 0.2126 and KB 0.0722.
    Bt709,
    /// 2: unspecified: the application decides.
    Unspecified,
    /// 4: the United States' FCC Title 47, KR 0.30 and KB 0.11.
    Fcc,
    /// 5: ITU-R BT.470-6 System B, G and BT.601-7 625, KR 0.299 and KB
    /// 0.114.
    Bt470Bg,
    /// 6: ITU-R BT.601-7 525 and SMPTE ST 170, KR 0.299 and KB 0.114.
    Smpte170m,
    /// 7: SMPTE ST 240, KR 0.212 and KB 0.087.
    Smpte240m,
    /// 8: YCgCo, or YCgCo-R where chroma has a bit more than luma.
    YCgCo,
    /// 9: ITU-R BT.2020-2 non-constant luminance (BT.2100-2 Y'CbCr), KR
    /// 0.2627 and KB 0.0593.
    Bt2020NonConstant,
    /// 10: ITU-R BT.2020-2 constant luminance.
    Bt2020Constant,
    /// 11: SMPTE ST 2085 (Y'D'zD'x).
    Smpte2085,
    /// 12: chromaticity-derived non-constant luminance.
    ChromaticityNonConstant,
    /// 13: chromaticity-derived constant luminance.
    ChromaticityConstant,
    /// 14: ITU-R BT.2100-2 ICtCp.
    Ictcp,
    /// 15: IPT-C2, developed in SMPTE as IPT-PQ-C2.
    IptC2,
    /// 16: YCgCo-Re.
    YCgCoRe,
    /// 17: YCgCo-Ro.
    YCgCoRo,
}

impl MatrixCoefficients {
    /// Every code point H.273 defines, in the order of their numbers.
    pub const ALL: [Self; 17] = [
        Self::Identity,
        Self::Bt709,
        Self::Unspecified,
        Self::Fcc,
        Self::Bt470Bg,
        Self::Smpte170m,
        Self::Smpte240m,
        Self::YCgCo,
        Self::Bt2020NonConstant,
        Self::Bt2020Constant,
        Self::Smpte2085,
        Self::ChromaticityNonConstant,
        Self::ChromaticityConstant,
        Self::Ictcp,
        Self::IptC2,
        Self::YCgCoRe,
        Self::YCgCoRo,
    ];

    /// The code point `code` names.
    ///
    /// # Errors
    ///
    /// [`Reserved`] for 3 and 18 to 255.
    pub fn from_code(code: u8) -> Result<Self, Reserved> {
        Self::ALL
            .into_iter()
            .find(|matrix| matrix.code() == code)
            .ok_or(Reserved {
                kind: "matrix coefficients",
                code,
            })
    }

    /// Its number in H.273.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Identity => 0,
            Self::Bt709 => 1,
            Self::Unspecified => 2,
            Self::Fcc => 4,
            Self::Bt470Bg => 5,
            Self::Smpte170m => 6,
            Self::Smpte240m => 7,
            Self::YCgCo => 8,
            Self::Bt2020NonConstant => 9,
            Self::Bt2020Constant => 10,
            Self::Smpte2085 => 11,
            Self::ChromaticityNonConstant => 12,
            Self::ChromaticityConstant => 13,
            Self::Ictcp => 14,
            Self::IptC2 => 15,
            Self::YCgCoRe => 16,
            Self::YCgCoRo => 17,
        }
    }

    /// Its name in words, as a message says it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Identity => "the identity",
            Self::Bt709 => "BT.709",
            Self::Unspecified => "unspecified",
            Self::Fcc => "FCC",
            Self::Bt470Bg => "BT.601 of 625 lines",
            Self::Smpte170m => "BT.601 of 525 lines",
            Self::Smpte240m => "SMPTE ST 240",
            Self::YCgCo => "YCgCo",
            Self::Bt2020NonConstant => "BT.2020 non-constant luminance",
            Self::Bt2020Constant => "BT.2020 constant luminance",
            Self::Smpte2085 => "SMPTE ST 2085",
            Self::ChromaticityNonConstant => "chromaticity-derived non-constant luminance",
            Self::ChromaticityConstant => "chromaticity-derived constant luminance",
            Self::Ictcp => "ICtCp",
            Self::IptC2 => "IPT-C2",
            Self::YCgCoRe => "YCgCo-Re",
            Self::YCgCoRo => "YCgCo-Ro",
        }
    }
}

/// The range a sample's code values take (H.273's `VideoFullRangeFlag`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SampleRange {
    /// The flag 0: black at 16 and white at 235, chroma 16 to 240 about
    /// 128, each times 2^(n - 8) at n bits (equations 27-32).
    Limited,
    /// The flag 1: every code of the depth, nought to 2^n - 1, chroma about
    /// 2^(n - 1) (equations 33-38).
    Full,
}

impl SampleRange {
    /// The range of `VideoFullRangeFlag` `full`.
    #[must_use]
    pub fn from_flag(full: bool) -> Self {
        if full { Self::Full } else { Self::Limited }
    }

    /// The range of the flag's number `code`.
    ///
    /// # Errors
    ///
    /// [`Reserved`] for a number other than nought and one: the flag is a
    /// single bit.
    pub fn from_code(code: u8) -> Result<Self, Reserved> {
        match code {
            0 => Ok(Self::Limited),
            1 => Ok(Self::Full),
            code => Err(Reserved {
                kind: "video full range flag",
                code,
            }),
        }
    }

    /// Its `VideoFullRangeFlag`.
    #[must_use]
    pub fn flag(self) -> bool {
        self == Self::Full
    }
}

/// The four code points that say how a picture's samples are coded, as
/// PNG's `cICP` chunk and a video stream's colour description carry them:
/// any combination of them is one, an unspecified one among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CodePoints {
    /// The chromaticities of the primaries and the white.
    pub primaries: ColourPrimaries,
    /// How a code encodes light.
    pub transfer: TransferCharacteristics,
    /// How Y'CbCr is formed from R'G'B'; the identity for samples of R'G'B'
    /// or grey.
    pub matrix: MatrixCoefficients,
    /// The range the codes take.
    pub range: SampleRange,
}

impl CodePoints {
    /// sRGB (IEC 61966-2-1): BT.709's primaries and sRGB's transfer, its
    /// samples R'G'B' in full range.
    pub const SRGB: Self = Self {
        primaries: ColourPrimaries::Bt709,
        transfer: TransferCharacteristics::Srgb,
        matrix: MatrixCoefficients::Identity,
        range: SampleRange::Full,
    };

    /// Display P3: the primaries of SMPTE EG 432-1 -- DCI-P3's with the
    /// white of D65 -- and sRGB's transfer, its samples R'G'B' in full
    /// range.
    pub const DISPLAY_P3: Self = Self {
        primaries: ColourPrimaries::Smpte432,
        ..Self::SRGB
    };

    /// BT.2020's primaries with sRGB's transfer, R'G'B' in full range: the
    /// space the decode helper converts a picture of any other profile
    /// into (decision 0247 §7).
    pub const BT2020_SRGB_TRANSFER: Self = Self {
        primaries: ColourPrimaries::Bt2020,
        ..Self::SRGB
    };

    /// The code points of `codes`, in `cICP`'s order: the primaries, the
    /// transfer, the matrix and the range's flag.
    ///
    /// # Errors
    ///
    /// [`Reserved`] for the first number H.273 reserves.
    pub fn from_codes(codes: [u8; 4]) -> Result<Self, Reserved> {
        let [primaries, transfer, matrix, range] = codes;
        Ok(Self {
            primaries: ColourPrimaries::from_code(primaries)?,
            transfer: TransferCharacteristics::from_code(transfer)?,
            matrix: MatrixCoefficients::from_code(matrix)?,
            range: SampleRange::from_code(range)?,
        })
    }

    /// Its numbers, in `cICP`'s order.
    #[must_use]
    pub fn codes(self) -> [u8; 4] {
        [
            self.primaries.code(),
            self.transfer.code(),
            self.matrix.code(),
            u8::from(self.range.flag()),
        ]
    }
}

/// Where a chroma sample lies among the luma samples of a picture whose
/// chroma is subsampled: H.273's `Chroma420SampleLocType` (table 8), as
/// H.264's and H.265's `chroma_sample_loc_type_top_field` carry it.
/// FFmpeg's `AVChromaLocation` numbers the same places one higher, nought
/// its "unspecified" (`libavcodec/h2645_vui.c` adds one); a frame that
/// states none is [`ChromaLocation::Left`], the place H.264 and H.265 take
/// when their stream says nothing and table 8's note gives standard and
/// high definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChromaLocation {
    /// 0: level with the even column, halfway between two rows -- the
    /// practice of standard and high definition (table 8's note).
    Left,
    /// 1: halfway between two columns and two rows.
    Centre,
    /// 2: on the even column and the even row -- BT.2020's and BT.2100's.
    TopLeft,
    /// 3: halfway between two columns, on the even row.
    Top,
    /// 4: on the even column and the odd row.
    BottomLeft,
    /// 5: halfway between two columns, on the odd row.
    Bottom,
}

impl ChromaLocation {
    /// Every location, in the order of their numbers.
    pub const ALL: [Self; 6] = [
        Self::Left,
        Self::Centre,
        Self::TopLeft,
        Self::Top,
        Self::BottomLeft,
        Self::Bottom,
    ];

    /// The location `code` names.
    ///
    /// # Errors
    ///
    /// [`Reserved`] past 5.
    pub fn from_code(code: u8) -> Result<Self, Reserved> {
        Self::ALL.get(usize::from(code)).copied().ok_or(Reserved {
            kind: "chroma sample location type",
            code,
        })
    }

    /// Its number in H.273.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Left => 0,
            Self::Centre => 1,
            Self::TopLeft => 2,
            Self::Top => 3,
            Self::BottomLeft => 4,
            Self::Bottom => 5,
        }
    }

    /// Table 8's offsets of the first chroma sample's centre from the
    /// first luma sample's, across and down, in half luma samples: across
    /// nought or one, down nought, one or two. Where a chroma sample spans
    /// other than two luma samples along a side -- 4:1:1's four across,
    /// 4:4:0's two down alone -- the offset is in halves of the span
    /// between its first and its last luma sample, so that nought is on
    /// the first, one midway and two on the last, as table 8's are for a
    /// span of two.
    #[must_use]
    pub fn offset_halves(self) -> [u8; 2] {
        match self {
            Self::Left => [0, 1],
            Self::Centre => [1, 1],
            Self::TopLeft => [0, 0],
            Self::Top => [1, 0],
            Self::BottomLeft => [0, 2],
            Self::Bottom => [1, 2],
        }
    }
}

/// How many luma samples share a chroma sample, across and down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Subsampling {
    /// 4:4:4: a chroma sample for each luma sample.
    Chroma444,
    /// 4:2:2: one for two luma samples side by side.
    Chroma422,
    /// 4:2:0: one for two by two luma samples.
    Chroma420,
    /// 4:1:1: one for four luma samples side by side (DV's).
    Chroma411,
    /// 4:4:0: one for two luma samples one above the other (a JPEG's
    /// vertical halving).
    Chroma440,
}

impl Subsampling {
    /// Every subsampling.
    pub const ALL: [Self; 5] = [
        Self::Chroma444,
        Self::Chroma422,
        Self::Chroma420,
        Self::Chroma411,
        Self::Chroma440,
    ];

    /// Its name in words, as a message says it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Chroma444 => "4:4:4",
            Self::Chroma422 => "4:2:2",
            Self::Chroma420 => "4:2:0",
            Self::Chroma411 => "4:1:1",
            Self::Chroma440 => "4:4:0",
        }
    }

    /// The luma samples a chroma sample spans, across and down.
    #[must_use]
    pub fn factors(self) -> [usize; 2] {
        match self {
            Self::Chroma444 => [1, 1],
            Self::Chroma422 => [2, 1],
            Self::Chroma420 => [2, 2],
            Self::Chroma411 => [4, 1],
            Self::Chroma440 => [1, 2],
        }
    }

    /// The width and height of a chroma plane of a picture `width` by
    /// `height`: each side divided by its factor and rounded up, as H.273
    /// and the video standards round a chroma plane of an odd luma plane
    /// (H.265's `SubWidthC` and `SubHeightC`).
    #[must_use]
    pub fn chroma_size(self, width: usize, height: usize) -> [usize; 2] {
        let [across, down] = self.factors();
        [width.div_ceil(across), height.div_ceil(down)]
    }
}
