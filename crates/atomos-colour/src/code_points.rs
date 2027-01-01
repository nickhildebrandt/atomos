// SPDX-License-Identifier: Apache-2.0

//! The code points by which a video frame or a picture says how its
//! samples are coded, beside the primaries and the transfer that
//! [`crate::Profile::coded`] takes: ITU-T H.273 (V4, 07/2024) -- the
//! matrix coefficients (clause 8.3, table 4), the range of the samples
//! (`VideoFullRangeFlag`, clause 8.3) and where the chroma samples lie
//! (clause 8.7, table 8) -- and the subsampling of the chroma planes.
//!
//! Plain data that depends on nothing else of the crate's, so that the
//! one description of pixels in memory can take the types by a change of
//! path: a code point's own description -- its number, its words, its
//! offsets, its factors and the refusal of a reserved number -- travels
//! with its type, and the conversions made of them stay the crate's ([`crate::YcbcrConversion`],
//! [`crate::rgb_of_planes`]).

atomos_error::error! {
    /// A number H.273 reserves: no code point of its kind, refused as such,
    /// never taken for an unspecified one.
    #[error("{kind} {code} is reserved: no code point of ITU-T H.273")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Reserved {
        /// The kind of code point, in words.
        pub kind: &'static str,
        /// The number.
        pub code: u8,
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

    /// Its `VideoFullRangeFlag`.
    #[must_use]
    pub fn flag(self) -> bool {
        self == Self::Full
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
    /// nought or one, down nought, one or two.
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
}

impl Subsampling {
    /// Its name in words, as a message says it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Chroma444 => "4:4:4",
            Self::Chroma422 => "4:2:2",
            Self::Chroma420 => "4:2:0",
        }
    }

    /// The luma samples a chroma sample spans, across and down.
    #[must_use]
    pub fn factors(self) -> [usize; 2] {
        match self {
            Self::Chroma444 => [1, 1],
            Self::Chroma422 => [2, 1],
            Self::Chroma420 => [2, 2],
        }
    }

    /// The width and height of a chroma plane of a picture `width` by
    /// `height`: a half rounded up where the chroma is halved.
    #[must_use]
    pub fn chroma_size(self, width: usize, height: usize) -> [usize; 2] {
        let [across, down] = self.factors();
        [width.div_ceil(across), height.div_ceil(down)]
    }
}
