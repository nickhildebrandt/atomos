// SPDX-License-Identifier: Apache-2.0

//! The pixel formats a client's memory arrives in: the four `wl_shm` formats
//! of four bytes a pixel that every client draws in.

/// A pixel format, named as `wl_shm` and DRM name it: the channels of a
/// little-endian 32-bit word, from the most significant byte down. In
/// memory the bytes are therefore the other way round: `Argb8888` is blue,
/// green, red, alpha.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// Alpha, red, green, blue; bytes B, G, R, A. `wl_shm`'s mandatory
    /// format with alpha.
    Argb8888,
    /// Red, green, blue and a byte unused; bytes B, G, R, X. `wl_shm`'s
    /// mandatory opaque format.
    Xrgb8888,
    /// Alpha, blue, green, red; bytes R, G, B, A.
    Abgr8888,
    /// Blue, green, red and a byte unused; bytes R, G, B, X.
    Xbgr8888,
}

impl Format {
    /// Every format, in the order above.
    pub const ALL: [Self; 4] = [
        Self::Argb8888,
        Self::Xrgb8888,
        Self::Abgr8888,
        Self::Xbgr8888,
    ];

    /// The bytes of one pixel.
    #[must_use]
    pub const fn bytes_per_pixel(self) -> usize {
        4
    }

    /// The format of a `wl_shm` format number, where it is one of these:
    /// `wl_shm` numbers its two mandatory formats 0 and 1, and every other
    /// by its fourcc code.
    #[must_use]
    pub fn from_wl_shm(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Argb8888),
            1 => Some(Self::Xrgb8888),
            0x3432_4241 => Some(Self::Abgr8888),
            0x3432_4258 => Some(Self::Xbgr8888),
            _ => None,
        }
    }

    /// The DRM fourcc code: `AR24`, `XR24`, `AB24`, `XB24`, as
    /// `drm_fourcc.h` writes them.
    #[must_use]
    pub const fn fourcc(self) -> u32 {
        let code = match self {
            Self::Argb8888 => *b"AR24",
            Self::Xrgb8888 => *b"XR24",
            Self::Abgr8888 => *b"AB24",
            Self::Xbgr8888 => *b"XB24",
        };
        u32::from_le_bytes(code)
    }

    /// Whether the bytes are blue first, so that GL, which reads them as red
    /// first, has its red and blue exchanged when it samples them.
    #[must_use]
    pub const fn is_blue_first(self) -> bool {
        matches!(self, Self::Argb8888 | Self::Xrgb8888)
    }

    /// Whether the fourth byte is unused, so that a sample is opaque
    /// whatever it holds: what a compositor draws of it hides whatever is
    /// beneath.
    #[must_use]
    pub const fn is_opaque(self) -> bool {
        matches!(self, Self::Xrgb8888 | Self::Xbgr8888)
    }
}

#[cfg(test)]
mod tests {
    use super::Format;

    #[test]
    fn wl_shm_numbers_name_their_formats() {
        assert_eq!(Format::from_wl_shm(0), Some(Format::Argb8888));
        assert_eq!(Format::from_wl_shm(1), Some(Format::Xrgb8888));
        assert_eq!(Format::from_wl_shm(0x3432_4241), Some(Format::Abgr8888));
        assert_eq!(Format::from_wl_shm(0x3432_4258), Some(Format::Xbgr8888));
        // wl_shm's numbers for the first two are not their fourcc codes,
        // and RGB565 is no format of these.
        assert_eq!(Format::from_wl_shm(0x3432_5241), None);
        assert_eq!(Format::from_wl_shm(0x3631_4752), None);
    }

    #[test]
    fn fourcc_codes_are_drm_s() {
        assert_eq!(Format::Argb8888.fourcc(), 0x3432_5241);
        assert_eq!(Format::Xrgb8888.fourcc(), 0x3432_5258);
        assert_eq!(Format::Abgr8888.fourcc(), 0x3432_4241);
        assert_eq!(Format::Xbgr8888.fourcc(), 0x3432_4258);
        assert!(
            Format::ALL
                .into_iter()
                .all(|format| format.bytes_per_pixel() == 4)
        );
    }

    #[test]
    fn only_formats_without_alpha_are_opaque() {
        assert!(Format::Xrgb8888.is_opaque());
        assert!(Format::Xbgr8888.is_opaque());
        assert!(!Format::Argb8888.is_opaque());
        assert!(!Format::Abgr8888.is_opaque());
    }
}
