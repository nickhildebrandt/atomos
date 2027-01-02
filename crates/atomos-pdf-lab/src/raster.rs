// SPDX-License-Identifier: Apache-2.0

//! A page as an engine drew it: eight bits of red, green and blue a
//! pixel, row by row from the top left, read from the PNG file the
//! engine wrote by the one reader of PNG, the decode helper's decoder
//! (`atomos-picture-loader`, ci/technologies.tsv): its pixels as the file holds
//! them, neither colour-managed nor resized, within its bound of pixels
//! (2^28; a page of A0 at 300 dots an inch is 9933 by 14043, 139 million,
//! and a render the lab makes is at 96 dots an inch, a tenth of that).

use atomos_picture::protocol::{Colour, Format, Pixels, Refusal};
use atomos_picture_loader::decode::{self, Wanted};
use atomos_raster::{Channels, Layout};

/// A page drawn: its width and height in pixels and its pixels, three
/// bytes each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raster {
    width: u32,
    height: u32,
    pixels: Vec<[u8; 3]>,
}

/// Why a page drawn could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The pixels given are not as many as the width times the height.
    #[error("{width} by {height} pixels are {expected} pixels, not {given}")]
    Count {
        /// The width.
        width: u32,
        /// The height.
        height: u32,
        /// What the width and height make.
        expected: u64,
        /// How many were given.
        given: usize,
    },
    /// A page with no pixel, which nothing can be compared with.
    #[error("a page of {width} by {height} pixels has none")]
    Empty {
        /// The width.
        width: u32,
        /// The height.
        height: u32,
    },
    /// The PNG file does not decode.
    #[error("the PNG file does not decode")]
    Decoding(#[source] Refusal),
    /// The PNG file holds more pixels than the reader of PNG takes.
    #[error("the PNG file holds more pixels than a picture may have")]
    Large,
}

impl Raster {
    /// A page of `width` by `height` pixels, row by row from the top left.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where either side is nought, [`Error::Count`] where
    /// `pixels` are not as many as the two make.
    pub fn new(width: u32, height: u32, pixels: Vec<[u8; 3]>) -> Result<Self, Error> {
        if width == 0 || height == 0 {
            return Err(Error::Empty { width, height });
        }
        let expected = u64::from(width) * u64::from(height);
        if u64::try_from(pixels.len()).ok() != Some(expected) {
            return Err(Error::Count {
                width,
                height,
                expected,
                given: pixels.len(),
            });
        }
        Ok(Self {
            width,
            height,
            pixels,
        })
    }

    /// A page of one colour.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where either side is nought.
    pub fn filled(width: u32, height: u32, colour: [u8; 3]) -> Result<Self, Error> {
        let count = usize::try_from(u64::from(width) * u64::from(height)).unwrap_or(usize::MAX);
        Self::new(width, height, vec![colour; count])
    }

    /// The page a PNG file holds, its samples brought to eight bits of
    /// red, green and blue: grey given to all three, a sample of sixteen
    /// bits its eight high bits, and a pixel with alpha laid over white,
    /// the page the lab's engines draw on. The samples are the file's: the
    /// decoder is asked for the picture whole and its colours as they are.
    ///
    /// # Errors
    ///
    /// [`Error::Decoding`] for a file that does not decode, [`Error::Large`]
    /// for one of more pixels than a picture may have, and [`Error::Empty`]
    /// as [`Raster::new`].
    pub fn from_png(bytes: &[u8]) -> Result<Self, Error> {
        // Expanded, a palette is red, green and blue: what is left is grey
        // or colour, each with or without alpha -- one to four samples a
        // pixel, of eight bits or of sixteen, little-endian, interleaved.
        let whole = Wanted {
            region: None,
            within: None,
            pixels: Pixels::Finished(Colour::Native),
            most: None,
        };
        let decoded =
            decode::decode(Format::Png, bytes, whole).map_err(|refusal| match refusal {
                Refusal::SideTooLong(_) | Refusal::TooManyPixels(_) => Error::Large,
                other => Error::Decoding(other),
            })?;
        let raster = decoded.raster;
        // Interleaved grey or colour, the one layout a whole PNG decodes
        // to without planes; any other is no page the lab reads.
        let channels = Channels::ORDERS
            .into_iter()
            .find(|&channels| raster.layout() == Layout::Interleaved(channels))
            .ok_or(Error::Decoding(Refusal::Corrupt))?;
        let sample = raster.sample().bytes();
        // A sixteen-bit sample's high byte is the second of its pair.
        let high = sample - 1;
        let colour = channels.colour();
        let alpha = channels.alpha();
        let pixels = raster
            .packed_bytes()
            .chunks_exact(channels.count() * sample)
            .map(|pixel| {
                let at = |channel: usize| pixel[channel * sample + high];
                let shown = colour.map_or([at(0); 3], |order| order.map(at));
                over_white(shown, alpha.map_or(u8::MAX, at))
            })
            .collect();
        Self::new(raster.width(), raster.height(), pixels)
    }

    /// Its width in pixels.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Its height in pixels.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The pixel in column `x` of row `y`, where the page has one.
    #[must_use]
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 3]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        self.pixels.get(self.index(x, y)).copied()
    }

    /// The pixels of its top left `width` by `height`, row by row; the
    /// whole page where it is no larger.
    #[must_use]
    pub fn cropped(&self, width: u32, height: u32) -> Self {
        let width = width.min(self.width).max(1);
        let height = height.min(self.height).max(1);
        let pixels = (0..height)
            .flat_map(|y| (0..width).map(move |x| (x, y)))
            .map(|(x, y)| self.pixels[self.index(x, y)])
            .collect();
        Self {
            width,
            height,
            pixels,
        }
    }

    /// Its pixels, row by row from the top left.
    #[must_use]
    pub fn pixels(&self) -> &[[u8; 3]] {
        &self.pixels
    }

    /// Where the pixel in column `x` of row `y` lies in [`Raster::pixels`].
    fn index(&self, x: u32, y: u32) -> usize {
        usize::try_from(u64::from(y) * u64::from(self.width) + u64::from(x)).unwrap_or(usize::MAX)
    }
}

/// `colour` at opacity `alpha` laid over white, rounded to the nearest.
fn over_white(colour: [u8; 3], alpha: u8) -> [u8; 3] {
    colour.map(|channel| {
        let mixed = u32::from(channel) * u32::from(alpha) + 255 * (255 - u32::from(alpha));
        u8::try_from((mixed + 127) / 255).unwrap_or(u8::MAX)
    })
}

#[cfg(test)]
mod tests {
    use super::over_white;

    /// Verifies: REQ-PDF-30. Technique: boundary value analysis.
    /// Oracle: the arithmetic of laying a colour over white.
    #[test]
    fn opaque_keeps_its_colour_and_transparent_is_white() {
        assert_eq!(over_white([10, 20, 30], 255), [10, 20, 30]);
        assert_eq!(over_white([10, 20, 30], 0), [255, 255, 255]);
        assert_eq!(over_white([0, 0, 0], 128), [127, 127, 127]);
    }
}
