// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The histogram of a render: how many pixels have each of the 256 values
//! of red, green, blue and luma, and how many are clipped.
//!
//! It is counted on the rendered proxy, after every step, so that it shows
//! what will be saved (the research's §3.1: 4.5 ms on the proxy with one
//! thread). Luma is the Rec. 709 weighting of the encoded values, as
//! photo editors draw it; a pixel with no alpha is not counted.

use crate::colour::LUMINANCE;
use crate::picture::{CHANNELS, Picture};

/// What a histogram counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Channel {
    /// The red channel.
    Red,
    /// The green channel.
    Green,
    /// The blue channel.
    Blue,
    /// The luma, weighted from the three.
    Luma,
}

/// The counts of a picture's values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Histogram {
    counts: [[u64; 256]; 4],
    shadows: u64,
    highlights: u64,
    total: u64,
}

impl Histogram {
    /// The histogram of `picture`.
    #[must_use]
    pub fn of(picture: &Picture) -> Self {
        let mut histogram = Self {
            counts: [[0; 256]; 4],
            shadows: 0,
            highlights: 0,
            total: 0,
        };
        for pixel in picture.pixels().as_chunks::<CHANNELS>().0 {
            if pixel[3] == 0 {
                continue;
            }
            let [red, green, blue] = [pixel[0], pixel[1], pixel[2]];
            let luma = LUMINANCE[0] * f32::from(red)
                + LUMINANCE[1] * f32::from(green)
                + LUMINANCE[2] * f32::from(blue);
            // The weights sum to one, so the luma is 0 to 255.
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "from 0 to 255"
            )]
            let luma = luma.round().clamp(0.0, 255.0) as u8;
            for (counts, value) in histogram.counts.iter_mut().zip([red, green, blue, luma]) {
                counts[usize::from(value)] += 1;
            }
            histogram.total += 1;
            if red == 0 || green == 0 || blue == 0 {
                histogram.shadows += 1;
            }
            if red == 255 || green == 255 || blue == 255 {
                histogram.highlights += 1;
            }
        }
        histogram
    }

    /// The count of each value of `channel`.
    #[must_use]
    pub fn counts(&self, channel: Channel) -> &[u64; 256] {
        &self.counts[channel as usize]
    }

    /// The pixels counted: those not wholly transparent.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.total
    }

    /// The pixels with a channel at black, whose detail is lost.
    #[must_use]
    pub fn clipped_shadows(&self) -> u64 {
        self.shadows
    }

    /// The pixels with a channel at white, whose detail is lost.
    #[must_use]
    pub fn clipped_highlights(&self) -> u64 {
        self.highlights
    }

    /// The heights of `channel`'s bars, 0 to 1, the tallest of the four
    /// channels' bars at 1: what a widget draws.
    #[must_use]
    pub fn heights(&self, channel: Channel) -> [f32; 256] {
        let tallest = self
            .counts
            .iter()
            .flatten()
            .copied()
            .max()
            .unwrap_or(0)
            .max(1);
        // Counts are at most 2^28, a picture's pixels, which an f32 holds
        // to its 24 bits of precision: enough for a bar's height.
        #[expect(clippy::cast_precision_loss, reason = "a bar's height")]
        self.counts[channel as usize].map(|count| count as f32 / tallest as f32)
    }
}

#[cfg(test)]
mod tests {
    use super::{Channel, Histogram};
    use crate::picture::Picture;

    #[test]
    fn a_histogram_counts_values_and_clipping() {
        let picture = Picture::new(3, 1, vec![255, 0, 0, 255, 128, 128, 128, 255, 9, 9, 9, 0])
            .expect("three pixels");
        let histogram = Histogram::of(&picture);
        assert_eq!(histogram.total(), 2);
        assert_eq!(histogram.counts(Channel::Red)[255], 1);
        assert_eq!(histogram.counts(Channel::Green)[128], 1);
        assert_eq!(histogram.counts(Channel::Luma)[128], 1);
        assert_eq!(histogram.counts(Channel::Luma)[54], 1);
        assert_eq!(histogram.clipped_shadows(), 1);
        assert_eq!(histogram.clipped_highlights(), 1);
        let heights = histogram.heights(Channel::Blue);
        assert!((heights[0] - 1.0).abs() < f32::EPSILON);
        assert!((heights[128] - 1.0).abs() < f32::EPSILON);
        assert!(heights[1].abs() < f32::EPSILON);
    }
}
