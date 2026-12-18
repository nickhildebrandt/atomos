// SPDX-License-Identifier: GPL-3.0-or-later

//! A recording's waveform: the peaks `GStreamer`'s `level` element measures,
//! one every tenth of a second, and the cache file they are kept in so that
//! a recording is decoded once.
//!
//! A peak is the loudest sample of its interval as an amplitude from 0 to
//! 1, made of the level's decibels ([`amplitude`], upstream's
//! `Math.pow(10, peak / 20)` in `src/recorder.ts` and `src/recording.ts`).
//!
//! Upstream kept the peaks as JSON in `<cache>/<name>_data`, keyed by the
//! recording's name alone: a renamed recording lost its cache and left the
//! old one behind (#128), and a new recording under an old name was shown
//! the old one's waveform. The cache here is a file of the port's own,
//! which [`read`] reads and [`Cache::bytes`] writes:
//!
//! | Bytes | What |
//! |---|---|
//! | 16 | [`MAGIC`] |
//! | 1 | [`VERSION`] |
//! | 8 | the size in bytes of the recording it was made from, little-endian |
//! | 8 | its modification time in microseconds since 1970, little-endian, signed |
//! | 4 | the number of peaks, little-endian, at most [`LONGEST`] |
//! | 1 each | the peaks, 0 to 255 for 0 to 1 |
//!
//! A cache whose size or time is not the recording's is another file's,
//! and is made anew.

/// What every cache file begins with.
pub const MAGIC: [u8; 16] = *b"atomos-waveform\n";

/// The version of the format [`read`] reads and [`Cache::bytes`] writes.
pub const VERSION: u8 = 1;

/// The most peaks a cache holds: 2^20, 29 hours at ten a second, a
/// mebibyte.
pub const LONGEST: usize = 1 << 20;

/// The bytes before the peaks.
const HEADER: usize = MAGIC.len() + 1 + 8 + 8 + 4;

/// The level of a full peak.
const FULL: f32 = 255.0;

/// The amplitude, from 0 to 1, of a peak `decibels` below full scale: 0 dB
/// and above is 1, silence (minus infinity) and what is no number are 0.
#[must_use]
pub fn amplitude(decibels: f64) -> f32 {
    if decibels.is_nan() {
        return 0.0;
    }
    // A full-scale peak is 1 at most, and an f64 within 0 to 1 is an f32
    // within 0 to 1.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a value within 0 to 1 loses only precision a pixel cannot show"
    )]
    let amplitude = 10_f64.powf(decibels.min(0.0) / 20.0) as f32;
    amplitude
}

/// The file a cache was made from, which a later look holds it to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Origin {
    /// Its size in bytes.
    pub size: u64,
    /// Its modification time in microseconds since 1970.
    pub modified: i64,
}

/// Why bytes are no cache file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, thiserror::Error)]
pub enum Error {
    /// They do not begin with [`MAGIC`].
    #[error("the file is no waveform cache")]
    Magic,
    /// They are of another version.
    #[error("the waveform cache is of version {0}, and version {VERSION} is read")]
    Version(u8),
    /// They end before the header or the peaks it counts.
    #[error("the waveform cache ends early")]
    Truncated,
    /// They go on after the peaks.
    #[error("the waveform cache goes on after its peaks")]
    Trailing,
    /// They count more peaks than [`LONGEST`].
    #[error("the waveform cache counts {0} peaks, more than {LONGEST}")]
    Long(usize),
}

/// A waveform and the file it was made from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Cache {
    /// The file.
    origin: Origin,
    /// The peaks, as levels from 0 to 255.
    levels: Vec<u8>,
}

impl Cache {
    /// The cache of `peaks`, each clamped to 0 to 1, made from `origin`.
    ///
    /// # Errors
    ///
    /// [`Error::Long`] where there are more than [`LONGEST`] peaks.
    pub fn new(origin: Origin, peaks: &[f32]) -> Result<Self, Error> {
        if peaks.len() > LONGEST {
            return Err(Error::Long(peaks.len()));
        }
        let levels = peaks.iter().map(|peak| level(*peak)).collect();
        Ok(Self { origin, levels })
    }

    /// The file it was made from.
    #[must_use]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    /// The peaks, each from 0 to 1.
    #[must_use]
    pub fn peaks(&self) -> Vec<f32> {
        self.levels
            .iter()
            .map(|level| f32::from(*level) / FULL)
            .collect()
    }

    /// The cache as its file.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER + self.levels.len());
        bytes.extend_from_slice(&MAGIC);
        bytes.push(VERSION);
        bytes.extend_from_slice(&self.origin.size.to_le_bytes());
        bytes.extend_from_slice(&self.origin.modified.to_le_bytes());
        // At most LONGEST, 2^20, which a u32 holds.
        let count = u32::try_from(self.levels.len()).unwrap_or(u32::MAX);
        bytes.extend_from_slice(&count.to_le_bytes());
        bytes.extend_from_slice(&self.levels);
        bytes
    }
}

/// The level, 0 to 255, of a peak: clamped to 0 to 1 and rounded; what is
/// no number is silence.
fn level(peak: f32) -> u8 {
    let clamped = if peak.is_nan() {
        0.0
    } else {
        peak.clamp(0.0, 1.0)
    };
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a value within 0 to 255, rounded, is a u8"
    )]
    let level = (clamped * FULL).round() as u8;
    level
}

/// The cache file `input`.
///
/// # Errors
///
/// [`Error`]: the magic or the version is not this format's, the bytes end
/// early or go on after the peaks, or they count more than [`LONGEST`].
pub fn read(input: &[u8]) -> Result<Cache, Error> {
    let (magic, rest) = input.split_first_chunk::<16>().ok_or(Error::Truncated)?;
    if *magic != MAGIC {
        return Err(Error::Magic);
    }
    let (version, rest) = rest.split_first().ok_or(Error::Truncated)?;
    if *version != VERSION {
        return Err(Error::Version(*version));
    }
    let (size, rest) = rest.split_first_chunk::<8>().ok_or(Error::Truncated)?;
    let (modified, rest) = rest.split_first_chunk::<8>().ok_or(Error::Truncated)?;
    let (count, levels) = rest.split_first_chunk::<4>().ok_or(Error::Truncated)?;
    let count = usize::try_from(u32::from_le_bytes(*count)).unwrap_or(usize::MAX);
    if count > LONGEST {
        return Err(Error::Long(count));
    }
    match levels.len().cmp(&count) {
        std::cmp::Ordering::Less => Err(Error::Truncated),
        std::cmp::Ordering::Greater => Err(Error::Trailing),
        std::cmp::Ordering::Equal => Ok(Cache {
            origin: Origin {
                size: u64::from_le_bytes(*size),
                modified: i64::from_le_bytes(*modified),
            },
            levels: levels.to_vec(),
        }),
    }
}
