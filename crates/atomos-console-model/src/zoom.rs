// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-settings.h`, `src/kgx-settings.c`; ported to Rust, a scale a
//! whole number of tenths.
//!
//! The terminal's zoom: the scale its font is drawn at, from half to four
//! times its size in steps of a tenth (upstream's `font-scale`,
//! `KGX_FONT_SCALE_MIN`, `_MAX` and `_DEFAULT` in `kgx-settings.h`, and the
//! steps of `kgx_settings_increase_scale`).
//!
//! Upstream adds and subtracts 0.1 on a `double`, so that after ten steps
//! in and ten out the scale is 0.9999999999999999 rather than 1, and "zoom
//! normal" was needed to see the font at its size again. Here a scale is a
//! whole number of tenths ([`Scale`]), and the setting's double is read
//! into the nearest one (F3 of the port).

/// The smallest scale, in tenths.
pub const MIN: u8 = 5;

/// The largest scale, in tenths.
pub const MAX: u8 = 40;

/// The scale the font has at its size, in tenths.
pub const NORMAL: u8 = 10;

/// A scale of the terminal's font, in tenths, between [`MIN`] and [`MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Scale(u8);

impl Default for Scale {
    fn default() -> Self {
        Self(NORMAL)
    }
}

impl Scale {
    /// The scale nearest `factor`, within the bounds; the normal scale for
    /// a factor that is no number.
    #[must_use]
    pub fn of(factor: f64) -> Self {
        if factor.is_nan() {
            return Self::default();
        }
        let tenths = (factor * 10.0)
            .round()
            .clamp(f64::from(MIN), f64::from(MAX));
        // Clamped to 5..=40, the tenths are a whole number a byte holds.
        Self(
            (MIN..=MAX)
                .find(|candidate| f64::from(*candidate) >= tenths)
                .unwrap_or(MAX),
        )
    }

    /// The scale as the factor VTE draws the font with.
    #[must_use]
    pub fn factor(self) -> f64 {
        f64::from(self.0) / 10.0
    }

    /// The scale in whole percent, as the zoom's label shows it.
    #[must_use]
    pub fn percent(self) -> u32 {
        u32::from(self.0) * 10
    }

    /// One step larger, where it is not the largest.
    #[must_use]
    pub fn larger(self) -> Option<Self> {
        (self.0 < MAX).then(|| Self(self.0 + 1))
    }

    /// One step smaller, where it is not the smallest.
    #[must_use]
    pub fn smaller(self) -> Option<Self> {
        (self.0 > MIN).then(|| Self(self.0 - 1))
    }
}
