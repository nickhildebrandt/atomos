// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/thermometer.ts`; ported to Rust, its colours the stylesheet's
//! and hidden from the accessibility tree.
//!
//! A day's temperatures on the week's scale (GNOME Weather's
//! `WeatherThermometer`, `src/app/thermometer.ts`): a track as wide as the
//! row gives it, and on it a bar from the day's low to its high, coloured
//! from the cold of the week's lowest to the warmth of its highest.
//!
//! Upstream drew the bar with Cairo in the thermometer's own colours; here
//! the colours are the stylesheet's -- two style nodes, `low-temperature`
//! and `high-temperature`, which the widget reads and never shows -- so that
//! the dark style changes them. The bar is a picture: the row's labels say
//! the low and the high, so the bar is hidden from the accessibility tree.

mod imp;

glib::wrapper! {
    /// A day's temperatures on the week's scale.
    pub struct RangeBar(ObjectSubclass<imp::RangeBar>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// The span of the bar on a track `width` wide, from `low` to `high`, both
/// fractions of the week's scale: its start and its width, at least its
/// height wide so that a day of one temperature shows a dot; mirrored where
/// the text runs from right to left.
#[must_use]
pub fn span(low: f64, high: f64, width: f64, height: f64, mirrored: bool) -> (f64, f64) {
    let (low, high) = (low.clamp(0.0, 1.0), high.clamp(0.0, 1.0));
    let (low, high) = (low.min(high), low.max(high));
    let usable = (width - height).max(0.0);
    let start = low * usable;
    let length = (high - low) * usable + height;
    if mirrored {
        (width - start - length, length)
    } else {
        (start, length)
    }
}

#[cfg(test)]
mod tests {
    use super::span;

    #[test]
    fn the_bar_spans_the_day_on_the_week_s_scale() {
        assert_eq!(span(0.0, 1.0, 106.0, 6.0, false), (0.0, 106.0));
        assert_eq!(span(0.5, 0.5, 106.0, 6.0, false), (50.0, 6.0));
        assert_eq!(span(0.25, 0.75, 106.0, 6.0, true), (25.0, 56.0));
        assert_eq!(span(0.75, 0.25, 106.0, 6.0, false), (25.0, 56.0));
        assert_eq!(span(-1.0, 2.0, 4.0, 6.0, false), (0.0, 6.0));
    }
}
