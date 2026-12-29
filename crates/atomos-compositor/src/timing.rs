// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/backends/native/meta-kms-utils.c`; ported to Rust, nought where a timing
//! names no clock.
//!
//! A display mode's timing: its refresh rate, and how long its vertical
//! blank lasts -- the pixel clock over the pixels of a frame and of its
//! blanking lines, as Mutter's `meta-kms-utils.c` reckons them.

/// A mode's timing as DRM describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timing {
    /// The pixel clock, in kilohertz.
    pub clock_khz: u32,
    /// The pixels of a line, blanking included.
    pub htotal: u16,
    /// The lines shown.
    pub vdisplay: u16,
    /// The lines of a frame, blanking included.
    pub vtotal: u16,
    /// Whether each line is scanned twice.
    pub double_scan: bool,
    /// Whether the frame is drawn as two interlaced fields, each a refresh.
    pub interlace: bool,
    /// How many times each line is scanned, where more than once.
    pub vscan: u16,
}

impl Timing {
    /// The refresh rate in millihertz, rounded: an interlaced mode's
    /// fields are its refreshes, and a line scanned twice or `vscan` times
    /// takes as long again (`meta_calculate_drm_mode_refresh_rate`). 0
    /// where the timing names no pixels, which the frame clock reads as
    /// 60 Hz.
    #[must_use]
    pub fn refresh_millihertz(&self) -> u32 {
        let mut pixels = u64::from(self.htotal) * u64::from(self.vtotal);
        if pixels == 0 {
            return 0;
        }
        let mut millihertz_numerator = u64::from(self.clock_khz) * 1_000_000;
        if self.interlace {
            millihertz_numerator *= 2;
        }
        if self.double_scan {
            pixels *= 2;
        }
        if self.vscan > 1 {
            pixels *= u64::from(self.vscan);
        }
        u32::try_from((millihertz_numerator + pixels / 2) / pixels).unwrap_or(u32::MAX)
    }

    /// How long the vertical blank lasts, in microseconds, rounded up: the
    /// frame clock's deadlines end where it begins
    /// (`meta_calculate_drm_mode_vblank_duration_us`). 0 where the timing
    /// names no clock; Mutter would divide by it.
    #[must_use]
    pub fn vblank_duration_us(&self) -> i64 {
        if self.htotal == 0 || self.vtotal == 0 || self.clock_khz == 0 {
            return 0;
        }
        let lines = i64::from(self.vtotal.saturating_sub(self.vdisplay));
        let scans = if self.double_scan { 2 } else { 1 };
        let pixels = lines * i64::from(self.htotal) * scans;
        let clock = i64::from(self.clock_khz);
        (pixels * 1000 + clock - 1) / clock
    }
}

#[cfg(test)]
mod tests {
    use super::Timing;

    /// CEA-861 1920x1080 at 60 Hz: 148.5 MHz, 2200 x 1125.
    const FULL_HD: Timing = Timing {
        clock_khz: 148_500,
        htotal: 2200,
        vdisplay: 1080,
        vtotal: 1125,
        double_scan: false,
        interlace: false,
        vscan: 0,
    };

    #[test]
    fn a_full_hd_mode_refreshes_at_sixty_hertz() {
        assert_eq!(FULL_HD.refresh_millihertz(), 60_000);
    }

    #[test]
    fn interlaced_fields_double_the_rate_and_repeated_lines_divide_it() {
        // CEA-861 1080i at 60 Hz: 74.25 MHz, 2200 x 1125, two fields.
        let interlaced = Timing {
            clock_khz: 74_250,
            interlace: true,
            ..FULL_HD
        };
        assert_eq!(interlaced.refresh_millihertz(), 60_000);
        let doubled = Timing {
            double_scan: true,
            ..FULL_HD
        };
        assert_eq!(doubled.refresh_millihertz(), 30_000);
        let thrice = Timing {
            vscan: 3,
            ..FULL_HD
        };
        assert_eq!(thrice.refresh_millihertz(), 20_000);
        let once = Timing {
            vscan: 1,
            ..FULL_HD
        };
        assert_eq!(once.refresh_millihertz(), 60_000);
    }

    #[test]
    fn a_rate_is_rounded_to_the_nearest_millihertz() {
        // CEA-861 1080p at 59.94 Hz: 148.5 MHz / 1.001.
        let ntsc = Timing {
            clock_khz: 148_352,
            ..FULL_HD
        };
        // 59,940.2 mHz.
        assert_eq!(ntsc.refresh_millihertz(), 59_940);
        let up = Timing {
            clock_khz: 148_353,
            ..FULL_HD
        };
        // 59,940.6 mHz.
        assert_eq!(up.refresh_millihertz(), 59_941);
    }

    #[test]
    fn the_blank_of_a_full_hd_mode_lasts_its_45_lines() {
        // 45 lines of 2200 pixels at 148.5 MHz: 666.67 us, rounded up.
        assert_eq!(FULL_HD.vblank_duration_us(), 667);
        let doubled = Timing {
            double_scan: true,
            ..FULL_HD
        };
        assert_eq!(doubled.vblank_duration_us(), 1334);
    }

    #[test]
    fn a_timing_without_pixels_or_clock_has_neither_rate_nor_blank() {
        let empty = Timing::default();
        assert_eq!(empty.refresh_millihertz(), 0);
        assert_eq!(empty.vblank_duration_us(), 0);
        let clockless = Timing {
            clock_khz: 0,
            ..FULL_HD
        };
        assert_eq!(clockless.refresh_millihertz(), 0);
        assert_eq!(clockless.vblank_duration_us(), 0);
        let lineless = Timing {
            vtotal: 0,
            ..FULL_HD
        };
        assert_eq!(lineless.vblank_duration_us(), 0);
        let shown_more_than_total = Timing {
            vdisplay: 2000,
            ..FULL_HD
        };
        assert_eq!(shown_more_than_total.vblank_duration_us(), 0);
    }

    #[test]
    fn a_rate_beyond_what_millihertz_hold_is_the_largest() {
        let absurd = Timing {
            clock_khz: u32::MAX,
            htotal: 1,
            vdisplay: 0,
            vtotal: 1,
            double_scan: false,
            interlace: false,
            vscan: 0,
        };
        assert_eq!(absurd.refresh_millihertz(), u32::MAX);
    }
}
