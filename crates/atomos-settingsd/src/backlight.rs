// SPDX-License-Identifier: GPL-3.0-or-later

//! The panel's backlight (decision 0215): which of the kernel's
//! backlights is the panel's, what its levels are in percent, the steps
//! the brightness keys and the quick settings move by, and the floor no
//! step goes below.
//!
//! - **Which one**, as systemd and Mutter choose: a backlight of the
//!   firmware's (ACPI) before one of the platform's before a raw one (the
//!   GPU driver's own), and among equals the first by name, so that a
//!   listing in any order chooses the same (CONTRIBUTING §5d rule 41).
//! - **The floor** is Mutter's (`get_backlight_info` in
//!   `meta-backlight-sysfs.c`): a hundredth of the maximum, at least 1, so
//!   that the darkest step still lights the panel -- level 0 turns many
//!   panels off -- but nought for a raw backlight of fewer than 99 levels,
//!   whose 0 is not off.
//! - **The steps** are GNOME Shell's (`brightnessManager.js`): twenty, or
//!   as many as the hardware has where it has fewer; a step that would
//!   leave the hardware's level where it was moves it by one.
//! - **An improvement on GNOME: steps the eye sees as equal.** GNOME maps
//!   percent to level linearly, so on a backlight whose level is
//!   proportional to the light (the kernel says `scale` is `linear`) the
//!   first steps up from the bottom are leaps and the last ones barely
//!   show. Where the kernel says so, a percent here is a step of CIE 1976
//!   lightness (L*), the light's share `((L* + 16) / 116)^3`; a backlight
//!   that is `non-linear` or `unknown` already is, or may be, perceptual,
//!   and is mapped linearly, as GNOME does.

use std::path::{Path, PathBuf};
use std::str::FromStr;

/// Where the kernel lists its backlights.
pub const BACKLIGHTS: &str = "/sys/class/backlight";

/// How many steps the brightness moves in, at most.
pub const STEPS: u32 = 20;

/// Why a backlight's file could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A level that is no number.
    #[error("the level {0:?} is no whole number")]
    Level(String),
    /// A type the kernel does not name.
    #[error("the type {0:?} is none of firmware, platform and raw")]
    Kind(String),
    /// A scale the kernel does not name.
    #[error("the scale {0:?} is none of linear, non-linear and unknown")]
    Scale(String),
}

/// Who drives a backlight, as its `type` says: the order of preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// The firmware's interface (ACPI).
    Firmware,
    /// The platform's.
    Platform,
    /// The GPU driver's register.
    Raw,
}

impl Kind {
    /// The word the kernel writes.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Firmware => "firmware",
            Self::Platform => "platform",
            Self::Raw => "raw",
        }
    }
}

impl FromStr for Kind {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        match text.trim_end_matches('\n') {
            "firmware" => Ok(Self::Firmware),
            "platform" => Ok(Self::Platform),
            "raw" => Ok(Self::Raw),
            other => Err(Error::Kind(other.to_owned())),
        }
    }
}

/// How a backlight's level relates to its light, as its `scale` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scale {
    /// Proportional to the light.
    Linear,
    /// Already shaped, perceptually or otherwise.
    NonLinear,
    /// Not said.
    Unknown,
}

impl Scale {
    /// The word the kernel writes.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Linear => "linear",
            Self::NonLinear => "non-linear",
            Self::Unknown => "unknown",
        }
    }
}

impl FromStr for Scale {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        match text.trim_end_matches('\n') {
            "linear" => Ok(Self::Linear),
            "non-linear" => Ok(Self::NonLinear),
            "unknown" => Ok(Self::Unknown),
            other => Err(Error::Scale(other.to_owned())),
        }
    }
}

/// A level, as `brightness` and `max_brightness` write it: a whole number
/// and a newline.
///
/// # Errors
///
/// [`Error::Level`] for anything else.
pub fn read(input: &str) -> Result<u32, Error> {
    let digits = input.strip_suffix('\n').unwrap_or(input);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::Level(input.to_owned()));
    }
    digits.parse().map_err(|_| Error::Level(input.to_owned()))
}

/// A backlight: its name, who drives it, its range and its scale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backlight {
    name: String,
    kind: Kind,
    max: u32,
    scale: Scale,
}

impl Backlight {
    /// A backlight named `name`; `None` where its range has no step above
    /// its floor, which no brightness can be set on.
    #[must_use]
    pub fn new(name: &str, kind: Kind, max: u32, scale: Scale) -> Option<Self> {
        let backlight = Self {
            name: name.to_owned(),
            kind,
            max,
            scale,
        };
        (backlight.floor() < max).then_some(backlight)
    }

    /// Its name under [`BACKLIGHTS`], which logind sets it by.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Who drives it.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// Its highest level.
    #[must_use]
    pub const fn max(&self) -> u32 {
        self.max
    }

    /// How its level relates to its light.
    #[must_use]
    pub const fn scale(&self) -> Scale {
        self.scale
    }

    /// Its lowest level a step reaches.
    #[must_use]
    pub fn floor(&self) -> u32 {
        if self.kind == Kind::Raw && self.max < 99 {
            0
        } else {
            (self.max / 100).max(1)
        }
    }

    /// How many steps it moves in: [`STEPS`], or its levels above the
    /// floor where they are fewer.
    #[must_use]
    pub fn steps(&self) -> u32 {
        STEPS.min(self.max - self.floor())
    }

    /// `level` in percent of the way from the floor to the top, as a
    /// person sees it; a level below the floor reads as nought.
    #[must_use]
    pub fn percent(&self, level: u32) -> u8 {
        let span = f64::from(self.max - self.floor());
        let share =
            (f64::from(level.clamp(self.floor(), self.max) - self.floor()) / span).clamp(0.0, 1.0);
        let percent = match self.scale {
            Scale::Linear => lightness(share),
            Scale::NonLinear | Scale::Unknown => share * 100.0,
        };
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "rounded and clamped to 0..=100 just before"
        )]
        let percent = percent.round().clamp(0.0, 100.0) as u8;
        percent
    }

    /// The level that shows `percent` (at most 100) as a person sees it.
    #[must_use]
    pub fn level(&self, percent: u8) -> u32 {
        let percent = f64::from(percent.min(100));
        let share = match self.scale {
            Scale::Linear => luminance(percent),
            Scale::NonLinear | Scale::Unknown => percent / 100.0,
        };
        let span = f64::from(self.max - self.floor());
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "rounded and clamped to the span, a u32's, just before"
        )]
        let above = (share * span).round().clamp(0.0, span) as u32;
        self.floor() + above
    }

    /// The level one step up from `level`, the top at most.
    #[must_use]
    pub fn step_up(&self, level: u32) -> u32 {
        self.stepped(level, true)
    }

    /// The level one step down from `level`, the floor at least.
    #[must_use]
    pub fn step_down(&self, level: u32) -> u32 {
        self.stepped(level, false)
    }

    /// The level a step from `level`, up or down.
    fn stepped(&self, level: u32, up: bool) -> u32 {
        let level = level.clamp(self.floor(), self.max);
        let step = 100.0 / f64::from(self.steps());
        let now = f64::from(self.percent(level));
        let then = if up { now + step } else { now - step };
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "rounded and clamped to 0..=100 just before"
        )]
        let then = then.round().clamp(0.0, 100.0) as u8;
        let wanted = self.level(then);
        match (up, wanted == level) {
            (true, true) => (level + 1).min(self.max),
            (false, true) => level.saturating_sub(1).max(self.floor()),
            (_, false) => wanted,
        }
    }

    /// The level a dimmed panel shows: `percent` at most, and never
    /// brighter than `level`, the one it shows now.
    #[must_use]
    pub fn dimmed(&self, level: u32, percent: u8) -> u32 {
        level.min(self.level(percent))
    }
}

/// CIE 1976 lightness, 0 to 100, of a share of the light, 0 to 1.
fn lightness(share: f64) -> f64 {
    if share > CIE_EPSILON {
        116.0 * share.cbrt() - 16.0
    } else {
        CIE_KAPPA * share
    }
}

/// The share of the light, 0 to 1, of a CIE 1976 lightness, 0 to 100.
fn luminance(lightness: f64) -> f64 {
    if lightness > CIE_KAPPA * CIE_EPSILON {
        ((lightness + 16.0) / 116.0).powi(3)
    } else {
        lightness / CIE_KAPPA
    }
}

/// The CIE's epsilon, (6/29)^3: where lightness turns from linear to a
/// cube root.
const CIE_EPSILON: f64 = 216.0 / 24_389.0;

/// The CIE's kappa, (29/3)^3: lightness's slope below epsilon.
const CIE_KAPPA: f64 = 24_389.0 / 27.0;

/// A backlight found under a directory, before the choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Its name.
    pub name: String,
    /// Its type, its maximum and its scale, or why one could not be read.
    pub attributes: Result<(Kind, u32, Scale), Error>,
}

/// The panel's backlight among `found`: the first by kind, then by name,
/// of those that read and have a step; `None` where there is none.
#[must_use]
pub fn chosen(found: &[Found]) -> Option<Backlight> {
    let mut usable: Vec<Backlight> = found
        .iter()
        .filter_map(|found| {
            let (kind, max, scale) = found.attributes.as_ref().ok()?;
            Backlight::new(&found.name, *kind, *max, *scale)
        })
        .collect();
    usable.sort_by(|left, right| (left.kind, &left.name).cmp(&(right.kind, &right.name)));
    usable.into_iter().next()
}

/// The backlights under `root` ([`BACKLIGHTS`] on a machine), each with
/// its attributes or why they could not be read; none where `root` is not
/// there.
#[must_use]
pub fn found(root: &Path) -> Vec<Found> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let place = root.join(&name);
            Found {
                attributes: attributes(&place),
                name,
            }
        })
        .collect()
}

/// A backlight's type, maximum and scale, read under `place`; a scale
/// that is not there -- a kernel before 5.8 -- reads as unknown.
fn attributes(place: &Path) -> Result<(Kind, u32, Scale), Error> {
    let text = |file: &str| std::fs::read_to_string(place.join(file)).unwrap_or_default();
    let kind = text("type").parse()?;
    let max = read(&text("max_brightness"))?;
    let scale = match text("scale").as_str() {
        "" => Scale::Unknown,
        scale => scale.parse()?,
    };
    Ok((kind, max, scale))
}

/// The file the level of `backlight` under `root` is read from: the level
/// the driver was last asked for, which logind writes too.
#[must_use]
pub fn level_file(root: &Path, backlight: &Backlight) -> PathBuf {
    root.join(&backlight.name).join("brightness")
}

#[cfg(test)]
mod tests {
    //! The choice, the floor, the steps and both mappings, against Mutter's
    //! and GNOME Shell's numbers and the CIE's.

    use proptest::prelude::*;

    use super::{Backlight, Error, Found, Kind, STEPS, Scale, chosen, found, level_file, read};

    /// A backlight of `kind` with `max` levels.
    fn backlight(kind: Kind, max: u32, scale: Scale) -> Backlight {
        Backlight::new("panel", kind, max, scale).expect("a usable backlight")
    }

    #[test]
    fn a_level_is_a_whole_number_with_or_without_its_newline() {
        assert_eq!(read("4882\n"), Ok(4882));
        assert_eq!(read("0"), Ok(0));
        for wrong in ["", "\n", "-1\n", "12 \n", "4294967296\n", "1e3"] {
            assert_eq!(read(wrong), Err(Error::Level(wrong.to_owned())));
        }
    }

    #[test]
    fn the_kernel_s_words_read_and_nothing_else() {
        for kind in [Kind::Firmware, Kind::Platform, Kind::Raw] {
            assert_eq!(format!("{}\n", kind.word()).parse(), Ok(kind));
        }
        for scale in [Scale::Linear, Scale::NonLinear, Scale::Unknown] {
            assert_eq!(format!("{}\n", scale.word()).parse(), Ok(scale));
        }
        assert_eq!("acpi".parse::<Kind>(), Err(Error::Kind("acpi".to_owned())));
        assert_eq!(
            "log\n".parse::<Scale>(),
            Err(Error::Scale("log".to_owned()))
        );
    }

    #[test]
    fn the_floor_is_a_hundredth_and_nought_for_a_short_raw_backlight() {
        assert_eq!(backlight(Kind::Raw, 19_393, Scale::Unknown).floor(), 193);
        assert_eq!(backlight(Kind::Firmware, 15, Scale::Unknown).floor(), 1);
        assert_eq!(backlight(Kind::Raw, 15, Scale::Unknown).floor(), 0);
        assert_eq!(backlight(Kind::Raw, 255, Scale::Unknown).floor(), 2);
    }

    #[test]
    fn a_backlight_without_a_step_above_its_floor_is_none() {
        assert_eq!(
            Backlight::new("one", Kind::Firmware, 1, Scale::Unknown),
            None
        );
        assert_eq!(Backlight::new("none", Kind::Raw, 0, Scale::Unknown), None);
        let usable = backlight(Kind::Raw, 1, Scale::Unknown);
        assert_eq!(
            (usable.name(), usable.kind(), usable.max(), usable.scale()),
            ("panel", Kind::Raw, 1, Scale::Unknown)
        );
    }

    #[test]
    fn twenty_steps_or_the_hardware_s_fewer() {
        assert_eq!(backlight(Kind::Raw, 19_393, Scale::Unknown).steps(), STEPS);
        assert_eq!(backlight(Kind::Firmware, 8, Scale::Unknown).steps(), 7);
    }

    #[test]
    fn a_linear_mapping_where_the_kernel_says_nothing() {
        let panel = backlight(Kind::Raw, 1_000, Scale::Unknown);
        assert_eq!(panel.floor(), 10);
        assert_eq!(panel.level(0), 10);
        assert_eq!(panel.level(50), 505);
        assert_eq!(panel.level(100), 1_000);
        assert_eq!(panel.level(200), 1_000);
        assert_eq!(panel.percent(505), 50);
        assert_eq!(panel.percent(0), 0);
        assert_eq!(panel.percent(2_000), 100);
    }

    #[test]
    fn a_linear_backlight_is_stepped_in_equal_lightness() {
        let panel = backlight(Kind::Raw, 1_000, Scale::Linear);
        // L* 50 is 18.4 % of the light, L* 8 is 0.9 % (the CIE's values).
        assert_eq!(panel.level(50), 10 + 182);
        assert_eq!(panel.level(8), 10 + 9);
        assert_eq!(panel.level(100), 1_000);
        assert_eq!(panel.percent(192), 50);
        assert_eq!(panel.percent(19), 8);
        assert_eq!(panel.percent(1_000), 100);
        assert_eq!(panel.percent(10), 0);
    }

    #[test]
    fn a_step_moves_by_a_twentieth_and_stops_at_the_floor_and_the_top() {
        let panel = backlight(Kind::Raw, 1_000, Scale::Unknown);
        assert_eq!(panel.step_up(505), panel.level(55));
        assert_eq!(panel.step_down(505), panel.level(45));
        assert_eq!(panel.step_up(1_000), 1_000);
        assert_eq!(panel.step_down(10), 10);
        assert_eq!(panel.step_down(0), 10);
    }

    #[test]
    fn a_step_that_rounds_to_the_same_level_moves_it_by_one() {
        // Four levels above the floor, twenty steps asked: each step is one.
        let panel = backlight(Kind::Firmware, 5, Scale::Unknown);
        assert_eq!(panel.steps(), 4);
        assert_eq!(panel.step_up(1), 2);
        assert_eq!(panel.step_down(2), 1);
        // A step from a level rounding cannot reach moves it by one.
        let fine = backlight(Kind::Raw, 100_000, Scale::Linear);
        assert_eq!(fine.step_up(1_000), fine.level(fine.percent(1_000) + 5));
        let coarse = backlight(Kind::Raw, 1_000_000, Scale::Linear);
        let top = coarse.max();
        assert_eq!(coarse.step_up(top - 1), top);
        assert_eq!(coarse.step_down(coarse.floor() + 1), coarse.floor());
    }

    #[test]
    fn dimming_lowers_to_the_idle_brightness_and_never_brightens() {
        let panel = backlight(Kind::Raw, 1_000, Scale::Unknown);
        assert_eq!(panel.dimmed(1_000, 30), panel.level(30));
        assert_eq!(panel.dimmed(100, 30), 100);
    }

    #[test]
    fn the_firmware_s_backlight_is_chosen_before_the_platform_s_and_a_raw_one() {
        let found = |name: &str, attributes| Found {
            name: name.to_owned(),
            attributes,
        };
        let all = [
            found("intel_backlight", Ok((Kind::Raw, 19_393, Scale::Unknown))),
            found("broken", Err(Error::Kind("x".to_owned()))),
            found("dell_backlight", Ok((Kind::Platform, 15, Scale::Unknown))),
            found("acpi_video1", Ok((Kind::Firmware, 15, Scale::Unknown))),
            found("acpi_video0", Ok((Kind::Firmware, 15, Scale::Unknown))),
            found("acpi_video", Ok((Kind::Firmware, 1, Scale::Unknown))),
        ];
        assert_eq!(
            chosen(&all).map(|chosen| chosen.name),
            Some("acpi_video0".to_owned())
        );
        assert_eq!(
            chosen(&all[..3]).map(|chosen| chosen.name),
            Some("dell_backlight".to_owned())
        );
        assert_eq!(chosen(&all[1..2]), None);
    }

    #[test]
    fn found_reads_each_backlight_s_type_maximum_and_scale() {
        let root = tempfile::TempDir::new().expect("a directory");
        let make = |name: &str, files: &[(&str, &str)]| {
            let place = root.path().join(name);
            std::fs::create_dir(&place).expect("made");
            for (file, text) in files {
                std::fs::write(place.join(file), text).expect("written");
            }
        };
        make(
            "intel_backlight",
            &[
                ("type", "raw\n"),
                ("max_brightness", "19393\n"),
                ("scale", "unknown\n"),
            ],
        );
        make(
            "acpi_video0",
            &[("type", "firmware\n"), ("max_brightness", "15\n")],
        );
        make(
            "odd",
            &[
                ("type", "raw\n"),
                ("max_brightness", "9\n"),
                ("scale", "log\n"),
            ],
        );
        make("unread", &[("type", "raw\n")]);
        let mut found = found(root.path());
        found.sort_by(|left, right| left.name.cmp(&right.name));
        assert_eq!(
            found,
            [
                Found {
                    name: "acpi_video0".to_owned(),
                    attributes: Ok((Kind::Firmware, 15, Scale::Unknown)),
                },
                Found {
                    name: "intel_backlight".to_owned(),
                    attributes: Ok((Kind::Raw, 19_393, Scale::Unknown)),
                },
                Found {
                    name: "odd".to_owned(),
                    attributes: Err(Error::Scale("log".to_owned())),
                },
                Found {
                    name: "unread".to_owned(),
                    attributes: Err(Error::Level(String::new())),
                },
            ]
        );
        let panel = chosen(&found).expect("one");
        assert_eq!(
            level_file(root.path(), &panel),
            root.path().join("acpi_video0").join("brightness")
        );
        assert_eq!(super::found(&root.path().join("missing")), []);
    }

    /// Any backlight.
    fn any_backlight() -> impl Strategy<Value = Backlight> {
        (
            prop_oneof![Just(Kind::Firmware), Just(Kind::Platform), Just(Kind::Raw)],
            1_u32..200_000,
            prop_oneof![
                Just(Scale::Linear),
                Just(Scale::NonLinear),
                Just(Scale::Unknown)
            ],
        )
            .prop_filter_map("a backlight with a step", |(kind, max, scale)| {
                Backlight::new("any", kind, max, scale)
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_step_up_never_darkens_a_step_down_never_brightens_and_both_stay_in_range(
            panel in any_backlight(),
            at in 0_u32..200_001,
        ) {
            let level = at.min(panel.max());
            let up = panel.step_up(level);
            let down = panel.step_down(level);
            prop_assert!((panel.floor()..=panel.max()).contains(&up));
            prop_assert!((panel.floor()..=panel.max()).contains(&down));
            prop_assert!(up >= level.max(panel.floor()));
            prop_assert!(down <= level.max(panel.floor()));
            prop_assert!(up > level || level == panel.max());
            prop_assert!(down < level || level <= panel.floor());
        }

        #[test]
        fn a_percent_shown_is_the_percent_read_back(panel in any_backlight(), percent in 0_u8..=100) {
            let level = panel.level(percent);
            prop_assert!((panel.floor()..=panel.max()).contains(&level));
            // Fewer levels than percents round to a neighbour: the percent
            // asked lies between the levels below and above the one chosen,
            // which under lightness can be wide near the floor (a panel of
            // 27 levels shows 0, then 23).
            let below = panel.percent(level.saturating_sub(1).max(panel.floor()));
            let above = panel.percent((level + 1).min(panel.max()));
            prop_assert!(below.saturating_sub(1) <= percent && percent <= above.saturating_add(1));
            // At most one level off where the levels are as many as the
            // percents.
            if panel.max() - panel.floor() >= 1000 {
                prop_assert!(panel.percent(level).abs_diff(percent) <= 1);
            }
        }

        /// Verifies: decision 0215, the brightness published and asked
        /// back. Technique: property. Oracle: invariant -- the percent the
        /// daemon publishes of any level of any panel, asked back as the
        /// shell's slider writes it back, takes the panel to a level of
        /// the same percent: neither the value nor the light drifts.
        #[test]
        fn a_percent_published_and_asked_back_is_published_again(
            panel in any_backlight(),
            at in 0_u32..200_001,
        ) {
            let shown = panel.percent(at.min(panel.max()));
            prop_assert_eq!(panel.percent(panel.level(shown)), shown);
        }

        #[test]
        fn the_choice_is_the_same_in_every_order(
            (all, shuffled) in proptest::collection::btree_map("[a-z]{1,6}", 0_usize..3, 1..6)
                .prop_flat_map(|kinds| {
                    let all: Vec<Found> = kinds
                        .into_iter()
                        .map(|(name, kind)| Found {
                            name,
                            attributes: Ok(([Kind::Firmware, Kind::Platform, Kind::Raw][kind], 100, Scale::Unknown)),
                        })
                        .collect();
                    (Just(all.clone()), Just(all).prop_shuffle())
                }),
        ) {
            prop_assert_eq!(chosen(&all), chosen(&shuffled));
        }
    }
}
