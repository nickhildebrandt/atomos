// SPDX-License-Identifier: Apache-2.0

//! A device's channels: where each one sounds ([`Position`], SPA's
//! `enum spa_audio_channel`, and the sides it sounds on), and their
//! volumes on the scale a person moves ([`NORM`], [`from_linear`],
//! [`percent`], [`scaled`]).
//!
//! **The scale.** PipeWire keeps each channel's volume as a linear factor
//! (`SPA_PROP_channelVolumes`). A person moves a slider on the cubic
//! scale every desktop shows -- `PulseAudio`'s `pa_sw_volume_from_linear`,
//! whose norm is 65,536 -- and PipeWire's own `PulseAudio` server converts
//! between the two as [`from_linear`] and [`to_linear`] do
//! (`module-protocol-pulse/volume.h`), so that a level read here is the
//! level every other client shows.
//!
//! The balance, the fade and the subwoofer's own level, which only the
//! Settings set, are libpulse's and stay in `atomos-pulseaudio` with the
//! Settings until 03-pipewirestream moves both: written once, moved, never
//! copied (§5d rule 30).

/// A channel's volume unattenuated on the cubic scale:
/// `PA_VOLUME_NORM`.
pub const NORM: u32 = 0x1_0000;

/// The loudest volume a channel is read as: `PA_VOLUME_MAX`, `u32::MAX / 2`.
pub const MAX: u32 = u32::MAX / 2;

/// A linear factor on the cubic scale: its cube root of the norm, rounded,
/// nought where it is nought or less -- or no number -- and at most
/// [`MAX`] (`volume_from_linear`).
#[must_use]
pub fn from_linear(linear: f32) -> u32 {
    if linear.is_nan() || linear <= 0.0 {
        return 0;
    }
    let level = (f64::from(linear).cbrt() * f64::from(NORM)).round();
    if level >= f64::from(MAX) {
        return MAX;
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a rounded level between nought and the maximum"
    )]
    let level = level as u32;
    level
}

/// A volume of the cubic scale as a linear factor: its share of the norm,
/// cubed (`volume_to_linear`).
#[must_use]
pub fn to_linear(volume: u32) -> f32 {
    let share = f64::from(volume) / f64::from(NORM);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the factor PipeWire keeps as a float"
    )]
    let linear = (share * share * share) as f32;
    linear
}

/// The level of `volumes` in percent of [`NORM`]: its loudest channel's,
/// rounded, at most 100, as upstream's slider stops at 100 percent unless
/// a person allows more.
#[must_use]
pub fn percent(volumes: &[u32]) -> u8 {
    let loudest = u64::from(volumes.iter().copied().max().unwrap_or(0));
    let percent = (loudest * 100 + u64::from(NORM) / 2) / u64::from(NORM);
    u8::try_from(percent.min(100)).unwrap_or(100)
}

/// `volumes` scaled so that their loudest channel is at `percent` of
/// [`NORM`], each channel in proportion -- the balance kept, as
/// `pa_cvolume_scale` keeps it; every channel at `percent` where all are
/// silent.
#[must_use]
pub fn scaled(volumes: &[u32], percent: u8) -> Vec<u32> {
    let target = u64::from(NORM) * u64::from(percent.min(100)) / 100;
    let loudest = u64::from(volumes.iter().copied().max().unwrap_or(0));
    volumes
        .iter()
        .map(|volume| {
            let scaled = (u64::from(*volume) * target)
                .checked_div(loudest)
                .unwrap_or(target);
            u32::try_from(scaled).unwrap_or(NORM)
        })
        .collect()
}

/// Where a channel sounds: SPA's position, by its number (`enum
/// spa_audio_channel`, `spa/param/audio/raw.h`), as a node's `channelMap`
/// says it. A position no side holds -- an auxiliary channel, one SPA
/// added later -- belongs to no side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position(pub u32);

impl Position {
    /// The one channel of a mono device (`SPA_AUDIO_CHANNEL_MONO`).
    pub const MONO: Self = Self(2);
    /// Front left (`FL`).
    pub const FRONT_LEFT: Self = Self(3);
    /// Front right (`FR`).
    pub const FRONT_RIGHT: Self = Self(4);
    /// Front centre (`FC`).
    pub const FRONT_CENTRE: Self = Self(5);
    /// The subwoofer, the low frequencies (`LFE`).
    pub const LFE: Self = Self(6);
    /// Side left (`SL`).
    pub const SIDE_LEFT: Self = Self(7);
    /// Side right (`SR`).
    pub const SIDE_RIGHT: Self = Self(8);
    /// Front left of centre (`FLC`).
    pub const FRONT_LEFT_OF_CENTRE: Self = Self(9);
    /// Front right of centre (`FRC`).
    pub const FRONT_RIGHT_OF_CENTRE: Self = Self(10);
    /// Rear centre (`RC`).
    pub const REAR_CENTRE: Self = Self(11);
    /// Rear left (`RL`).
    pub const REAR_LEFT: Self = Self(12);
    /// Rear right (`RR`).
    pub const REAR_RIGHT: Self = Self(13);
    /// Top centre (`TC`).
    pub const TOP_CENTRE: Self = Self(14);
    /// Top front left (`TFL`).
    pub const TOP_FRONT_LEFT: Self = Self(15);
    /// Top front centre (`TFC`).
    pub const TOP_FRONT_CENTRE: Self = Self(16);
    /// Top front right (`TFR`).
    pub const TOP_FRONT_RIGHT: Self = Self(17);
    /// Top rear left (`TRL`).
    pub const TOP_REAR_LEFT: Self = Self(18);
    /// Top rear centre (`TRC`).
    pub const TOP_REAR_CENTRE: Self = Self(19);
    /// Top rear right (`TRR`).
    pub const TOP_REAR_RIGHT: Self = Self(20);

    /// Whether it sounds on the left (`PA_CHANNEL_POSITION_MASK_LEFT`).
    #[must_use]
    pub fn left(self) -> bool {
        [
            Self::FRONT_LEFT,
            Self::REAR_LEFT,
            Self::FRONT_LEFT_OF_CENTRE,
            Self::SIDE_LEFT,
            Self::TOP_FRONT_LEFT,
            Self::TOP_REAR_LEFT,
        ]
        .contains(&self)
    }

    /// Whether it sounds on the right (`PA_CHANNEL_POSITION_MASK_RIGHT`).
    #[must_use]
    pub fn right(self) -> bool {
        [
            Self::FRONT_RIGHT,
            Self::REAR_RIGHT,
            Self::FRONT_RIGHT_OF_CENTRE,
            Self::SIDE_RIGHT,
            Self::TOP_FRONT_RIGHT,
            Self::TOP_REAR_RIGHT,
        ]
        .contains(&self)
    }

    /// Whether it sounds in front (`PA_CHANNEL_POSITION_MASK_FRONT`).
    #[must_use]
    pub fn front(self) -> bool {
        [
            Self::FRONT_LEFT,
            Self::FRONT_RIGHT,
            Self::FRONT_CENTRE,
            Self::TOP_FRONT_LEFT,
            Self::TOP_FRONT_RIGHT,
            Self::TOP_FRONT_CENTRE,
            Self::FRONT_LEFT_OF_CENTRE,
            Self::FRONT_RIGHT_OF_CENTRE,
        ]
        .contains(&self)
    }

    /// Whether it sounds behind (`PA_CHANNEL_POSITION_MASK_REAR`).
    #[must_use]
    pub fn rear(self) -> bool {
        [
            Self::REAR_LEFT,
            Self::REAR_RIGHT,
            Self::REAR_CENTRE,
            Self::TOP_REAR_LEFT,
            Self::TOP_REAR_RIGHT,
            Self::TOP_REAR_CENTRE,
        ]
        .contains(&self)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{MAX, NORM, Position, from_linear, percent, scaled, to_linear};

    #[test]
    fn each_position_has_its_sides() {
        assert!(Position::SIDE_LEFT.left() && !Position::SIDE_LEFT.front());
        assert!(Position::TOP_REAR_RIGHT.right() && Position::TOP_REAR_RIGHT.rear());
        assert!(!Position(0x1000).left() && !Position(0x1000).right());
    }

    /// Verifies: REQ-PIPEWIRE-18. Technique: boundary. Oracle:
    /// specification (`module-protocol-pulse/volume.h`).
    #[test]
    fn a_linear_factor_is_its_cube_root_on_the_norm() {
        assert_eq!(from_linear(1.0), NORM);
        assert_eq!(from_linear(0.125), NORM / 2);
        assert_eq!(from_linear(0.0), 0);
        assert_eq!(from_linear(-1.0), 0);
        assert_eq!(from_linear(f32::NAN), 0);
        assert_eq!(from_linear(f32::MAX), MAX);
        assert!((to_linear(NORM) - 1.0).abs() < f32::EPSILON);
        assert!((to_linear(NORM / 2) - 0.125).abs() < f32::EPSILON);
        assert!(to_linear(0).abs() < f32::EPSILON);
    }

    /// Verifies: REQ-PIPEWIRE-18. Technique: boundary. Oracle: specification.
    #[test]
    fn the_level_is_the_loudest_channel_s_and_a_scale_keeps_the_balance() {
        assert_eq!(percent(&[NORM / 2, NORM]), 100);
        assert_eq!(percent(&[NORM * 2]), 100);
        assert_eq!(percent(&[]), 0);
        assert_eq!(percent(&[NORM / 4]), 25);
        assert_eq!(scaled(&[NORM / 2, NORM], 50), [NORM / 4, NORM / 2]);
        assert_eq!(scaled(&[0, 0], 30), [NORM * 3 / 10, NORM * 3 / 10]);
        assert_eq!(scaled(&[NORM], 200), [NORM]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PIPEWIRE-18. Technique: property. Oracle: round-trip.
        #[test]
        fn a_volume_made_linear_reads_back_as_itself(volume in 0..=NORM * 2) {
            prop_assert_eq!(from_linear(to_linear(volume)), volume);
        }
    }
}
