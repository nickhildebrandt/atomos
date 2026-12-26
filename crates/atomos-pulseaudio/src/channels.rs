// SPDX-License-Identifier: Apache-2.0

//! A device's channels: where each one sounds ([`Position`], the protocol's
//! `pa_channel_position_t`), and the three readings of a volume per channel
//! a person moves besides its level -- the balance between left and
//! right, the fade between rear and front, and the subwoofer's own level.
//!
//! The balance and the fade are what libpulse's `pa_cvolume_get_balance`
//! and `pa_cvolume_get_fade` define them as (`pulse/volume.c`), so that a
//! balance set here reads the same in every other client of the server:
//! each side's level is the mean of its channels' (a side without channels
//! counts as [`NORM`]), the balance is nought where the two are equal, and
//! otherwise how far the quieter side falls short of the louder, signed
//! towards the louder -- `-1` all left, `1` all right. Setting one keeps
//! the louder side's level and lowers the other's to the balance, each
//! channel of a side in proportion to the others; a side of silent
//! channels is set whole. The fade is the balance of rear against front.

use crate::NORM;

/// Where a channel sounds: the protocol's position, by its number
/// (`pulse/channelmap.h`). A position the protocol does not name, which no
/// server writes, belongs to no side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position(pub u8);

impl Position {
    /// The one channel of a mono device.
    pub const MONO: Self = Self(0);
    /// Front left.
    pub const FRONT_LEFT: Self = Self(1);
    /// Front right.
    pub const FRONT_RIGHT: Self = Self(2);
    /// Front centre.
    pub const FRONT_CENTRE: Self = Self(3);
    /// Rear centre.
    pub const REAR_CENTRE: Self = Self(4);
    /// Rear left.
    pub const REAR_LEFT: Self = Self(5);
    /// Rear right.
    pub const REAR_RIGHT: Self = Self(6);
    /// The subwoofer: low frequencies.
    pub const LFE: Self = Self(7);
    /// Front left of centre.
    pub const FRONT_LEFT_OF_CENTRE: Self = Self(8);
    /// Front right of centre.
    pub const FRONT_RIGHT_OF_CENTRE: Self = Self(9);
    /// Side left.
    pub const SIDE_LEFT: Self = Self(10);
    /// Side right.
    pub const SIDE_RIGHT: Self = Self(11);
    /// Top centre.
    pub const TOP_CENTRE: Self = Self(44);
    /// Top front left.
    pub const TOP_FRONT_LEFT: Self = Self(45);
    /// Top front right.
    pub const TOP_FRONT_RIGHT: Self = Self(46);
    /// Top front centre.
    pub const TOP_FRONT_CENTRE: Self = Self(47);
    /// Top rear left.
    pub const TOP_REAR_LEFT: Self = Self(48);
    /// Top rear right.
    pub const TOP_REAR_RIGHT: Self = Self(49);
    /// Top rear centre.
    pub const TOP_REAR_CENTRE: Self = Self(50);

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

/// Two sides of a listener, each the positions it holds: left and right,
/// or behind and in front.
type Sides = (fn(Position) -> bool, fn(Position) -> bool);

/// Whether `positions` have a channel on each side of `sides`.
fn both(positions: &[Position], sides: Sides) -> bool {
    positions.iter().any(|position| sides.0(*position))
        && positions.iter().any(|position| sides.1(*position))
}

/// Whether a balance can be set on `positions`: a channel on the left and
/// one on the right (`pa_channel_map_can_balance`).
#[must_use]
pub fn balanceable(positions: &[Position]) -> bool {
    both(positions, (Position::left, Position::right))
}

/// Whether a fade can be set on `positions`: a channel behind and one in
/// front (`pa_channel_map_can_fade`).
#[must_use]
pub fn fadeable(positions: &[Position]) -> bool {
    both(positions, (Position::rear, Position::front))
}

/// Whether `positions` have a subwoofer.
#[must_use]
pub fn subwoofed(positions: &[Position]) -> bool {
    positions.contains(&Position::LFE)
}

/// The mean level of the channels of `volumes` whose position `side` holds
/// for; [`NORM`] where there is none.
fn mean(volumes: &[u32], positions: &[Position], side: fn(Position) -> bool) -> u64 {
    let (sum, count) = volumes
        .iter()
        .zip(positions)
        .filter(|(_, position)| side(**position))
        .fold((0_u64, 0_u64), |(sum, count), (volume, _)| {
            (sum + u64::from(*volume), count + 1)
        });
    sum.checked_div(count).unwrap_or(u64::from(NORM))
}

/// The share of the louder side the quieter one has, signed towards the
/// louder: `first`'s side towards `-1`, `second`'s towards `1`.
fn leaning(volumes: &[u32], positions: &[Position], sides: Sides) -> f64 {
    let first = mean(volumes, positions, sides.0);
    let second = mean(volumes, positions, sides.1);
    // The means are at most a volume, which a double holds exactly.
    #[expect(
        clippy::cast_precision_loss,
        reason = "a mean of 32-bit volumes, exact in a double"
    )]
    let (first, second) = (first as f64, second as f64);
    if first > second {
        second / first - 1.0
    } else if second > first {
        1.0 - first / second
    } else {
        0.0
    }
}

/// `volumes` leaning `towards` between the sides of `sides`, the louder
/// side's level kept, each channel scaled with its side's level, and none
/// raised above [`NORM`] or its own level before, whichever is higher.
///
/// The cap departs from libpulse's `pa_cvolume_set_balance` and
/// `pa_cvolume_set_fade`, which scale a side's channels in proportion
/// without one: a side whose channels differ -- left front 60 %, left rear
/// 60 %, right front 100 %, right rear 0 %, as another client may set them
/// -- re-centred there sets its louder channel above the norm (right front
/// 120 %), a volume above 100 % the desktop does not set (the owner's
/// ruling D-20261224-0550, point 3).
fn leaned(volumes: &[u32], positions: &[Position], sides: Sides, towards: f64) -> Vec<u32> {
    if volumes.len() != positions.len() || !both(positions, sides) {
        return volumes.to_vec();
    }
    let towards = if towards.is_nan() {
        0.0
    } else {
        towards.clamp(-1.0, 1.0)
    };
    let first = mean(volumes, positions, sides.0);
    let second = mean(volumes, positions, sides.1);
    let louder = first.max(second);
    // The new level of each side: the louder's kept on the side leaned to.
    #[expect(
        clippy::cast_precision_loss,
        reason = "a mean of 32-bit volumes, exact in a double"
    )]
    let louder_level = louder as f64;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a share of a 32-bit volume, between nought and it"
    )]
    let share = |part: f64| (part * louder_level) as u64;
    let (first_level, second_level) = if towards <= 0.0 {
        (louder, share(towards + 1.0))
    } else {
        (share(1.0 - towards), louder)
    };
    volumes
        .iter()
        .zip(positions)
        .map(|(volume, position)| {
            let (level, mean) = if sides.0(*position) {
                (first_level, first)
            } else if sides.1(*position) {
                (second_level, second)
            } else {
                return *volume;
            };
            let set = (u64::from(*volume) * level)
                .checked_div(mean)
                .unwrap_or(level)
                .min(u64::from((*volume).max(NORM)));
            u32::try_from(set).unwrap_or(u32::MAX)
        })
        .collect()
}

/// The balance of `volumes` on `positions`, from `-1` (all left) to `1`
/// (all right); nought where it cannot be set ([`balanceable`]) or the
/// two do not match.
#[must_use]
pub fn balance(volumes: &[u32], positions: &[Position]) -> f64 {
    if volumes.len() != positions.len() || !balanceable(positions) {
        return 0.0;
    }
    leaning(volumes, positions, (Position::left, Position::right))
}

/// `volumes` with the balance `balance` (clamped to `-1` to `1`), the
/// louder side's level kept; unchanged where none can be set.
#[must_use]
pub fn balanced(volumes: &[u32], positions: &[Position], balance: f64) -> Vec<u32> {
    leaned(
        volumes,
        positions,
        (Position::left, Position::right),
        balance,
    )
}

/// The fade of `volumes` on `positions`, from `-1` (all rear) to `1` (all
/// front); nought where it cannot be set ([`fadeable`]) or the two do not
/// match.
#[must_use]
pub fn fade(volumes: &[u32], positions: &[Position]) -> f64 {
    if volumes.len() != positions.len() || !fadeable(positions) {
        return 0.0;
    }
    leaning(volumes, positions, (Position::rear, Position::front))
}

/// `volumes` with the fade `fade` (clamped to `-1` to `1`), the louder
/// side's level kept; unchanged where none can be set.
#[must_use]
pub fn faded(volumes: &[u32], positions: &[Position], fade: f64) -> Vec<u32> {
    leaned(volumes, positions, (Position::rear, Position::front), fade)
}

/// The level of the channels at `position`, the loudest of them; nothing
/// where there is none (`pa_cvolume_get_position`).
#[must_use]
pub fn level_at(volumes: &[u32], positions: &[Position], position: Position) -> u32 {
    volumes
        .iter()
        .zip(positions)
        .filter(|(_, at)| **at == position)
        .map(|(volume, _)| *volume)
        .max()
        .unwrap_or(0)
}

/// `volumes` with every channel at `position` set to `level`
/// (`pa_cvolume_set_position`).
#[must_use]
pub fn set_at(volumes: &[u32], positions: &[Position], position: Position, level: u32) -> Vec<u32> {
    volumes
        .iter()
        .enumerate()
        .map(|(channel, volume)| {
            if positions.get(channel) == Some(&position) {
                level
            } else {
                *volume
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Position, balance, balanceable, balanced, fade, fadeable, faded, level_at, set_at,
        subwoofed,
    };
    use crate::NORM;

    const STEREO: [Position; 2] = [Position::FRONT_LEFT, Position::FRONT_RIGHT];
    const QUADRAPHONIC: [Position; 4] = [
        Position::FRONT_LEFT,
        Position::FRONT_RIGHT,
        Position::REAR_LEFT,
        Position::REAR_RIGHT,
    ];
    const SURROUND: [Position; 6] = [
        Position::FRONT_LEFT,
        Position::FRONT_RIGHT,
        Position::FRONT_CENTRE,
        Position::LFE,
        Position::REAR_LEFT,
        Position::REAR_RIGHT,
    ];

    #[test]
    fn the_balance_is_how_far_the_quieter_side_falls_short() {
        // Oracle: libpulse's table in pa_cvolume_get_balance.
        let half = NORM / 2;
        let quarter = NORM / 4;
        assert!((balance(&[NORM, 0], &STEREO) + 1.0).abs() < 1e-9);
        assert!((balance(&[0, NORM], &STEREO) - 1.0).abs() < 1e-9);
        assert!(balance(&[0, 0], &STEREO).abs() < 1e-9);
        assert!(balance(&[half, half], &STEREO).abs() < 1e-9);
        assert!((balance(&[NORM, half], &STEREO) + 0.5).abs() < 1e-9);
        assert!((balance(&[NORM, quarter], &STEREO) + 0.75).abs() < 1e-9);
        assert!((balance(&[half, quarter], &STEREO) + 0.5).abs() < 1e-9);
        // No balance on one channel, or on volumes of another map.
        assert!(balance(&[NORM], &[Position::MONO]).abs() < 1e-9);
        assert!(balance(&[NORM, 0, 0], &STEREO).abs() < 1e-9);
        assert!(!balanceable(&[Position::FRONT_CENTRE, Position::LFE]));
    }

    #[test]
    fn a_balance_set_keeps_the_louder_side_and_lowers_the_other() {
        assert_eq!(balanced(&[NORM, NORM], &STEREO, -0.5), [NORM, NORM / 2]);
        assert_eq!(balanced(&[NORM, NORM], &STEREO, 0.5), [NORM / 2, NORM]);
        assert_eq!(balanced(&[NORM / 2, NORM], &STEREO, 0.0), [NORM, NORM]);
        // A silent side is set whole; the centre and the subwoofer stay.
        assert_eq!(
            balanced(&[0, 0, 7, 9, 0, 0], &SURROUND, 0.0),
            [0, 0, 7, 9, 0, 0]
        );
        assert_eq!(
            balanced(&[NORM, NORM, 7, 9, NORM, NORM / 2], &SURROUND, -1.0),
            [NORM, 0, 7, 9, NORM, 0]
        );
        // Out of range, not a number, or a map without both sides.
        assert_eq!(balanced(&[NORM, NORM], &STEREO, -3.0), [NORM, 0]);
        assert_eq!(balanced(&[NORM, NORM / 2], &STEREO, f64::NAN), [NORM, NORM]);
        assert_eq!(balanced(&[5], &[Position::MONO], 1.0), [5]);
        assert_eq!(balanced(&[5, 6, 7], &STEREO, 1.0), [5, 6, 7]);
    }

    #[test]
    fn a_side_re_centred_raises_no_channel_above_the_norm() {
        // Requirement: the owner's ruling D-20261224-0550 (point 3), no
        // volume above 100 %. Technique: boundary (a channel scaled to
        // 120 %, one above the norm before).
        // Oracle: libpulse's pa_cvolume_set_balance sets the right front
        // to 120 %, the louder side's mean kept: here the norm, capped.
        let sixty = NORM * 3 / 5;
        assert_eq!(
            balanced(&[sixty, NORM, sixty, 0], &QUADRAPHONIC, 0.0),
            [sixty, NORM, sixty, 0]
        );
        // The same of the fade: the front's two re-centred against the
        // rear's.
        assert_eq!(
            faded(&[NORM, 0, sixty, sixty], &QUADRAPHONIC, 0.0),
            [NORM, 0, sixty, sixty]
        );
        // A channel above the norm before keeps its level, lowered by
        // nothing but the lean.
        let above = NORM * 3 / 2;
        assert_eq!(balanced(&[above, above], &STEREO, 0.0), [above, above]);
        assert_eq!(balanced(&[above, above], &STEREO, 0.5), [above / 2, above]);
    }

    #[test]
    fn the_fade_leans_rear_against_front() {
        assert!(fadeable(&SURROUND));
        assert!(!fadeable(&STEREO));
        let volumes = [NORM, NORM, NORM, NORM, NORM / 2, NORM / 2];
        assert!((fade(&volumes, &SURROUND) - 0.5).abs() < 1e-9);
        assert!(fade(&[NORM, NORM], &STEREO).abs() < 1e-9);
        assert!(fade(&[NORM], &SURROUND).abs() < 1e-9);
        assert_eq!(
            faded(&[NORM; 6], &SURROUND, -1.0),
            [0, 0, 0, NORM, NORM, NORM]
        );
    }

    #[test]
    fn the_subwoofer_s_level_is_its_own() {
        assert!(subwoofed(&SURROUND));
        assert!(!subwoofed(&STEREO));
        let volumes = [NORM, NORM, NORM, NORM / 3, NORM, NORM];
        assert_eq!(level_at(&volumes, &SURROUND, Position::LFE), NORM / 3);
        assert_eq!(level_at(&volumes, &STEREO, Position::LFE), 0);
        assert_eq!(
            set_at(&volumes, &SURROUND, Position::LFE, 5),
            [NORM, NORM, NORM, 5, NORM, NORM]
        );
        assert_eq!(set_at(&[1, 2], &STEREO, Position::LFE, 5), [1, 2]);
    }

    #[test]
    fn each_position_has_its_sides() {
        assert!(Position::SIDE_LEFT.left() && !Position::SIDE_LEFT.front());
        assert!(Position::TOP_REAR_RIGHT.right() && Position::TOP_REAR_RIGHT.rear());
        assert!(!Position(30).left() && !Position(30).right());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_balance_set_reads_back_as_set(
            left in 1..=NORM,
            right in 1..=NORM,
            set in atomos_testkit::floats::within(-1.0_f64..=1.0),
        ) {
            let volumes = balanced(&[left, right], &STEREO, set);
            // The louder side keeps its level, the other's share is the
            // balance, within the rounding of a volume step.
            prop_assert_eq!(volumes.iter().copied().max(), Some(left.max(right)));
            let read = balance(&volumes, &STEREO);
            let step = 2.0 / f64::from(left.max(right));
            prop_assert!((read - set).abs() <= step, "{} read as {}", set, read);
        }

        #[test]
        fn a_lean_raises_no_channel_above_the_norm_or_its_level_before(
            volumes in proptest::collection::vec(0..=NORM * 3 / 2, 4),
            set in atomos_testkit::floats::within(-1.0_f64..=1.0),
            fading in any::<bool>(),
        ) {
            // Requirement: the owner's ruling D-20261224-0550 (point 3).
            // Technique: property over every quadraphonic volume to half
            // again the norm, and either lean.
            let leaned = if fading {
                faded(&volumes, &QUADRAPHONIC, set)
            } else {
                balanced(&volumes, &QUADRAPHONIC, set)
            };
            for (after, before) in leaned.iter().zip(&volumes) {
                prop_assert!(
                    *after <= (*before).max(NORM),
                    "{:?} leaned {} to {:?}",
                    volumes,
                    set,
                    leaned
                );
            }
        }
    }
}
