// SPDX-License-Identifier: Apache-2.0

//! The orientation a picture is shown in: the eight values of EXIF's
//! `Orientation` tag (CIPA DC-008-2023, tag 0x0112) as the elements of the
//! dihedral group of the square they are, so that a file's orientation and
//! a person's turns and mirroring compose into one.

/// One of the eight ways a picture can be turned and mirrored: mirrored
/// left to right first, where it is, then turned clockwise by a number of
/// quarter turns. They form the dihedral group of the square, which
/// [`Orientation::then`] composes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Orientation {
    quarter_turns: u8,
    mirrored: bool,
}

impl Orientation {
    /// As decoded: no turn, no mirror.
    pub const UPRIGHT: Self = Self {
        quarter_turns: 0,
        mirrored: false,
    };

    /// The orientation of `quarter_turns` clockwise quarter turns after
    /// mirroring where `mirrored`.
    #[must_use]
    pub fn new(quarter_turns: u8, mirrored: bool) -> Self {
        Self {
            quarter_turns: quarter_turns % 4,
            mirrored,
        }
    }

    /// The clockwise quarter turns, 0 to 3.
    #[must_use]
    pub fn quarter_turns(self) -> u8 {
        self.quarter_turns
    }

    /// Whether the picture is mirrored before it is turned.
    #[must_use]
    pub fn mirrored(self) -> bool {
        self.mirrored
    }

    /// This orientation and then `next`.
    #[must_use]
    pub fn then(self, next: Self) -> Self {
        // Mirroring after a turn is the opposite turn after mirroring.
        let turns = if next.mirrored {
            next.quarter_turns + 4 - self.quarter_turns
        } else {
            next.quarter_turns + self.quarter_turns
        };
        Self::new(turns, self.mirrored != next.mirrored)
    }

    /// This orientation turned a quarter clockwise (`Ctrl+R`).
    #[must_use]
    pub fn turned_right(self) -> Self {
        self.then(Self::new(1, false))
    }

    /// This orientation turned a quarter anticlockwise (`Ctrl+Shift+R`).
    #[must_use]
    pub fn turned_left(self) -> Self {
        self.then(Self::new(3, false))
    }

    /// This orientation flipped left to right (`Shift+H`).
    #[must_use]
    pub fn flipped_horizontally(self) -> Self {
        self.then(Self::new(0, true))
    }

    /// This orientation flipped top to bottom (`Shift+V`).
    #[must_use]
    pub fn flipped_vertically(self) -> Self {
        self.then(Self::new(2, true))
    }

    /// Whether the width and height trade places.
    #[must_use]
    pub fn transposes(self) -> bool {
        self.quarter_turns % 2 == 1
    }

    /// The orientation an EXIF `Orientation` value (1 to 8) asks for, the
    /// turn that shows the stored pixels upright; `None` for any other.
    #[must_use]
    pub fn of_exif(value: u16) -> Option<Self> {
        Some(match value {
            1 => Self::new(0, false),
            2 => Self::new(0, true),
            3 => Self::new(2, false),
            4 => Self::new(2, true),
            5 => Self::new(3, true),
            6 => Self::new(1, false),
            7 => Self::new(1, true),
            8 => Self::new(3, false),
            _ => return None,
        })
    }

    /// The EXIF `Orientation` value of this orientation, 1 to 8.
    #[must_use]
    pub fn exif(self) -> u16 {
        match (self.quarter_turns, self.mirrored) {
            (0, false) => 1,
            (0, true) => 2,
            (2, false) => 3,
            (2, true) => 4,
            (3, true) => 5,
            (1, false) => 6,
            (1, true) => 7,
            _ => 8,
        }
    }
}

impl Default for Orientation {
    fn default() -> Self {
        Self::UPRIGHT
    }
}

#[cfg(test)]
mod tests {
    use super::Orientation;

    #[test]
    fn exif_orientations_round_trip_and_others_are_refused() {
        for value in 1..=8 {
            let orientation = Orientation::of_exif(value).expect("a valid value");
            assert_eq!(orientation.exif(), value);
        }
        assert_eq!(Orientation::of_exif(0), None);
        assert_eq!(Orientation::of_exif(9), None);
        assert_eq!(Orientation::default(), Orientation::UPRIGHT);
    }

    #[test]
    fn turns_and_flips_compose_as_the_square_does() {
        let right = Orientation::UPRIGHT.turned_right();
        assert_eq!(right.quarter_turns(), 1);
        assert!(!right.mirrored());
        assert_eq!(right.turned_left(), Orientation::UPRIGHT);
        let flipped = Orientation::UPRIGHT.flipped_vertically();
        assert_eq!(flipped, Orientation::new(2, true));
        assert_eq!(right.flipped_horizontally().flipped_horizontally(), right);
        assert!(right.transposes());
        assert!(!flipped.transposes());
    }
}
