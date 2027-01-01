// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The look's opacities: an element dimmed, disabled or bordered
//! ([`Opacity`]), and the state layers laid over a control or a row that
//! is hovered, pressed, checked or selected ([`Layer`]).

use crate::colour::{Share, Tone};
use crate::look;

/// An opacity an element is drawn at, or a border in its own colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Opacity {
    /// A dimmed element (`.dimmed`, `--dim-opacity`): the same as the
    /// desktop's pulse dims to, `atomos_motion::DIM`.
    Dim,
    /// A disabled element (`--disabled-opacity`).
    Disabled,
    /// A border in its element's own colour (`--border-opacity`;
    /// `--border-color` is the element's foreground at it).
    Border,
}

impl Opacity {
    /// Its share of the whole.
    #[must_use]
    pub const fn share(self) -> Share {
        Share::thousandths_of(look::opacity(self))
    }
}

/// A state layer: a colour laid at a share of its opacity over a control
/// or a row while it is hovered, pressed, checked or selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layer {
    /// A flat control under the pointer.
    ControlHovered,
    /// A flat control pressed.
    ControlPressed,
    /// A flat control checked.
    ControlChecked,
    /// A checked flat control under the pointer.
    ControlCheckedHovered,
    /// A checked flat control pressed.
    ControlCheckedPressed,
    /// An activatable row, or a card that is a button, under the pointer.
    RowHovered,
    /// An activatable row, or a card that is a button, pressed.
    RowPressed,
    /// A selected row or a checked card.
    Selected,
    /// A selected row under the pointer.
    SelectedHovered,
    /// A selected row pressed.
    SelectedPressed,
}

impl Layer {
    /// The share of its colour's opacity it is laid at.
    #[must_use]
    pub const fn share(self) -> Share {
        Share::thousandths_of(look::layer(self))
    }

    /// The tone it is of; none where it is of the element's own
    /// foreground (CSS's `currentColor`), as every layer but a
    /// selection's is.
    #[must_use]
    pub const fn tone(self) -> Option<Tone> {
        look::layer_tone(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{Layer, Opacity};
    use crate::Tone;

    /// Verifies: M22.505. Technique: exhaustive. Oracle: specification
    /// (libadwaita's opacities; the dimmed one the desktop's pulse's).
    #[test]
    fn dimmed_is_the_pulse_s_dim_and_disabled_and_border_are_half_and_fifteen_percent() {
        assert_eq!(Opacity::Dim.share().thousandths(), 550);
        assert_eq!(Opacity::Disabled.share().thousandths(), 500);
        assert_eq!(Opacity::Border.share().thousandths(), 150);
    }

    /// Verifies: M22.505. Technique: exhaustive. Oracle: invariant (each
    /// state's layer is stronger pressed than hovered; only a selection's
    /// is of the accent).
    #[test]
    fn a_layer_grows_from_hovered_to_pressed_and_only_a_selection_is_the_accent() {
        let ladders = [
            [Layer::ControlHovered, Layer::ControlPressed],
            [Layer::ControlCheckedHovered, Layer::ControlCheckedPressed],
            [Layer::RowHovered, Layer::RowPressed],
            [Layer::SelectedHovered, Layer::SelectedPressed],
        ];
        for [hovered, pressed] in ladders {
            assert!(hovered.share() < pressed.share(), "{hovered:?}");
        }
        assert!(Layer::ControlChecked.share() < Layer::ControlCheckedHovered.share());
        assert!(Layer::Selected.share() < Layer::SelectedHovered.share());
        for layer in [
            Layer::Selected,
            Layer::SelectedHovered,
            Layer::SelectedPressed,
        ] {
            assert_eq!(layer.tone(), Some(Tone::AccentBackground));
        }
        assert_eq!(Layer::RowHovered.tone(), None);
    }
}
