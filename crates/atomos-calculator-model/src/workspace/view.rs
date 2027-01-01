// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The views of a workspace: the Calculator's former modes, grown into
//! views a person picks from the window's title (the research
//! `calculator-mathematics` §7; roadmap M12.53).
//!
//! A view is one way of working on the workspace: its keys, and the settings
//! it uses beside them -- the angle unit in [`View::Scientific`], the base
//! and the word size in [`View::Programming`]. The views are grouped by
//! what a person does with them; the calculating views are the first group,
//! and the graphing and solving views join as they are built.
//!
//! GNOME Calculator's sixth mode, Keyboard, which hid the keys, is no view:
//! the keys are shown or hidden in every view
//! ([`Worksheet::keypad`](crate::workspace::worksheet::Worksheet::keypad)).

/// What a person does with a group of views; the picker sets each group
/// under its heading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Group {
    /// Arithmetic, functions, bases, money and units: a number from a
    /// number.
    Calculate,
}

/// A view of a workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum View {
    /// Digits and the four operations.
    #[default]
    Basic,
    /// Functions beside the digits: trigonometry, powers, logarithms,
    /// complex numbers, the angle unit (upstream's Advanced).
    Scientific,
    /// Bases, word sizes and bits.
    Programming,
    /// The financial formulas.
    Financial,
    /// The unit converter.
    Conversion,
}

impl View {
    /// Every view, in the picker's order.
    pub const ALL: [Self; 5] = [
        Self::Basic,
        Self::Scientific,
        Self::Programming,
        Self::Financial,
        Self::Conversion,
    ];

    /// The view's word: the worksheet's, the command line's and the
    /// program's action target.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::Scientific => "scientific",
            Self::Programming => "programming",
            Self::Financial => "financial",
            Self::Conversion => "conversion",
        }
    }

    /// The view a word names, if any.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|view| view.word() == word)
    }

    /// The group the view belongs to.
    #[must_use]
    pub const fn group(self) -> Group {
        match self {
            Self::Basic
            | Self::Scientific
            | Self::Programming
            | Self::Financial
            | Self::Conversion => Group::Calculate,
        }
    }

    /// Whether the view has the display an expression is typed into, and so
    /// the history of its answers: every view but the converter's, which
    /// has fields of its own.
    #[must_use]
    pub const fn has_display(self) -> bool {
        !matches!(self, Self::Conversion)
    }

    /// Whether the view sets its keys in two columns where the window is
    /// wide enough, and so opens wide: the views with more keys than the
    /// digits.
    #[must_use]
    pub const fn is_wide(self) -> bool {
        matches!(self, Self::Scientific | Self::Programming | Self::Financial)
    }
}
