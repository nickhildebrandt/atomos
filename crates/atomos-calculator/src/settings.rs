// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator's settings: the schema's identifier and keys, and the
//! enumerations its `<enum>`s declare, mirrored as GLib enumerations so that
//! a key binds to a property by its nick (`data/de.ts13.atomos.Calculator.gschema.xml`,
//! ported from GNOME Calculator 51.1's `data/org.gnome.calculator.gschema.xml`).
//!
//! Upstream delayed every write until the program quit (`settings.delay()`,
//! `apply()` in `shutdown`), so a crash lost the session's preferences and a
//! second process never saw them. Here a setting is written the moment it
//! changes, and the window's own state when the window closes.

use atomos_calculator_model::number::AngleUnit;

/// The schema's identifier: the application's.
pub const SCHEMA: &str = "de.ts13.atomos.Calculator";

/// The keys of the schema.
pub mod keys {
    /// The history of (equation, answer) pairs, oldest first, `a(ss)`: the
    /// last closed window's, at most `atomos_calculator_model::history::LIMIT`.
    pub const HISTORY_TAPE: &str = "history-tape";
    /// Whether the history pane is shown beside the keys where the window
    /// is wide enough for both, `b`.
    pub const SHOW_HISTORY: &str = "show-history";
    /// The digits after the radix, `i`.
    pub const ACCURACY: &str = "accuracy";
    /// The word size of bitwise operations, `i`.
    pub const WORD_SIZE: &str = "word-size";
    /// The programming mode's base, `i`.
    pub const BASE: &str = "base";
    /// Whether digits are grouped, `b`.
    pub const SHOW_THOUSANDS: &str = "show-thousands";
    /// Whether trailing zeroes are shown, `b`.
    pub const SHOW_ZEROES: &str = "show-zeroes";
    /// The result format, an enumeration.
    pub const NUMBER_FORMAT: &str = "number-format";
    /// The angle unit, an enumeration.
    pub const ANGLE_UNITS: &str = "angle-units";
    /// The completion providers the display offers, `as`.
    pub const ENABLED_COMPLETIONS: &str = "enabled-completions";
    /// The mode the window opens in, an enumeration.
    pub const BUTTON_MODE: &str = "button-mode";
    /// The converter's category, `s`.
    pub const UNIT_CATEGORY: &str = "unit-category";
    /// The converter's source unit of each category, `as`.
    pub const SOURCE_UNITS: &str = "source-units";
    /// The converter's target unit of each category, `as`.
    pub const TARGET_UNITS: &str = "target-units";
    /// The bits of a number's mantissa, `i`.
    pub const PRECISION: &str = "precision";
    // The window's size and whether it is maximised are the kit's keys
    // (`atomos_desktop_kit::window_state`).
}

/// How a result is written (`NumberFormat`): the preferences' Result
/// Format, its rows in the enumeration's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosCalculatorNumberFormat")]
pub enum NumberFormat {
    /// Fixed, or exponential where fixed would be too long.
    #[default]
    #[enum_value(nick = "automatic")]
    Automatic,
    /// Always fixed.
    #[enum_value(nick = "fixed")]
    Fixed,
    /// Always exponential.
    #[enum_value(nick = "scientific")]
    Scientific,
    /// Exponential with an exponent that is a multiple of three.
    #[enum_value(nick = "engineering")]
    Engineering,
}

impl NumberFormat {
    /// The format at a position of the preferences' list; automatic past
    /// the last.
    #[must_use]
    pub const fn at(position: u32) -> Self {
        match position {
            1 => Self::Fixed,
            2 => Self::Scientific,
            3 => Self::Engineering,
            _ => Self::Automatic,
        }
    }

    /// The format's position in the preferences' list.
    #[must_use]
    pub const fn position(self) -> u32 {
        match self {
            Self::Automatic => 0,
            Self::Fixed => 1,
            Self::Scientific => 2,
            Self::Engineering => 3,
        }
    }
}

/// The mode of the window: which panel of keys it shows (`ButtonMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosCalculatorMode")]
pub enum Mode {
    /// Digits and the four operations.
    #[default]
    #[enum_value(nick = "basic")]
    Basic,
    /// Functions beside the digits.
    #[enum_value(nick = "advanced")]
    Advanced,
    /// The financial formulas beside the digits.
    #[enum_value(nick = "financial")]
    Financial,
    /// Bases, word sizes and bits.
    #[enum_value(nick = "programming")]
    Programming,
    /// No keys: the keyboard alone.
    #[enum_value(nick = "keyboard")]
    Keyboard,
    /// The unit converter.
    #[enum_value(nick = "conversion")]
    Conversion,
}

impl Mode {
    /// Every mode, in the order of the mode menu.
    pub const ALL: [Self; 6] = [
        Self::Basic,
        Self::Advanced,
        Self::Financial,
        Self::Programming,
        Self::Keyboard,
        Self::Conversion,
    ];

    /// The mode's nick: the schema's, and the `win.mode` action's target.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::Advanced => "advanced",
            Self::Financial => "financial",
            Self::Programming => "programming",
            Self::Keyboard => "keyboard",
            Self::Conversion => "conversion",
        }
    }

    /// The mode a nick names, if any.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.word() == word)
    }
}

/// The unit of angles (`AngleUnit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosCalculatorAngleUnits")]
pub enum AngleUnits {
    /// Radians.
    #[enum_value(nick = "radians")]
    Radians,
    /// Degrees, upstream's default.
    #[default]
    #[enum_value(nick = "degrees")]
    Degrees,
    /// Gradians.
    #[enum_value(nick = "gradians")]
    Gradians,
}

impl AngleUnits {
    /// The unit the engine computes in.
    #[must_use]
    pub const fn unit(self) -> AngleUnit {
        match self {
            Self::Radians => AngleUnit::Radians,
            Self::Degrees => AngleUnit::Degrees,
            Self::Gradians => AngleUnit::Gradians,
        }
    }

    /// The next unit of the advanced panel's key: degrees, radians,
    /// gradians, degrees (upstream's `(unit + 2) % 3`).
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Degrees => Self::Radians,
            Self::Radians => Self::Gradians,
            Self::Gradians => Self::Degrees,
        }
    }

    /// The unit at a position of the preferences' list.
    #[must_use]
    pub const fn at(position: u32) -> Self {
        match position {
            0 => Self::Radians,
            2 => Self::Gradians,
            _ => Self::Degrees,
        }
    }

    /// The unit's position in the preferences' list.
    #[must_use]
    pub const fn position(self) -> u32 {
        match self {
            Self::Radians => 0,
            Self::Degrees => 1,
            Self::Gradians => 2,
        }
    }
}

/// The word sizes the Calculator offers.
pub const WORD_SIZES: [i32; 4] = [8, 16, 32, 64];

/// The value of an enumeration key, read by its nick, which the program's
/// mirrored enumerations share with the schema; `None` where the nick is
/// not one of the enumeration's.
#[must_use]
pub fn enumerated<T>(settings: &gio::Settings, key: &str) -> Option<T>
where
    T: glib::prelude::StaticType + for<'a> glib::value::FromValue<'a> + 'static,
{
    let class = glib::EnumClass::with_type(T::static_type())?;
    let nick = gio::prelude::SettingsExt::string(settings, key);
    class.value_by_nick(&nick)?.to_value(&class).get::<T>().ok()
}
