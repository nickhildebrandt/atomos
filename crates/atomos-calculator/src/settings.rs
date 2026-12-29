// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `data/org.gnome.calculator.gschema.xml`; ported to Rust, each
//! setting written as it changes, the mode, units and history a workspace's.
//!
//! The Calculator's settings: the schema's identifier and keys, the
//! enumeration its `<enum>` declares, mirrored as a GLib enumeration so that
//! a key binds to a property by its nick (`data/de.ts13.atomos.Calculator.gschema.xml`,
//! ported from GNOME Calculator's `data/org.gnome.calculator.gschema.xml`),
//! and the enumerations of a workspace a window's properties carry.
//!
//! Upstream delayed every write until the program quit (`settings.delay()`,
//! `apply()` in `shutdown`), so a crash lost the session's preferences and a
//! second process never saw them. Here a setting is written the moment it
//! changes. Upstream's settings held the mode, the angle unit, the base,
//! the word size, the converter's units and the last window's history and
//! size as well; they are a workspace's now, or a window's in the session
//! (roadmap M12.53, M12.54).

use atomos_calculator_model::number::AngleUnit;
use atomos_calculator_model::workspace::view as model;

/// The schema's identifier: the application's.
pub const SCHEMA: atomos_namespace::ReverseDomainName = atomos_namespace::name!("Calculator");

/// The keys of the schema: the person's preferences, which every
/// workspace shares. What belongs to a workspace -- its view, angle unit,
/// base, word size, converter units and history -- is kept with its
/// worksheet ([`atomos_calculator_model::workspace`]); each window's size
/// is the compositor's to keep (the rulebook, R23.13).
pub mod keys {
    /// Whether the history pane is shown beside the keys where the window
    /// is wide enough for both, `b`.
    pub const SHOW_HISTORY: &str = "show-history";
    /// The digits after the radix, `i`.
    pub const ACCURACY: &str = "accuracy";
    /// Whether digits are grouped, `b`.
    pub const SHOW_THOUSANDS: &str = "show-thousands";
    /// Whether trailing zeroes are shown, `b`.
    pub const SHOW_ZEROES: &str = "show-zeroes";
    /// The result format, an enumeration.
    pub const NUMBER_FORMAT: &str = "number-format";
    /// The completion providers the display offers, `as`.
    pub const ENABLED_COMPLETIONS: &str = "enabled-completions";
    /// The bits of a number's mantissa, `i`.
    pub const PRECISION: &str = "precision";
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

    /// The format's word, its nick in the schema.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Automatic => "automatic",
            Self::Fixed => "fixed",
            Self::Scientific => "scientific",
            Self::Engineering => "engineering",
        }
    }

    /// The format a word names; automatic where it names none.
    #[must_use]
    pub fn of_word(word: &str) -> Self {
        (0..4)
            .map(Self::at)
            .find(|format| format.word() == word)
            .unwrap_or_default()
    }
}

/// The view of a workspace, mirrored as a GLib enumeration so that a
/// window's property and its `win.view` action carry it
/// ([`atomos_calculator_model::workspace::view::View`], whose words are its
/// nicks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosCalculatorView")]
pub enum View {
    /// Digits and the four operations.
    #[default]
    #[enum_value(nick = "basic")]
    Basic,
    /// Functions beside the digits.
    #[enum_value(nick = "scientific")]
    Scientific,
    /// Bases, word sizes and bits.
    #[enum_value(nick = "programming")]
    Programming,
    /// The financial formulas.
    #[enum_value(nick = "financial")]
    Financial,
    /// The unit converter.
    #[enum_value(nick = "conversion")]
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

    /// The model's view.
    #[must_use]
    pub const fn model(self) -> model::View {
        match self {
            Self::Basic => model::View::Basic,
            Self::Scientific => model::View::Scientific,
            Self::Programming => model::View::Programming,
            Self::Financial => model::View::Financial,
            Self::Conversion => model::View::Conversion,
        }
    }

    /// The view mirroring the model's.
    #[must_use]
    pub const fn of(view: model::View) -> Self {
        match view {
            model::View::Basic => Self::Basic,
            model::View::Scientific => Self::Scientific,
            model::View::Programming => Self::Programming,
            model::View::Financial => Self::Financial,
            model::View::Conversion => Self::Conversion,
        }
    }

    /// The view's word: the model's, the `win.view` action's target and
    /// the command line's.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.model().word()
    }

    /// The view a word names, if any.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        model::View::of_word(word).map(Self::of)
    }
}

/// The unit of angles (`AngleUnit`), mirrored as a GLib enumeration so
/// that the equation's property carries it.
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

    /// The unit mirroring the engine's.
    #[must_use]
    pub const fn of(unit: AngleUnit) -> Self {
        match unit {
            AngleUnit::Radians => Self::Radians,
            AngleUnit::Degrees => Self::Degrees,
            AngleUnit::Gradians => Self::Gradians,
        }
    }
}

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

#[cfg(test)]
mod tests {
    use atomos_calculator_model::number::AngleUnit;
    use atomos_calculator_model::workspace::view as model;

    use super::{AngleUnits, NumberFormat, View};

    #[test]
    fn every_view_mirrors_the_model_s_both_ways() {
        for view in View::ALL {
            assert_eq!(View::of(view.model()), view);
            assert_eq!(View::of_word(view.word()), Some(view));
        }
        assert_eq!(View::of(model::View::Financial), View::Financial);
        assert_eq!(View::of_word("keyboard"), None);
    }

    #[test]
    fn every_angle_unit_mirrors_the_model_s() {
        for unit in [AngleUnit::Radians, AngleUnit::Degrees, AngleUnit::Gradians] {
            assert_eq!(AngleUnits::of(unit).unit(), unit);
        }
    }

    #[test]
    fn every_number_format_is_read_by_its_word() {
        for position in 0..4 {
            let format = NumberFormat::at(position);
            assert_eq!(NumberFormat::of_word(format.word()), format);
        }
        assert_eq!(NumberFormat::of_word("unknown"), NumberFormat::Automatic);
    }
}
