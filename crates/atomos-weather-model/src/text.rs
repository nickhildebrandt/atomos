// SPDX-License-Identifier: GPL-3.0-or-later

//! What the engine says to a person: every message untranslated, with the
//! catalogue it is looked up in, so that upstream's translations apply
//! unchanged.
//!
//! The engine translates nothing. A message is the desktop's one
//! [`Message`] (CONTRIBUTING §5d rule 28): the `msgid` its upstream hands
//! `gettext(3)`, byte for byte, with its plural form where it is a plural.
//! Three catalogues hold them ([`Domain`]): the app's own, which takes GNOME
//! Weather 50.0's messages and their translations; libgweather's, whose
//! condition, temperature, wind, humidity and pressure texts GNOME Weather
//! shows and whose translations apply where the text says exactly what is
//! meant (rules R9.5); and libgweather's places, where a place's name is
//! looked up. A [`Text`] is a message with its domain, its count and the
//! values that fill its `printf` placeholders, each a text itself; a
//! literal; a time of day, written as the desktop's clock is set; or a
//! day's date, written by a pattern in the desktop's words. The
//! program looks every message up in its domain and fills it with
//! [`Text::translated`]; [`Text`]'s `Display` fills the English original,
//! which is what a test or a person without a catalogue reads.
//!
//! [`messages`] lists every message of the app's domain the crate can
//! return, which the program's tests hold against its translation template;
//! [`borrowed`] the messages it returns in libgweather's domain;
//! [`untranslated`] the app's messages new in the port, which no upstream
//! catalogue translates (`po/untranslated.tsv`); and [`note`] each message's
//! comment for its translators.
//!
//! The placeholders a message holds are its upstream's. Some of them carry
//! a precision -- GNOME Weather's `Feels like %.0f°`, libgweather's
//! `%.1f km/h` -- which the engine honours when it writes the value: the
//! value arrives written, in the locale's radix, as a `%s` value does.

use std::fmt;

use atomos_gettext::Message;
use jiff::civil::{Date, Time};

/// A catalogue a message is looked up in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Domain {
    /// The app's own: GNOME Weather's messages and the port's new ones.
    Weather,
    /// libgweather's, whose condition and unit texts GNOME Weather shows.
    Libgweather,
    /// libgweather's places, where a place's name is looked up
    /// (`atomos_places::DOMAIN`).
    Places,
    /// The desktop's one writer of times, whose words and clock formats a
    /// time of day is written in (`atomos_time_notation::DOMAIN`, roadmap
    /// M22.352).
    Notation,
}

impl Domain {
    /// The domain's name, as `bindtextdomain(3)` and `dgettext(3)` take it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Weather => "atomos-weather",
            Self::Libgweather => "libgweather-4.0",
            Self::Places => atomos_places::DOMAIN,
            Self::Notation => atomos_time_notation::DOMAIN,
        }
    }
}

/// How the desktop writes a time of day: `org.gnome.desktop.interface`'s
/// `clock-format`, which upstream read for its hourly labels
/// (`src/app/hourlyForecast.ts:141-149`); either is written by the
/// desktop's one writer of times, in its own domain ([`Domain::Notation`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clock {
    /// `24h`.
    TwentyFourHour,
    /// `12h`.
    TwelveHour,
}

/// The messages of the desktop's one writer of times, looked up through a
/// text's lookup in [`Domain::Notation`].
struct Notation<'a>(&'a dyn Fn(Domain, &Message, Option<u64>) -> String);

impl atomos_gettext::Translation for Notation<'_> {
    fn text(&self, message: &Message) -> String {
        (self.0)(Domain::Notation, message, None)
    }

    fn counted(&self, message: &Message, count: u64) -> String {
        (self.0)(Domain::Notation, message, Some(count))
    }
}

/// A text to show: a message with what fills it, a literal, or a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Text {
    /// Text that is shown as it is: a number written, an em dash for a
    /// value MET did not give.
    Literal(String),
    /// A message, translated where it is shown.
    Message {
        /// The catalogue it is looked up in.
        domain: Domain,
        /// The message, untranslated.
        message: Message,
        /// The count that chooses a plural message's form (`ngettext`'s
        /// `n`).
        count: Option<u64>,
        /// The values of the message's placeholders, in order, each
        /// translated before it is filled in.
        values: Vec<Text>,
    },
    /// A time of day, written as the desktop's clock is set.
    Time {
        /// The time, in the place's zone.
        time: Time,
        /// The clock's format.
        clock: Clock,
    },
    /// A day's date, written by a pattern of `g_date_time_format`'s
    /// conversions -- itself a text, looked up but never filled, its `%`
    /// the writer's -- in the words of the desktop's one writer of times.
    Date {
        /// The day.
        date: Date,
        /// The pattern it is written by, such as `%a`.
        pattern: Box<Text>,
    },
}

/// What stands for a value MET did not give: an em dash, never a zero
/// (gw#516, gw#451, gw#437).
pub const MISSING: &str = "\u{2014}";

impl Text {
    /// A message of the app's domain with nothing to fill.
    #[must_use]
    pub fn of(message: Message) -> Self {
        Self::with(message, Vec::new())
    }

    /// A message of the app's domain with the values of its placeholders.
    #[must_use]
    pub fn with(message: Message, values: Vec<Text>) -> Self {
        Self::Message {
            domain: Domain::Weather,
            message,
            count: None,
            values,
        }
    }

    /// A plural message of the app's domain, its form chosen by `count`,
    /// with the values of its placeholders.
    #[must_use]
    pub fn counted(message: Message, count: u64, values: Vec<Text>) -> Self {
        Self::Message {
            domain: Domain::Weather,
            message,
            count: Some(count),
            values,
        }
    }

    /// A message of libgweather's domain with the values of its
    /// placeholders.
    #[must_use]
    pub fn libgweather(message: Message, values: Vec<Text>) -> Self {
        Self::Message {
            domain: Domain::Libgweather,
            message,
            count: None,
            values,
        }
    }

    /// A literal text.
    #[must_use]
    pub fn literal(text: impl Into<String>) -> Self {
        Self::Literal(text.into())
    }

    /// `date`'s weekday, abbreviated in the locale's words: upstream's `%a`
    /// (`src/app/dailyForecast.ts:294`).
    #[must_use]
    pub fn weekday(date: Date) -> Self {
        Self::Date {
            date,
            pattern: Box::new(Self::literal("%a")),
        }
    }

    /// `date`'s day and month by the catalogue's [`DAY_AND_MONTH`], such as
    /// `Dec 21` (`src/app/dailyForecast.ts:296-298`).
    #[must_use]
    pub fn day_and_month(date: Date) -> Self {
        Self::Date {
            date,
            pattern: Box::new(Self::of(DAY_AND_MONTH)),
        }
    }

    /// The em dash of a value MET did not give.
    #[must_use]
    pub fn missing() -> Self {
        Self::Literal(MISSING.to_owned())
    }

    /// The text in the reader's language: `lookup` answers a message's
    /// translation in its domain for a count -- the plural form the count
    /// chooses -- and each value is translated the same way before the
    /// desktop's one filler puts it in its placeholder; a time and a date
    /// are written in `words`, the locale's words of the desktop's one
    /// writer of times, which the caller reads once for every text (the
    /// kit keeps them per thread), never once per label.
    #[must_use]
    pub fn translated(
        &self,
        lookup: &dyn Fn(Domain, &Message, Option<u64>) -> String,
        words: &atomos_time_notation::Words,
    ) -> String {
        match self {
            Self::Literal(text) => text.clone(),
            Self::Message {
                domain,
                message,
                count,
                values,
            } => {
                let template = lookup(*domain, message, *count);
                let filling: Vec<String> = values
                    .iter()
                    .map(|value| value.translated(lookup, words))
                    .collect();
                atomos_gettext::filled(&template, &filling)
            }
            Self::Time { time, clock } => atomos_time_notation::clock::written(
                atomos_time_notation::clock::Format::time_of_day(*clock == Clock::TwelveHour),
                jiff::civil::DateTime::from_parts(jiff::civil::Date::ZERO, *time),
                &Notation(lookup),
                words,
            ),
            Self::Date { date, pattern } => {
                // A pattern's `%` are the writer's: a message of one is
                // looked up, never filled.
                let pattern = match pattern.as_ref() {
                    Self::Message {
                        domain,
                        message,
                        count,
                        ..
                    } => lookup(*domain, message, *count),
                    other => other.translated(lookup, words),
                };
                atomos_time_notation::pattern::written(
                    &pattern,
                    date.to_datetime(Time::midnight()),
                    words,
                )
            }
        }
    }
}

impl fmt::Display for Text {
    /// The English original, filled as a translation is filled, its times
    /// and dates in the notation's English words.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.translated(
            &|_, message, count| message.english(count).to_owned(),
            &atomos_time_notation::Words::of(&atomos_gettext::English),
        ))
    }
}

// The messages of GNOME Weather 50.0.

/// The update time, less than a minute ago (`src/app/city.ts:289`).
pub const UPDATED_JUST_NOW: Message = Message::new("Updated just now.");
/// The update time in minutes (`src/app/city.ts:293-297`).
pub const UPDATED_MINUTES: Message =
    Message::counted("Updated %d minute ago.", "Updated %d minutes ago.");
/// The update time in hours (`src/app/city.ts:301-305`).
pub const UPDATED_HOURS: Message =
    Message::counted("Updated %d hour ago.", "Updated %d hours ago.");
/// The update time in days (`src/app/city.ts:309-313`).
pub const UPDATED_DAYS: Message = Message::counted("Updated %d day ago.", "Updated %d days ago.");
/// The update time in weeks (`src/app/city.ts:317-321`).
pub const UPDATED_WEEKS: Message =
    Message::counted("Updated %d week ago.", "Updated %d weeks ago.");
/// The update time in months (`src/app/city.ts:324-328`).
pub const UPDATED_MONTHS: Message =
    Message::counted("Updated %d month ago.", "Updated %d months ago.");
/// The apparent temperature, in whole degrees (`src/app/city.ts:259`).
pub const FEELS_LIKE: Message = Message::new("Feels like %.0f\u{b0}");
/// The first hour of the hourly view (`src/app/hourlyForecast.ts:139`).
pub const NOW: Message = Message::new("Now");
/// The night's part of a day (`data/day-entry.ui:20`).
pub const NIGHT: Message = Message::new("Night");
/// The morning's part of a day (`data/day-entry.ui:33`).
pub const MORNING: Message = Message::new("Morning");
/// The afternoon's part of a day (`data/day-entry.ui:46`).
pub const AFTERNOON: Message = Message::new("Afternoon");
/// The evening's part of a day (`data/day-entry.ui:59`).
pub const EVENING: Message = Message::new("Evening");
/// A search result's description: the conditions, then the temperature
/// (`src/service/searchProvider.ts:214`).
pub const SUMMARY: Message = Message::new("%s, %s");
/// A day's lowest and highest temperature, each written with its unit
/// (`src/misc/util.ts:107`).
pub const RANGE: Message = Message::new("%s / %s");
/// A day's date, a pattern in `g_date_time_format`'s conversions, which
/// [`Text::day_and_month`] writes by the desktop's one writer of times
/// (`src/app/dailyForecast.ts:335`).
pub const DAY_AND_MONTH: Message = Message::new("%b %e");

// The messages of libgweather 4.4 (libgweather/gweather-info.c) that GNOME
// Weather shows, looked up in libgweather's own catalogue.

/// The sky without a cloud (`sky_caps_str`).
pub const CLEAR_SKY: Message = Message::new("Clear sky");
/// Light rain (`conditions_caps_str`, rain).
pub const LIGHT_RAIN: Message = Message::new("Light rain");
/// Rain (`conditions_caps_str`, rain).
pub const RAIN: Message = Message::new("Rain");
/// Heavy rain (`conditions_caps_str`, rain).
pub const HEAVY_RAIN: Message = Message::new("Heavy rain");
/// Rain showers (`conditions_caps_str`, rain).
pub const RAIN_SHOWERS: Message = Message::new("Rain showers");
/// Light snow (`conditions_caps_str`, snow).
pub const LIGHT_SNOW: Message = Message::new("Light snow");
/// Snow (`conditions_caps_str`, snow).
pub const SNOW: Message = Message::new("Snow");
/// Heavy snow (`conditions_caps_str`, snow).
pub const HEAVY_SNOW: Message = Message::new("Heavy snow");
/// Snow showers (`conditions_caps_str`, snow).
pub const SNOW_SHOWERS: Message = Message::new("Snow showers");
/// Fog (`conditions_caps_str`, fog).
pub const FOG: Message = Message::new("Fog");
/// A sky libgweather cannot name (`gweather_info_get_sky`): here a symbol
/// of a symbol's form that is none of MET's 41 conditions, one MET added.
pub const UNKNOWN: Message = Message::in_context("sky conditions", "Unknown");
/// A temperature in whole degrees Celsius (`temperature_string`).
pub const DEGREES_CELSIUS: Message = Message::new("%d\u{a0}\u{b0}C");
/// A temperature in whole degrees Fahrenheit (`temperature_string`).
pub const DEGREES_FAHRENHEIT: Message = Message::new("%d\u{a0}\u{b0}F");
/// A wind speed in kilometres per hour (`windspeed_string`).
pub const KILOMETRES_PER_HOUR: Message = Message::new("%.1f km/h");
/// A wind speed in miles per hour (`windspeed_string`).
pub const MILES_PER_HOUR: Message = Message::new("%.1f mph");
/// No wind (`gweather_info_get_wind`).
pub const CALM: Message = Message::new("Calm");
/// A percentage, libgweather's humidity (`gweather_info_get_humidity`).
pub const PERCENT: Message = Message::new("%.f%%");
/// A pressure in hectopascals (`gweather_info_get_pressure`).
pub const HECTOPASCALS: Message = Message::new("%.2f hPa");
/// A pressure in inches of mercury (`gweather_info_get_pressure`).
pub const INCHES_OF_MERCURY: Message = Message::new("%.2f inHg");
/// The wind from the north, inside a sentence (`wind_direction_str`).
pub const NORTH_IN_SENTENCE: Message = Message::new("north");
/// The wind from the north-northeast, inside a sentence.
pub const NORTH_NORTHEAST_IN_SENTENCE: Message = Message::new("north \u{2014} northeast");
/// The wind from the northeast, inside a sentence.
pub const NORTHEAST_IN_SENTENCE: Message = Message::new("northeast");
/// The wind from the east-northeast, inside a sentence.
pub const EAST_NORTHEAST_IN_SENTENCE: Message = Message::new("east \u{2014} northeast");
/// The wind from the east, inside a sentence.
pub const EAST_IN_SENTENCE: Message = Message::new("east");
/// The wind from the east-southeast, inside a sentence.
pub const EAST_SOUTHEAST_IN_SENTENCE: Message = Message::new("east \u{2014} southeast");
/// The wind from the southeast, inside a sentence.
pub const SOUTHEAST_IN_SENTENCE: Message = Message::new("southeast");
/// The wind from the south-southeast, inside a sentence.
pub const SOUTH_SOUTHEAST_IN_SENTENCE: Message = Message::new("south \u{2014} southeast");
/// The wind from the south, inside a sentence.
pub const SOUTH_IN_SENTENCE: Message = Message::new("south");
/// The wind from the south-southwest, inside a sentence.
pub const SOUTH_SOUTHWEST_IN_SENTENCE: Message = Message::new("south \u{2014} southwest");
/// The wind from the southwest, inside a sentence.
pub const SOUTHWEST_IN_SENTENCE: Message = Message::new("southwest");
/// The wind from the west-southwest, inside a sentence.
pub const WEST_SOUTHWEST_IN_SENTENCE: Message = Message::new("west \u{2014} southwest");
/// The wind from the west, inside a sentence.
pub const WEST_IN_SENTENCE: Message = Message::new("west");
/// The wind from the west-northwest, inside a sentence.
pub const WEST_NORTHWEST_IN_SENTENCE: Message = Message::new("west \u{2014} northwest");
/// The wind from the northwest, inside a sentence.
pub const NORTHWEST_IN_SENTENCE: Message = Message::new("northwest");
/// The wind from the north-northwest, inside a sentence.
pub const NORTH_NORTHWEST_IN_SENTENCE: Message = Message::new("north \u{2014} northwest");
/// The wind from the north (`wind_direction_caps_str`).
pub const NORTH: Message = Message::new("North");
/// The wind from the north-northeast.
pub const NORTH_NORTHEAST: Message = Message::new("North \u{2014} Northeast");
/// The wind from the northeast.
pub const NORTHEAST: Message = Message::new("Northeast");
/// The wind from the east-northeast.
pub const EAST_NORTHEAST: Message = Message::new("East \u{2014} Northeast");
/// The wind from the east.
pub const EAST: Message = Message::new("East");
/// The wind from the east-southeast.
pub const EAST_SOUTHEAST: Message = Message::new("East \u{2014} Southeast");
/// The wind from the southeast.
pub const SOUTHEAST: Message = Message::new("Southeast");
/// The wind from the south-southeast.
pub const SOUTH_SOUTHEAST: Message = Message::new("South \u{2014} Southeast");
/// The wind from the south.
pub const SOUTH: Message = Message::new("South");
/// The wind from the south-southwest.
pub const SOUTH_SOUTHWEST: Message = Message::new("South \u{2014} Southwest");
/// The wind from the southwest.
pub const SOUTHWEST: Message = Message::new("Southwest");
/// The wind from the west-southwest.
pub const WEST_SOUTHWEST: Message = Message::new("West \u{2014} Southwest");
/// The wind from the west.
pub const WEST: Message = Message::new("West");
/// The wind from the west-northwest.
pub const WEST_NORTHWEST: Message = Message::new("West \u{2014} Northwest");
/// The wind from the northwest.
pub const NORTHWEST: Message = Message::new("Northwest");
/// The wind from the north-northwest.
pub const NORTH_NORTHWEST: Message = Message::new("North \u{2014} Northwest");

// MET Norway's conditions that no libgweather message says exactly, new in
// the port: MET's English legend (metno/weathericons, legend.csv).

/// MET's `fair`: a few clouds.
pub const FAIR: Message = Message::new("Fair");
/// MET's `partlycloudy`.
pub const PARTLY_CLOUDY: Message = Message::new("Partly cloudy");
/// MET's `cloudy`.
pub const CLOUDY: Message = Message::new("Cloudy");
/// MET's `lightrainshowers`.
pub const LIGHT_RAIN_SHOWERS: Message = Message::new("Light rain showers");
/// MET's `heavyrainshowers`.
pub const HEAVY_RAIN_SHOWERS: Message = Message::new("Heavy rain showers");
/// MET's `lightrainshowersandthunder`.
pub const LIGHT_RAIN_SHOWERS_AND_THUNDER: Message = Message::new("Light rain showers and thunder");
/// MET's `rainshowersandthunder`.
pub const RAIN_SHOWERS_AND_THUNDER: Message = Message::new("Rain showers and thunder");
/// MET's `heavyrainshowersandthunder`.
pub const HEAVY_RAIN_SHOWERS_AND_THUNDER: Message = Message::new("Heavy rain showers and thunder");
/// MET's `lightsleetshowers`.
pub const LIGHT_SLEET_SHOWERS: Message = Message::new("Light sleet showers");
/// MET's `sleetshowers`.
pub const SLEET_SHOWERS: Message = Message::new("Sleet showers");
/// MET's `heavysleetshowers`.
pub const HEAVY_SLEET_SHOWERS: Message = Message::new("Heavy sleet showers");
/// MET's `lightssleetshowersandthunder`.
pub const LIGHT_SLEET_SHOWERS_AND_THUNDER: Message =
    Message::new("Light sleet showers and thunder");
/// MET's `sleetshowersandthunder`.
pub const SLEET_SHOWERS_AND_THUNDER: Message = Message::new("Sleet showers and thunder");
/// MET's `heavysleetshowersandthunder`.
pub const HEAVY_SLEET_SHOWERS_AND_THUNDER: Message =
    Message::new("Heavy sleet showers and thunder");
/// MET's `lightsnowshowers`.
pub const LIGHT_SNOW_SHOWERS: Message = Message::new("Light snow showers");
/// MET's `heavysnowshowers`.
pub const HEAVY_SNOW_SHOWERS: Message = Message::new("Heavy snow showers");
/// MET's `lightssnowshowersandthunder`.
pub const LIGHT_SNOW_SHOWERS_AND_THUNDER: Message = Message::new("Light snow showers and thunder");
/// MET's `snowshowersandthunder`.
pub const SNOW_SHOWERS_AND_THUNDER: Message = Message::new("Snow showers and thunder");
/// MET's `heavysnowshowersandthunder`.
pub const HEAVY_SNOW_SHOWERS_AND_THUNDER: Message = Message::new("Heavy snow showers and thunder");
/// MET's `lightrainandthunder`.
pub const LIGHT_RAIN_AND_THUNDER: Message = Message::new("Light rain and thunder");
/// MET's `rainandthunder`.
pub const RAIN_AND_THUNDER: Message = Message::new("Rain and thunder");
/// MET's `heavyrainandthunder`.
pub const HEAVY_RAIN_AND_THUNDER: Message = Message::new("Heavy rain and thunder");
/// MET's `lightsleet`: libgweather's "Light sleet" is ice pellets.
pub const LIGHT_SLEET: Message = Message::new("Light sleet");
/// MET's `sleet`, rain and snow together; libgweather's "Sleet" is ice
/// pellets, translated so ("Eisregen").
pub const SLEET: Message = Message::in_context("rain and snow falling together", "Sleet");
/// MET's `heavysleet`; libgweather's "Heavy sleet" is ice pellets.
pub const HEAVY_SLEET: Message =
    Message::in_context("rain and snow falling together", "Heavy sleet");
/// MET's `lightsleetandthunder`.
pub const LIGHT_SLEET_AND_THUNDER: Message = Message::new("Light sleet and thunder");
/// MET's `sleetandthunder`.
pub const SLEET_AND_THUNDER: Message = Message::new("Sleet and thunder");
/// MET's `heavysleetandthunder`.
pub const HEAVY_SLEET_AND_THUNDER: Message = Message::new("Heavy sleet and thunder");
/// MET's `lightsnowandthunder`.
pub const LIGHT_SNOW_AND_THUNDER: Message = Message::new("Light snow and thunder");
/// MET's `snowandthunder`.
pub const SNOW_AND_THUNDER: Message = Message::new("Snow and thunder");
/// MET's `heavysnowandthunder`.
pub const HEAVY_SNOW_AND_THUNDER: Message = Message::new("Heavy snow and thunder");

// The port's other new messages: precipitation's units and the trends.

/// The wind's speed, its gusts' and the point it blows from.
pub const WIND_GUSTS_FROM: Message = Message::new("%1$s, gusts to %2$s, from the %3$s");
/// The wind's speed and its gusts'.
pub const WIND_GUSTS: Message = Message::new("%1$s, gusts to %2$s");
/// The wind's speed and the point it blows from.
pub const WIND_FROM: Message = Message::new("%1$s, from the %2$s");
/// An amount of precipitation in millimetres.
pub const MILLIMETRES: Message = Message::new("%s mm");
/// An amount of precipitation in inches.
pub const INCHES: Message = Message::new("%s in");
/// Rain beginning at a time within the next 12 hours.
pub const RAIN_FROM: Message = Message::new("Rain expected from %s");
/// Sleet beginning at a time within the next 12 hours.
pub const SLEET_FROM: Message = Message::new("Sleet expected from %s");
/// Snow beginning at a time within the next 12 hours.
pub const SNOW_FROM: Message = Message::new("Snow expected from %s");
/// Rain ending at a time within the next 12 hours.
pub const RAIN_UNTIL: Message = Message::new("Rain ending around %s");
/// Sleet ending at a time within the next 12 hours.
pub const SLEET_UNTIL: Message = Message::new("Sleet ending around %s");
/// Snow ending at a time within the next 12 hours.
pub const SNOW_UNTIL: Message = Message::new("Snow ending around %s");
/// Frost in the coming night, down to a temperature.
pub const FROST_TONIGHT: Message = Message::new("Frost tonight, down to %s");
/// Tomorrow's high at least 3 degrees above today's.
pub const WARMER_TOMORROW: Message = Message::new("Warmer tomorrow, with a high of %s");
/// Tomorrow's high at least 3 degrees below today's.
pub const COLDER_TOMORROW: Message = Message::new("Colder tomorrow, with a high of %s");
/// The coming days' highs rising.
pub const HIGHS_RISING: Message = Message::new("Highs rising over the coming days");
/// The coming days' highs falling.
pub const HIGHS_FALLING: Message = Message::new("Highs falling over the coming days");

/// Where a message comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// GNOME Weather 50.0, the app's domain: its catalogues translate it.
    GnomeWeather,
    /// libgweather 4.4, its own domain.
    Libgweather,
    /// New in the port, the app's domain: no upstream catalogue has it.
    Port,
}

/// The comment for translators of a new condition.
const CONDITION_NOTE: &str = "Translators: A weather condition, MET Norway's symbol's \
                              meaning, shown under the weather's icon and in a search's result";
/// The comment for translators of a time a trend names.
const TIME_NOTE: &str = "Translators: %s is a time of day, written as the clock is set";

/// Every message the crate can return, in the order written above, each
/// with where it comes from and its comment for its translators.
const CATALOGUE: &[(Message, Origin, Option<&str>)] = &[
    (UPDATED_JUST_NOW, Origin::GnomeWeather, None),
    (UPDATED_MINUTES, Origin::GnomeWeather, None),
    (UPDATED_HOURS, Origin::GnomeWeather, None),
    (UPDATED_DAYS, Origin::GnomeWeather, None),
    (UPDATED_WEEKS, Origin::GnomeWeather, None),
    (UPDATED_MONTHS, Origin::GnomeWeather, None),
    (FEELS_LIKE, Origin::GnomeWeather, None),
    (NOW, Origin::GnomeWeather, None),
    (NIGHT, Origin::GnomeWeather, None),
    (MORNING, Origin::GnomeWeather, None),
    (AFTERNOON, Origin::GnomeWeather, None),
    (EVENING, Origin::GnomeWeather, None),
    (
        SUMMARY,
        Origin::GnomeWeather,
        Some(
            "TRANSLATORS: this is the description shown in the overview search\n\
             It's the current weather conditions followed by the temperature,\n\
             like \"Clear sky, 14 \u{b0}C\"",
        ),
    ),
    (
        RANGE,
        Origin::GnomeWeather,
        Some(
            "TRANSLATORS: this is the temperature string, minimum and maximum.\n\
             The two values are already formatted, so it would be something like\n\
             \"7 \u{b0}C / 19 \u{b0}C\"",
        ),
    ),
    (
        DAY_AND_MONTH,
        Origin::GnomeWeather,
        Some(
            "Translators: this is the time format for day and month name according to the \
             current locale",
        ),
    ),
    (CLEAR_SKY, Origin::Libgweather, None),
    (LIGHT_RAIN, Origin::Libgweather, None),
    (RAIN, Origin::Libgweather, None),
    (HEAVY_RAIN, Origin::Libgweather, None),
    (RAIN_SHOWERS, Origin::Libgweather, None),
    (LIGHT_SNOW, Origin::Libgweather, None),
    (SNOW, Origin::Libgweather, None),
    (HEAVY_SNOW, Origin::Libgweather, None),
    (SNOW_SHOWERS, Origin::Libgweather, None),
    (FOG, Origin::Libgweather, None),
    (UNKNOWN, Origin::Libgweather, None),
    (
        DEGREES_CELSIUS,
        Origin::Libgweather,
        Some(
            "TRANSLATOR: This is the temperature in degrees Celsius\n\
             with a non-break space (U+00A0) between the digits and\n\
             the degrees sign (U+00B0), followed by the letter C",
        ),
    ),
    (
        DEGREES_FAHRENHEIT,
        Origin::Libgweather,
        Some(
            "TRANSLATOR: This is the temperature in degrees Fahrenheit\n\
             with a non-break space (U+00A0) between the digits and the\n\
             degrees sign (U+00B0), followed by the letter F",
        ),
    ),
    (
        KILOMETRES_PER_HOUR,
        Origin::Libgweather,
        Some("TRANSLATOR: This is the wind speed in kilometers per hour"),
    ),
    (
        MILES_PER_HOUR,
        Origin::Libgweather,
        Some("TRANSLATOR: This is the wind speed in miles per hour"),
    ),
    (CALM, Origin::Libgweather, None),
    (
        PERCENT,
        Origin::Libgweather,
        Some("TRANSLATOR: This is the humidity in percent"),
    ),
    (
        HECTOPASCALS,
        Origin::Libgweather,
        Some("TRANSLATOR: This is pressure in hectoPascals"),
    ),
    (
        INCHES_OF_MERCURY,
        Origin::Libgweather,
        Some("TRANSLATOR: This is pressure in inches of mercury"),
    ),
    (NORTH_IN_SENTENCE, Origin::Libgweather, None),
    (NORTH_NORTHEAST_IN_SENTENCE, Origin::Libgweather, None),
    (NORTHEAST_IN_SENTENCE, Origin::Libgweather, None),
    (EAST_NORTHEAST_IN_SENTENCE, Origin::Libgweather, None),
    (EAST_IN_SENTENCE, Origin::Libgweather, None),
    (EAST_SOUTHEAST_IN_SENTENCE, Origin::Libgweather, None),
    (SOUTHEAST_IN_SENTENCE, Origin::Libgweather, None),
    (SOUTH_SOUTHEAST_IN_SENTENCE, Origin::Libgweather, None),
    (SOUTH_IN_SENTENCE, Origin::Libgweather, None),
    (SOUTH_SOUTHWEST_IN_SENTENCE, Origin::Libgweather, None),
    (SOUTHWEST_IN_SENTENCE, Origin::Libgweather, None),
    (WEST_SOUTHWEST_IN_SENTENCE, Origin::Libgweather, None),
    (WEST_IN_SENTENCE, Origin::Libgweather, None),
    (WEST_NORTHWEST_IN_SENTENCE, Origin::Libgweather, None),
    (NORTHWEST_IN_SENTENCE, Origin::Libgweather, None),
    (NORTH_NORTHWEST_IN_SENTENCE, Origin::Libgweather, None),
    (NORTH, Origin::Libgweather, None),
    (NORTH_NORTHEAST, Origin::Libgweather, None),
    (NORTHEAST, Origin::Libgweather, None),
    (EAST_NORTHEAST, Origin::Libgweather, None),
    (EAST, Origin::Libgweather, None),
    (EAST_SOUTHEAST, Origin::Libgweather, None),
    (SOUTHEAST, Origin::Libgweather, None),
    (SOUTH_SOUTHEAST, Origin::Libgweather, None),
    (SOUTH, Origin::Libgweather, None),
    (SOUTH_SOUTHWEST, Origin::Libgweather, None),
    (SOUTHWEST, Origin::Libgweather, None),
    (WEST_SOUTHWEST, Origin::Libgweather, None),
    (WEST, Origin::Libgweather, None),
    (WEST_NORTHWEST, Origin::Libgweather, None),
    (NORTHWEST, Origin::Libgweather, None),
    (NORTH_NORTHWEST, Origin::Libgweather, None),
    (FAIR, Origin::Port, Some(CONDITION_NOTE)),
    (PARTLY_CLOUDY, Origin::Port, Some(CONDITION_NOTE)),
    (CLOUDY, Origin::Port, Some(CONDITION_NOTE)),
    (LIGHT_RAIN_SHOWERS, Origin::Port, Some(CONDITION_NOTE)),
    (HEAVY_RAIN_SHOWERS, Origin::Port, Some(CONDITION_NOTE)),
    (
        LIGHT_RAIN_SHOWERS_AND_THUNDER,
        Origin::Port,
        Some(CONDITION_NOTE),
    ),
    (RAIN_SHOWERS_AND_THUNDER, Origin::Port, Some(CONDITION_NOTE)),
    (
        HEAVY_RAIN_SHOWERS_AND_THUNDER,
        Origin::Port,
        Some(CONDITION_NOTE),
    ),
    (LIGHT_SLEET_SHOWERS, Origin::Port, Some(CONDITION_NOTE)),
    (SLEET_SHOWERS, Origin::Port, Some(CONDITION_NOTE)),
    (HEAVY_SLEET_SHOWERS, Origin::Port, Some(CONDITION_NOTE)),
    (
        LIGHT_SLEET_SHOWERS_AND_THUNDER,
        Origin::Port,
        Some(CONDITION_NOTE),
    ),
    (
        SLEET_SHOWERS_AND_THUNDER,
        Origin::Port,
        Some(CONDITION_NOTE),
    ),
    (
        HEAVY_SLEET_SHOWERS_AND_THUNDER,
        Origin::Port,
        Some(CONDITION_NOTE),
    ),
    (LIGHT_SNOW_SHOWERS, Origin::Port, Some(CONDITION_NOTE)),
    (HEAVY_SNOW_SHOWERS, Origin::Port, Some(CONDITION_NOTE)),
    (
        LIGHT_SNOW_SHOWERS_AND_THUNDER,
        Origin::Port,
        Some(CONDITION_NOTE),
    ),
    (SNOW_SHOWERS_AND_THUNDER, Origin::Port, Some(CONDITION_NOTE)),
    (
        HEAVY_SNOW_SHOWERS_AND_THUNDER,
        Origin::Port,
        Some(CONDITION_NOTE),
    ),
    (LIGHT_RAIN_AND_THUNDER, Origin::Port, Some(CONDITION_NOTE)),
    (RAIN_AND_THUNDER, Origin::Port, Some(CONDITION_NOTE)),
    (HEAVY_RAIN_AND_THUNDER, Origin::Port, Some(CONDITION_NOTE)),
    (LIGHT_SLEET, Origin::Port, Some(CONDITION_NOTE)),
    (SLEET, Origin::Port, Some(CONDITION_NOTE)),
    (HEAVY_SLEET, Origin::Port, Some(CONDITION_NOTE)),
    (LIGHT_SLEET_AND_THUNDER, Origin::Port, Some(CONDITION_NOTE)),
    (SLEET_AND_THUNDER, Origin::Port, Some(CONDITION_NOTE)),
    (HEAVY_SLEET_AND_THUNDER, Origin::Port, Some(CONDITION_NOTE)),
    (LIGHT_SNOW_AND_THUNDER, Origin::Port, Some(CONDITION_NOTE)),
    (SNOW_AND_THUNDER, Origin::Port, Some(CONDITION_NOTE)),
    (HEAVY_SNOW_AND_THUNDER, Origin::Port, Some(CONDITION_NOTE)),
    (
        WIND_GUSTS_FROM,
        Origin::Port,
        Some(
            "Translators: %1$s is the wind's speed, %2$s its gusts' speed, each with its\n\
             unit, such as \"12.6 km/h\"; %3$s the compass point it blows from, such as\n\
             \"southwest\" or \"north \u{2014} northeast\"",
        ),
    ),
    (
        WIND_GUSTS,
        Origin::Port,
        Some(
            "Translators: %1$s is the wind's speed, %2$s its gusts' speed, each with its\n\
             unit, such as \"12.6 km/h\"",
        ),
    ),
    (
        WIND_FROM,
        Origin::Port,
        Some(
            "Translators: %1$s is the wind's speed with its unit, such as \"12.6 km/h\";\n\
             %2$s the compass point it blows from, such as \"southwest\"",
        ),
    ),
    (
        MILLIMETRES,
        Origin::Port,
        Some("Translators: An amount of rain or snow; %s is a number of millimetres"),
    ),
    (
        INCHES,
        Origin::Port,
        Some("Translators: An amount of rain or snow; %s is a number of inches"),
    ),
    (RAIN_FROM, Origin::Port, Some(TIME_NOTE)),
    (SLEET_FROM, Origin::Port, Some(TIME_NOTE)),
    (SNOW_FROM, Origin::Port, Some(TIME_NOTE)),
    (RAIN_UNTIL, Origin::Port, Some(TIME_NOTE)),
    (SLEET_UNTIL, Origin::Port, Some(TIME_NOTE)),
    (SNOW_UNTIL, Origin::Port, Some(TIME_NOTE)),
    (
        FROST_TONIGHT,
        Origin::Port,
        Some("Translators: %s is the night's lowest temperature, such as \"\u{2212}3\u{b0}\""),
    ),
    (
        WARMER_TOMORROW,
        Origin::Port,
        Some("Translators: %s is tomorrow's highest temperature, such as \"14\u{b0}\""),
    ),
    (
        COLDER_TOMORROW,
        Origin::Port,
        Some("Translators: %s is tomorrow's highest temperature, such as \"4\u{b0}\""),
    ),
    (
        HIGHS_RISING,
        Origin::Port,
        Some("Translators: The days' highest temperatures rise over the coming week"),
    ),
    (
        HIGHS_FALLING,
        Origin::Port,
        Some("Translators: The days' highest temperatures fall over the coming week"),
    ),
];

/// The messages of `origin`, in the catalogue's order.
fn of(origin: Origin) -> Vec<Message> {
    CATALOGUE
        .iter()
        .filter(|(_, from, _)| *from == origin)
        .map(|(message, _, _)| *message)
        .collect()
}

/// Every message of the app's domain the crate can return, each once, in a
/// stable order: GNOME Weather's, then the port's.
#[must_use]
pub fn messages() -> Vec<Message> {
    let mut listed = of(Origin::GnomeWeather);
    listed.extend(of(Origin::Port));
    listed
}

/// Every message the crate returns in libgweather's domain, each once.
#[must_use]
pub fn borrowed() -> Vec<Message> {
    of(Origin::Libgweather)
}

/// The messages of the app's domain new in the port, which no upstream
/// catalogue translates: `po/untranslated.tsv` lists them.
#[must_use]
pub fn untranslated() -> Vec<Message> {
    of(Origin::Port)
}

/// The comment for the translators of a message -- its lines joined by
/// `\n`, as `xgettext` extracts them -- or `None` where its upstream wrote
/// none or the message is not the crate's.
#[must_use]
pub fn note(message: &Message) -> Option<&'static str> {
    CATALOGUE
        .iter()
        .find(|(known, _, _)| known == message)
        .and_then(|(_, _, note)| *note)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use atomos_gettext::{Message, Translation};
    use jiff::civil::time;

    use super::{
        CATALOGUE, CLEAR_SKY, Clock, DEGREES_CELSIUS, Domain, MILLIMETRES, MISSING, NOW, Notation,
        Origin, SLEET, SUMMARY, Text, UPDATED_MINUTES, borrowed, messages, note, untranslated,
    };

    /// `text` translated by `lookup`, its times and dates in the words
    /// `lookup` says in the notation's domain, as a program reads them once.
    fn in_words(text: &Text, lookup: &dyn Fn(Domain, &Message, Option<u64>) -> String) -> String {
        text.translated(lookup, &atomos_time_notation::Words::of(&Notation(lookup)))
    }

    #[test]
    fn times_and_dates_are_written_in_the_words_the_caller_read() {
        // Requirement: a pass over many labels reads the locale's words
        // once, the caller's, never once per label (review of block
        // clocklocale2, finding 7). Technique: words read from one lookup,
        // the texts translated by another that would say other words.
        // Oracle: the words the caller handed in.
        let read = |domain: Domain, message: &Message, _: Option<u64>| -> String {
            match (domain, message.identifier) {
                (Domain::Notation, "PM") => "nachm.".to_owned(),
                (Domain::Notation, "Mon") => "Mo".to_owned(),
                (_, other) => other.to_owned(),
            }
        };
        let words = atomos_time_notation::Words::of(&Notation(&read));
        let english =
            |_: Domain, message: &Message, count: Option<u64>| message.english(count).to_owned();
        let evening = Text::Time {
            time: time(19, 5, 0, 0),
            clock: Clock::TwelveHour,
        };
        assert_eq!(evening.translated(&english, &words), "7\u{2236}05 nachm.");
        let monday = Text::weekday(jiff::civil::date(2026, 12, 21));
        assert_eq!(monday.translated(&english, &words), "Mo");
    }

    #[test]
    fn a_message_is_written_in_english_without_a_catalogue() {
        assert_eq!(Text::of(NOW).to_string(), "Now");
        assert_eq!(Text::literal("7").to_string(), "7");
        assert_eq!(Text::missing().to_string(), MISSING);
        assert_eq!(
            Text::counted(UPDATED_MINUTES, 2, vec![Text::literal("2")]).to_string(),
            "Updated 2 minutes ago."
        );
    }

    #[test]
    fn each_message_is_looked_up_in_its_own_domain() {
        let text = Text::with(
            SUMMARY,
            vec![
                Text::libgweather(CLEAR_SKY, Vec::new()),
                Text::libgweather(DEGREES_CELSIUS, vec![Text::literal("14")]),
            ],
        );
        let lookup = |domain: Domain, message: &Message, _: Option<u64>| -> String {
            match (domain, message.identifier) {
                (Domain::Libgweather, "Clear sky") => "Klar".to_owned(),
                (Domain::Weather, "%s, %s") => "%s; %s".to_owned(),
                (_, other) => other.to_owned(),
            }
        };
        assert_eq!(in_words(&text, &lookup), "Klar; 14\u{a0}\u{b0}C");
    }

    #[test]
    fn a_domain_is_named_as_bindtextdomain_takes_it() {
        assert_eq!(Domain::Weather.word(), "atomos-weather");
        assert_eq!(Domain::Libgweather.word(), "libgweather-4.0");
        assert_eq!(Domain::Places.word(), "libgweather-4.0-locations");
        assert_eq!(Domain::Notation.word(), "atomos-time-notation");
    }

    #[test]
    fn a_time_is_written_as_the_clock_is_set() {
        let evening = time(19, 5, 0, 0);
        let written = |clock| {
            Text::Time {
                time: evening,
                clock,
            }
            .to_string()
        };
        assert_eq!(written(Clock::TwentyFourHour), "19\u{2236}05");
        assert_eq!(
            written(Clock::TwelveHour),
            "7\u{2236}05 PM",
            "the hour of twelve unpadded"
        );
        // The format and the period words are the desktop's notation's,
        // looked up in its domain: a locale that writes the period first.
        let korean = |domain: Domain, message: &Message, _: Option<u64>| -> String {
            assert_eq!(domain, Domain::Notation);
            match (message.context, message.identifier) {
                (_, "%l:%M %p") => "%p %l:%M".to_owned(),
                (Some("GDateTime"), "AM") => "\u{c624}\u{c804}".to_owned(),
                (_, other) => other.to_owned(),
            }
        };
        assert_eq!(
            in_words(
                &Text::Time {
                    time: time(0, 30, 0, 0),
                    clock: Clock::TwelveHour
                },
                &korean
            ),
            "\u{c624}\u{c804} 12\u{2236}30"
        );
    }

    #[test]
    fn the_notation_s_lookup_asks_its_domain_with_the_count() {
        // Requirement: the writer of times' messages are looked up in its
        // domain, a plural with its count. Technique: both lookups, each
        // asked recorded. Oracle: the domain and count each was asked in.
        let asked = std::cell::RefCell::new(Vec::new());
        let lookup = |domain: Domain, message: &Message, count: Option<u64>| -> String {
            asked.borrow_mut().push((domain, count));
            message.english(count).to_owned()
        };
        let notation = Notation(&lookup);
        let minutes = Message::counted("%s minute", "%s minutes");
        assert_eq!(notation.counted(&minutes, 2), "%s minutes");
        assert_eq!(notation.text(&minutes), "%s minute");
        assert_eq!(
            asked.into_inner(),
            [(Domain::Notation, Some(2)), (Domain::Notation, None)]
        );
    }

    #[test]
    fn a_day_is_written_in_the_notations_words_by_the_catalogues_pattern() {
        let day = jiff::civil::date(2026, 12, 21);
        assert_eq!(Text::weekday(day).to_string(), "Mon");
        assert_eq!(
            Text::day_and_month(jiff::civil::date(2026, 12, 5)).to_string(),
            "Dec 5",
            "the day's number unpadded, never GLib's space"
        );
        // The pattern is the app's catalogue's, the words the notation's.
        let german = |domain: Domain, message: &Message, _: Option<u64>| -> String {
            match (domain, message.context, message.identifier) {
                (Domain::Weather, _, "%b %e") => "%e. %b".to_owned(),
                (Domain::Notation, _, "Mon") => "Mo".to_owned(),
                (Domain::Notation, _, "Dec") => "Dez".to_owned(),
                (_, _, other) => other.to_owned(),
            }
        };
        assert_eq!(in_words(&Text::weekday(day), &german), "Mo");
        assert_eq!(in_words(&Text::day_and_month(day), &german), "21. Dez");
        // A pattern's percent sign is the writer's to read, not the
        // filler's.
        let percent = |_: Domain, message: &Message, _: Option<u64>| -> String {
            if message.identifier == "%b %e" {
                "%e%%".to_owned()
            } else {
                message.identifier.to_owned()
            }
        };
        assert_eq!(in_words(&Text::day_and_month(day), &percent), "21%");
    }

    #[test]
    fn every_message_is_listed_once() {
        let all: Vec<Message> = CATALOGUE.iter().map(|(message, _, _)| *message).collect();
        let unique: HashSet<Message> = all.iter().copied().collect();
        assert_eq!(unique.len(), all.len());
        assert_eq!(messages().len() + borrowed().len(), all.len());
        assert_eq!(messages().first(), Some(&CATALOGUE[0].0));
        assert!(borrowed().contains(&CLEAR_SKY));
        assert!(!messages().contains(&CLEAR_SKY));
        assert!(untranslated().contains(&SLEET));
        assert!(!untranslated().contains(&NOW));
        assert!(
            untranslated()
                .iter()
                .all(|message| messages().contains(message)),
            "the new messages are the app's"
        );
        assert!(
            CATALOGUE
                .iter()
                .any(|(_, origin, _)| *origin == Origin::Port)
        );
    }

    #[test]
    fn a_note_is_the_translators_comment() {
        assert_eq!(
            note(&MILLIMETRES),
            Some("Translators: An amount of rain or snow; %s is a number of millimetres")
        );
        assert_eq!(note(&NOW), None, "upstream wrote none");
        assert_eq!(note(&Message::new("Not ours")), None);
        assert!(
            CATALOGUE
                .iter()
                .filter(|(_, origin, _)| *origin == Origin::Port)
                .all(|(_, _, note)| note.is_some()),
            "every new message speaks to its translators"
        );
    }
}
