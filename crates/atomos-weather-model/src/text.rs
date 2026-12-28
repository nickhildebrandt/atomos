// SPDX-License-Identifier: GPL-3.0-or-later

//! What the engine says to a person: every message untranslated, with the
//! catalogue it is looked up in, so that upstream's translations apply
//! unchanged.
//!
//! The engine translates nothing. A message is the desktop's one
//! [`Message`] (CONTRIBUTING §5d rule 28): the `msgid` its upstream hands
//! `gettext(3)`, byte for byte, with its plural form where it is a plural.
//! Four catalogues hold them ([`Domain`]): the app's own, which takes GNOME
//! Weather 50.0's messages and their translations; libgweather's, whose
//! condition, wind and pressure texts GNOME Weather shows and whose
//! translations apply where the text says exactly what is meant (rules
//! R9.5); libgweather's places, where a place's name is looked up; and
//! that of atomos's one writer of a quantity, whose patterns and units'
//! symbols write a temperature and a share (CONTRIBUTING §5d rule 53). A
//! [`Text`] is a message with its domain, its count and the values that
//! fill its `printf` placeholders, each a text itself; a literal; a
//! quantity ([`Quantity`]); or a time of day, written as the desktop's
//! clock is set. The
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
//! a precision -- libgweather's `%.1f km/h`, `%.2f hPa` -- which the
//! engine does not follow: the value arrives written as a `%s` value does,
//! to the precision of atomos's rule for a quantity (CONTRIBUTING §5d rule
//! 53) in the locale's numbers.

use std::fmt;

use atomos_gettext::{Message, Translation};
use atomos_quantity_notation::{Measurement, Notation, Numbers, Precision, Share, Temperature};
use jiff::civil::Time;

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
    /// atomos's one writer of a quantity's: the patterns of a number with
    /// its unit and of a share, and the units' symbols
    /// (`atomos_quantity_notation::DOMAIN`).
    Quantities,
}

impl Domain {
    /// The domain's name, as `bindtextdomain(3)` and `dgettext(3)` take it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Weather => "atomos-weather",
            Self::Libgweather => "libgweather-4.0",
            Self::Places => atomos_places::DOMAIN,
            Self::Quantities => atomos_quantity_notation::DOMAIN,
        }
    }
}

/// How the desktop writes a time of day: `org.gnome.desktop.interface`'s
/// `clock-format`, which upstream read for its hourly labels
/// (`src/app/hourlyForecast.ts:141-149`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Clock {
    /// `24h`: `%R`, which upstream does not translate.
    TwentyFourHour,
    /// `12h`: upstream's translated format, [`TWELVE_HOUR_TIME`], whose
    /// `%p` is the locale's period of the day, which the program reads.
    TwelveHour {
        /// The period before noon (`AM`).
        am: String,
        /// The period after noon (`PM`).
        pm: String,
    },
}

/// A quantity of the forecast that atomos's one writer of a quantity
/// writes (CONTRIBUTING §5d rule 53), in the reader's language, which
/// [`Text::translated`] looks its patterns and symbols up in.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Quantity {
    /// A temperature in whole degrees of the measurement system, with its
    /// unit: "2 °C".
    Temperature {
        /// The temperature, in degrees Celsius.
        celsius: f64,
        /// The measurement system whose degrees it is written in.
        measurement: Measurement,
        /// The locale's numbers.
        numbers: Numbers,
    },
    /// A share in whole percent: a humidity, a cloud cover, a probability.
    Share {
        /// The share, in percent.
        percent: f64,
        /// The locale's numbers.
        numbers: Numbers,
    },
}

impl Quantity {
    /// The quantity in the language `translation` holds the one writer's
    /// messages in.
    fn written(self, translation: &dyn Translation) -> String {
        match self {
            Self::Temperature {
                celsius,
                measurement,
                numbers,
            } => Temperature {
                celsius,
                precision: Precision::Whole,
            }
            .written(
                measurement,
                &Notation {
                    translation,
                    numbers,
                },
            ),
            Self::Share { percent, numbers } => Share::whole(percent).written(&Notation {
                translation,
                numbers,
            }),
        }
    }
}

/// The messages of one domain looked up through a text's `lookup`, as a
/// translation: the one adapter of the crate, its domain its parameter.
struct LookedUp<'a> {
    /// The text's lookup of a message in a domain.
    lookup: &'a dyn Fn(Domain, &Message, Option<u64>) -> String,
    /// The domain its messages are looked up in.
    domain: Domain,
}

impl Translation for LookedUp<'_> {
    fn text(&self, message: &Message) -> String {
        (self.lookup)(self.domain, message, None)
    }

    fn counted(&self, message: &Message, count: u64) -> String {
        (self.lookup)(self.domain, message, Some(count))
    }
}

/// A text to show: a message with what fills it, a literal, a quantity, or
/// a time.
#[derive(Debug, Clone, PartialEq)]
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
    /// A quantity, written by atomos's one writer of a quantity.
    Quantity(Quantity),
    /// A time of day, written as the desktop's clock is set.
    Time {
        /// The time, in the place's zone.
        time: Time,
        /// The clock's format.
        clock: Clock,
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

    /// The em dash of a value MET did not give.
    #[must_use]
    pub fn missing() -> Self {
        Self::Literal(MISSING.to_owned())
    }

    /// The text in the reader's language: `lookup` answers a message's
    /// translation in its domain for a count -- the plural form the count
    /// chooses -- and each value is translated the same way before the
    /// desktop's one filler puts it in its placeholder; a quantity is
    /// written by atomos's one writer of a quantity, its messages looked up
    /// in [`Domain::Quantities`].
    #[must_use]
    pub fn translated(&self, lookup: &dyn Fn(Domain, &Message, Option<u64>) -> String) -> String {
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
                    .map(|value| value.translated(lookup))
                    .collect();
                atomos_gettext::filled(&template, &filling)
            }
            Self::Quantity(quantity) => quantity.written(&LookedUp {
                lookup,
                domain: Domain::Quantities,
            }),
            Self::Time { time, clock } => match clock {
                Clock::TwentyFourHour => clock_time("%R", *time, "", ""),
                Clock::TwelveHour { am, pm } => {
                    let format = lookup(Domain::Weather, &TWELVE_HOUR_TIME, None);
                    clock_time(&format, *time, am, pm)
                }
            },
        }
    }
}

impl fmt::Display for Text {
    /// The English original, filled as a translation is filled.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .write_str(&self.translated(&|_, message, count| message.english(count).to_owned()))
    }
}

/// A time of day written by the conversions of GLib's
/// `g_date_time_format` that a translation of [`TWELVE_HOUR_TIME`] uses:
/// `%H`, `%I`, `%k`, `%l`, `%M`, `%p`, `%R` and `%%`, each with GLib's
/// padding -- a zero for `%H`, `%I` and `%M`, a space for `%k` and `%l` --
/// and its flags `-` (no padding) and `O` (the locale's alternative digits,
/// which are its Western ones here). Any other conversion is left as
/// written, so that a test sees it.
fn clock_time(format: &str, time: Time, am: &str, pm: &str) -> String {
    let hour = time.hour().unsigned_abs();
    let minute = time.minute().unsigned_abs();
    let twelve = match hour % 12 {
        0 => 12,
        other => other,
    };
    let mut written = String::with_capacity(format.len() + 8);
    let mut rest = format.chars();
    while let Some(character) = rest.next() {
        if character != '%' {
            written.push(character);
            continue;
        }
        let mut flags = String::new();
        let mut conversion = rest.next();
        while let Some(flag @ ('-' | 'O' | '_' | '0')) = conversion {
            flags.push(flag);
            conversion = rest.next();
        }
        let unpadded = flags.contains('-');
        let number = |value: u8, pad: char| {
            if unpadded || value >= 10 {
                value.to_string()
            } else {
                format!("{pad}{value}")
            }
        };
        match conversion {
            Some('H') => written.push_str(&number(hour, '0')),
            Some('I') => written.push_str(&number(twelve, '0')),
            Some('k') => written.push_str(&number(hour, ' ')),
            Some('l') => written.push_str(&number(twelve, ' ')),
            Some('M') => written.push_str(&number(minute, '0')),
            Some('p') => written.push_str(if hour < 12 { am } else { pm }),
            Some('R') => {
                written.push_str(&number(hour, '0'));
                written.push(':');
                written.push_str(&number(minute, '0'));
            }
            Some('%') => written.push('%'),
            Some(other) => {
                written.push('%');
                written.push_str(&flags);
                written.push(other);
            }
            None => {
                written.push('%');
                written.push_str(&flags);
            }
        }
    }
    written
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
/// The apparent temperature, with its unit (new in the port: upstream's
/// `Feels like %.0f°`, `src/app/city.ts:259`, wrote it without one).
pub const FEELS_LIKE: Message = Message::new("Feels like %s");
/// The first hour of the hourly view (`src/app/hourlyForecast.ts:139`).
pub const NOW: Message = Message::new("Now");
/// A time of day on a 12-hour clock, a format of GLib's
/// `g_date_time_format` (`src/app/hourlyForecast.ts:146`).
pub const TWELVE_HOUR_TIME: Message = Message::new("%l\u{2236}%M %p");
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
/// A day's date, a format of GLib's `g_date_time_format`, which the
/// program writes (`src/app/dailyForecast.ts:335`).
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
/// A wind speed in kilometres per hour (`windspeed_string`).
pub const KILOMETRES_PER_HOUR: Message = Message::new("%.1f km/h");
/// A wind speed in miles per hour (`windspeed_string`).
pub const MILES_PER_HOUR: Message = Message::new("%.1f mph");
/// No wind (`gweather_info_get_wind`).
pub const CALM: Message = Message::new("Calm");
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
/// An amount of precipitation in millimetres, a no-break space before the
/// unit.
pub const MILLIMETRES: Message = Message::new("%s\u{a0}mm");
/// An amount of precipitation in inches, a no-break space before the unit.
pub const INCHES: Message = Message::new("%s\u{a0}in");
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
    (NOW, Origin::GnomeWeather, None),
    (
        TWELVE_HOUR_TIME,
        Origin::GnomeWeather,
        Some("Translators: this is a time format without date used for AM/PM"),
    ),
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
        FEELS_LIKE,
        Origin::Port,
        Some(
            "Translators: %s is the apparent temperature with its unit, such as \"2\u{a0}\u{b0}C\"",
        ),
    ),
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
        Some(
            "Translators: An amount of rain or snow; %s is a number of millimetres, a no-break\n\
             space (U+00A0) before the unit",
        ),
    ),
    (
        INCHES,
        Origin::Port,
        Some(
            "Translators: An amount of rain or snow; %s is a number of inches, a no-break space\n\
             (U+00A0) before the unit",
        ),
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
        Some(
            "Translators: %s is the night's lowest temperature with its unit, such as \"\u{2212}3\u{a0}\u{b0}C\"",
        ),
    ),
    (
        WARMER_TOMORROW,
        Origin::Port,
        Some(
            "Translators: %s is tomorrow's highest temperature with its unit, such as \"14\u{a0}\u{b0}C\"",
        ),
    ),
    (
        COLDER_TOMORROW,
        Origin::Port,
        Some(
            "Translators: %s is tomorrow's highest temperature with its unit, such as \"4\u{a0}\u{b0}C\"",
        ),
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

    use atomos_gettext::Message;
    use atomos_quantity_notation::{Measurement, Numbers};
    use jiff::civil::time;

    use super::{
        CATALOGUE, CLEAR_SKY, Clock, Domain, LookedUp, MISSING, NOW, Origin, Quantity, SLEET,
        SUMMARY, TWELVE_HOUR_TIME, Text, UPDATED_MINUTES, borrowed, clock_time, messages, note,
        untranslated,
    };

    #[test]
    fn the_adapter_looks_a_message_up_in_its_domain_with_its_count() {
        use atomos_gettext::Translation;

        let lookup = |domain: Domain, message: &Message, count: Option<u64>| {
            format!("{}:{}:{count:?}", domain.word(), message.identifier)
        };
        let looked_up = LookedUp {
            lookup: &lookup,
            domain: Domain::Quantities,
        };
        let items = Message::counted("%s item", "%s items");
        assert_eq!(
            looked_up.counted(&items, 3),
            "atomos-quantity-notation:%s item:Some(3)"
        );
        assert_eq!(
            looked_up.text(&Message::new("GB")),
            "atomos-quantity-notation:GB:None"
        );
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
        let german = Numbers {
            radix: ',',
            group_separator: Some('.'),
        };
        let text = Text::with(
            SUMMARY,
            vec![
                Text::libgweather(CLEAR_SKY, Vec::new()),
                Text::Quantity(Quantity::Temperature {
                    celsius: -14.2,
                    measurement: Measurement::Metric,
                    numbers: german,
                }),
            ],
        );
        let lookup = |domain: Domain, message: &Message, _: Option<u64>| -> String {
            match (domain, message.identifier) {
                (Domain::Libgweather, "Clear sky") => "Klar".to_owned(),
                (Domain::Weather, "%s, %s") => "%s; %s".to_owned(),
                (Domain::Quantities, "%s%%") => "%s\u{a0}%".to_owned(),
                (_, other) => other.to_owned(),
            }
        };
        assert_eq!(text.translated(&lookup), "Klar; \u{2212}14\u{a0}\u{b0}C");
        let share = Text::Quantity(Quantity::Share {
            percent: 98.5,
            numbers: german,
        });
        assert_eq!(share.translated(&lookup), "99\u{a0}%");
        assert_eq!(share.to_string(), "99%");
    }

    #[test]
    fn a_domain_is_named_as_bindtextdomain_takes_it() {
        assert_eq!(Domain::Weather.word(), "atomos-weather");
        assert_eq!(Domain::Libgweather.word(), "libgweather-4.0");
        assert_eq!(Domain::Places.word(), "libgweather-4.0-locations");
        assert_eq!(Domain::Quantities.word(), "atomos-quantity-notation");
    }

    #[test]
    fn a_time_is_written_as_the_clock_is_set() {
        let evening = time(19, 5, 0, 0);
        let twelve = Clock::TwelveHour {
            am: "AM".to_owned(),
            pm: "PM".to_owned(),
        };
        assert_eq!(
            Text::Time {
                time: evening,
                clock: Clock::TwentyFourHour
            }
            .to_string(),
            "19:05"
        );
        assert_eq!(
            Text::Time {
                time: evening,
                clock: twelve.clone()
            }
            .to_string(),
            " 7\u{2236}05 PM",
            "GLib pads %l with a space"
        );
        let korean = |_: Domain, message: &Message, _: Option<u64>| -> String {
            assert_eq!(*message, TWELVE_HOUR_TIME);
            "%p %I:%M".to_owned()
        };
        assert_eq!(
            Text::Time {
                time: time(0, 30, 0, 0),
                clock: twelve
            }
            .translated(&korean),
            "AM 12:30"
        );
    }

    #[test]
    fn every_conversion_a_translation_uses_is_written() {
        let rows: [(&str, &str); 9] = [
            ("%H.%M", "07.04"),
            ("%k|%-l|%-H", " 7|7|7"),
            ("%Ol\u{2236}%OM", " 7\u{2236}04"),
            ("%R", "07:04"),
            ("100%%", "100%"),
            ("%q and %-q", "%q and %-q"),
            ("a lone %", "a lone %"),
            ("%I%p", "07am"),
            ("%l", " 7"),
        ];
        for (format, expected) in rows {
            assert_eq!(
                clock_time(format, time(7, 4, 0, 0), "am", "pm"),
                expected,
                "{format}"
            );
        }
        assert_eq!(
            clock_time("%I %l %p", time(12, 0, 0, 0), "am", "pm"),
            "12 12 pm"
        );
        assert_eq!(clock_time("%H", time(23, 0, 0, 0), "", ""), "23");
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
            note(&TWELVE_HOUR_TIME),
            Some("Translators: this is a time format without date used for AM/PM")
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
