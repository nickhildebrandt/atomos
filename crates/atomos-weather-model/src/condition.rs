// SPDX-License-Identifier: GPL-3.0-or-later

//! MET Norway's weather symbols: the 41 conditions of `metno/weathericons`
//! (`weather/legend.csv`), 21 of them as MET gives them by day, by night
//! and in polar twilight, each with its icon and its text.
//!
//! libgweather read MET's symbols into METAR's terms and lost on the way
//! (`libgweather/weather-metno.c`, the porting specification's F2): `rain`
//! became "Light rain", sleet became ice pellets, thunder went with eight
//! codes, two read "??", `fair` became broken clouds, and the day or night
//! MET named was computed again. Here a symbol is MET's, one to one: a
//! [`Condition`] and, where MET gives one, its [`Variant`]. Its text is
//! libgweather's message where that message says exactly what MET's symbol
//! means -- "Clear sky", "Rain", "Snow showers", "Fog" and six more -- so
//! that libgweather's translations apply (rules R9.5); every other
//! condition is a message of the app's own, MET's English legend, new in
//! the port. libgweather's "Sleet" is not one of them: it means ice
//! pellets there, and its catalogues translate it so.
//!
//! Its icon is one of GNOME Weather's own (`data/icons`, `-large` and
//! `-small`) or Adwaita's symbolic one of the same name. Those are ten
//! pictures for 41 conditions: a shower without thunder is
//! `weather-showers-scattered`, steady rain or sleet `weather-showers`, any
//! snow `weather-snow`, anything with thunder `weather-storm`; by night and
//! in polar twilight, when the sun is below the horizon, the clear and the
//! few-clouds icons are their night pictures. The text tells all 41 apart.
//!
//! **A code MET adds is read, not refused.** The forecast service checks a
//! symbol's form and no list of conditions (`atomos-forecasts`,
//! `src/symbol.rs`), so that one period's new code does not make the whole
//! forecast unreadable. A code of that form -- lowercase ASCII words joined
//! by single underscores, at most [`LONGEST`] bytes -- that is none of the
//! 41 conditions with its variant reads as an unknown symbol: it keeps its
//! code, and claims nothing. Its text is libgweather's "Unknown" of the
//! sky; its picture the plain cloud, `weather-overcast`, which draws
//! neither the sun nor anything falling (GNOME Weather has no picture of
//! an unknown sky); it has no precipitation, so no trend begins or ends by
//! it; and its severity is the lowest, so a day takes any of MET's
//! conditions over it. A code of another form -- a capital, a digit, a
//! space, an empty word -- is no code of MET's and is refused
//! ([`Malformed`]).

use std::fmt;
use std::str::FromStr;

use atomos_gettext::Message;

use crate::text::{self, Domain, Text};

/// One of MET's 41 conditions, by its symbol's name without a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Condition {
    /// `clearsky`.
    ClearSky,
    /// `fair`.
    Fair,
    /// `partlycloudy`.
    PartlyCloudy,
    /// `cloudy`.
    Cloudy,
    /// `lightrainshowers`.
    LightRainShowers,
    /// `rainshowers`.
    RainShowers,
    /// `heavyrainshowers`.
    HeavyRainShowers,
    /// `lightrainshowersandthunder`.
    LightRainShowersAndThunder,
    /// `rainshowersandthunder`.
    RainShowersAndThunder,
    /// `heavyrainshowersandthunder`.
    HeavyRainShowersAndThunder,
    /// `lightsleetshowers`.
    LightSleetShowers,
    /// `sleetshowers`.
    SleetShowers,
    /// `heavysleetshowers`.
    HeavySleetShowers,
    /// `lightssleetshowersandthunder`, MET's own spelling.
    LightSleetShowersAndThunder,
    /// `sleetshowersandthunder`.
    SleetShowersAndThunder,
    /// `heavysleetshowersandthunder`.
    HeavySleetShowersAndThunder,
    /// `lightsnowshowers`.
    LightSnowShowers,
    /// `snowshowers`.
    SnowShowers,
    /// `heavysnowshowers`.
    HeavySnowShowers,
    /// `lightssnowshowersandthunder`, MET's own spelling.
    LightSnowShowersAndThunder,
    /// `snowshowersandthunder`.
    SnowShowersAndThunder,
    /// `heavysnowshowersandthunder`.
    HeavySnowShowersAndThunder,
    /// `lightrain`.
    LightRain,
    /// `rain`.
    Rain,
    /// `heavyrain`.
    HeavyRain,
    /// `lightrainandthunder`.
    LightRainAndThunder,
    /// `rainandthunder`.
    RainAndThunder,
    /// `heavyrainandthunder`.
    HeavyRainAndThunder,
    /// `lightsleet`.
    LightSleet,
    /// `sleet`.
    Sleet,
    /// `heavysleet`.
    HeavySleet,
    /// `lightsleetandthunder`.
    LightSleetAndThunder,
    /// `sleetandthunder`.
    SleetAndThunder,
    /// `heavysleetandthunder`.
    HeavySleetAndThunder,
    /// `lightsnow`.
    LightSnow,
    /// `snow`.
    Snow,
    /// `heavysnow`.
    HeavySnow,
    /// `lightsnowandthunder`.
    LightSnowAndThunder,
    /// `snowandthunder`.
    SnowAndThunder,
    /// `heavysnowandthunder`.
    HeavySnowAndThunder,
    /// `fog`.
    Fog,
}

/// What falls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Rain.
    Rain,
    /// Sleet: rain and snow together.
    Sleet,
    /// Snow.
    Snow,
}

/// How much falls, as MET's symbol says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Intensity {
    /// `light…`.
    Light,
    /// No prefix.
    Moderate,
    /// `heavy…`.
    Heavy,
}

/// A condition's precipitation: what, how much, whether in showers and
/// whether with thunder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Precipitation {
    /// What falls.
    pub kind: Kind,
    /// How much.
    pub intensity: Intensity,
    /// Whether it falls in showers.
    pub showers: bool,
    /// Whether it comes with thunder.
    pub thunder: bool,
}

/// When in the day MET drew a symbol: the 21 conditions that have a sun or
/// a moon in their picture come in three.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Variant {
    /// `_day`: the sun above the horizon.
    Day,
    /// `_night`: the sun well below it.
    Night,
    /// `_polartwilight`: the sun just below the horizon all day.
    PolarTwilight,
}

/// One of GNOME Weather's pictures of the weather.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Icon {
    /// `weather-clear`.
    Clear,
    /// `weather-clear-night`.
    ClearNight,
    /// `weather-few-clouds`.
    FewClouds,
    /// `weather-few-clouds-night`.
    FewCloudsNight,
    /// `weather-overcast`.
    Overcast,
    /// `weather-fog`.
    Fog,
    /// `weather-showers-scattered`.
    ShowersScattered,
    /// `weather-showers`.
    Showers,
    /// `weather-snow`.
    Snow,
    /// `weather-storm`.
    Storm,
}

/// The longest code read, in bytes: the forecast service's bound
/// (`atomos_forecasts::symbol::LONGEST`); MET's longest,
/// `lightssleetshowersandthunder_polartwilight`, is 42.
pub const LONGEST: usize = 64;

/// A code of no symbol's form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code:?} is no symbol's form")]
pub struct Malformed {
    /// The code, its first [`LONGEST`] characters.
    pub code: String,
}

/// A symbol as MET sends it: one of its 41 conditions and, where the
/// condition has them, the variant MET drew; or a code of a symbol's form
/// that is none of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Symbol {
    /// What the code names.
    drawn: Drawn,
}

/// What a symbol's code names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Drawn {
    /// One of MET's conditions, with its variant exactly where the
    /// condition has variants.
    Known {
        /// The condition.
        condition: Condition,
        /// The variant.
        variant: Option<Variant>,
    },
    /// A code of a symbol's form that is none of MET's 41.
    Unknown(Code),
}

/// A code kept in place, so that a symbol stays [`Copy`]: its ASCII bytes
/// and their number.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Code {
    /// The bytes, the code's first and zeros after.
    bytes: [u8; LONGEST],
    /// How many bytes the code has.
    length: usize,
}

impl Code {
    /// `code` kept, its first [`LONGEST`] bytes.
    fn of(code: &str) -> Self {
        let mut bytes = [0; LONGEST];
        for (slot, byte) in bytes.iter_mut().zip(code.bytes()) {
            *slot = byte;
        }
        Self {
            bytes,
            length: code.len().min(LONGEST),
        }
    }

    /// The code.
    fn as_str(&self) -> &str {
        self.bytes
            .get(..self.length)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or_default()
    }
}

impl fmt::Debug for Code {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), formatter)
    }
}

/// Whether `code` is of a symbol's form, as the forecast service checks
/// it: at most [`LONGEST`] bytes of words of lowercase ASCII letters,
/// joined by single underscores.
#[must_use]
pub fn well_formed(code: &str) -> bool {
    code.len() <= LONGEST
        && code
            .split('_')
            .all(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase()))
}

impl Condition {
    /// The 41 conditions, in MET's legend's order.
    pub const ALL: [Condition; 41] = [
        Self::ClearSky,
        Self::Fair,
        Self::PartlyCloudy,
        Self::Cloudy,
        Self::LightRainShowers,
        Self::RainShowers,
        Self::HeavyRainShowers,
        Self::LightRainShowersAndThunder,
        Self::RainShowersAndThunder,
        Self::HeavyRainShowersAndThunder,
        Self::LightSleetShowers,
        Self::SleetShowers,
        Self::HeavySleetShowers,
        Self::LightSleetShowersAndThunder,
        Self::SleetShowersAndThunder,
        Self::HeavySleetShowersAndThunder,
        Self::LightSnowShowers,
        Self::SnowShowers,
        Self::HeavySnowShowers,
        Self::LightSnowShowersAndThunder,
        Self::SnowShowersAndThunder,
        Self::HeavySnowShowersAndThunder,
        Self::LightRain,
        Self::Rain,
        Self::HeavyRain,
        Self::LightRainAndThunder,
        Self::RainAndThunder,
        Self::HeavyRainAndThunder,
        Self::LightSleet,
        Self::Sleet,
        Self::HeavySleet,
        Self::LightSleetAndThunder,
        Self::SleetAndThunder,
        Self::HeavySleetAndThunder,
        Self::LightSnow,
        Self::Snow,
        Self::HeavySnow,
        Self::LightSnowAndThunder,
        Self::SnowAndThunder,
        Self::HeavySnowAndThunder,
        Self::Fog,
    ];

    /// The symbol's name MET writes, without a variant.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::ClearSky => "clearsky",
            Self::Fair => "fair",
            Self::PartlyCloudy => "partlycloudy",
            Self::Cloudy => "cloudy",
            Self::LightRainShowers => "lightrainshowers",
            Self::RainShowers => "rainshowers",
            Self::HeavyRainShowers => "heavyrainshowers",
            Self::LightRainShowersAndThunder => "lightrainshowersandthunder",
            Self::RainShowersAndThunder => "rainshowersandthunder",
            Self::HeavyRainShowersAndThunder => "heavyrainshowersandthunder",
            Self::LightSleetShowers => "lightsleetshowers",
            Self::SleetShowers => "sleetshowers",
            Self::HeavySleetShowers => "heavysleetshowers",
            Self::LightSleetShowersAndThunder => "lightssleetshowersandthunder",
            Self::SleetShowersAndThunder => "sleetshowersandthunder",
            Self::HeavySleetShowersAndThunder => "heavysleetshowersandthunder",
            Self::LightSnowShowers => "lightsnowshowers",
            Self::SnowShowers => "snowshowers",
            Self::HeavySnowShowers => "heavysnowshowers",
            Self::LightSnowShowersAndThunder => "lightssnowshowersandthunder",
            Self::SnowShowersAndThunder => "snowshowersandthunder",
            Self::HeavySnowShowersAndThunder => "heavysnowshowersandthunder",
            Self::LightRain => "lightrain",
            Self::Rain => "rain",
            Self::HeavyRain => "heavyrain",
            Self::LightRainAndThunder => "lightrainandthunder",
            Self::RainAndThunder => "rainandthunder",
            Self::HeavyRainAndThunder => "heavyrainandthunder",
            Self::LightSleet => "lightsleet",
            Self::Sleet => "sleet",
            Self::HeavySleet => "heavysleet",
            Self::LightSleetAndThunder => "lightsleetandthunder",
            Self::SleetAndThunder => "sleetandthunder",
            Self::HeavySleetAndThunder => "heavysleetandthunder",
            Self::LightSnow => "lightsnow",
            Self::Snow => "snow",
            Self::HeavySnow => "heavysnow",
            Self::LightSnowAndThunder => "lightsnowandthunder",
            Self::SnowAndThunder => "snowandthunder",
            Self::HeavySnowAndThunder => "heavysnowandthunder",
            Self::Fog => "fog",
        }
    }

    /// The condition's precipitation; none for the sky's conditions and
    /// fog.
    #[must_use]
    pub fn precipitation(self) -> Option<Precipitation> {
        use Intensity::{Heavy, Light, Moderate};
        use Kind::{Rain, Sleet, Snow};
        let (kind, intensity, showers, thunder) = match self {
            Self::ClearSky | Self::Fair | Self::PartlyCloudy | Self::Cloudy | Self::Fog => {
                return None;
            }
            Self::LightRainShowers => (Rain, Light, true, false),
            Self::RainShowers => (Rain, Moderate, true, false),
            Self::HeavyRainShowers => (Rain, Heavy, true, false),
            Self::LightRainShowersAndThunder => (Rain, Light, true, true),
            Self::RainShowersAndThunder => (Rain, Moderate, true, true),
            Self::HeavyRainShowersAndThunder => (Rain, Heavy, true, true),
            Self::LightSleetShowers => (Sleet, Light, true, false),
            Self::SleetShowers => (Sleet, Moderate, true, false),
            Self::HeavySleetShowers => (Sleet, Heavy, true, false),
            Self::LightSleetShowersAndThunder => (Sleet, Light, true, true),
            Self::SleetShowersAndThunder => (Sleet, Moderate, true, true),
            Self::HeavySleetShowersAndThunder => (Sleet, Heavy, true, true),
            Self::LightSnowShowers => (Snow, Light, true, false),
            Self::SnowShowers => (Snow, Moderate, true, false),
            Self::HeavySnowShowers => (Snow, Heavy, true, false),
            Self::LightSnowShowersAndThunder => (Snow, Light, true, true),
            Self::SnowShowersAndThunder => (Snow, Moderate, true, true),
            Self::HeavySnowShowersAndThunder => (Snow, Heavy, true, true),
            Self::LightRain => (Rain, Light, false, false),
            Self::Rain => (Rain, Moderate, false, false),
            Self::HeavyRain => (Rain, Heavy, false, false),
            Self::LightRainAndThunder => (Rain, Light, false, true),
            Self::RainAndThunder => (Rain, Moderate, false, true),
            Self::HeavyRainAndThunder => (Rain, Heavy, false, true),
            Self::LightSleet => (Sleet, Light, false, false),
            Self::Sleet => (Sleet, Moderate, false, false),
            Self::HeavySleet => (Sleet, Heavy, false, false),
            Self::LightSleetAndThunder => (Sleet, Light, false, true),
            Self::SleetAndThunder => (Sleet, Moderate, false, true),
            Self::HeavySleetAndThunder => (Sleet, Heavy, false, true),
            Self::LightSnow => (Snow, Light, false, false),
            Self::Snow => (Snow, Moderate, false, false),
            Self::HeavySnow => (Snow, Heavy, false, false),
            Self::LightSnowAndThunder => (Snow, Light, false, true),
            Self::SnowAndThunder => (Snow, Moderate, false, true),
            Self::HeavySnowAndThunder => (Snow, Heavy, false, true),
        };
        Some(Precipitation {
            kind,
            intensity,
            showers,
            thunder,
        })
    }

    /// Whether MET gives the condition by day, by night and in polar
    /// twilight: the sky's three with the sun in them, and every shower.
    #[must_use]
    pub fn has_variants(self) -> bool {
        match self {
            Self::ClearSky | Self::Fair | Self::PartlyCloudy => true,
            Self::Cloudy | Self::Fog => false,
            other => other
                .precipitation()
                .is_some_and(|precipitation| precipitation.showers),
        }
    }

    /// How severe the condition is, for choosing the one that stands for
    /// several: the sky from clear to cloudy, then fog, then precipitation
    /// -- with thunder above without, heavier above lighter, snow above
    /// sleet above rain, steady above showers. Every condition has a rank
    /// of its own, from 1 to 41, so a choice by it is never a tie; 0 is an
    /// unknown symbol's ([`Symbol::severity`]).
    #[must_use]
    pub fn severity(self) -> u8 {
        match self {
            Self::ClearSky => 1,
            Self::Fair => 2,
            Self::PartlyCloudy => 3,
            Self::Cloudy => 4,
            Self::Fog => 5,
            other => other.precipitation().map_or(5, |precipitation| {
                let kind = match precipitation.kind {
                    Kind::Rain => 0,
                    Kind::Sleet => 1,
                    Kind::Snow => 2,
                };
                let intensity = match precipitation.intensity {
                    Intensity::Light => 0,
                    Intensity::Moderate => 1,
                    Intensity::Heavy => 2,
                };
                6 + u8::from(precipitation.thunder) * 18
                    + intensity * 6
                    + kind * 2
                    + u8::from(!precipitation.showers)
            }),
        }
    }

    /// The condition's text and the catalogue it is in: libgweather's
    /// where its message says exactly what MET's symbol means, the app's
    /// otherwise.
    #[must_use]
    pub fn message(self) -> (Domain, Message) {
        match self {
            Self::ClearSky => (Domain::Libgweather, text::CLEAR_SKY),
            Self::Fair => (Domain::Weather, text::FAIR),
            Self::PartlyCloudy => (Domain::Weather, text::PARTLY_CLOUDY),
            Self::Cloudy => (Domain::Weather, text::CLOUDY),
            Self::LightRainShowers => (Domain::Weather, text::LIGHT_RAIN_SHOWERS),
            Self::RainShowers => (Domain::Libgweather, text::RAIN_SHOWERS),
            Self::HeavyRainShowers => (Domain::Weather, text::HEAVY_RAIN_SHOWERS),
            Self::LightRainShowersAndThunder => {
                (Domain::Weather, text::LIGHT_RAIN_SHOWERS_AND_THUNDER)
            }
            Self::RainShowersAndThunder => (Domain::Weather, text::RAIN_SHOWERS_AND_THUNDER),
            Self::HeavyRainShowersAndThunder => {
                (Domain::Weather, text::HEAVY_RAIN_SHOWERS_AND_THUNDER)
            }
            Self::LightSleetShowers => (Domain::Weather, text::LIGHT_SLEET_SHOWERS),
            Self::SleetShowers => (Domain::Weather, text::SLEET_SHOWERS),
            Self::HeavySleetShowers => (Domain::Weather, text::HEAVY_SLEET_SHOWERS),
            Self::LightSleetShowersAndThunder => {
                (Domain::Weather, text::LIGHT_SLEET_SHOWERS_AND_THUNDER)
            }
            Self::SleetShowersAndThunder => (Domain::Weather, text::SLEET_SHOWERS_AND_THUNDER),
            Self::HeavySleetShowersAndThunder => {
                (Domain::Weather, text::HEAVY_SLEET_SHOWERS_AND_THUNDER)
            }
            Self::LightSnowShowers => (Domain::Weather, text::LIGHT_SNOW_SHOWERS),
            Self::SnowShowers => (Domain::Libgweather, text::SNOW_SHOWERS),
            Self::HeavySnowShowers => (Domain::Weather, text::HEAVY_SNOW_SHOWERS),
            Self::LightSnowShowersAndThunder => {
                (Domain::Weather, text::LIGHT_SNOW_SHOWERS_AND_THUNDER)
            }
            Self::SnowShowersAndThunder => (Domain::Weather, text::SNOW_SHOWERS_AND_THUNDER),
            Self::HeavySnowShowersAndThunder => {
                (Domain::Weather, text::HEAVY_SNOW_SHOWERS_AND_THUNDER)
            }
            Self::LightRain => (Domain::Libgweather, text::LIGHT_RAIN),
            Self::Rain => (Domain::Libgweather, text::RAIN),
            Self::HeavyRain => (Domain::Libgweather, text::HEAVY_RAIN),
            Self::LightRainAndThunder => (Domain::Weather, text::LIGHT_RAIN_AND_THUNDER),
            Self::RainAndThunder => (Domain::Weather, text::RAIN_AND_THUNDER),
            Self::HeavyRainAndThunder => (Domain::Weather, text::HEAVY_RAIN_AND_THUNDER),
            Self::LightSleet => (Domain::Weather, text::LIGHT_SLEET),
            Self::Sleet => (Domain::Weather, text::SLEET),
            Self::HeavySleet => (Domain::Weather, text::HEAVY_SLEET),
            Self::LightSleetAndThunder => (Domain::Weather, text::LIGHT_SLEET_AND_THUNDER),
            Self::SleetAndThunder => (Domain::Weather, text::SLEET_AND_THUNDER),
            Self::HeavySleetAndThunder => (Domain::Weather, text::HEAVY_SLEET_AND_THUNDER),
            Self::LightSnow => (Domain::Libgweather, text::LIGHT_SNOW),
            Self::Snow => (Domain::Libgweather, text::SNOW),
            Self::HeavySnow => (Domain::Libgweather, text::HEAVY_SNOW),
            Self::LightSnowAndThunder => (Domain::Weather, text::LIGHT_SNOW_AND_THUNDER),
            Self::SnowAndThunder => (Domain::Weather, text::SNOW_AND_THUNDER),
            Self::HeavySnowAndThunder => (Domain::Weather, text::HEAVY_SNOW_AND_THUNDER),
            Self::Fog => (Domain::Libgweather, text::FOG),
        }
    }

    /// The condition's text, in its catalogue.
    #[must_use]
    pub fn text(self) -> Text {
        let (domain, message) = self.message();
        Text::Message {
            domain,
            message,
            count: None,
            values: Vec::new(),
        }
    }
}

impl Variant {
    /// The suffix MET writes after the condition's name, without its `_`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Night => "night",
            Self::PolarTwilight => "polartwilight",
        }
    }
}

impl Icon {
    /// The icon's name without its size: Adwaita's symbolic icon is this
    /// with `-symbolic`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Clear => "weather-clear",
            Self::ClearNight => "weather-clear-night",
            Self::FewClouds => "weather-few-clouds",
            Self::FewCloudsNight => "weather-few-clouds-night",
            Self::Overcast => "weather-overcast",
            Self::Fog => "weather-fog",
            Self::ShowersScattered => "weather-showers-scattered",
            Self::Showers => "weather-showers",
            Self::Snow => "weather-snow",
            Self::Storm => "weather-storm",
        }
    }

    /// GNOME Weather's large picture, the current conditions'
    /// (`src/app/city.ts`).
    #[must_use]
    pub fn large(self) -> &'static str {
        match self {
            Self::Clear => "weather-clear-large",
            Self::ClearNight => "weather-clear-night-large",
            Self::FewClouds => "weather-few-clouds-large",
            Self::FewCloudsNight => "weather-few-clouds-night-large",
            Self::Overcast => "weather-overcast-large",
            Self::Fog => "weather-fog-large",
            Self::ShowersScattered => "weather-showers-scattered-large",
            Self::Showers => "weather-showers-large",
            Self::Snow => "weather-snow-large",
            Self::Storm => "weather-storm-large",
        }
    }

    /// GNOME Weather's small picture, an hour's and a day's
    /// (`src/app/hourlyForecast.ts:335`, `src/app/dailyForecast.ts:338`).
    #[must_use]
    pub fn small(self) -> &'static str {
        match self {
            Self::Clear => "weather-clear-small",
            Self::ClearNight => "weather-clear-night-small",
            Self::FewClouds => "weather-few-clouds-small",
            Self::FewCloudsNight => "weather-few-clouds-night-small",
            Self::Overcast => "weather-overcast-small",
            Self::Fog => "weather-fog-small",
            Self::ShowersScattered => "weather-showers-scattered-small",
            Self::Showers => "weather-showers-small",
            Self::Snow => "weather-snow-small",
            Self::Storm => "weather-storm-small",
        }
    }

    /// Adwaita's symbolic icon of the same picture: the search result's.
    #[must_use]
    pub fn symbolic(self) -> &'static str {
        match self {
            Self::Clear => "weather-clear-symbolic",
            Self::ClearNight => "weather-clear-night-symbolic",
            Self::FewClouds => "weather-few-clouds-symbolic",
            Self::FewCloudsNight => "weather-few-clouds-night-symbolic",
            Self::Overcast => "weather-overcast-symbolic",
            Self::Fog => "weather-fog-symbolic",
            Self::ShowersScattered => "weather-showers-scattered-symbolic",
            Self::Showers => "weather-showers-symbolic",
            Self::Snow => "weather-snow-symbolic",
            Self::Storm => "weather-storm-symbolic",
        }
    }
}

impl Symbol {
    /// The symbol of `condition` drawn as `variant`; none where the
    /// condition has variants and none is given, or has none and one is.
    #[must_use]
    pub fn new(condition: Condition, variant: Option<Variant>) -> Option<Self> {
        (condition.has_variants() == variant.is_some()).then_some(Self {
            drawn: Drawn::Known { condition, variant },
        })
    }

    /// The symbol's condition; none for an unknown symbol.
    #[must_use]
    pub fn condition(self) -> Option<Condition> {
        match self.drawn {
            Drawn::Known { condition, .. } => Some(condition),
            Drawn::Unknown(_) => None,
        }
    }

    /// The variant MET drew, where the condition has them; none for an
    /// unknown symbol, whose code alone says what it is.
    #[must_use]
    pub fn variant(self) -> Option<Variant> {
        match self.drawn {
            Drawn::Known { variant, .. } => variant,
            Drawn::Unknown(_) => None,
        }
    }

    /// The code MET writes: `partlycloudy_night`, `rain`, and an unknown
    /// symbol's as it came.
    #[must_use]
    pub fn code(self) -> String {
        match self.drawn {
            Drawn::Known {
                condition,
                variant: Some(variant),
            } => format!("{}_{}", condition.word(), variant.word()),
            Drawn::Known {
                condition,
                variant: None,
            } => condition.word().to_owned(),
            Drawn::Unknown(code) => code.as_str().to_owned(),
        }
    }

    /// What falls: the condition's precipitation; none for an unknown
    /// symbol, which says nothing of it.
    #[must_use]
    pub fn precipitation(self) -> Option<Precipitation> {
        self.condition().and_then(Condition::precipitation)
    }

    /// How severe the symbol is, for choosing the one that stands for
    /// several: its condition's rank, and 0, below every condition, for an
    /// unknown symbol.
    #[must_use]
    pub fn severity(self) -> u8 {
        self.condition().map_or(0, Condition::severity)
    }

    /// The symbol's picture: by day the condition's, by night and in polar
    /// twilight the night picture of the clear and the few-clouds sky; for
    /// an unknown symbol the plain cloud.
    #[must_use]
    pub fn icon(self) -> Icon {
        let (condition, variant) = match self.drawn {
            Drawn::Known { condition, variant } => (condition, variant),
            Drawn::Unknown(_) => return Icon::Overcast,
        };
        let lit = !matches!(variant, Some(Variant::Night | Variant::PolarTwilight));
        match condition {
            Condition::ClearSky if lit => Icon::Clear,
            Condition::ClearSky => Icon::ClearNight,
            Condition::Fair | Condition::PartlyCloudy if lit => Icon::FewClouds,
            Condition::Fair | Condition::PartlyCloudy => Icon::FewCloudsNight,
            Condition::Cloudy => Icon::Overcast,
            Condition::Fog => Icon::Fog,
            other => match other.precipitation() {
                Some(Precipitation { thunder: true, .. }) => Icon::Storm,
                Some(Precipitation {
                    kind: Kind::Snow, ..
                }) => Icon::Snow,
                Some(Precipitation { showers: true, .. }) => Icon::ShowersScattered,
                _ => Icon::Showers,
            },
        }
    }

    /// The symbol's text: its condition's, and libgweather's "Unknown" of
    /// the sky for an unknown symbol.
    #[must_use]
    pub fn text(self) -> Text {
        match self.condition() {
            Some(condition) => condition.text(),
            None => Text::libgweather(text::UNKNOWN, Vec::new()),
        }
    }
}

impl FromStr for Symbol {
    type Err = Malformed;

    /// A code of a symbol's form read: a condition's name, with `_day`,
    /// `_night` or `_polartwilight` exactly where the condition has
    /// variants; any other code of the form as an unknown symbol.
    fn from_str(code: &str) -> Result<Self, Self::Err> {
        if !well_formed(code) {
            return Err(Malformed {
                code: code.chars().take(LONGEST).collect(),
            });
        }
        Ok(known(code).unwrap_or(Self {
            drawn: Drawn::Unknown(Code::of(code)),
        }))
    }
}

/// The symbol of MET's `code` names; none where it names none.
fn known(code: &str) -> Option<Symbol> {
    let (name, variant) = match code.split_once('_') {
        Some((name, suffix)) => {
            let variant = [Variant::Day, Variant::Night, Variant::PolarTwilight]
                .into_iter()
                .find(|variant| variant.word() == suffix)?;
            (name, Some(variant))
        }
        None => (code, None),
    };
    Condition::ALL
        .into_iter()
        .find(|condition| condition.word() == name)
        .and_then(|condition| Symbol::new(condition, variant))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{
        Condition, Domain, Icon, Intensity, Kind, Malformed, Precipitation, Symbol, Variant,
    };
    use crate::text;

    #[test]
    fn every_code_of_met_s_reads_and_is_written_back() {
        let mut codes = HashSet::new();
        for condition in Condition::ALL {
            let variants: Vec<Option<Variant>> = if condition.has_variants() {
                vec![
                    Some(Variant::Day),
                    Some(Variant::Night),
                    Some(Variant::PolarTwilight),
                ]
            } else {
                vec![None]
            };
            for variant in variants {
                let symbol = Symbol::new(condition, variant).expect("a symbol of MET's");
                let code = symbol.code();
                assert_eq!(code.parse::<Symbol>(), Ok(symbol), "{code}");
                assert_eq!(
                    (symbol.condition(), symbol.variant()),
                    (Some(condition), variant)
                );
                assert_eq!(symbol.severity(), condition.severity());
                assert_eq!(symbol.precipitation(), condition.precipitation());
                codes.insert(code);
            }
        }
        assert_eq!(codes.len(), 21 * 3 + 20, "MET's 83 codes");
        assert_eq!(
            Condition::ALL.iter().filter(|c| c.has_variants()).count(),
            21
        );
    }

    #[test]
    fn met_s_two_odd_spellings_are_kept() {
        assert_eq!(
            "lightssleetshowersandthunder_day"
                .parse::<Symbol>()
                .map(Symbol::condition),
            Ok(Some(Condition::LightSleetShowersAndThunder))
        );
        assert_eq!(
            "lightssnowshowersandthunder_night"
                .parse::<Symbol>()
                .map(Symbol::condition),
            Ok(Some(Condition::LightSnowShowersAndThunder))
        );
        assert_eq!(
            "lightsleetshowersandthunder_day"
                .parse::<Symbol>()
                .map(Symbol::condition),
            Ok(None),
            "the regular spelling is none of MET's"
        );
    }

    #[test]
    fn a_code_of_the_form_that_is_not_met_s_reads_as_unknown() {
        for code in [
            "clearsky",
            "cloudy_day",
            "rain_night",
            "clearsky_dusk",
            "sunny",
            "sandstorm_polartwilight",
            "clearsky_day_night",
            "x_y_z",
            "lightsleetshowersandthunder_day",
        ] {
            let symbol = code.parse::<Symbol>().expect("a symbol's form");
            assert_eq!(symbol.code(), code, "{code}");
            assert_eq!(
                (symbol.condition(), symbol.variant(), symbol.precipitation()),
                (None, None, None),
                "{code}"
            );
            assert_eq!(symbol.severity(), 0, "{code}");
            assert_eq!(symbol.icon(), Icon::Overcast, "{code}");
            assert_eq!(symbol.text().to_string(), "Unknown");
            assert_eq!(
                symbol.text(),
                text::Text::libgweather(text::UNKNOWN, Vec::new())
            );
            assert_eq!(
                format!("{symbol:?}"),
                format!("Symbol {{ drawn: Unknown({code:?}) }}")
            );
        }
        let longest = "a".repeat(super::LONGEST);
        assert_eq!(longest.parse::<Symbol>().map(Symbol::code), Ok(longest));
        assert_ne!("sunny".parse::<Symbol>(), "sunnier".parse::<Symbol>());
        assert!(
            Condition::ALL
                .iter()
                .all(|condition| condition.severity() > 0),
            "every condition is more severe than an unknown symbol"
        );
    }

    #[test]
    fn a_code_of_no_symbol_s_form_is_refused() {
        for code in [
            "",
            "_day",
            "clearsky_",
            "clearsky__day",
            "Cloudy",
            "rain ",
            "rain-showers",
            "rain2",
            "regn\u{e6}",
        ] {
            assert_eq!(
                code.parse::<Symbol>(),
                Err(Malformed {
                    code: code.to_owned()
                }),
                "{code:?}"
            );
            assert!(!super::well_formed(code), "{code:?}");
        }
        let long = "x".repeat(100);
        let refused = long.parse::<Symbol>().expect_err("too long");
        assert_eq!(refused.code.len(), super::LONGEST);
        assert_eq!(
            refused.to_string(),
            format!("{:?} is no symbol's form", "x".repeat(super::LONGEST))
        );
        assert!(Symbol::new(Condition::Cloudy, Some(Variant::Day)).is_none());
        assert!(Symbol::new(Condition::Fair, None).is_none());
    }

    #[test]
    fn sleet_showers_and_thunder_are_told_apart() {
        let read = |code: &str| code.parse::<Symbol>().expect("MET's").precipitation();
        assert_eq!(
            read("sleet"),
            Some(Precipitation {
                kind: Kind::Sleet,
                intensity: Intensity::Moderate,
                showers: false,
                thunder: false
            })
        );
        assert_eq!(
            read("heavysnowshowersandthunder_day"),
            Some(Precipitation {
                kind: Kind::Snow,
                intensity: Intensity::Heavy,
                showers: true,
                thunder: true
            })
        );
        assert_eq!(
            read("lightrain").map(|p| p.intensity),
            Some(Intensity::Light)
        );
        assert_eq!(read("fog"), None);
        let texts: HashSet<String> = Condition::ALL
            .iter()
            .map(|condition| condition.text().to_string())
            .collect();
        assert_eq!(texts.len(), 41, "every condition has a text of its own");
    }

    #[test]
    fn a_text_is_libgweather_s_only_where_it_says_the_same() {
        assert_eq!(
            Condition::ClearSky.message(),
            (Domain::Libgweather, text::CLEAR_SKY)
        );
        assert_eq!(Condition::Rain.message(), (Domain::Libgweather, text::RAIN));
        assert_eq!(Condition::Fog.message(), (Domain::Libgweather, text::FOG));
        assert_eq!(Condition::Sleet.message(), (Domain::Weather, text::SLEET));
        assert_eq!(Condition::Fair.message(), (Domain::Weather, text::FAIR));
        assert_eq!(Condition::Fair.text().to_string(), "Fair");
        let borrowed = text::borrowed();
        let own = text::new_in_the_port();
        for condition in Condition::ALL {
            let (domain, message) = condition.message();
            let listed = if domain == Domain::Libgweather {
                &borrowed
            } else {
                &own
            };
            assert_ne!(domain, Domain::Places, "no condition is a place");
            assert!(listed.contains(&message), "{message:?}");
        }
        assert_eq!(
            Condition::ALL
                .iter()
                .filter(|condition| condition.message().0 == Domain::Libgweather)
                .count(),
            10
        );
    }

    #[test]
    fn every_condition_has_a_severity_of_its_own() {
        let ranks: HashSet<u8> = Condition::ALL.iter().map(|c| c.severity()).collect();
        assert_eq!(ranks.len(), 41);
        assert!(Condition::Fog.severity() > Condition::Cloudy.severity());
        assert!(Condition::LightRainShowers.severity() > Condition::Fog.severity());
        assert!(Condition::LightRainAndThunder.severity() > Condition::HeavySnow.severity());
        assert!(Condition::Rain.severity() > Condition::RainShowers.severity());
        assert!(Condition::Snow.severity() > Condition::Sleet.severity());
        assert!(Condition::HeavyRain.severity() > Condition::Snow.severity());
    }

    #[test]
    fn a_symbol_s_icon_is_gnome_weather_s_picture() {
        let icon = |code: &str| code.parse::<Symbol>().expect("MET's").icon();
        let rows = [
            ("clearsky_day", Icon::Clear, "weather-clear"),
            ("clearsky_night", Icon::ClearNight, "weather-clear-night"),
            (
                "clearsky_polartwilight",
                Icon::ClearNight,
                "weather-clear-night",
            ),
            ("fair_day", Icon::FewClouds, "weather-few-clouds"),
            (
                "partlycloudy_night",
                Icon::FewCloudsNight,
                "weather-few-clouds-night",
            ),
            ("cloudy", Icon::Overcast, "weather-overcast"),
            ("fog", Icon::Fog, "weather-fog"),
            (
                "rainshowers_day",
                Icon::ShowersScattered,
                "weather-showers-scattered",
            ),
            ("sleet", Icon::Showers, "weather-showers"),
            ("lightsnowshowers_night", Icon::Snow, "weather-snow"),
            ("rainandthunder", Icon::Storm, "weather-storm"),
        ];
        for (code, expected, word) in rows {
            assert_eq!(icon(code), expected, "{code}");
            assert_eq!(expected.word(), word);
            assert_eq!(expected.large(), format!("{word}-large"));
            assert_eq!(expected.small(), format!("{word}-small"));
            assert_eq!(expected.symbolic(), format!("{word}-symbolic"));
        }
        for icon in [Icon::Clear, Icon::Snow, Icon::Storm, Icon::Overcast] {
            assert!(icon.large().starts_with(icon.word()));
        }
        assert_eq!(
            "heavyrain"
                .parse::<Symbol>()
                .map(|symbol| symbol.text().to_string()),
            Ok("Heavy rain".to_owned())
        );
    }
}
