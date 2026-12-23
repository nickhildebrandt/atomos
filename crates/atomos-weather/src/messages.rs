// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as GNOME
//! Weather 50.0 wrote it (`src/app/*.ts`) or as the port adds it, and the
//! one way a message is translated: looked up in its domain, then filled.
//!
//! A message is the desktop's one [`Message`] (CONTRIBUTING §5d rule 28):
//! its context, its identifier and its plural form, so that the program's
//! messages, the engine's and the kit's are looked up, listed and held to
//! the translation template alike. The messages of the interface
//! definitions are in `data/ui/`, and the engine's in its own listing
//! ([`atomos_weather_model::text::messages`]). The engine's texts name
//! their domain: the app's own, libgweather's -- whose condition and unit
//! texts upstream showed, and whose translations apply -- or libgweather's
//! places ([`atomos_weather_model::text::Domain`]).

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;
use atomos_places::Name;
use atomos_weather_model::forecast::{self, Cause};
use atomos_weather_model::text::{Domain, Text};

use crate::forecasts;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-weather";

/// The program's name.
pub const WEATHER: Message = Message::new("Weather");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message = Message::new("Show weather conditions and forecast");
/// The primary menu's item that shows the about dialog.
pub const ABOUT: Label = Label::new("_About Weather");

/// The desktop entry's keywords, which the search provider matches as
/// well, each ended by a semicolon, as the entry writes them.
pub const KEYWORDS: Message = Message::new("Weather;Forecast;");

/// The option `--version`.
pub const OPTION_VERSION: Message = Message::new("Print version information and exit");

/// What the about dialog says of the forecasts' source, MET Norway, `%s`
/// its licence's text on the machine (CC BY 4.0's attribution, decision
/// 0206 point 6).
pub const SOURCE_NOTICE: Message = Message::new(
    "Weather data from MET Norway (the Norwegian Meteorological Institute), licensed under the <a href=\"%s\">Creative Commons Attribution 4.0 International</a> licence.",
);

/// The shortcuts dialog's section of every key.
pub const SECTION_GENERAL: Message = Message::new("General");
/// The help's shortcut.
pub const SHORTCUT_HELP: Label = Label::new("Show Help");
/// The main menu's shortcut.
pub const SHORTCUT_MENU: Label = Label::new("Open Menu");
/// The shortcuts dialog's own shortcut.
pub const SHORTCUT_SHORTCUTS: Label = Label::new("Keyboard Shortcuts");
/// Closing the window's shortcut.
pub const SHORTCUT_CLOSE: Label = Label::new("Close Window");
/// Quitting's shortcut.
pub const SHORTCUT_QUIT: Label = Label::new("Quit");
/// Refreshing's shortcut: upstream's Refresh button's tooltip.
pub const REFRESH: Label = Label::new("Refresh");
/// The places search's shortcut: upstream's search entry's placeholder.
pub const SEARCH_CITY: Label = Label::new("Search for a city");

/// The banner where the forecast service cannot be reached.
pub const NO_SERVICE: Message =
    Message::new("The forecast service is not running, and no forecast can be shown");
/// The banner where the forecast service took a call and did not answer
/// it in time, or answered nothing that could be read as an answer.
pub const NO_ANSWER: Message =
    Message::new("The forecast service did not answer. Try again later.");
/// The banner where the service could fetch nothing for want of a network.
pub const NO_NETWORK: Message =
    Message::new("No forecast could be fetched. Check the network connection.");
/// The banner where MET Norway throttled or refused the machine.
pub const REFUSED: Message =
    Message::new("MET Norway is not answering this computer for now. Try again later.");
/// The banner where the forecast fetched, or the service's answer, could
/// not be read.
pub const UNREADABLE: Message = Message::new("The forecast received could not be read");
/// The banner where the service serves, or has fetched, as much as it
/// holds.
pub const TOO_MANY: Message = Message::new("Too many forecasts were asked for. Try again later.");

/// The banner where the forecast service could not read or keep its own
/// state, and so gives nothing for a while.
pub const NOT_WORKING: Message =
    Message::new("The forecast service is not working for now. Try again later.");

/// The banner over a forecast that is no longer current.
pub const STALE: Message =
    Message::new("This forecast is out of date: no newer one could be fetched");

/// The sunrise and the sunset on a day the sun does not set.
pub const POLAR_DAY: Message = Message::new("Polar day");
/// The sunrise and the sunset on a day the sun does not rise.
pub const POLAR_NIGHT: Message = Message::new("Polar night");

/// What a day's row says to a screen reader: `%1$s` its date, `%2$s` its
/// condition, `%3$s` its low and `%4$s` its high.
pub const DAY_DESCRIPTION: Message = Message::new("%1$s: %2$s, low %3$s, high %4$s");
/// What a day's row without a condition says to a screen reader: `%1$s`
/// its date, `%2$s` its low and `%3$s` its high.
pub const DAY_RANGE_DESCRIPTION: Message = Message::new("%1$s: low %2$s, high %3$s");

/// The name of a place's remove button, `%s` the place's name.
pub const REMOVE_NAMED: Message = Message::new("Remove %s");

/// The toast where a place is added to as many as may be kept.
pub const PLACES_FULL: Message = Message::new("No more places can be kept. Remove one first.");

/// The hourly graph's name to the accessibility tree (upstream's
/// accessible name of its hourly box).
pub const HOURLY_FORECAST: Message = Message::new("Hourly Forecast");

/// The places popover's row of the current location.
pub const CURRENT_LOCATION: Message = Message::new("Current Location");
/// The current location's row while the portal is asked.
pub const LOCATING: Message = Message::new("Finding the location\u{2026}");
/// The current location's row where no position can be had.
pub const NOT_AVAILABLE: Message = Message::new("Not available on this computer");

/// The welcome page's offer of the city of the system's zone, `%s` the
/// city's name and its country.
pub const OFFER: Message = Message::new("Show Weather for %s");

/// A place's name and its country: in its own context, since upstream's
/// `%s, %s` of the same domain is a condition and a temperature
/// ([`atomos_weather_model::text::SUMMARY`]).
pub const NAME_AND_COUNTRY: Message = Message::in_context("a place and its country", "%s, %s");

/// The banner's sentence for why no forecast came.
#[must_use]
pub fn failure(error: &forecasts::Error) -> Message {
    match error {
        forecasts::Error::Unreachable { .. } => NO_SERVICE,
        forecasts::Error::Unanswered { .. } => NO_ANSWER,
        forecasts::Error::Answered(answered) => match answered {
            forecast::Error::NotHeld
            | forecast::Error::Unavailable {
                cause: Cause::Network,
            } => NO_NETWORK,
            forecast::Error::Unavailable {
                cause: Cause::Throttled | Cause::Refused,
            } => REFUSED,
            forecast::Error::TooMany => TOO_MANY,
            forecast::Error::Unavailable {
                cause: Cause::State,
            } => NOT_WORKING,
            forecast::Error::Unavailable {
                cause: Cause::Malformed,
            }
            | forecast::Error::Undeclared { .. }
            | forecast::Error::Malformed { .. } => UNREADABLE,
        },
        forecasts::Error::Panicked => UNREADABLE,
    }
}

/// Every label of the program's own -- a button's, a dialog's response,
/// a menu's entry, a toast's or a banner's button -- marked so in its
/// translations, whose catalogues end it in no ellipsis in any language
/// (the desktop's rulebook, R23.6); the shortcuts' names are
/// [`crate::application::PROGRAM`]'s.
pub const LABELS: [Label; 1] = [ABOUT];

/// Every message of the program's own code, in the order the template
/// lists them.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        WEATHER,
        SUMMARY,
        ABOUT.message(),
        KEYWORDS,
        OPTION_VERSION,
        SOURCE_NOTICE,
        SECTION_GENERAL,
        SHORTCUT_HELP.message(),
        SHORTCUT_MENU.message(),
        SHORTCUT_SHORTCUTS.message(),
        SHORTCUT_CLOSE.message(),
        SHORTCUT_QUIT.message(),
        REFRESH.message(),
        SEARCH_CITY.message(),
        NO_SERVICE,
        NO_ANSWER,
        NO_NETWORK,
        REFUSED,
        UNREADABLE,
        TOO_MANY,
        NOT_WORKING,
        STALE,
        POLAR_DAY,
        POLAR_NIGHT,
        DAY_DESCRIPTION,
        DAY_RANGE_DESCRIPTION,
        REMOVE_NAMED,
        PLACES_FULL,
        HOURLY_FORECAST,
        CURRENT_LOCATION,
        LOCATING,
        NOT_AVAILABLE,
        OFFER,
        NAME_AND_COUNTRY,
    ]
}

/// What a message stands for, said to its translator in the template, for
/// the program's messages that have placeholders or a form to keep.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        SOURCE_NOTICE => Some(
            "Translators: shown in the about dialog's legal notices; %s is the address of the licence's text on the computer. Keep the link's markup.",
        ),
        KEYWORDS => Some(
            "Translators: Search terms to find this application. Do NOT translate or localize the semicolons! The list MUST also end with a semicolon!",
        ),
        OFFER => Some(
            "Translators: a button of the welcome page; %s is a city and its country, such as \"Berlin, Germany\".",
        ),
        DAY_DESCRIPTION => Some(
            "Translators: what a screen reader says of a day of the daily forecast; %1$s is its date, such as \"Dec 21\", %2$s its weather, such as \"Cloudy\", %3$s and %4$s its lowest and highest temperature, such as \"2\u{b0}\".",
        ),
        DAY_RANGE_DESCRIPTION => Some(
            "Translators: what a screen reader says of a day of the daily forecast without its weather; %1$s is its date, %2$s and %3$s its lowest and highest temperature.",
        ),
        REMOVE_NAMED => Some(
            "Translators: the name of a button that removes a place from the places kept; %s is the place's name, such as \"Berlin\".",
        ),
        POLAR_DAY | POLAR_NIGHT => Some(
            "Translators: shown as the sunrise and the sunset of a day on which the sun does not set, or does not rise.",
        ),
        NAME_AND_COUNTRY => Some(
            "Translators: a place's name followed by its country, such as \"Berlin, Germany\".",
        ),
        _ => None,
    }
}

/// A message of the program's domain without values, in the user's
/// language.
#[must_use]
pub fn translated(message: Message) -> String {
    text(&Text::of(message))
}

/// A text in the user's language: each message looked up in its domain --
/// by its context, or by its count where it is a plural -- and its values
/// filled in after their own lookup.
#[must_use]
pub fn text(text: &Text) -> String {
    text.translated(&lookup)
}

/// A message's translation in `domain`, the form of `count` where it is a
/// plural.
fn lookup(domain: Domain, message: &Message, count: Option<u64>) -> String {
    match count {
        Some(count) => translation::counted(domain.word(), message, count),
        None => translation::message(domain.word(), message),
    }
}

/// A place's name in the user's language, from libgweather's own catalogue
/// by the context and identifier libgweather looks it up with; English
/// where the catalogue is not installed or does not translate it.
#[must_use]
pub fn place_name(name: &Name) -> String {
    match name.context {
        Some(context) => translation::in_context(atomos_places::DOMAIN, context, name.english),
        None => translation::text(atomos_places::DOMAIN, name.english),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_places::Name;
    use atomos_varlink::connection;
    use atomos_weather_model::forecast::{self, Cause, Fault};
    use atomos_weather_model::text::Text;

    use super::{
        NO_ANSWER, NO_NETWORK, NO_SERVICE, NOT_WORKING, OFFER, REFUSED, SUMMARY, TOO_MANY,
        UNREADABLE, all, failure, note, place_name, text, translated,
    };
    use crate::forecasts::Error;

    #[test]
    fn every_failure_has_its_sentence() {
        let answered = |error| failure(&Error::Answered(error));
        let unavailable = |cause| answered(forecast::Error::Unavailable { cause });
        assert_eq!(
            failure(&Error::Unreachable {
                path: PathBuf::from("/nowhere"),
                source: connection::Error::Ended,
            }),
            NO_SERVICE
        );
        assert_eq!(
            failure(&Error::Unanswered {
                method: "Forecast",
                source: connection::Error::Ended,
            }),
            NO_ANSWER
        );
        assert_eq!(failure(&Error::Panicked), UNREADABLE);
        assert_eq!(answered(forecast::Error::NotHeld), NO_NETWORK);
        assert_eq!(unavailable(Cause::Network), NO_NETWORK);
        assert_eq!(unavailable(Cause::Throttled), REFUSED);
        assert_eq!(unavailable(Cause::Refused), REFUSED);
        assert_eq!(unavailable(Cause::Malformed), UNREADABLE);
        assert_eq!(unavailable(Cause::State), NOT_WORKING);
        assert_eq!(answered(forecast::Error::TooMany), TOO_MANY);
        assert_eq!(
            answered(forecast::Error::Undeclared {
                error: "org.varlink.service.MethodNotFound".to_owned(),
            }),
            UNREADABLE
        );
        assert_eq!(
            answered(forecast::Error::Malformed {
                at: "forecast".to_owned(),
                fault: Fault::Missing,
            }),
            UNREADABLE
        );
    }

    #[test]
    fn every_message_is_listed_once() {
        let messages = all();
        for (position, message) in messages.iter().enumerate() {
            assert!(
                !messages[..position].contains(message),
                "{message:?} is listed twice"
            );
        }
        assert!(note(OFFER).is_some());
        assert_eq!(note(SUMMARY), None);
    }

    #[test]
    fn an_untranslated_message_reads_as_written() {
        assert_eq!(translated(SUMMARY), "Show weather conditions and forecast");
        assert_eq!(
            text(&Text::counted(
                atomos_gettext::Message::counted("%d hour", "%d hours"),
                2,
                vec![Text::literal("2")]
            )),
            "2 hours"
        );
        let name = Name {
            english: "Berlin",
            context: None,
        };
        assert_eq!(place_name(&name), "Berlin");
        let named = Name {
            english: "Victoria",
            context: Some("City in British Columbia, Canada"),
        };
        assert_eq!(place_name(&named), "Victoria");
    }
}
