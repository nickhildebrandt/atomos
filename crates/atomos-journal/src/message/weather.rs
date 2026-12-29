// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-weather, the Weather of the atomos Desktop
//! (decision 0206): its entry of the shell's date menu, its table of
//! places, the places its person keeps, the forecasts it is given and the
//! current location. What it says as every app does -- its translations,
//! its icons, its settings, its search provider -- is
//! [`super::desktop`]'s.

use super::declaration::messages;

messages! {
    /// The Weather's entry of the shell's date menu could not be served.
    WEATHER_DATE_MENU_NOT_SERVED = {
        id: "weather-date-menu-not-served",
        message_id: 0x43d4_16a1_8b4b_4d45_92ca_449e_e2e8_8a10,
        kind: Operational,
        category: Reliability,
        title: "The Weather's entry of the date menu could not be served",
        explanation: "The Weather serves its entry of the shell's date menu -- \
                      the weather of the place shown, beside the calendar -- \
                      as an object on the session bus as it starts. The object \
                      could not be registered, for the reason the entry says, \
                      and the date menu shows no weather until the Weather \
                      starts again; the app itself works.",
        remedy: "Start the Weather again. Where the entry says the object is \
                 already served, another instance of the Weather holds it: \
                 end that one first.",
        finding: None,
    };

    /// A change of the Weather's date-menu entry could not be signalled to
    /// the shell.
    WEATHER_DATE_MENU_NOT_UPDATED = {
        id: "weather-date-menu-not-updated",
        message_id: 0xd48c_1ac2_4a44_4e0c_97c6_cde5_4595_ceab,
        kind: Operational,
        category: Reliability,
        title: "A change of the Weather's date-menu entry could not be signalled",
        explanation: "The Weather tells the shell by a signal on the session \
                      bus each time its entry of the date menu changes. The \
                      signal could not be sent, for the reason the entry says: \
                      the date menu shows the entry as it was until it asks \
                      for the entries again, which it is answered with the \
                      new one.",
        remedy: "Nothing, where it happens once: the next change is signalled \
                 again. Where it stays, the session bus is in trouble: read \
                 its entries.",
        finding: None,
    };

    /// The table of places the Weather is built with could not be read.
    WEATHER_PLACES_UNREAD = {
        id: "weather-places-unread",
        message_id: 0xf95e_16ca_098c_4830_bb34_4cf8_ac87_d5e5,
        kind: Operational,
        category: Reliability,
        title: "The Weather's table of places could not be read",
        explanation: "The Weather carries the table of the world's places -- \
                      their names, positions and time zones -- built into the \
                      program, and reads it the first time a place is looked \
                      up. It did not read, for the reason the entry says: no \
                      place can be found, added or shown, and the forecasts of \
                      the places kept are not asked for. The table is checked \
                      when atomos is built, so this is a defect.",
        remedy: "Report the entry as a defect of atomos, with the version of \
                 the image; an update that mends the program mends it.",
        finding: None,
    };

    /// Places of the Weather's setting were dropped or merged as it was
    /// read.
    WEATHER_KEPT_PLACES_MENDED = {
        id: "weather-kept-places-mended",
        message_id: 0xb635_889a_5327_45eb_9202_1e0c_5623_c0ad,
        kind: Operational,
        category: Reliability,
        title: "Places kept in the Weather's setting were dropped or merged",
        explanation: "The Weather keeps its person's places in the setting \
                      places, each by the identifier of the table of places. \
                      As it read the setting, it found identifiers the table \
                      does not know, identifiers held twice, or more places \
                      than may be kept -- the entry says which, and names them \
                      -- and kept each known place once, up to the limit. The \
                      setting is written so the next time the places change. \
                      A setting written by the Weather holds none of these; \
                      one written by hand, or by an older table, may.",
        remedy: "Nothing, unless a place the person kept is missing: add it \
                 again by its name.",
        finding: None,
    };

    /// A place the person chose could not be kept.
    WEATHER_PLACE_NOT_KEPT = {
        id: "weather-place-not-kept",
        message_id: 0x7bbd_c51b_767f_43df_9b50_e61f_7b96_94f5,
        kind: Operational,
        category: Reliability,
        title: "A place could not be added to the Weather's places",
        explanation: "The person chose a place to keep, and it was not added, \
                      for the reason the entry says: the identifier it came \
                      with names no place of the table with a position -- a \
                      search result or a link of another program's that the \
                      table does not hold -- or the table of places could not \
                      be read. The places kept are as they were.",
        remedy: "Choose the place again from the Weather's own search. Where \
                 the entry names a place the search offered, report it as a \
                 defect of atomos.",
        finding: None,
    };

    /// No forecast came from the forecast service for the place shown.
    WEATHER_FORECAST_NOT_RECEIVED = {
        id: "weather-forecast-not-received",
        message_id: 0x1548_cf5b_6360_430c_b8bb_2c8c_5f42_ac5c,
        kind: Operational,
        category: Reliability,
        title: "The Weather was given no forecast",
        explanation: "The Weather asks the machine's forecast service, \
                      atomos-forecasts, for the forecast of the place it \
                      shows, and was given none, for the reason the entry \
                      says: the service could not be reached or answered in \
                      time, or answered that it could not fetch one. The \
                      window says so, shows what it held before where it held \
                      something, and asks again after a while that grows.",
        remedy: "Read the entries of atomos-forecasts at the same time: they \
                 say why MET Norway could not be asked. Where the service \
                 could not be reached, see whether atomos-forecasts.socket is \
                 active.",
        finding: None,
    };

    /// A forecast was not shown: the place's time zone is not known.
    WEATHER_FORECAST_NOT_PLACED = {
        id: "weather-forecast-not-placed",
        message_id: 0x90d0_fa40_445e_40e2_9d0a_abc6_28a1_a16e,
        kind: Operational,
        category: Reliability,
        title: "A forecast is not shown: its place's time zone is not known",
        explanation: "The Weather shows a forecast's hours and days in the time \
                      zone of its place, and the place's zone is not in the \
                      system's time zone database, or the machine's own zone \
                      -- the current location's -- could not be read; the entry \
                      names the place and why. Its forecast is not shown, as \
                      the Clocks show such a place by its name alone, rather \
                      than hours placed in a zone that is not the place's.",
        remedy: "Where the place's zone is missing, update the machine, whose \
                 time zone database is too old for it; where the machine's \
                 own zone could not be read, set the machine's time zone in \
                 the Settings.",
        finding: None,
    };

    /// The current location could not be had from the location portal.
    WEATHER_LOCATION_UNKNOWN = {
        id: "weather-location-unknown",
        message_id: 0x0388_433b_3cad_4074_b7cd_4ab6_61e3_561e,
        kind: Operational,
        category: Reliability,
        title: "The Weather was told no current location",
        explanation: "The Weather shows the weather where the machine is when \
                      its person turned the current location on, and asks the \
                      location portal for it. None came, for the reason the \
                      entry says: the person did not grant it, the project \
                      chose no way to locate the machine, or the portal could \
                      not be reached. The Weather shows the places kept \
                      instead.",
        remedy: "Where the person wants the current location, see that the \
                 Weather is granted it and read the entries of \
                 atomos-location, which say why the machine was not located; \
                 otherwise add the place by its name.",
        finding: None,
    };
}
