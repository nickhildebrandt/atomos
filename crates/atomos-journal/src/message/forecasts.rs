// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-forecasts, the forecasts service (decision 0206):
//! its start, the connections it turns away, the cache and the state it
//! keeps, and each request of MET Norway's and its outcome. No entry names
//! a cell, a position or a user: the journal is no history of the places
//! asked for. Its serving loop's failures to accept are said as every
//! program's are: [`super::journal::CONNECTION_NOT_ACCEPTED`] and
//! [`super::journal::ACCEPTING_AGAIN`].

use super::declaration::messages;

messages! {
    /// The service could not start serving its socket.
    FORECASTS_SERVICE_NOT_STARTED = {
        id: "forecasts-service-not-started",
        message_id: 0x7a64_f709_4a22_4093_ac10_fad2_8e78_cc86,
        kind: Operational,
        category: Reliability,
        title: "The forecasts service could not start",
        explanation: "atomos-forecasts is started by systemd for its socket, \
                      atomos-forecasts.socket, with the cache directory systemd \
                      makes for it, asks systemd's user database for the \
                      machine's accounts, whose persons it holds forecasts \
                      for; its command line takes no word of its own (a word \
                      it does not know is command-line-refused). It ended at \
                      once, for the reason the entry says: systemd handed it \
                      no socket or named no cache directory, or the user \
                      database did not answer -- read as none, the accounts \
                      would take every person's forecasts away. No forecast \
                      is answered until it starts.",
        remedy: "Where a person started it by hand, nothing: it is started by \
                 its socket. Otherwise read the cause; a unit that hands it no \
                 socket or no cache directory is a fault of the version, and \
                 a user database that does not answer is mended as \
                 user-database-not-answering says.",
        finding: None,
    };

    /// A connection was answered `TooMany` and closed: its caller could not
    /// be named, or no thread could be started for it.
    FORECASTS_CONNECTION_TURNED_AWAY = {
        id: "forecasts-connection-turned-away",
        message_id: 0xa76c_6ea8_a508_42dd_b0ca_2387_e956_dadf,
        kind: Operational,
        category: Reliability,
        title: "A connection to the forecasts service was turned away",
        explanation: "The forecasts service answers each connection on a \
                      thread of its own, for the user the kernel names as its \
                      peer. A connection was answered TooMany and closed, for \
                      the reason the entry says: the kernel could not name \
                      its caller, or no thread could be started for it. The \
                      program that connected may ask again.",
        remedy: "Where no thread could be started, the machine is short of \
                 memory or of processes: see what holds them. Where a caller \
                 could not be named, read the cause.",
        finding: None,
    };

    /// The start's sweep took forecasts no longer needed away.
    FORECASTS_SWEPT = {
        id: "forecasts-swept",
        message_id: 0x0336_3ca7_f051_409e_8ad1_d996_ff0e_3aa2,
        kind: Operational,
        category: Reliability,
        title: "Forecasts no longer needed were taken away",
        explanation: "Each start of the forecasts service sweeps its cache \
                      before it answers anything, so that nothing of a person \
                      outlives its need: a forecast its person last asked for \
                      a day ago or longer is taken away, and so are the \
                      forecasts of an account the machine no longer has. The \
                      entry says how many files or directories went, and \
                      names neither a person nor a place.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The start's sweep of the cache failed, whole or in part.
    FORECASTS_CACHE_NOT_SWEPT = {
        id: "forecasts-cache-not-swept",
        message_id: 0x35d3_51f1_c1f9_43ca_9bc0_2266_7a0a_3f06,
        kind: Operational,
        category: Reliability,
        title: "The forecasts service could not sweep its cache",
        explanation: "Each start of the forecasts service sweeps its cache, \
                      taking away what no person needs any more. The cache \
                      directory, or an entry of it, could not be read or \
                      taken away, for the reason the entry says: what it \
                      holds stays until a later start sweeps it. The service \
                      serves on.",
        remedy: "See that /var/cache/atomos-forecasts and what is in it \
                 belong to the service's user and can be written; remove an \
                 entry the service did not make while it is stopped.",
        finding: None,
    };

    /// The state kept did not read, so that MET is asked nothing for an
    /// hour.
    FORECASTS_STATE_UNREAD = {
        id: "forecasts-state-unread",
        message_id: 0x02fd_476f_44b6_446f_b9f7_3ca9_1801_317f,
        kind: Operational,
        category: Reliability,
        title: "The forecasts service's state could not be read",
        explanation: "The forecasts service keeps what its limits are judged \
                      by -- the cells asked of MET Norway in the last hour, \
                      each one's wait after a failure, and MET's own request \
                      to wait -- in a file beside its cache. It could not be \
                      read, for the reason the entry says. Its limits fail \
                      closed: for an hour, the longest any of them remembers, \
                      MET is asked nothing, and that is kept so that no start \
                      lifts it. What is held is answered all the same.",
        remedy: "Nothing, where the file was damaged once: the hour ends by \
                 itself. Where it happens at every start, see that \
                 /var/cache/atomos-forecasts can be written and keeps what is \
                 written.",
        finding: None,
    };

    /// A change of the state could not be kept.
    FORECASTS_STATE_NOT_KEPT = {
        id: "forecasts-state-not-kept",
        message_id: 0x4a67_9bae_87a1_4288_8efb_af58_e520_91e0,
        kind: Operational,
        category: Reliability,
        title: "The forecasts service's state could not be kept",
        explanation: "The forecasts service keeps each change of its state -- \
                      a cell asked, a wait, MET Norway's request to wait -- \
                      before it asks MET, so that a start does not forget a \
                      limit. The change could not be written, for the reason \
                      the entry says: it holds in memory and is written with \
                      the next change, and the call that made it is answered \
                      Unavailable with the cause state, unless a forecast is \
                      held for its caller.",
        remedy: "See that /var/cache/atomos-forecasts can be written and the \
                 disk has room.",
        finding: None,
    };

    /// A forecast held for a person could not be read.
    FORECASTS_FORECAST_UNREAD = {
        id: "forecasts-forecast-unread",
        message_id: 0xf57d_9e49_b178_4183_89ba_7bcc_8cc8_1ff7,
        kind: Operational,
        category: Reliability,
        title: "A forecast held for a person could not be read",
        explanation: "The forecasts service holds each person's forecasts in \
                      a file of the person's own in its cache. One could not \
                      be read, for the reason the entry says by the file's \
                      role and the kind of the fault alone -- never by the \
                      person or the place. A call for the forecast held is \
                      answered that none is held; a call for a forecast \
                      fetches it again, where the limits allow, and writes \
                      the file anew.",
        remedy: "Nothing, where it happens once. Where it stays, see that \
                 /var/cache/atomos-forecasts belongs to the service's user \
                 and can be read.",
        finding: None,
    };

    /// A forecast fetched could not be kept, or one held not marked asked.
    FORECASTS_FORECAST_NOT_WRITTEN = {
        id: "forecasts-forecast-not-written",
        message_id: 0xbdc3_f884_f153_4b24_bff7_545f_7d61_acd3,
        kind: Operational,
        category: Reliability,
        title: "A forecast held for a person could not be written",
        explanation: "The forecasts service writes a person's forecast to the \
                      person's file in its cache when MET Norway gives it -- \
                      said as an error where that fails: the forecast is \
                      answered, and asked again at the next call -- and marks \
                      the file asked when the person asks for it again -- \
                      said as a warning where that fails: the forecast is \
                      taken away a day after it was last marked. The entry \
                      says which, by the file's role and the kind of the \
                      fault alone.",
        remedy: "See that /var/cache/atomos-forecasts can be written and the \
                 disk has room.",
        finding: None,
    };

    /// A forecast was not fetched: past the service's bounds of requests.
    FORECASTS_FETCH_REFUSED = {
        id: "forecasts-fetch-refused",
        message_id: 0x2e57_a068_2fa8_43f0_912d_0c8a_029b_1418,
        kind: Operational,
        category: Reliability,
        title: "A forecast was not fetched, past the service's bounds",
        explanation: "The forecasts service asks MET Norway for at most 60 \
                      cells in a rolling hour, and for at most 40 distinct \
                      cells of one user's, so that no program on the machine \
                      makes it a scanner of MET's grid; it fetches nothing for \
                      a caller of no account of the machine's. A call past one \
                      of these was answered TooMany; the entry says which \
                      bound.",
        remedy: "Nothing, where it happens now and then. Where one user's \
                 calls meet the bound often, a program of that user's asks \
                 for many places: find it.",
        finding: None,
    };

    /// MET Norway gave a forecast, or said the one held is still current.
    FORECASTS_FETCHED = {
        id: "forecasts-fetched",
        message_id: 0x616a_5c82_ac87_44ff_941f_9cfd_5025_3096,
        kind: Information,
        category: Build,
        title: "MET Norway gave a forecast",
        explanation: "The forecasts service asked MET Norway for a cell's \
                      forecast, and was given one -- 200, or 203 for a \
                      product MET deprecated -- or told that the one held is \
                      unchanged, 304. The entry says MET's status and how \
                      long the forecast is current, from MET's Expires; it \
                      names no cell and no user.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A request of MET's gave no forecast, and the cell is asked again
    /// later.
    FORECASTS_NOT_FETCHED = {
        id: "forecasts-not-fetched",
        message_id: 0xa35b_ee19_5609_4002_8c25_7e89_730f_e053,
        kind: Operational,
        category: Reliability,
        title: "MET Norway gave no forecast",
        explanation: "The forecasts service asked MET Norway for a cell's \
                      forecast and was given none: the network or MET failed, \
                      MET answered with what is no forecast, or said a \
                      forecast is unchanged that the service no longer holds \
                      -- the entry says which. The caller is answered with \
                      the forecast held, past its time, or Unavailable; the \
                      cell is not asked again for the caller until the wait \
                      the entry says is over, which doubles with each failure \
                      of the network in a row up to half an hour.",
        remedy: "Nothing, where the machine was offline. Where it stays, see \
                 that the machine reaches api.met.no over HTTPS.",
        finding: None,
    };

    /// MET Norway asked to wait: no request for a while.
    FORECASTS_MET_PAUSED = {
        id: "forecasts-met-paused",
        message_id: 0x96ae_d0c7_3267_4666_a675_8b20_1f8b_5ba8,
        kind: Operational,
        category: Reliability,
        title: "MET Norway asked the forecasts service to wait",
        explanation: "MET Norway answered 429, too many requests, or 403, \
                      refused, as its terms say it does to a client that asks \
                      too often or identifies itself wrongly. The forecasts \
                      service asks nothing of MET for the time the entry says \
                      -- ten minutes after a 429, an hour after a 403 -- and \
                      keeps that in its state, so that a start does not lift \
                      it. Forecasts held are answered meanwhile.",
        remedy: "Nothing, after a 429 now and then. After a 403, or a 429 \
                 again and again, report it: MET may have changed its terms, \
                 or refuses the service's identification.",
        finding: None,
    };

    /// MET Norway said its product is deprecated.
    FORECASTS_PRODUCT_DEPRECATED = {
        id: "forecasts-product-deprecated",
        message_id: 0x7e77_d750_53c7_4d41_a09d_493f_36a8_dcff,
        kind: Operational,
        category: Reliability,
        title: "MET Norway deprecated the forecast product the service asks",
        explanation: "MET Norway answered 203: the product the forecasts \
                      service asks for, locationforecast 2.0, is deprecated, \
                      and will be withdrawn. The forecast it gave is read and \
                      answered as before. Said once a day while it lasts.",
        remedy: "Update the machine: the forecasts service is to move to the \
                 product's successor. Where no update does, report it.",
        finding: None,
    };
}
