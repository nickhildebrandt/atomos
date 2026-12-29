// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-exchange-rates, the exchange rates of a desktop
//! machine (decision 0369): `fetch`, the run its timer starts, which asks
//! the ECB where the rates held are not the newest, and `answer`, the run
//! its socket starts for each connection. Both end when their work is
//! done, and say their entries on their standard error, the stream their
//! unit hands them. Nothing said names a caller, and nothing is said for
//! each request: a state is said as it changes, and what a caller meets at
//! debug, which the answerer's unit keeps out of the journal.

use super::declaration::messages;

messages! {
    /// The program was started with a run it does not know.
    EXCHANGE_RATES_STARTED_WRONGLY = {
        id: "exchange-rates-started-wrongly",
        message_id: 0x8855_fb90_67e5_400f_a3b8_b00e_ca33_28a5,
        kind: Operational,
        category: Build,
        title: "The exchange rates' program was started wrongly",
        explanation: "atomos-exchange-rates is started by its units alone, \
                      `fetch` by its timer and `answer` by its socket, and it \
                      was started with another run, none or two. It did \
                      nothing and ended with status 2; the entry says its \
                      usage.",
        remedy: "Where a unit of the image started it so, the image's units \
                 and the program disagree, a fault of the version: report \
                 it. Where a person started it by hand, nothing.",
        finding: None,
    };

    /// systemd named no cache directory, where the rates are kept.
    EXCHANGE_RATES_NO_CACHE = {
        id: "exchange-rates-no-cache",
        message_id: 0x322a_19d1_8bd1_4330_830b_2504_9a76_056b,
        kind: Operational,
        category: Reliability,
        title: "The exchange rates have no cache directory",
        explanation: "Both runs keep the rates in the cache directory systemd \
                      names (CACHE_DIRECTORY), and systemd named none: the run \
                      did nothing and ended with status 1.",
        remedy: "Its units name the directory (CacheDirectory=), as the \
                 image writes them: install the image as its build made it, \
                 or remove what changed the unit.",
        finding: None,
    };

    /// A document of rates held does not read, and was set aside.
    EXCHANGE_RATES_HELD_UNREADABLE = {
        id: "exchange-rates-held-unreadable",
        message_id: 0x12e3_8f46_f565_4adb_b214_1597_709e_14b1,
        kind: Operational,
        category: Reliability,
        title: "The exchange rates held do not read",
        explanation: "The document of rates the cache holds does not read as \
                      the ECB's reference rates. The fetcher says so as it \
                      finds it, at warning, sets it aside and fetches the \
                      ECB's in its place; the answerer tells a caller that \
                      none are held, said at debug. The entry says what does \
                      not read.",
        remedy: "Nothing, where the next fetch keeps the ECB's: the cache \
                 is the program's own. Where it comes again after a fetch \
                 that kept the ECB's, the disk or the program is at fault: \
                 report it.",
        finding: None,
    };

    /// The rates held are the newest the ECB publishes: it was not asked.
    EXCHANGE_RATES_CURRENT = {
        id: "exchange-rates-current",
        message_id: 0x9cce_88eb_94c1_4120_9442_0a7d_8315_d8f9,
        kind: Information,
        category: Build,
        title: "The exchange rates held are the newest",
        explanation: "The fetcher found the rates held to be the newest the \
                      ECB publishes by the machine's clock, and did not ask \
                      it. Said at debug.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The ECB's rates were fetched and kept.
    EXCHANGE_RATES_KEPT = {
        id: "exchange-rates-kept",
        message_id: 0x46a4_77aa_1d2e_490d_9ccd_0b99_daa3_84bd,
        kind: Information,
        category: Build,
        title: "The ECB's exchange rates are kept",
        explanation: "The fetcher asked the ECB and kept the reference rates \
                      it published, of the day the entry names: the answerer \
                      gives them to every caller from now on.",
        remedy: "Nothing: the entry marks a fetch.",
        finding: None,
    };

    /// The ECB has not published the rates of the newest day yet.
    EXCHANGE_RATES_NOT_PUBLISHED = {
        id: "exchange-rates-not-published",
        message_id: 0x875b_2c2a_c27b_45c9_81c2_e9b3_9a01_6159,
        kind: Information,
        category: Build,
        title: "The ECB has not published the newest exchange rates yet",
        explanation: "The ECB publishes its reference rates on working days \
                      in the afternoon in Frankfurt, and had not yet published \
                      those of the day the entry names: the rates of the day \
                      before are held, and the timer asks again.",
        remedy: "Nothing: the next run fetches them.",
        finding: None,
    };

    /// The ECB's document is of a day after the machine's own.
    EXCHANGE_RATES_AHEAD_OF_THE_CLOCK = {
        id: "exchange-rates-ahead-of-the-clock",
        message_id: 0x7f60_ba8a_32af_4aa1_aef2_f7a4_ed59_5626,
        kind: Operational,
        category: Reliability,
        title: "The ECB's exchange rates are of a day after the machine's",
        explanation: "The ECB answered with rates of a day that has not begun \
                      in Frankfurt by the machine's clock: the clock is behind, \
                      or the answer is not the ECB's. The rates held stay.",
        remedy: "Read the time service's entries: a clock not synchronised \
                 is the cause where it lags. Where the clock is right, the \
                 answer came from elsewhere than the ECB: report it.",
        finding: None,
    };

    /// The ECB could not be asked, or its document did not read.
    EXCHANGE_RATES_NOT_FETCHED = {
        id: "exchange-rates-not-fetched",
        message_id: 0x1591_8310_9900_4b9f_b201_f6e2_e726_9f51,
        kind: Operational,
        category: Reliability,
        title: "The ECB's exchange rates could not be fetched",
        explanation: "The fetcher asked the ECB, and got no document -- no \
                      network, no answer, a status other than 200 -- or one \
                      that does not read as reference rates. The rates held \
                      stay, and the timer asks again. The entry says why.",
        remedy: "Nothing, where it passes: the next run fetches them. Where \
                 it stays, read why: a machine without the network, or the \
                 ECB's document changed, which the program must follow.",
        finding: None,
    };

    /// The rates fetched could not be kept in the cache.
    EXCHANGE_RATES_NOT_KEPT = {
        id: "exchange-rates-not-kept",
        message_id: 0xdf4f_5b5f_6624_4c24_9c7b_408f_1cd4_e066,
        kind: Operational,
        category: Reliability,
        title: "The exchange rates fetched could not be kept",
        explanation: "The fetcher could not write the ECB's document into \
                      its cache directory, or could not set aside one held \
                      that does not read: the run ended with status 1. The \
                      entry says why.",
        remedy: "Read why: a full disk or a cache directory the unit cannot \
                 write. Mend that; the timer fetches again.",
        finding: None,
    };

    /// The answerer could not take its connection.
    EXCHANGE_RATES_CONNECTION_UNTAKEN = {
        id: "exchange-rates-connection-untaken",
        message_id: 0x8e8c_001d_7646_4162_b88e_c599_62a0_f7e9,
        kind: Operational,
        category: Reliability,
        title: "The exchange rates' answerer could not take its connection",
        explanation: "The answerer is started for one connection, handed on \
                      its standard input, and could not take it: the caller \
                      is not answered, and the run ended with status 1. The \
                      entry says why.",
        remedy: "Its socket unit hands the connection (Accept=yes), as the \
                 image writes it: install the image as its build made it. \
                 Where it is, report it.",
        finding: None,
    };

    /// The answerer's connection ended otherwise than by its caller's
    /// close.
    EXCHANGE_RATES_CONNECTION_ENDED = {
        id: "exchange-rates-connection-ended",
        message_id: 0xc627_81c3_bf63_455c_a1be_040c_152e_3f93,
        kind: Operational,
        category: Reliability,
        title: "An exchange rates' connection ended",
        explanation: "The connection the answerer served ended otherwise than \
                      by its caller closing it: a caller's fault -- a call \
                      that does not read, a caller too slow -- said at debug, \
                      with status 0; or the wait on the connection failed, the \
                      service's own fault, said at error, with status 1.",
        remedy: "Nothing for a caller's fault, which the unit keeps out of \
                 the journal. A wait that failed names the kernel's answer: \
                 a limit of the machine's memory, or a fault: report it.",
        finding: None,
    };
}
