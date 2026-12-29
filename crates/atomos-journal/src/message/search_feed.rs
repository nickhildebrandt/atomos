// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-search-feed, the central search's one privileged
//! step (decision 0205): an instance its socket unit starts for each
//! connection, which says only why it was not started right or why it did
//! not serve its connection. It keeps its standard error as its journal (a
//! program that ends with its work, decision 0256 §1), so that its entries
//! carry their message by name.

use super::declaration::messages;

messages! {
    /// The search feed was started with an argument, and ended.
    SEARCH_FEED_NOT_STARTED = {
        id: "search-feed-not-started",
        message_id: 0x6de4_3943_18b6_4102_b76b_68de_fb53_8a48,
        kind: Operational,
        category: Build,
        title: "The search feed was started with an argument and ended",
        explanation: "atomos-search-feed is started by its socket unit, one \
                      instance for each connection, which it is handed as its \
                      standard input, and takes no argument but --version. It \
                      was given another, and ended at once with status 2; the \
                      entry says how it is run.",
        remedy: "Nothing, where a person started it by hand: it is started by \
                 its socket. Where its unit gives it an argument, the unit is \
                 a fault of the version: report it.",
        finding: None,
    };

    /// The search feed did not serve the connection it was started for.
    SEARCH_FEED_CONNECTION_NOT_SERVED = {
        id: "search-feed-connection-not-served",
        message_id: 0xf4af_df0c_66ff_4f84_b140_721e_738b_8ef5,
        kind: Operational,
        category: Reliability,
        title: "The search feed did not serve its connection",
        explanation: "An instance of the search feed serves the one \
                      connection on its standard input: it answers the \
                      person's search service's grant and, where the home is \
                      the person's home dataset, passes on the events of the \
                      files beneath it for as long as the connection lasts. \
                      It refused or ended the connection for the reason the \
                      entry says -- a peer the kernel could not name, a home \
                      that is no dataset of the person's, a step the kernel \
                      refused -- and ended: with success where the peer \
                      asked what it was refused, failed where the fault was \
                      the feed's own, so that no peer fails its unit. The \
                      person's search learns of no change of its files over \
                      that connection.",
        remedy: "Nothing, where the entry names a peer or a home the feed \
                 refuses by design. Where the kernel refused a step, or the \
                 mount table could not be read, read the cause; it is a \
                 fault of the version or of the machine.",
        finding: None,
    };
}
