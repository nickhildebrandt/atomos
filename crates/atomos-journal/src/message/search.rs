// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-search, the person's search service (decision
//! 0205): a service of the person's session that holds every name of their
//! home in memory, walks and follows the home on a thread of its own, keeps
//! its index for the next session, and answers the shell's search for file
//! names on the session bus. It says its entries on its standard error, as
//! text, which journald takes from the stream the person's service manager
//! hands it.

use super::declaration::messages;

messages! {
    /// The search service was started with arguments it does not take.
    SEARCH_STARTED_WRONGLY = {
        id: "search-started-wrongly",
        message_id: 0xe439_cb2c_42f7_498f_b76b_7238_fe40_abd5,
        kind: Operational,
        category: Build,
        title: "The search service was started wrongly",
        explanation: "atomos-search is started by the person's service manager \
                      alone, as `atomos-search serve`, and it was started \
                      otherwise. It did nothing and ended with status 2.",
        remedy: "Where the session's unit started it so, the image's unit and \
                 the program disagree, a fault of the version: report it. \
                 Where a person started it by hand, nothing.",
        finding: None,
    };

    /// The search service could not serve, or stopped serving, and ended.
    SEARCH_NOT_SERVING = {
        id: "search-not-serving",
        message_id: 0xc0ee_121a_36ba_4648_a7f3_0e5b_0eb4_738e,
        kind: Operational,
        category: Reliability,
        title: "The search service ended for a failure",
        explanation: "The person's search service ended with a failure: the \
                      environment names no home or no session bus, the home or \
                      the session bus could not be reached, the descriptors or \
                      the signals its threads need could not be had, the home's \
                      changes could not be followed, or the provider could not \
                      be served. The entry says which, with every cause under \
                      it. The shell finds no file by its name until the service \
                      runs again; the person's service manager starts it again.",
        remedy: "Read the cause. Where it comes again at every start, the \
                 session lacks what the service needs: report it with the \
                 entry.",
        finding: None,
    };

    /// The search service took its name on the session bus and serves.
    SEARCH_SERVING = {
        id: "search-serving",
        message_id: 0xf9fb_c87f_4d1a_41cf_8b44_38c9_cbfa_37bf,
        kind: Information,
        category: Build,
        title: "The search service serves the person's home",
        explanation: "The person's search service took its name on the session \
                      bus and answers the shell's search for the names of the \
                      home the entry names, from the index kept at the last \
                      session until its walk is done.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The index kept at the last session could not be read.
    SEARCH_KEPT_INDEX_UNREAD = {
        id: "search-kept-index-unread",
        message_id: 0x5c38_4fe6_bce7_42a9_8359_7e3e_303b_73a5,
        kind: Operational,
        category: Reliability,
        title: "The search index kept at the last session was not read",
        explanation: "The index of the home's names that the search service \
                      kept at the last session could not be read, or did not \
                      read as the service writes one: the entry says why. The \
                      service answers once it has walked the home instead, and \
                      keeps a new index after.",
        remedy: "Nothing: the next index is written anew. Where it comes at \
                 every session, the file is damaged as it is written: report \
                 it.",
        finding: None,
    };

    /// The home's feed of changes was granted.
    SEARCH_FEED_GRANTED = {
        id: "search-feed-granted",
        message_id: 0x71f1_d498_bd23_41f1_9dc1_9a16_0f63_ac16,
        kind: Operational,
        category: Security,
        title: "The home's changes are followed by its feed",
        explanation: "The privileged service of the home's changes granted the \
                      search service the feed of a home dataset, with the \
                      datasets beneath the home the entry counts: every change \
                      is passed on as it comes, and nothing in the home has to \
                      be marked.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The feed was not granted: the home is followed by the service's own
    /// marks.
    SEARCH_FEED_NOT_GRANTED = {
        id: "search-feed-not-granted",
        message_id: 0x8f7d_0d90_1047_40ae_80f6_c76d_f4e0_55b8,
        kind: Operational,
        category: Reliability,
        title: "The home's changes are followed by the search service's own marks",
        explanation: "The home's feed of changes was not granted -- the home is \
                      no home dataset, or the privileged service did not answer \
                      -- for the reason the entry says, so the search service \
                      follows the home by marks of its own on each directory, \
                      which the kernel bounds per person.",
        remedy: "Nothing, where the home is no home dataset. Where it is one, \
                 the privileged service of its changes refused: read its \
                 entries.",
        finding: None,
    };

    /// The home is not followed: it is walked at the start alone.
    SEARCH_HOME_UNFOLLOWED = {
        id: "search-home-unfollowed",
        message_id: 0x5978_7258_a648_4124_849a_bba5_e2e5_c56d,
        kind: Operational,
        category: Reliability,
        title: "The home's changes are not followed",
        explanation: "Neither the home's feed nor a group of marks of the search \
                      service's own could be had, for the reason the entry says: \
                      the home is walked at the start alone, and a name made or \
                      removed after it is found only at the next session.",
        remedy: "Where the kernel refused the group for the person's limit of \
                 groups (`fs.fanotify.max_user_groups`), close a program that \
                 follows files; otherwise report it with the entry.",
        finding: None,
    };

    /// The home was walked whole.
    SEARCH_HOME_WALKED = {
        id: "search-home-walked",
        message_id: 0xdea3_4ff5_6b1e_4ae0_89ba_a8ae_1eeb_8816,
        kind: Operational,
        category: Build,
        title: "The search service walked the home",
        explanation: "The search service walked the person's home whole -- at its \
                      start, or again where changes were lost -- and the index \
                      now holds it: the entry counts the names held, the \
                      directories listed, held closed and not listed, with the \
                      first that could not be listed and why, and how long the \
                      walk took.",
        remedy: "Nothing. Directories not listed are left out of the search: \
                 where one should be in it, read why it could not be listed.",
        finding: None,
    };

    /// The kernel's queue of the home's changes overflowed.
    SEARCH_CHANGES_LOST = {
        id: "search-changes-lost",
        message_id: 0x6ba7_6995_dd5b_4c48_ba33_3917_210f_e188,
        kind: Operational,
        category: Reliability,
        title: "Changes to the home were lost, and it is walked again",
        explanation: "More changes to the home came than the kernel's queue \
                      holds before the search service read them, and the rest \
                      were lost: the service walks the home again, so that the \
                      index holds it as it is.",
        remedy: "Nothing, where it is rare: a program wrote very many files at \
                 once. Where it comes often, the home is written to faster \
                 than it can be followed: report it.",
        finding: None,
    };

    /// Directories could not be marked for their changes.
    SEARCH_DIRECTORIES_UNMARKED = {
        id: "search-directories-unmarked",
        message_id: 0x8ec9_6c41_4754_42c0_9320_9eca_d374_37db,
        kind: Operational,
        category: Reliability,
        title: "Directories of the home could not be marked",
        explanation: "The kernel refused to mark as many directories of the home \
                      as the entry says, for the limit of marks a person holds: \
                      changes in them are found only at the next session's \
                      walk.",
        remedy: "Close a program that follows many files, or raise the limit of \
                 marks a person holds (`fs.fanotify.max_user_marks`).",
        finding: None,
    };

    /// The index was kept for the next session.
    SEARCH_INDEX_KEPT = {
        id: "search-index-kept",
        message_id: 0x8b55_bbee_74dc_4ff4_be0e_c05f_52a7_6d77,
        kind: Information,
        category: Build,
        title: "The search index was kept for the next session",
        explanation: "The search service wrote its index of the home's names to \
                      the place the entry names, readable by the person alone, \
                      so that the next session answers at once.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The index could not be kept.
    SEARCH_INDEX_NOT_KEPT = {
        id: "search-index-not-kept",
        message_id: 0x9364_bde6_ab57_4cfc_bb54_3fba_bd10_9455,
        kind: Operational,
        category: Reliability,
        title: "The search index could not be kept",
        explanation: "The search service could not write its index of the home's \
                      names to the place the entry names, for the reason it \
                      says: the next session walks the home before it answers.",
        remedy: "Read the cause: a home that is full or read only is the \
                 person's to mend. Otherwise report it with the entry.",
        finding: None,
    };
}
