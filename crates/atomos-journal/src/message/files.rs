// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-files, the Files app of the atomos Desktop: the
//! results it offers the shell's search, a folder's search it could not ask
//! of the person's search, and the stars that follow files moved. What it
//! says as every app does -- its translations, its search provider, the
//! actions other apps offer on its files (decision 0329), its work on a
//! worker thread, its page of the manual -- is [`super::desktop`]'s.

use super::Message;
use super::declaration::messages;

messages! {
    /// A result of the person's search the person chose could not be
    /// opened.
    FILES_SEARCH_RESULT_NOT_OPENED = Message {
        id: 0x268c_f5aa_eeaa_4223_83f9_d743_0e15_409b,
        name: "files-search-result-not-opened",
        subject: "A file the person's search found could not be opened",
        explanation: "The person's search service (atomos-search serve) \
                      finds the files of the home folder, and Files opens \
                      the one the person chooses: a folder in a window of \
                      Files, a file in the app of its type. The result chosen \
                      was not opened, for the reason the entry says with the \
                      result: it names no file of the home folder, the file \
                      is gone, no app opens its type, or the app could not be \
                      asked to open it.",
        remedy: "Search again: a file moved or deleted since is found \
                 anew or no more. Where no app opens the file's type, \
                 install one, or open the file from an app.",
        finding: None,
    };

    /// A folder's search could not be asked of the person's search.
    FILES_INDEX_NOT_ASKED = Message {
        id: 0xa4c9_b0fb_b20c_4fbb_8543_079a_3b05_9660,
        name: "files-index-not-asked",
        subject: "Files could not ask the person's search for a folder's names",
        explanation: "Files searches a folder of the home folder through the \
                      person's search service (atomos-search serve), whose \
                      index holds the names of the home, and walks only what \
                      the index does not hold. The service could not \
                      be asked, for the reason the entry says: no session bus \
                      is named, the bus could not be reached or could not \
                      start the service, or the service refused the question \
                      or did not answer in time. The search ended with \
                      nothing found, and Files says it may be incomplete.",
        remedy: "See whether the person's search service runs \
                 (systemctl --user status atomos-search) and what it said \
                 to the journal; then search again.",
        finding: None,
    };

    /// The stars of files moved could not follow them.
    FILES_STARS_NOT_MOVED = Message {
        id: 0x1082_c6bf_dd67_4dc9_b88d_11f4_2ba4_1cf7,
        name: "files-stars-not-moved",
        subject: "The stars of files moved could not follow them",
        explanation: "Files keeps the files the person starred in a list in \
                      the person's data directory, and carries a star along \
                      as a file or a folder above it is moved or renamed. \
                      The list could not be read or written, for the reason \
                      the entry says: the move stands, but the files moved \
                      no longer show their stars, and Starred does not list \
                      them.",
        remedy: "See whether the person's data directory \
                 (~/.local/share) can be written and the disk has room; \
                 then star the files moved again.",
        finding: None,
    };
}
