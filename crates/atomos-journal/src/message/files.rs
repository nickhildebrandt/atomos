// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-files, the Files app of the atomos Desktop: the
//! results it offers the shell's search, a folder's search it could not ask
//! of the person's search, the stars that follow files moved, and a
//! folder's list of hidden names longer than it reads. What it
//! says as every app does -- its translations, its search provider, the
//! actions other apps offer on its files (decision 0329), its work on a
//! worker thread, its page of the manual -- is [`super::desktop`]'s.

use super::declaration::messages;

messages! {
    /// A result of the person's search the person chose could not be
    /// opened.
    FILES_SEARCH_RESULT_NOT_OPENED = {
        id: "files-search-result-not-opened",
        message_id: 0x268c_f5aa_eeaa_4223_83f9_d743_0e15_409b,
        kind: Operational,
        category: Reliability,
        title: "A file the person's search found could not be opened",
        explanation: "The person's search service (atomos-search serve) \
                      finds the files of the home folder, and Files opens \
                      the one the person chooses: a folder in a window of \
                      Files, a file in the app of its type. The result chosen \
                      was not opened, for the reason the entry says -- never \
                      which result, whose address names the person's file: \
                      it names no file of the home folder, the file \
                      is gone, no app opens its type, or the app could not be \
                      asked to open it.",
        remedy: "Search again: a file moved or deleted since is found \
                 anew or no more. Where no app opens the file's type, \
                 install one, or open the file from an app.",
        finding: None,
    };

    /// A folder's search could not be asked of the person's search.
    FILES_INDEX_NOT_ASKED = {
        id: "files-index-not-asked",
        message_id: 0xa4c9_b0fb_b20c_4fbb_8543_079a_3b05_9660,
        kind: Operational,
        category: Reliability,
        title: "Files could not ask the person's search for a folder's names",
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
    FILES_STARS_NOT_MOVED = {
        id: "files-stars-not-moved",
        message_id: 0x1082_c6bf_dd67_4dc9_b88d_11f4_2ba4_1cf7,
        kind: Operational,
        category: Reliability,
        title: "The stars of files moved could not follow them",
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

    /// A folder's `.hidden` list named more entries than Files takes from
    /// one.
    FILES_HIDDEN_LIST_PASSED_OVER = {
        id: "files-hidden-list-passed-over",
        message_id: 0x5e52_dde0_5d8e_44ac_8779_b2fe_b69f_ebf0,
        kind: Operational,
        category: Reliability,
        title: "A folder's list of hidden names was longer than Files reads",
        explanation: "A folder's file .hidden names the entries of the \
                      folder a file manager hides, one a line. Files takes \
                      at most the count of names the entry says, from at \
                      most the count of bytes it says, of one such list, \
                      so that a list of hundreds of thousands of names -- \
                      which a received tree or an archive may carry in \
                      every folder -- cannot fill its memory. This list \
                      held more names or more bytes: the entries named \
                      past either count are shown. The entry says where \
                      the folder lies -- the home folder, a folder below \
                      it or one outside it -- never its path, and is said \
                      once a run of Files for each of these places, \
                      however often it reads such folders again.",
        remedy: "Shorten the folder's .hidden to the names it is to hide, \
                 one a line; a list a program wrote into a tree that was \
                 copied or extracted may be deleted.",
        finding: None,
    };

    /// The trash of another file system could not be listed.
    FILES_TRASH_NOT_LISTED = {
        id: "files-trash-not-listed",
        message_id: 0xb60e_f815_c441_4e6d_98be_d774_f813_fa6e,
        kind: Operational,
        category: Reliability,
        title: "The trash of another file system could not be listed",
        explanation: "Files shows in its Trash the files trashed on every \
                      file system mounted. The trash of one of them could \
                      not be listed, for the reason the entry says: the \
                      others are shown, and the view says it is \
                      incomplete.",
        remedy: "See whether the file system the entry names is still \
                 mounted and its trash directory may be read.",
        finding: None,
    };

    /// What the backup keeps of a dataset's earlier versions could not be
    /// read.
    FILES_BACKUP_KEEPING_NOT_READ = {
        id: "files-backup-keeping-not-read",
        message_id: 0x37e0_67a3_5e5b_4335_bd79_c664_d99b_bf38,
        kind: Operational,
        category: Reliability,
        title: "What the backup keeps of earlier versions could not be read",
        explanation: "Files says beside a file's earlier versions what the \
                      backup does on the machine -- that it has no backup, \
                      that the backup does not take the dataset, or how \
                      often it takes a snapshot and how long it keeps one -- \
                      read from the backup's own settings and its list of \
                      datasets (atomos_backup_moment::keeping). They could \
                      not be read, for the reason the entry says: the \
                      versions are shown without what the backup keeps.",
        remedy: "See whether /etc/atomos/backup/settings and the pool's \
                 list in /etc/atomos/backup/datasets are there and \
                 readable, and what the image's backup settings say \
                 (`atomos validate`).",
        finding: None,
    };
}
