// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-files, the Files app of the atomos Desktop: the
//! results it offers the shell's search, and the stars that follow files
//! moved. What it says as every app does -- its translations, its search
//! provider, the actions other apps offer on its files (decision 0329), its
//! work on a worker thread, its page of the manual -- is
//! [`super::desktop`]'s.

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

    /// The trash of another file system could not be listed.
    FILES_TRASH_NOT_LISTED = Message {
        id: 0xb60e_f815_c441_4e6d_98be_d774_f813_fa6e,
        name: "files-trash-not-listed",
        subject: "The trash of another file system could not be listed",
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
    FILES_BACKUP_KEEPING_NOT_READ = Message {
        id: 0x37e0_67a3_5e5b_4335_bd79_c664_d99b_bf38,
        name: "files-backup-keeping-not-read",
        subject: "What the backup keeps of earlier versions could not be read",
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
