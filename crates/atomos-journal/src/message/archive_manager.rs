// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-archive-manager, the Archive Manager of the
//! atomos Desktop: its operations on archives, the members it opens in
//! other apps, and what a process of it that ended unexpectedly left. What
//! every app says alike -- its translations, a worker's panic -- is
//! [`super::desktop`]'s.

use super::declaration::messages;

messages! {
    /// An operation on an archive failed: nothing was made or extracted.
    ARCHIVE_MANAGER_OPERATION_FAILED = {
        id: "archive-manager-operation-failed",
        message_id: 0x6420_f7c4_0b13_4f6b_956c_4c06_abbc_de49,
        kind: Operational,
        category: Reliability,
        title: "An operation of the Archive Manager failed",
        explanation: "An operation the person started -- opening, extracting, \
                      testing or making an archive, adding to it or deleting \
                      from it -- failed, for the reason the entry says after \
                      the operation's kind, which names no archive: the \
                      archive is damaged, encrypted \
                      by a password not given, of a format not read, or a \
                      file could not be read or written. The person was told in an alert, or in a notification where \
                      the window had closed.",
        remedy: "Mend what the entry names -- the password, room on the disk, \
                 a folder that can be written -- and start the operation \
                 again. An archive the entry calls damaged may be read in \
                 part by another tool.",
        finding: None,
    };

    /// A file, a member or a folder could not be opened in the app that
    /// opens it.
    ARCHIVE_MANAGER_NOT_OPENED = {
        id: "archive-manager-not-opened",
        message_id: 0x07dd_232b_2084_4215_9894_055f_2344_4238,
        kind: Operational,
        category: Reliability,
        title: "The Archive Manager could not open a member or a folder in another app",
        explanation: "The Archive Manager hands a member it opened, a file it \
                      extracted, or the archive's folder to the app that opens \
                      its type. The app could not be started or refused it, or \
                      the member opened was not there as a file -- the entry \
                      says which -- and the person was told in a toast where a \
                      window was open.",
        remedy: "See that an app is installed for the member's type and that \
                 it starts on its own; then open it again.",
        finding: None,
    };

    /// The folder members are opened from could not be made.
    ARCHIVE_MANAGER_OPENING_FOLDER_NOT_MADE = {
        id: "archive-manager-opening-folder-not-made",
        message_id: 0x27f6_b644_add1_41b3_be4e_2c9d_5a49_aa9d,
        kind: Operational,
        category: Reliability,
        title: "The folder a member is opened from could not be made",
        explanation: "A member opened from an archive is extracted into a \
                      folder of its own in the person's cache folder \
                      (~/.cache/atomos-archive-manager), beneath a folder of \
                      the window's, and handed from there to its app. The \
                      folder could not be made, for the reason the entry says, \
                      and the member was not opened; the person was told in a \
                      toast.",
        remedy: "See that the person's cache folder can be written and the \
                 disk has room; then open the member again.",
        finding: None,
    };

    /// What a process of the Archive Manager that ended left was removed.
    ARCHIVE_MANAGER_PARTIAL_REMOVED = {
        id: "archive-manager-partial-removed",
        message_id: 0x5ead_b804_9d41_41d8_b375_ef50_517f_3492,
        kind: Operational,
        category: Reliability,
        title: "Partial files an ended Archive Manager left were removed",
        explanation: "The Archive Manager records each file it writes until \
                      it is whole -- a member being extracted, an archive \
                      being made -- so that a process that ends unexpectedly, \
                      killed or crashed, leaves nothing half written. As the \
                      next process starts, it removes what such a process left: \
                      the entry says how many partial files were removed, \
                      never which. Nothing whole was removed.",
        remedy: "Nothing; where the operation the file was of matters, start it \
                 again.",
        finding: None,
    };

    /// What a process of the Archive Manager that ended left could not be
    /// looked for or removed.
    ARCHIVE_MANAGER_LEFTOVERS_NOT_REMOVED = {
        id: "archive-manager-leftovers-not-removed",
        message_id: 0x736a_5ec6_5cbd_474b_85f8_3cf0_e8f8_18ab,
        kind: Operational,
        category: Reliability,
        title: "What an ended Archive Manager left could not be removed",
        explanation: "As it starts, the Archive Manager removes the partial \
                      files and the folders of opened members that a process \
                      of it left that ended unexpectedly. The record of the \
                      partial files could not be read, or such a folder could \
                      not be removed, for the reason the entry says: what was \
                      left stays where it is, in the person's cache folder \
                      (~/.cache/atomos-archive-manager) or beside a file \
                      that was being written, and is looked for again at the \
                      next start.",
        remedy: "See that the person's cache folder can be written. A folder \
                 or a partial file left may be removed by hand while no \
                 Archive Manager runs.",
        finding: None,
    };
}
