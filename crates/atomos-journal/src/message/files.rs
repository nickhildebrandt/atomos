// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-files, the Files app of the atomos Desktop: the
//! results it offers the shell's search, a folder's search it could not ask
//! of the person's search, the stars that follow files moved, and the clock
//! it dates files by (decision 0331). What it says as every app does -- its
//! translations, its search provider, the actions other apps offer on its
//! files (decision 0329), its work on a worker thread, its page of the
//! manual -- is [`super::desktop`]'s.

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

    /// The kernel refused Files its clock or a timer on it: the dates Files
    /// shows may stay in a zone the machine left.
    FILES_KERNEL_CLOCK_REFUSED = {
        id: "files-kernel-clock-refused",
        message_id: 0xfb41_6640_3a62_4e8f_b831_c7fa_4c3e_98bc,
        kind: Operational,
        category: Reliability,
        title: "The kernel refused Files a clock or a timer",
        explanation: "Files dates the files it lists by the desktop's one \
                      system clock (decision 0331), which watches the \
                      kernel's wall clock by a timer to learn when the time \
                      is set. The kernel refused the timer or a reading of a \
                      clock, with the error the entry says. At Files' start \
                      it does not open; later, the dates it shows may be \
                      written by a clock that no longer follows the \
                      machine's.",
        remedy: "Start Files again. Where it stays, the kernel refuses its \
                 timers to the session -- a limit of open files reached, \
                 say: report the entry as a defect of atomos.",
        finding: None,
    };

    /// The machine's time zone could not be read or watched: Files keeps
    /// the zone it has.
    FILES_ZONE_NOT_FOLLOWED = {
        id: "files-zone-not-followed",
        message_id: 0x8ed9_c6b9_9f3e_4064_b2c1_f978_2d8f_89e3,
        kind: Operational,
        category: Reliability,
        title: "Files could not follow the machine's time zone",
        explanation: "Files dates the files it lists in the machine's time \
                      zone, which it reads again whenever /etc/localtime \
                      changes. The zone could not be read after a change, or \
                      the file could not be watched -- the entry says which, \
                      with the cause. Files keeps the zone it had; a file not \
                      watched leaves every later change unseen until Files \
                      starts again.",
        remedy: "See that /etc/localtime names a zone of the system's time \
                 zone database; then start Files again.",
        finding: None,
    };

    /// The machine's time zone changed, and Files dates in it from now on.
    FILES_ZONE_CHANGED = {
        id: "files-zone-changed",
        message_id: 0x63c0_c82a_273b_46fd_8075_ceae_0c25_6e17,
        kind: Information,
        category: Build,
        title: "Files dates in a new time zone of the machine's",
        explanation: "The machine's time zone (/etc/localtime) changed, and \
                      Files read it again: a folder listed from now on is \
                      dated in the zone the entry names, by its name in the \
                      time zone database.",
        remedy: "Nothing.",
        finding: None,
    };
}
