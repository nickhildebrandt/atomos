// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-document-scanner, the Document Scanner of the
//! atomos Desktop: what the scan service refused, the document saved, the
//! draft it keeps of a document not saved, a page it could not show, and
//! the clock that dates a document saved (decision 0331). What it says as
//! every app does -- its translations -- is said by [`super::desktop`]'s
//! messages.

use super::declaration::messages;

messages! {
    /// The scan service refused a request, or could not be reached.
    DOCUMENT_SCANNER_SCAN_REFUSED = {
        id: "document-scanner-scan-refused",
        message_id: 0xe1ef_5db0_7064_4a6c_9330_7cc0_9008_4815,
        kind: Operational,
        category: Reliability,
        title: "The scan service refused the Document Scanner",
        explanation: "The Document Scanner asks the scan service, \
                      atomos-scand, for the scanners and to scan. A request \
                      was refused, or the service could not be reached, for \
                      the reason the entry says: no such scanner, a scanner \
                      busy, its key not confirmed or changed, or a failure \
                      of the scanner's. A dialog said what failed and what \
                      to do, or asked the person to confirm the scanner's \
                      key; nothing was scanned.",
        remedy: "Do what the dialog said. Where the service could not be \
                 reached, read the entries of atomos-scand.socket and \
                 atomos-scand.",
        finding: None,
    };

    /// A document could not be saved.
    DOCUMENT_SCANNER_DOCUMENT_NOT_SAVED = {
        id: "document-scanner-document-not-saved",
        message_id: 0x6920_898a_bbf5_4bf7_ac5a_4a1f_c6d7_5197,
        kind: Operational,
        category: Reliability,
        title: "A scanned document could not be saved",
        explanation: "The person saved the scanned pages as a document, and \
                      it could not be written, for the reason the entry \
                      says: its folder could not be written, its disk is \
                      full, or a page could not be encoded. An alert said \
                      so; the pages stay in the window, and in its draft.",
        remedy: "See whether the folder may be written and its disk has \
                 room, then save again, or save elsewhere.",
        finding: None,
    };

    /// The draft of the scanned pages could not be kept.
    DOCUMENT_SCANNER_DRAFT_NOT_KEPT = {
        id: "document-scanner-draft-not-kept",
        message_id: 0xba3a_78bb_4800_4a30_83b1_bda2_aa9e_a6c2,
        kind: Operational,
        category: Reliability,
        title: "The Document Scanner's draft could not be kept",
        explanation: "The Document Scanner keeps the pages of a document not \
                      saved as a draft, in its store of unsaved work, \
                      ~/.local/state/atomos/document-scanner/drafts, so \
                      that they outlive the program, and ends it once the \
                      document is saved or discarded. The draft could not \
                      be written or ended, or what a stopped write left \
                      could not be swept, for the reason the entry says: \
                      the pages are held only while the program runs, or a \
                      draft no longer needed stays until the next change \
                      replaces it.",
        remedy: "See whether ~/.local/state/atomos/document-scanner may be \
                 written and its disk has room, and save the document.",
        finding: None,
    };

    /// The person has no state directory: the scanned pages are kept
    /// nowhere.
    DOCUMENT_SCANNER_DRAFT_UNPLACED = {
        id: "document-scanner-draft-unplaced",
        message_id: 0x669c_67f5_1af9_4aeb_8cf7_b65d_2be4_76de,
        kind: Operational,
        category: Reliability,
        title: "The Document Scanner keeps no draft",
        explanation: "The Document Scanner keeps the pages of a document not \
                      saved in its store of unsaved work, in the person's \
                      state directory ($XDG_STATE_HOME, else \
                      ~/.local/state). It could not be placed there, for \
                      the reason the entry says: the program runs, and its \
                      window says that the scanned pages are not kept until \
                      they are saved, and why.",
        remedy: "Give the person a home directory, or set XDG_STATE_HOME to \
                 a directory they may write, and start the Document Scanner \
                 again.",
        finding: None,
    };

    /// The draft could not be read back.
    DOCUMENT_SCANNER_DRAFT_NOT_RESTORED = {
        id: "document-scanner-draft-not-restored",
        message_id: 0x1814_ed9b_b016_4972_ba01_6052_fbaf_b3a2,
        kind: Operational,
        category: Reliability,
        title: "The Document Scanner's draft could not be read back",
        explanation: "The Document Scanner reads back, as it starts, the \
                      draft of the document a run before it did not save, \
                      from ~/.local/state/atomos/document-scanner/drafts. It \
                      could not be read, for the reason the entry says: the \
                      window starts empty, and the draft is left alone until \
                      the next change replaces it -- or, where the decode \
                      helper failed rather than refused a page, for the whole \
                      run, so that the next start reads it again.",
        remedy: "Where the entry names a cause of the disk, see to it, and \
                 start the Document Scanner again before scanning anew. A \
                 draft of another form is a defect of atomos: report it.",
        finding: None,
    };
    /// A worker of the window panicked.
    DOCUMENT_SCANNER_WORKER_ENDED = {
        id: "document-scanner-worker-ended",
        message_id: 0x895f_b3e2_2ca3_4fe4_8e92_142f_53ed_bd7c,
        kind: Operational,
        category: Reliability,
        title: "A worker of the Document Scanner's window ended in a panic",
        explanation: "The Document Scanner scans, reads and saves pages on \
                      workers beside its window. One of them panicked, \
                      with what the entry says: the work it was doing did \
                      not finish, and the window says so to the person.",
        remedy: "A panic is a defect of atomos: report it with the entry.",
        finding: None,
    };

    /// A page's picture could not be made again: the decode helper failed.
    DOCUMENT_SCANNER_PAGE_NOT_SHOWN = {
        id: "document-scanner-page-not-shown",
        message_id: 0x444c_56b6_37cd_47f0_b4ba_878f_3935_aa97,
        kind: Operational,
        category: Reliability,
        title: "A scanned page's picture could not be made",
        explanation: "The Document Scanner has the decode helper, \
                      atomos-picture-loader, decode a page again to show it \
                      after a change. The helper failed, for the reason the \
                      entry says: it ran past its time or could not start. \
                      The page stays in the document and is saved as the \
                      scanner sent it; it is shown as blank paper until it \
                      is decoded again.",
        remedy: "Where the machine was busy, turn the page or change it \
                 again to show it. Where the helper could not start, read \
                 the entries before this one.",
        finding: None,
    };

    /// The kernel refused the Document Scanner its clock or a timer on it:
    /// it does not open, or dates a document saved by a clock that may stay
    /// in a zone the machine left.
    DOCUMENT_SCANNER_KERNEL_CLOCK_REFUSED = {
        id: "document-scanner-kernel-clock-refused",
        message_id: 0x9c56_4358_afb5_4159_975e_d056_980d_ff8f,
        kind: Operational,
        category: Reliability,
        title: "The kernel refused the Document Scanner a clock or a timer",
        explanation: "The Document Scanner writes into a PDF it saves when it \
                      was made, read from the desktop's one system clock \
                      (decision 0331), which watches the kernel's wall clock \
                      by a timer to learn when the time is set. The kernel \
                      refused the timer or a reading of a clock, with the \
                      error the entry says. At the Document Scanner's start it \
                      does not open; later, a document may be dated by a clock \
                      that no longer follows the machine's.",
        remedy: "Start the Document Scanner again. Where it stays, the kernel \
                 refuses its timers to the session -- a limit of open files \
                 reached, say: report the entry as a defect of atomos.",
        finding: None,
    };

    /// The machine's time zone could not be read or watched: the Document
    /// Scanner keeps the zone it has.
    DOCUMENT_SCANNER_ZONE_NOT_FOLLOWED = {
        id: "document-scanner-zone-not-followed",
        message_id: 0xe746_faf3_f420_409e_a3e2_2ad4_5827_3730,
        kind: Operational,
        category: Reliability,
        title: "The Document Scanner could not follow the machine's time zone",
        explanation: "The Document Scanner dates a PDF it saves in the \
                      machine's time zone, which it reads again whenever \
                      /etc/localtime changes. The zone could not be read after \
                      a change, or the file could not be watched -- the entry \
                      says which, with the cause. The Document Scanner keeps \
                      the zone it had; a file not watched leaves every later \
                      change unseen until it starts again.",
        remedy: "See that /etc/localtime names a zone of the system's time \
                 zone database; then start the Document Scanner again.",
        finding: None,
    };
}
