// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-text-editor, the Text Editor of the atomos
//! Desktop: its documents read, saved and printed, their drafts and the
//! session that lists them, and the rules of a folder's `.gitignore` and
//! `.editorconfig` files. What it says as every app does -- its
//! translations, its resources, a setting, the actions other apps offer on
//! its file, a worker's panic -- is said by [`super::desktop`]'s messages.

use super::declaration::messages;

messages! {
    /// A document could not be read into the Text Editor.
    TEXT_EDITOR_DOCUMENT_NOT_READ = {
        id: "text-editor-document-not-read",
        message_id: 0x78a1_cb69_5a52_4f3d_8423_39b7_abce_e0e9,
        kind: Operational,
        category: Reliability,
        title: "A document could not be read into the Text Editor",
        explanation: "The Text Editor read a document -- the text handed to \
                      it on its standard input, or a file read again in \
                      another character encoding -- and the read failed, \
                      for the reason the entry says: the file could not be \
                      opened, or its bytes are not text in that encoding. \
                      The document's page says so, and shows what was read.",
        remedy: "Where the file may not be read, see to its permissions; \
                 where its bytes are not text in the encoding chosen, \
                 choose another.",
        finding: None,
    };

    /// A document could not be saved, by the person or by itself.
    TEXT_EDITOR_DOCUMENT_NOT_SAVED = {
        id: "text-editor-document-not-saved",
        message_id: 0x45b0_2991_02e2_43aa_8a64_9763_a877_c08c,
        kind: Operational,
        category: Reliability,
        title: "A document of the Text Editor could not be saved",
        explanation: "The Text Editor could not write a document to its file, \
                      for the reason the entry says -- a save the person \
                      asked for, or one the document made by itself -- and \
                      the file keeps what it held before. An alert, or for a \
                      save by itself a banner, said so; the document saves \
                      itself no more until a save by hand succeeds, and its \
                      text is kept in its draft meanwhile.",
        remedy: "See whether the file's folder may be written and its disk \
                 has room, then save again, or save the document elsewhere.",
        finding: None,
    };

    /// A document could not be printed.
    TEXT_EDITOR_DOCUMENT_NOT_PRINTED = {
        id: "text-editor-document-not-printed",
        message_id: 0xe46d_f513_9855_4a95_80a1_228e_20b2_b2b1,
        kind: Operational,
        category: Reliability,
        title: "A document of the Text Editor could not be printed",
        explanation: "The person asked the Text Editor to print a document, \
                      and it was not printed, or printed without its print \
                      settings being kept, for the reason the entry says. \
                      An alert said so.",
        remedy: "Read the cause: where the printer could not be reached, read \
                 the print service's entries (atomos-printd); where the \
                 settings were not kept, see whether the Text Editor's data \
                 directory may be written.",
        finding: None,
    };

    /// A document's draft could not be written.
    TEXT_EDITOR_DRAFT_NOT_WRITTEN = {
        id: "text-editor-draft-not-written",
        message_id: 0x4f64_b9fc_4906_41af_acf2_f7f9_90cb_f2a1,
        kind: Operational,
        category: Reliability,
        title: "A draft of the Text Editor could not be written",
        explanation: "The Text Editor keeps the text of a document with \
                      changes not saved as a draft, in its store of unsaved \
                      work, ~/.local/state/atomos/text-editor/drafts, so \
                      that the changes outlive the program. A draft could not be written there, for \
                      the reason the entry says: the changes since the last \
                      draft are held only while the program runs. Where this \
                      happened as the program quit, it asked the person \
                      before ending.",
        remedy: "See whether ~/.local/state/atomos/text-editor may be \
                 written and its disk has room, and save the document.",
        finding: None,
    };

    /// A directory of the Text Editor's own was found open to others.
    TEXT_EDITOR_DIRECTORY_EXPOSED = {
        id: "text-editor-directory-exposed",
        message_id: 0xb425_1c5c_8462_4b92_a750_9275_0914_911f,
        kind: Operational,
        category: Security,
        title: "A directory of the Text Editor is open to others",
        explanation: "The Text Editor makes its data directory, its drafts \
                      directory and its print settings' directory readable \
                      by their owner alone as it makes them. It found one \
                      there already with a mode that lets others reach it; \
                      the mode is never set back -- a state is set once, \
                      where it arises -- and every file the Text Editor \
                      keeps there is still written readable by its owner \
                      alone. Said once a run and directory.",
        remedy: "See who changed the directory's mode; where nothing should \
                 have, make it the person's alone (chmod 700).",
        finding: None,
    };

    /// A draft no longer needed could not be deleted.
    TEXT_EDITOR_DRAFT_NOT_DELETED = {
        id: "text-editor-draft-not-deleted",
        message_id: 0x3bb4_e5a6_a7bf_4b65_9b5b_f8e4_c9dc_b2ba,
        kind: Operational,
        category: Reliability,
        title: "A draft of the Text Editor could not be deleted",
        explanation: "A document was saved, its changes discarded, or its \
                      draft deleted by the person, and the draft that held \
                      them was to be ended in the store of unsaved work; it \
                      could not be, for the reason the entry says. The \
                      draft stays in the store, and is offered under Open \
                      until it is deleted.",
        remedy: "Nothing, where it happens once. Where it stays, see whether \
                 ~/.local/state/atomos/text-editor/drafts may be written.",
        finding: None,
    };

    /// A draft could not be listed in the session: its list is full.
    TEXT_EDITOR_DRAFT_NOT_LISTED = {
        id: "text-editor-draft-not-listed",
        message_id: 0x3a45_69b6_9178_4f41_9a7d_71c3_56fe_18e9,
        kind: Operational,
        category: Reliability,
        title: "A draft is not listed in the Text Editor's session",
        explanation: "The Text Editor's session lists every draft it keeps, \
                      up to the most it lists, and no more: a draft past \
                      that, or the drafts past it that no session names, \
                      offered as the program starts, as the entry counts \
                      them, are not listed. They stay in the store of \
                      unsaved work, and quitting says which document's \
                      changes are not kept.",
        remedy: "Save or close documents with changes not saved, or delete \
                 drafts no longer needed from the history, so that the list \
                 has room again.",
        finding: None,
    };

    /// The person has no state directory: drafts are kept nowhere.
    TEXT_EDITOR_DRAFTS_UNPLACED = {
        id: "text-editor-drafts-unplaced",
        message_id: 0x23d8_0f14_2b10_46b9_9af8_7d69_c53a_eab0,
        kind: Operational,
        category: Reliability,
        title: "The Text Editor keeps no drafts",
        explanation: "The Text Editor keeps unsaved changes in its store of \
                      unsaved work, in the person's state directory \
                      ($XDG_STATE_HOME, else ~/.local/state). It could not \
                      be placed there, for the reason the entry says: the \
                      program runs, and each page with changes says that \
                      they are not kept, and why, until they are saved.",
        remedy: "Give the person a home directory, or set XDG_STATE_HOME to \
                 a directory they may write, and start the Text Editor \
                 again.",
        finding: None,
    };

    /// The store of unsaved work could not be swept or listed.
    TEXT_EDITOR_DRAFTS_NOT_SWEPT = {
        id: "text-editor-drafts-not-swept",
        message_id: 0x9b75_0845_d867_4305_904c_d63b_c3a9_9381,
        kind: Operational,
        category: Reliability,
        title: "The Text Editor's drafts could not be swept or listed",
        explanation: "As it starts, the Text Editor sweeps from its store of \
                      unsaved work what a stopped write left, and lists the \
                      drafts it holds, to offer those no session names. \
                      The sweep or the list failed, for the reason the \
                      entry says: what a stopped write left stays until a \
                      later start, and a draft not listed is not offered \
                      in this run; no draft is lost.",
        remedy: "See whether ~/.local/state/atomos/text-editor/drafts may be \
                 read and written.",
        finding: None,
    };

    /// The session file could not be read, and the session starts empty.
    TEXT_EDITOR_SESSION_NOT_READ = {
        id: "text-editor-session-not-read",
        message_id: 0xd67a_aab2_7ef3_4b60_aa4b_69ce_f430_4a66,
        kind: Operational,
        category: Reliability,
        title: "The Text Editor's session could not be read",
        explanation: "The Text Editor keeps its windows, its drafts and its \
                      history in one file, session.json in its data \
                      directory. The file is there but could not be read, \
                      or did not read as a session, for the reason the \
                      entry says: the program starts with an empty session, \
                      offers each draft it finds in the open popover, and \
                      sets the file aside as session.json.refused rather \
                      than writing over it.",
        remedy: "Nothing is lost that the drafts directory holds. Where the \
                 entry names a cause of the disk, see to it; a file of \
                 another form is a defect of atomos: report it with the file \
                 set aside.",
        finding: None,
    };

    /// A pending session, or windows of one, was not taken into the
    /// session read.
    TEXT_EDITOR_PENDING_NOT_TAKEN = {
        id: "text-editor-pending-not-taken",
        message_id: 0x57bf_6c25_c560_4cf0_b24e_bc00_6493_6e99,
        kind: Operational,
        category: Reliability,
        title: "Windows kept beside the Text Editor's session were not taken in",
        explanation: "A Text Editor that quit before it had read its session \
                      file wrote the windows it was opening beside it, as \
                      session.json.pending- and sixteen hexadecimal digits, \
                      rather than write over a file it had not read. The \
                      next start takes them into the session it reads. This \
                      one could not be read, for the reason the entry says, \
                      and is set aside under its name and .refused; or it \
                      held more windows than the session has room for, and \
                      those past the room are not restored; or, taken in, \
                      it could not be deleted, and the next write of the \
                      session tries again.",
        remedy: "Nothing the store of unsaved work holds is lost. Where the \
                 entry names a cause of the disk, see to it; a pending \
                 session of another form is a defect of atomos: report it \
                 with the file set aside.",
        finding: None,
    };

    /// The refused session file could not be set aside.
    TEXT_EDITOR_SESSION_NOT_SET_ASIDE = {
        id: "text-editor-session-not-set-aside",
        message_id: 0x8d8d_0584_95a4_4300_b925_b497_fc5a_a87e,
        kind: Operational,
        category: Reliability,
        title: "The Text Editor's refused session could not be set aside",
        explanation: "The Text Editor's session file could not be read, and \
                      setting it aside as session.json.refused failed too, \
                      for the reason the entry says. The file stays in its \
                      place, and no session is written over it while the \
                      program runs: its windows and history are not kept \
                      for the next start.",
        remedy: "See whether ~/.local/share/de.ts13.atomos.TextEditor may be \
                 written; move session.json away by hand, and start the Text \
                 Editor again.",
        finding: None,
    };

    /// The session could not be written.
    TEXT_EDITOR_SESSION_NOT_WRITTEN = {
        id: "text-editor-session-not-written",
        message_id: 0x471f_1636_fe0e_415f_be70_c17e_c340_125e,
        kind: Operational,
        category: Reliability,
        title: "The Text Editor's session could not be written",
        explanation: "The Text Editor writes its session -- its windows, the \
                      drafts it lists, its history -- to session.json in its \
                      data directory as they change and as it quits. A \
                      write failed, for the reason the entry says, or was \
                      not made because a refused session file stays in its \
                      place; the file keeps the session written before. \
                      Said as an error where the program quit: it asked the \
                      person then, and stayed open.",
        remedy: "See whether ~/.local/share/de.ts13.atomos.TextEditor may be \
                 written and its disk has room; where the entry names a \
                 refused session file, move it away.",
        finding: None,
    };

    /// A folder's `.gitignore` file was not taken into its rules.
    TEXT_EDITOR_IGNORE_RULES_NOT_READ = {
        id: "text-editor-ignore-rules-not-read",
        message_id: 0x3b5a_d715_d92b_4974_9dc4_fe78_607c_088e,
        kind: Operational,
        category: Reliability,
        title: "A .gitignore file was not taken by the Text Editor's folder pane",
        explanation: "The folder pane of the Text Editor hides what a \
                      folder's .gitignore files ignore, as Git does. A \
                      .gitignore could not be read, did not read as rules, \
                      or would have taken the rules in force beyond their \
                      bounds, for the reason the entry says: its folder \
                      shows what its rules would have hidden, rather than \
                      hiding it all.",
        remedy: "Nothing, where the folder is shown as it is. A .gitignore \
                 Git itself reads and the pane does not is a defect of \
                 atomos: report it.",
        finding: None,
    };

    /// The `.editorconfig` files above a document could not be read.
    TEXT_EDITOR_EDITORCONFIG_NOT_READ = {
        id: "text-editor-editorconfig-not-read",
        message_id: 0xb135_cbbf_9b00_4ca5_a8a6_0df1_5990_f39f,
        kind: Operational,
        category: Reliability,
        title: "An .editorconfig file was not taken by the Text Editor",
        explanation: "The Text Editor reads the .editorconfig files in the \
                      folders above a document for how it is written: its \
                      indentation, its line ends, its encoding. A file \
                      could not be read or matched, for the reason the \
                      entry says, and was passed over -- or none could be, \
                      and the document keeps the person's own settings.",
        remedy: "Where the file may not be read, see to its permissions; a \
                 file EditorConfig's own tools read and the Text Editor does \
                 not is a defect of atomos: report it.",
        finding: None,
    };

    /// A folder could not be shown in Files.
    TEXT_EDITOR_FOLDER_NOT_SHOWN = {
        id: "text-editor-folder-not-shown",
        message_id: 0x09fb_fbcf_8a22_4da0_aff4_18ab_11ff_1f23,
        kind: Operational,
        category: Reliability,
        title: "The Text Editor could not show a folder in Files",
        explanation: "The person asked the Text Editor to show a folder in \
                      Files -- the folder pane's, one of its entries', or a \
                      document's --, which it opens with the app that opens \
                      folders. The folder could not be opened, for the \
                      reason the entry says, and a toast or an alert said \
                      so.",
        remedy: "Read Files's entries (atomos-files): it may not start; and \
                 see that it is the app that opens folders.",
        finding: None,
    };

    /// The font dialog failed.
    TEXT_EDITOR_FONT_NOT_CHOSEN = {
        id: "text-editor-font-not-chosen",
        message_id: 0x8a2f_8aac_5303_456d_a004_88ba_a736_7713,
        kind: Operational,
        category: Reliability,
        title: "The Text Editor's font dialog failed",
        explanation: "The person opened GTK's font dialog from the Text \
                      Editor's preferences to choose its font, and the \
                      dialog failed for the reason the entry says, rather \
                      than being dismissed: the font is unchanged.",
        remedy: "Choose the font again. Where it fails again, report the \
                 entry as a defect of atomos.",
        finding: None,
    };

    /// A replacement of a search's match was refused.
    TEXT_EDITOR_REPLACEMENT_REFUSED = {
        id: "text-editor-replacement-refused",
        message_id: 0x9e7b_6c10_a347_46c7_8705_62d2_3fdb_cffc,
        kind: Operational,
        category: Reliability,
        title: "The Text Editor could not replace a match",
        explanation: "The person asked the Text Editor to replace one match \
                      of a search, or every match, and GtkSourceView \
                      refused, for the reason the entry says: most often a \
                      regular expression's replacement that names a group \
                      the expression does not have. The text is unchanged.",
        remedy: "Mend the replacement -- a \\1 names the expression's first \
                 group -- and replace again.",
        finding: None,
    };

    /// The desktop's privacy settings could not be opened.
    TEXT_EDITOR_PRIVACY_SETTINGS_UNREAD = {
        id: "text-editor-privacy-settings-unread",
        message_id: 0xbb8e_2263_dddb_49f4_9e03_a998_3434_647a,
        kind: Operational,
        category: Reliability,
        title: "The Text Editor could not open the desktop's privacy settings",
        explanation: "The Text Editor remembers the files it opened as recent \
                      files only where the desktop's privacy settings \
                      (org.gnome.desktop.privacy) let it. They could not be \
                      opened, for the reason the entry says -- most often \
                      their schema is not installed -- and recent files are \
                      remembered, as upstream does without them.",
        remedy: "An image of the desktop installs the schema: where it is \
                 missing, update the image. Elsewhere, nothing.",
        finding: None,
    };
}
