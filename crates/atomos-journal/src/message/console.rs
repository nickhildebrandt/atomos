// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-console, the Console: what keeps a tab's shell
//! from starting where it was asked to, a shell's end said by another than
//! its host service, a shell's unit not inspected, and what the person
//! asked of a tab that could not be done -- a link or a folder opened, the
//! clipboard read, a search. What every app says alike is
//! [`super::desktop`]'s.

use super::declaration::messages;
use crate::entry::FieldName;

messages! {
    /// The directory a shell was asked to start in has no UTF-8 name: it
    /// starts in the home.
    CONSOLE_DIRECTORY_NOT_UTF8 = {
        id: "console-directory-not-utf8",
        message_id: 0x858e_5aa3_ef40_4ff7_b719_184e_3496_7512,
        kind: Operational,
        category: Reliability,
        title: "A shell starts in the home, not in the directory asked for",
        explanation: "The Console was asked to open a shell in a \
                      directory whose name is not UTF-8 -- the entry names \
                      none, as a directory's name is the person's: \
                      neither the session bus nor the service manager, \
                      whose working directory is a string, can be told it. \
                      The shell starts in the person's home instead.",
        remedy: "Rename the directory to a name in UTF-8, or change to it in \
                 the shell.",
        finding: None,
    };

    /// A shell's end said by another than the Console's host service was
    /// passed over.
    CONSOLE_SHELL_END_PASSED_OVER = {
        id: "console-shell-end-passed-over",
        message_id: 0x3920_c4a9_cbfb_4205_869e_0ac2_cf05_9767,
        kind: Operational,
        category: Security,
        title: "A shell's end said by another than the host service was passed over",
        explanation: "The Console ends a tab where atomos-console-host, the \
                      service that started its shell, says the shell ended. \
                      A connection of the session bus the entry names said \
                      such an end, and it is not the service -- or whether \
                      it is could not be asked of the bus, for the reason \
                      the entry says. The end was passed over, and the tab \
                      runs on.",
        remedy: "Nothing, where it happens once as the service is started \
                 again. Otherwise find the program behind the connection \
                 the entry names: it pretends to be the Console's host \
                 service.",
        finding: None,
    };

    /// A tab's shell could not be started: the tab says why.
    CONSOLE_SHELL_NOT_STARTED = {
        id: "console-shell-not-started",
        message_id: 0xbd28_9445_ddba_4f19_97a7_4449_d389_4e05,
        kind: Operational,
        category: Reliability,
        title: "A tab's shell could not be started",
        explanation: "The Console asks atomos-console-host to start each \
                      tab's shell on the host, and the shell could not be \
                      started, for the reason the entry says: the service \
                      could not be reached or refused, or its terminal could \
                      not be taken, or the person's service manager, which \
                      places the service in its unit, was not anchored, or \
                      an answer came from another connection than the one \
                      asked -- its word in the entry's field \
                      ATOMOS_CONSOLE_REFUSAL. The tab stays open and says \
                      why, and runs nothing.",
        remedy: "Read the reason; where the service refused, its own entry \
                 (console-host-call-refused) says why. Where the word is \
                 impostor, another program of the person's holds \
                 systemd's name: find it as the name's owner on the \
                 person's session bus; where it is forged, a program of \
                 the person's answered in another's place. Open a new tab \
                 to try again.",
        finding: None,
    };

    /// What runs in a tab's shell could not be inspected.
    CONSOLE_SHELL_NOT_INSPECTED = {
        id: "console-shell-not-inspected",
        message_id: 0x1571_dbe3_81d9_4da3_80d3_fc2e_d585_af3d,
        kind: Operational,
        category: Reliability,
        title: "What runs in a tab's shell could not be inspected",
        explanation: "The Console asks atomos-console-host what runs in a \
                      tab's shell -- another user's rights, another machine, \
                      the commands beside the shell -- when its contents \
                      change and before the tab closes. The service did not \
                      answer, for the reason the entry says: the tab's \
                      header shows no such status, and closing it does not \
                      warn of commands that would end with it.",
        remedy: "Nothing, where it happens once. Where it stays, read \
                 atomos-console-host's entries just before this one.",
        finding: None,
    };

    /// A link or a folder the person asked to open could not be opened.
    CONSOLE_LAUNCH_FAILED = {
        id: "console-launch-failed",
        message_id: 0xc135_5175_eaea_4af7_aeee_378a_31d5_ce6d,
        kind: Operational,
        category: Reliability,
        title: "A link or a folder could not be opened from the Console",
        explanation: "The person asked to open a link in a tab, or to show \
                      a shell's directory in the file manager, and it could \
                      not be done, for the reason the entry says: no app is \
                      set for it, or the app could not be started. The \
                      Console said so in a toast.",
        remedy: "See that an app is installed and chosen for the kind of \
                 link -- a web browser, the file manager -- and try again.",
        finding: None,
    };

    /// The clipboard could not be read for a paste.
    CONSOLE_CLIPBOARD_UNREAD = {
        id: "console-clipboard-unread",
        message_id: 0x904a_89b4_50ee_4e95_a0e4_4400_bce7_3dcc,
        kind: Operational,
        category: Reliability,
        title: "The clipboard could not be read for a paste",
        explanation: "The person asked to paste into a tab, and the \
                      clipboard's text could not be read, for the reason the \
                      entry says: what the clipboard holds is no text, or \
                      the app that holds it did not hand it over. Nothing \
                      was pasted, and the Console said so in a toast.",
        remedy: "Copy the text again, and paste it again.",
        finding: None,
    };

    /// A search's pattern was refused: the tab searches for nothing.
    CONSOLE_SEARCH_REFUSED = {
        id: "console-search-refused",
        message_id: 0x696e_e896_812c_40b1_b910_56f9_8f85_8d50,
        kind: Operational,
        category: Reliability,
        title: "A search in a tab was refused",
        explanation: "A search in a tab is a pattern of PCRE2 that matches \
                      the text the person typed, literally: every character \
                      PCRE2 reads as syntax escaped. PCRE2 refused the \
                      pattern, for the reason the entry says, and the tab \
                      searches for nothing.",
        remedy: "Search for a shorter text. Where the text is short, the \
                 refusal is a defect of atomos: report the entry with the \
                 text searched for.",
        finding: None,
    };

    /// One of the Console's own link patterns was refused: links of its
    /// kind are not found.
    CONSOLE_LINK_PATTERN_REFUSED = {
        id: "console-link-pattern-refused",
        message_id: 0x3acf_b95e_8fc3_4e58_bb4a_0bbb_613d_93c3,
        kind: Operational,
        category: Reliability,
        title: "A link pattern of the Console's was refused",
        explanation: "The Console finds links in a tab's text -- addresses \
                      of the web, of mail, of files -- by patterns of its \
                      own, which PCRE2 compiles as a tab opens. One was \
                      refused, for the reason the entry says, and links of \
                      its kind are neither underlined nor opened.",
        remedy: "The patterns are part of the program: report the entry as \
                 a defect of atomos.",
        finding: None,
    };
}

/// The field of [`CONSOLE_SHELL_NOT_STARTED`] that says, as a word, why the
/// person's service manager was not anchored -- the anchoring's own
/// (`atomos_systemd_client::anchor::Refusal::word`), or `forged` for an
/// answer another connection sent in place of the one asked; absent where
/// the shell was not started for another reason.
pub const REFUSAL: FieldName = FieldName::new("ATOMOS_CONSOLE_REFUSAL");
