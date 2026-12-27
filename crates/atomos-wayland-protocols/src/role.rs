// SPDX-License-Identifier: Apache-2.0

//! The roles a program of the desktop plays towards the compositor: one
//! enumeration, read by the compositor -- which privileged globals a
//! connection of the role sees (`atomos-wayland`'s `access`), and where a
//! window of the shell's goes -- and by the programs that play them, the
//! shell's among them, which take their role by its [`ShellRole::word`].
//!
//! It stands beside the protocols, and not in either side's crate, because
//! both sides read it: the compositor serves a role, a client plays one,
//! and neither depends on the other (the owner, 2026-12-21; roadmap
//! M22.12).

/// A role a program plays towards the compositor: a component of the
/// shell, or another program the desktop's privileged globals are given to.
/// A connection's role is the one it was inserted with, never one it names
/// (the rulebook's R22.34).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShellRole {
    /// The top bar: the clock and its calendar, the quick settings.
    Panel,
    /// The activities overview: the search, the dock, the workspaces and
    /// the windows' captions in the overview the compositor draws.
    Overview,
    /// The application switcher of Alt+Tab, a process of its own so that
    /// it works while the overview's is gone (desktop-quality ST-1).
    Switcher,
    /// The close dialog: the dialog shown over a window whose client does
    /// not answer, with Wait and Force Quit, gnome-shell's `CloseDialog`
    /// (`js/ui/closeDialog.js`). A process of its own, so that it is shown
    /// whatever another component does.
    CloseDialog,
    /// The clipboard history (Super+V, roadmap M22.161): the one client
    /// told whatever any program copies, through data-control, and that
    /// may set either selection without the focus. A process of its own,
    /// so that no other component holds what was copied.
    ClipboardHistory,
    /// Notifications, as banners and in their list.
    Notifications,
    /// The lock screen, the one client that may lock and unlock the
    /// session (desktop-quality SE-21).
    Lock,
    /// The login screen: one full-screen window, the only client of a
    /// compositor in greeter mode, which has no public socket.
    Greeter,
    /// The sandbox's launcher, which makes each sandboxed app's own socket
    /// through `wp_security_context_v1` (desktop-quality SE-12).
    Launcher,
    /// The input method (decision 0222): it is told what the focused field
    /// holds, writes into it and types keys for it (desktop-quality SE-17).
    InputMethod,
    /// The protected dialog of every secret and approval (roadmap M22.227):
    /// its two windows, the question and the badge in the top bar's
    /// region. Never a program the compositor starts: its connection is
    /// one end of a socket pair the login daemon makes for one live
    /// question and hands the compositor with the question's cookie, and
    /// it is served only while that cookie is live. Placed above
    /// everything, the lock screen included, with the input to it alone.
    Prompt,
}

impl ShellRole {
    /// Every role, in the order of the enumeration.
    pub const ALL: [Self; 11] = [
        Self::Panel,
        Self::Overview,
        Self::Switcher,
        Self::CloseDialog,
        Self::ClipboardHistory,
        Self::Notifications,
        Self::Lock,
        Self::Greeter,
        Self::Launcher,
        Self::InputMethod,
        Self::Prompt,
    ];

    /// The role's word: the argument a program is told its role by, and
    /// the name its journal lines and units give it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Panel => "panel",
            Self::Overview => "overview",
            Self::Switcher => "switcher",
            Self::CloseDialog => "close-dialog",
            Self::ClipboardHistory => "clipboard-history",
            Self::Notifications => "notifications",
            Self::Lock => "lock",
            Self::Greeter => "greeter",
            Self::Launcher => "launcher",
            Self::InputMethod => "input-method",
            Self::Prompt => "prompt",
        }
    }

    /// The role whose [`word`](Self::word) `word` is, where one is.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.word() == word)
    }

    /// Whether the role is one of the trusted path's: what its surfaces
    /// show is the system speaking to the person alone -- the lock screen,
    /// the login screen, and the protected dialog's question and badge
    /// (decision 0297) -- so that a window of theirs told it is suspended
    /// is shown again only as it draws anew (the compositor's
    /// `ShownAgain`); each is left out of every capture too
    /// ([`ShellRole::is_left_out_of_captures`]). The one list of trusted
    /// roles: every reader asks it here, and every role answers it in this
    /// match, which names each.
    #[must_use]
    pub const fn is_trusted(self) -> bool {
        match self {
            Self::Lock | Self::Greeter | Self::Prompt => true,
            Self::Panel
            | Self::Overview
            | Self::Switcher
            | Self::CloseDialog
            | Self::ClipboardHistory
            | Self::Notifications
            | Self::Launcher
            | Self::InputMethod => false,
        }
    }

    /// Whether every capture leaves the role's surfaces out: what they
    /// show is the person's alone to see -- the trusted path's, the lock
    /// screen, the login screen and the protected dialog's question and
    /// badge (decision 0297), and the clipboard history, which shows what
    /// was copied (the coordinator's ruling of 2026-12-27) -- so that no
    /// screen sharing, screenshot or recording holds a pixel of them and no
    /// capture chooser offers them as a source (roadmap M22.83, rulebook
    /// R22.37). The history is no trusted role: it takes no part of the
    /// trusted path's showing again ([`ShellRole::is_trusted`]). The one
    /// list of what captures leave out by role: every reader asks it here,
    /// and every role answers it in this match, which names each.
    #[must_use]
    pub const fn is_left_out_of_captures(self) -> bool {
        match self {
            Self::Lock | Self::Greeter | Self::Prompt | Self::ClipboardHistory => true,
            Self::Panel
            | Self::Overview
            | Self::Switcher
            | Self::CloseDialog
            | Self::Notifications
            | Self::Launcher
            | Self::InputMethod => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::ShellRole;

    #[test]
    fn every_role_is_listed_once_and_read_back_by_its_word() {
        for role in ShellRole::ALL {
            assert_eq!(ShellRole::from_word(role.word()), Some(role));
        }
        let distinct: BTreeSet<_> = ShellRole::ALL.into_iter().collect();
        assert_eq!(distinct.len(), ShellRole::ALL.len());
        let words: BTreeSet<_> = ShellRole::ALL.into_iter().map(ShellRole::word).collect();
        assert_eq!(words.len(), ShellRole::ALL.len(), "no word names two roles");
    }

    /// Verifies: R22.37. Technique: decision table over every role.
    /// Oracle: specification.
    ///
    /// Roadmap M22.83, decision 0297 and the coordinator's ruling of
    /// 2026-12-27: the lock screen, the login screen and the protected
    /// dialog are the trusted roles, and no other role is; captures leave
    /// out those three and the clipboard history, and no other role.
    #[test]
    fn each_role_is_trusted_and_left_out_of_captures_as_its_row_says() {
        // (role, trusted, left out of captures): a row for every role, in
        // the enumeration's order, so that a role added is a row added.
        let table = [
            (ShellRole::Panel, false, false),
            (ShellRole::Overview, false, false),
            (ShellRole::Switcher, false, false),
            (ShellRole::CloseDialog, false, false),
            (ShellRole::ClipboardHistory, false, true),
            (ShellRole::Notifications, false, false),
            (ShellRole::Lock, true, true),
            (ShellRole::Greeter, true, true),
            (ShellRole::Launcher, false, false),
            (ShellRole::InputMethod, false, false),
            (ShellRole::Prompt, true, true),
        ];
        let roles: Vec<ShellRole> = table.iter().map(|&(role, _, _)| role).collect();
        assert_eq!(roles, ShellRole::ALL);
        for (role, trusted, left_out) in table {
            assert_eq!(role.is_trusted(), trusted, "{role:?} trusted");
            assert_eq!(
                role.is_left_out_of_captures(),
                left_out,
                "{role:?} left out"
            );
        }
    }

    #[test]
    fn a_word_of_no_role_names_none() {
        // Partition: the empty word, a word of another case, a component's
        // part that is no role, and a role's word with a space.
        for word in ["", "Panel", "dock", "panel "] {
            assert_eq!(ShellRole::from_word(word), None, "{word:?}");
        }
    }
}
