// SPDX-License-Identifier: Apache-2.0

//! The session's end (the owner, 2026-12-20, Q-629 Q-c; decision 0209):
//! logout, power-off and restart, asked of the person with the busy apps
//! listed where an app holds the end off.
//!
//! - **Who asks** is whoever calls gnome-session's `Logout`, `Shutdown` or
//!   `Reboot` on the session bus -- the shell's menu, as GNOME Shell's
//!   does, so that the shell keeps upstream's path (quicksettings1's review,
//!   2026-12-23).
//! - **When the person is asked** follows gnome-session's three `Logout`
//!   modes, `Shutdown` and `Reboot` being asked in its `normal` mode: in
//!   `normal` the person is always asked where a shell is there to ask --
//!   GNOME Shell's menu calls `Logout(0)` and `Shutdown()` and leaves the
//!   question to this dialog --, and with nothing held off and no shell
//!   the end comes at once; in `no confirmation` only where an inhibition
//!   holds the session's end off (GTK's `LOGOUT`); in `force` never. Each
//!   of the three ends ends the session, so `LOGOUT` holds off each.
//! - **How the person is asked** is GNOME Shell's end-session dialog,
//!   gnome-session's contract with it
//!   (`org.gnome.SessionManager.EndSessionDialog`): `Open` with the end's
//!   type and the object of every inhibition that holds it off, the shell
//!   reading each one's app and reason from it; the answer is one of
//!   `ConfirmedLogout`, `ConfirmedShutdown` and `ConfirmedReboot` -- the
//!   person may choose another end than was asked, as GNOME's dialog lets
//!   them -- or `Canceled` or `Closed`, which keep the session. The desktop
//!   shell serves it under its own name ([`SHELL`]). With work held off
//!   and no desktop shell there to ask, the end is refused: work is never lost
//!   unasked. A question not answered within [`ASKED_AT_MOST`] is closed
//!   (the dialog's `Close`) and the session goes on.
//! - **What ends**: the logout ends the person's graphical session alone,
//!   by logind's `Terminate` of that one session (the coordinator's ruling
//!   of 2026-12-23 11:07 on archreview-r31 R31-8: `KillUserProcesses=`
//!   stays `no`, so a person's SSH logins and what runs in them are not
//!   touched); power-off and restart are logind's `PowerOff` and `Reboot`,
//!   asked interactively as gnome-session asks them. The inhibitors the
//!   session holds at logind for the apps stay held: logind does not hold
//!   a person's own power-off off by that person's own inhibitors, and
//!   were logind to refuse the end, the machine's sleep stays held off.

use std::time::Duration;

/// The name the end-session dialog is served under: the desktop shell's,
/// whose process the dialog is.
pub const SHELL: &str = atomos_namespace::reverse_domain!("DesktopShell");

/// The dialog's object, as GNOME Shell serves it.
pub const DIALOG_PATH: &str = "/org/gnome/SessionManager/EndSessionDialog";

/// The dialog's interface, gnome-session's contract with the shell.
pub const DIALOG: atomos_namespace::ReverseDomainName =
    atomos_namespace::ReverseDomainName::standard(
        atomos_namespace::Standard::Gnome,
        "org.gnome.SessionManager.EndSessionDialog",
    );

/// How long the dialog stays open before it counts down to the end where
/// no app is listed, gnome-session's value.
pub const SECONDS_OPEN: u32 = 60;

/// How long the person is asked at most: the dialog's time and half as
/// much again. Unanswered by then, the dialog is closed and the session
/// goes on -- a shell that hangs, or a person gone, keeps the session.
pub const ASKED_AT_MOST: Duration = Duration::from_secs(90);

/// How long the dialog is told to stay open, the person asked for at most
/// `asked_at_most`. GNOME Shell's dialog confirms its last button when it
/// has counted down (`endSessionDialog.js`, `_startTimer`), apps listed or
/// not. With nothing listed that is gnome-session's way, [`SECONDS_OPEN`];
/// with apps listed the dialog is told a time [`SECONDS_OPEN`] beyond the
/// question's own, so that the service closes it unanswered before any
/// countdown could end the session: work is never lost unasked, whatever
/// the shell's dialog does at zero.
#[must_use]
pub fn seconds_open(busy: bool, asked_at_most: Duration) -> u32 {
    if busy {
        u32::try_from(asked_at_most.as_secs())
            .unwrap_or(u32::MAX)
            .saturating_add(SECONDS_OPEN)
    } else {
        SECONDS_OPEN
    }
}

/// An end of the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The person's graphical session ends; the machine runs on.
    Logout,
    /// The machine powers off.
    PowerOff,
    /// The machine restarts.
    Restart,
}

impl End {
    /// The dialog's type for it, as GNOME Shell numbers them.
    #[must_use]
    pub const fn dialog_type(self) -> u32 {
        match self {
            Self::Logout => 0,
            Self::PowerOff => 1,
            Self::Restart => 2,
        }
    }

    /// It, as the journal says it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Logout => "logout",
            Self::PowerOff => "power-off",
            Self::Restart => "restart",
        }
    }
}

/// How a logout is asked for: gnome-session's `Logout` modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// gnome-session's `normal` (0): the person asked, where a shell is
    /// there to ask.
    Normal,
    /// gnome-session's `no confirmation` (1): the person asked only where
    /// work is held.
    NoConfirmation,
    /// gnome-session's `force` (2): nobody asked, whatever is held.
    Force,
}

impl Mode {
    /// The mode `number` names, where it names one.
    #[must_use]
    pub const fn of(number: u32) -> Option<Self> {
        match number {
            0 => Some(Self::Normal),
            1 => Some(Self::NoConfirmation),
            2 => Some(Self::Force),
            _ => None,
        }
    }
}

/// What an end asked for comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Course {
    /// It comes at once.
    Now,
    /// The person is asked first, these inhibitions listed by their
    /// cookies; with none listed, it comes at once where no shell is there
    /// to ask.
    Ask(Vec<u32>),
}

/// What an end asked in `mode` comes to, where `busy` are the cookies of
/// the inhibitions that hold the session's end off.
#[must_use]
pub fn course(mode: Mode, busy: Vec<u32>) -> Course {
    match mode {
        Mode::Normal => Course::Ask(busy),
        Mode::NoConfirmation if !busy.is_empty() => Course::Ask(busy),
        Mode::NoConfirmation | Mode::Force => Course::Now,
    }
}

/// The person's answer in the dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// This end, confirmed.
    Confirmed(End),
    /// The session kept: cancelled, or the dialog closed.
    Kept,
}

/// The answer the dialog's signal `member` gives, where it gives one.
#[must_use]
pub fn answer(member: &str) -> Option<Answer> {
    match member {
        "ConfirmedLogout" => Some(Answer::Confirmed(End::Logout)),
        "ConfirmedShutdown" => Some(Answer::Confirmed(End::PowerOff)),
        "ConfirmedReboot" => Some(Answer::Confirmed(End::Restart)),
        "Canceled" | "Closed" => Some(Answer::Kept),
        _ => None,
    }
}
