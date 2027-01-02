// SPDX-License-Identifier: GPL-3.0-or-later

//! The top bar's power menu: the machine powered off or restarted through
//! logind, as gnome-shell's system menu does in gdm mode
//! (`js/ui/status/system.js`, `js/misc/loginManager.js`).
//!
//! **Who may.** The greeter's session is the seat's active one, and
//! logind's polkit defaults let the active session's processes power off
//! and restart -- `org.freedesktop.login1.power-off`, `reboot` and their
//! `-multiple-sessions` forms are `allow_active=yes` in Debian's systemd
//! 257 -- while ignoring an inhibitor asks an administrator
//! (`power-off-ignore-inhibit`, `auth_admin_keep`). The greeter has no
//! polkit agent to answer such a question, so an act is offered only where
//! logind says it is allowed outright (`CanPowerOff` and `CanReboot` answer
//! `yes`), and asked without interaction: logind refuses rather than asks.
//! A confirmation comes first, as gnome-shell's end-session dialog does.

use atomos_desktop_kit::label::Label;
use atomos_gettext::Message;
use atomos_greeter_model::text;
use glib::prelude::ToVariant as _;

use crate::messages;

/// logind's name on the system bus.
pub const LOGIND: &str = "org.freedesktop.login1";

/// logind's manager's path.
pub const PATH: &str = "/org/freedesktop/login1";

/// logind's manager's interface.
pub const MANAGER: &str = "org.freedesktop.login1.Manager";

/// How long logind is waited for, in milliseconds.
pub const WITHIN: i32 = 25_000;

/// What the power menu does to the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Power it off.
    PowerOff,
    /// Restart it.
    Restart,
}

impl Act {
    /// Every act, in the menu's order.
    pub const ALL: [Self; 2] = [Self::PowerOff, Self::Restart];

    /// The action's name in the window's group.
    #[must_use]
    pub const fn action(self) -> &'static str {
        match self {
            Self::PowerOff => "power-off",
            Self::Restart => "restart",
        }
    }

    /// logind's method that says whether it may be done.
    #[must_use]
    pub const fn can(self) -> &'static str {
        match self {
            Self::PowerOff => "CanPowerOff",
            Self::Restart => "CanReboot",
        }
    }

    /// logind's method that does it.
    #[must_use]
    pub const fn method(self) -> &'static str {
        match self {
            Self::PowerOff => "PowerOff",
            Self::Restart => "Reboot",
        }
    }

    /// The menu's item.
    #[must_use]
    pub const fn item(self) -> Label {
        match self {
            Self::PowerOff => messages::POWER_OFF_ITEM,
            Self::Restart => messages::RESTART_ITEM,
        }
    }

    /// The confirmation's title.
    #[must_use]
    pub const fn title(self) -> Message {
        match self {
            Self::PowerOff => text::POWER_OFF_TITLE,
            Self::Restart => text::RESTART_TITLE,
        }
    }

    /// The confirmation's button.
    #[must_use]
    pub const fn button(self) -> Label {
        match self {
            Self::PowerOff => messages::POWER_OFF_BUTTON,
            Self::Restart => messages::RESTART_BUTTON,
        }
    }

    /// What the message line says where logind refused it.
    #[must_use]
    pub const fn refused(self) -> Message {
        match self {
            Self::PowerOff => text::POWER_OFF_REFUSED,
            Self::Restart => text::RESTART_REFUSED,
        }
    }
}

/// Whether logind lets the greeter's session do `act` without asking.
pub async fn offered(bus: &gio::DBusConnection, act: Act) -> bool {
    bus.call_future(
        Some(LOGIND),
        PATH,
        MANAGER,
        act.can(),
        None,
        None,
        gio::DBusCallFlags::NONE,
        WITHIN,
    )
    .await
    .ok()
    .and_then(|answer| answer.get::<(String,)>())
    .is_some_and(|(answer,)| answer == "yes")
}

/// `act` asked of logind, without interaction.
///
/// # Errors
///
/// What logind refused it with, or why it could not be asked.
pub async fn done(bus: &gio::DBusConnection, act: Act) -> Result<(), glib::Error> {
    bus.call_future(
        Some(LOGIND),
        PATH,
        MANAGER,
        act.method(),
        Some(&(false,).to_variant()),
        None,
        gio::DBusCallFlags::NONE,
        WITHIN,
    )
    .await
    .map(drop)
}
