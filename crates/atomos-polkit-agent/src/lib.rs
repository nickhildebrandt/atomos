// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The polkit authentication agent of the atomos Desktop (decision 0244):
//! GNOME Shell's agent (`js/ui/components/polkitAgent.js`) as a
//! program of its own, which the compositor starts in the person's session
//! as the role of its trusted prompt.
//!
//! - It finds its session as logind keeps it ([`session`]): a session of
//!   class `user`, opened through the PAM service `atomos-desktop`, whose
//!   scope lists the agent's process. A process in no such session does
//!   not start.
//! - It registers on the system bus as that session's agent
//!   (`RegisterAuthenticationAgent`, [`agent`]) and serves polkit's
//!   `AuthenticationAgent` interface ([`interface`]);
//!   where polkitd restarts, it registers again with the new one.
//! - A request is answered only for polkitd: the caller must be the bus's
//!   owner of `org.freedesktop.PolicyKit1` that took the registration,
//!   running as polkitd's account (`polkitd`). It is shown
//!   only for a subject of the agent's own session, as polkitd itself
//!   places it; one for another session is refused.
//! - The person authenticates in GNOME Shell's dialog ([`dialog`]), and
//!   polkit's socket-activated helper judges the answer ([`helper`],
//!   [`authentication`]): the agent never tells polkitd anything itself.
//!   No program is started.
//!
//! The program is `src/main.rs`, which reads its words by its tree
//! ([`command_line`]) and runs [`program::run`]. The rest is a library so
//! that the window tests in `tests/` (a `harness = false` target on a
//! headless display) drive the same agent the program runs.

#![forbid(unsafe_code)]

pub mod agent;
pub mod authentication;
pub mod command_line;
pub mod dialog;
mod fault;
pub mod helper;
pub mod interface;
pub mod journal;
pub mod messages;
pub mod program;
pub mod session;
