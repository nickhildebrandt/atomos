// SPDX-License-Identifier: GPL-3.0-or-later

//! The Settings' model, without a screen: GNOME Settings' panels and their
//! search, and what each page (roadmap M22.18) shows,
//! made of the state the one service that owns each setting reports
//! (decision 0217).
//!
//! A page is a function from its service's state to a [`view::View`] --
//! groups of rows, each a value, a choice, toggles, a link, a notice or a
//! level -- which the program draws with one page widget; what a person
//! changes goes back to the owning service through the window's actions,
//! never into a file of another program's (the rulebook, R1.4).
//!
//! - [`panel`]: the panels, their categories, icons and search, and which
//!   wait for their service's interface;
//! - [`power`]: the battery and the power modes, from `de.ts13.atomos.Power`;
//! - [`network`]: the wired networks, from the atomos Network Manager's
//!   model stream;
//! - [`system`]: System's rows and its About subpage;
//! - [`datetime`]: the clock's synchronisation, the date, the time zone
//!   and the clock format;
//! - [`keyboard`]: the machine's layouts, named by XKB's list in the
//!   person's language;
//! - [`sound`]: the output and input devices and their volumes, from
//!   PipeWire's `PulseAudio` server, spoken to by `atomos_pulseaudio`;
//! - [`users`]: the person's picture and name, from accountsservice;
//! - [`appearance`]: light or dark and the background picture, as the
//!   desktop's keys hold them, and the chooser of the person's pictures;
//!   its page is drawn by the desktop's own interface library, and its
//!   panel listed with it;
//! - [`waiting`]: the page of a panel that waits;
//! - [`text`] and [`view`]: what a page says and shows;
//! - [`command_line`]: what the program is started with -- the panel to
//!   show, a search, or the panels' words listed.
//!
//! [`messages`] lists every message the crate can return, which the
//! program's translation template is made from.

#![forbid(unsafe_code)]

pub mod appearance;
pub mod bluetooth;
pub mod command_line;
pub mod datetime;
pub mod keyboard;
pub mod network;
pub mod panel;
pub mod power;
pub mod sound;
pub mod system;
pub mod text;
pub mod users;
pub mod view;
pub mod waiting;

use atomos_gettext::Message;

/// Every message the crate can return, in the order of its modules: the
/// panels', then each page's; no two places share one.
#[must_use]
pub fn messages() -> Vec<Message> {
    let mut all: Vec<Message> = Vec::new();
    for panel in panel::ALL {
        all.extend([panel.title(), panel.description(), panel.keywords()]);
    }
    all.extend([
        panel::messages::APPEARANCE,
        panel::messages::APPEARANCE_COMMENT,
        panel::messages::APPEARANCE_KEYWORDS,
    ]);
    all.extend(power::all());
    all.extend(network::all());
    all.extend(system::all());
    all.extend(datetime::all());
    all.extend(keyboard::all());
    all.extend(sound::all());
    all.extend(users::all());
    all.extend(bluetooth::all());
    all.extend(appearance::all());
    all.extend([waiting::NOT_YET, waiting::UNREACHABLE, waiting::DENIED]);
    all
}

#[cfg(test)]
mod tests {
    use super::messages;

    #[test]
    fn every_message_is_listed_once() {
        let all = messages();
        for (index, message) in all.iter().enumerate() {
            assert!(!all[index + 1..].contains(message), "{message:?} twice");
        }
        // The panels' 33 and Appearance's 3, the Sound page's 39
        // (sound::all), the other pages' 72 -- Appearance's 10 among them --
        // and the waiting pages' 3.
        assert_eq!(all.len(), 150);
    }
}
