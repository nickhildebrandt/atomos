// SPDX-License-Identifier: Apache-2.0

//! Holding off what would end or interrupt a person's work while it runs
//! -- the session's end, the machine's sleep, the screen's blanking -- the
//! one way every app of the atomos Desktop does it (the desktop's rulebook,
//! R23.15; [decision 0209](../../../docs/decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md)).
//!
//! An app holds an [`Inhibitor`] for as long as its reason lasts -- an
//! operation that writes, a medium that plays, a document not saved -- and
//! lets it go by dropping it, on every path: the work's end, a window's
//! closing, an error returned early, a panic unwinding.
//!
//! The inhibitor is asked through GTK's standard path,
//! `gtk::Application::inhibit` (the owner, 2026-12-20, Q-629 Q-c): GTK asks
//! the session manager where one runs, the desktop portal's `Inhibit`
//! otherwise, and on Wayland the compositor's idle inhibitor of the
//! window's surface. The session holds the app's inhibitions, asks before
//! it ends while one holds the session's end off -- GNOME's end-session
//! question lists the busy apps -- and forwards them to logind for the
//! machine's sleep and power-off, as GNOME's session manager does. An app
//! asks nothing of logind itself: it needs neither the system bus nor
//! polkit's right to hold the machine, and every inhibitor is held once.
//!
//! An application that is not registered has no session to ask -- GTK
//! fails an assertion and crashes on one -- and one whose session refuses
//! holds nothing, which GTK warns of; either goes on with its work
//! unheld.

use std::num::NonZeroU32;

use adw::prelude::*;

/// Why an app holds the session and the machine off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Work that writes runs -- an operation of the app's that writes, a
    /// recording: the session's end would lose it, and sleep would leave
    /// it half done. The session's end asks first, and the machine does
    /// not sleep by itself.
    Writing,
    /// A medium plays -- a video, music, a slideshow, a recording played
    /// back: the screen stays on and the machine awake while it plays
    /// (the owner, 2026-12-20, Q-629).
    Playing,
    /// A document has changes not yet saved: the session's end asks first,
    /// as GNOME Text Editor's does.
    Unsaved,
    /// The person asked the machine to stay awake -- the quick settings'
    /// keep-awake toggle (roadmap M12.41): the screen stays on and the
    /// machine awake until they turn it off, as GNOME's Caffeine holds them.
    KeptAwake,
}

impl Reason {
    /// What it asks the session to hold off, as GTK names it.
    #[must_use]
    pub const fn flags(self) -> gtk::ApplicationInhibitFlags {
        match self {
            Self::Writing => {
                gtk::ApplicationInhibitFlags::LOGOUT.union(gtk::ApplicationInhibitFlags::SUSPEND)
            }
            Self::Playing | Self::KeptAwake => {
                gtk::ApplicationInhibitFlags::IDLE.union(gtk::ApplicationInhibitFlags::SUSPEND)
            }
            Self::Unsaved => gtk::ApplicationInhibitFlags::LOGOUT,
        }
    }
}

/// An inhibition held in the session, until it is dropped.
#[derive(Debug)]
#[must_use = "an inhibitor is let go when it is dropped"]
pub struct Inhibitor {
    /// The application whose inhibition it holds; weakly, as an
    /// application's own objects hold their inhibitors.
    application: glib::WeakRef<gtk::Application>,
    /// GTK's cookie of the inhibition; none where the application is not
    /// registered. On Wayland GTK hands out a cookie of its own even where
    /// the session refused, so a cookie says nothing of what the session
    /// holds; giving it back lets go of what it does.
    cookie: Option<NonZeroU32>,
}

impl Inhibitor {
    /// Holds off what `reason` names for `application`, saying `why` in the
    /// person's language -- what the session's end lists the app with.
    /// `window` is the window the reason is shown in, where there is one:
    /// the screen's idle inhibitor is that window's surface's.
    #[expect(
        clippy::disallowed_methods,
        reason = "the kit's one inhibitor holds the session off through GTK's path and lets go on its drop (the desktop's rulebook, R23.15)"
    )]
    pub fn hold(
        application: &impl IsA<gtk::Application>,
        window: Option<&impl IsA<gtk::Window>>,
        reason: Reason,
        why: &str,
    ) -> Self {
        let application = application.as_ref();
        let cookie = if application.is_registered() {
            NonZeroU32::new(application.inhibit(window, reason.flags(), Some(why)))
        } else {
            None
        };
        Self {
            application: application.downgrade(),
            cookie,
        }
    }
}

impl Drop for Inhibitor {
    #[expect(
        clippy::disallowed_methods,
        reason = "the kit's one inhibitor holds the session off through GTK's path and lets go on its drop (the desktop's rulebook, R23.15)"
    )]
    fn drop(&mut self) {
        if let (Some(cookie), Some(application)) = (self.cookie, self.application.upgrade()) {
            application.uninhibit(cookie.get());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Reason;

    #[test]
    fn writing_holds_off_the_session_s_end_and_sleep() {
        assert_eq!(
            Reason::Writing.flags(),
            gtk::ApplicationInhibitFlags::LOGOUT | gtk::ApplicationInhibitFlags::SUSPEND
        );
    }

    #[test]
    fn playing_holds_off_the_screen_s_blanking_and_sleep() {
        assert_eq!(
            Reason::Playing.flags(),
            gtk::ApplicationInhibitFlags::IDLE | gtk::ApplicationInhibitFlags::SUSPEND
        );
    }

    #[test]
    fn a_person_s_keep_awake_holds_off_the_screen_s_blanking_and_sleep() {
        // Requirement: M12.41, the keep-awake toggle turns idle and suspend
        // off (the owner, 2026-12-20). Oracle: decision 0209's table.
        assert_eq!(
            Reason::KeptAwake.flags(),
            gtk::ApplicationInhibitFlags::IDLE | gtk::ApplicationInhibitFlags::SUSPEND
        );
    }

    #[test]
    fn unsaved_changes_hold_off_the_session_s_end_alone() {
        assert_eq!(
            Reason::Unsaved.flags(),
            gtk::ApplicationInhibitFlags::LOGOUT
        );
    }
}
