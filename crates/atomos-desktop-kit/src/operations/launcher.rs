// SPDX-License-Identifier: Apache-2.0

//! The progress of an app's work under its icon in the dock, told through
//! the `com.canonical.Unity.LauncherEntry` interface: the de-facto standard
//! a dock reads an app's progress from -- Ubuntu's Dash to Dock, KDE
//! Plasma's task manager, elementary's Plank and Dock, all of them reading
//! the same signal -- which needs no change to GTK or any other library
//! (the owner, 2026-12-20, Q4; refined in Q-629: over D-Bus, the layer
//! between apps and the desktop).
//!
//! The app broadcasts `Update(s app_uri, a{sv} properties)` from its own
//! object on the session bus; the dock listens for it from any sender and
//! matches `app_uri`, `application://<desktop file>`, to the icon. Of the
//! properties the kit says two: `progress`, a double from 0 to 1, and
//! `progress-visible`. It says no `count`: a dock draws a count as a badge
//! of unread things, which running work is not.
//!
//! What the dock believes is the dock's to check: the desktop shell accepts
//! an app's entry only from the app its sender runs as, told by the pidfd
//! the bus hands of the sender and the unit the kernel says it runs in
//! (Q-629; decision 0227, amended 2026-12-26), so that no other process can
//! draw progress under another app's icon. The kit's
//! part is to send the truth: the weighted progress of all the app's work
//! the indicator shows, in whole percent, sent only when that percent
//! changes or the progress shows or goes -- at most a hundred signals for
//! the longest work, and none while nothing is shown.

use adw::prelude::*;

use crate::application::Application;

/// The interface the dock reads.
pub const INTERFACE: &str = "com.canonical.Unity.LauncherEntry";

/// Its signal.
pub const SIGNAL: &str = "Update";

/// The progress, a double from 0 to 1.
pub const PROGRESS: &str = "progress";

/// Whether the dock shows the progress.
pub const PROGRESS_VISIBLE: &str = "progress-visible";

/// The entry the dock knows the app of `identifier` by: its desktop file's.
#[must_use]
pub fn uri(identifier: &str) -> String {
    format!("application://{identifier}.desktop")
}

/// `fraction` in whole percent, from 0 to 100: what a dock's bar of a few
/// dozen pixels shows, and what keeps the signal from being sent ten times
/// a second for the same picture.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "clamped to 0..=1 and scaled: a whole number from 0 to 100, NaN 0"
)]
pub fn percent(fraction: f64) -> u8 {
    (fraction.clamp(0.0, 1.0) * 100.0).round() as u8
}

/// The properties of the signal for `progress`: the percent shown, or
/// none where the dock shows none.
#[must_use]
pub fn properties(progress: Option<u8>) -> glib::Variant {
    let properties = glib::VariantDict::new(None);
    properties.insert(
        PROGRESS,
        progress.map_or(0.0, |percent| f64::from(percent) / 100.0),
    );
    properties.insert(PROGRESS_VISIBLE, progress.is_some());
    properties.end()
}

/// Tells the dock `progress` of `application`, the program `identifier`'s,
/// from its own object on the session bus. An application on no bus tells
/// nobody.
pub(super) fn told(application: &Application, identifier: &str, progress: Option<u8>) {
    let Some((connection, path)) = application.exported() else {
        return;
    };
    // `(sa{sv})`, the API's: the properties a dictionary of the signal's
    // own, never one boxed in a variant (`(sv)`), which a dock drops.
    let signal =
        glib::Variant::tuple_from_iter([uri(identifier).to_variant(), properties(progress)]);
    // GDBus refuses a signal only on a connection that has closed: the
    // session is ending, and no dock is left to tell.
    let _ = connection.emit_signal(None, &path, INTERFACE, SIGNAL, Some(&signal));
}

#[cfg(test)]
mod tests {
    use atomos_testkit::floats;
    use proptest::prelude::*;

    use super::{PROGRESS, PROGRESS_VISIBLE, percent, properties, uri};

    #[test]
    fn the_entry_is_the_desktop_file_s() {
        assert_eq!(
            uri("de.ts13.atomos.ArchiveManager"),
            "application://de.ts13.atomos.ArchiveManager.desktop"
        );
    }

    #[test]
    fn progress_is_said_in_whole_percent() {
        assert_eq!(percent(0.0), 0);
        assert_eq!(percent(0.004), 0);
        assert_eq!(percent(0.005), 1);
        assert_eq!(percent(0.5), 50);
        assert_eq!(percent(1.0), 100);
        assert_eq!(percent(2.0), 100);
        assert_eq!(percent(f64::NAN), 0);
        assert_eq!(percent(-1.0), 0);
    }

    /// Verifies: R23.5.
    #[test]
    fn the_properties_say_the_progress_and_whether_it_shows() {
        let read = |properties: &glib::Variant| {
            let dictionary = glib::VariantDict::new(Some(properties));
            (
                dictionary.lookup::<f64>(PROGRESS).ok().flatten(),
                dictionary.lookup::<bool>(PROGRESS_VISIBLE).ok().flatten(),
            )
        };
        assert_eq!(read(&properties(Some(42))), (Some(0.42), Some(true)));
        let gone = properties(None);
        assert_eq!(read(&gone), (Some(0.0), Some(false)));
        assert_eq!(gone.n_children(), 2, "no count, no urgency: {gone}");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Every fraction is a percent from 0 to 100, never moving back as
        /// the fraction moves on.
        #[test]
        fn percent_is_bounded_and_monotonic(first in floats::within(0.0_f64..=1.0), second in floats::within(0.0_f64..=1.0)) {
            let (low, high) = if first <= second { (first, second) } else { (second, first) };
            prop_assert!(percent(low) <= percent(high));
            prop_assert!(percent(high) <= 100);
        }
    }
}
