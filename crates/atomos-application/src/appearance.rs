// SPDX-License-Identifier: Apache-2.0

//! The desktop's appearance, read and never written, from the Settings
//! portal (decision 0227; the library's design U19, R54, R55 and R66):
//! light or dark, chosen centrally (D-20261224-1421-2), reduced motion, the
//! scroll bars over the content or beside it, and the pointer's size --
//! into the window's one appearance value, atomos-style's [`Appearance`],
//! a signal of the window's, so that a change runs only what read it.
//!
//! Every call goes through the portal's one client (04-portalprotocol's
//! [`Portal`]): `ReadAll` of the two namespaces at the start, then each
//! `SettingChanged` heard from the portal alone. No app chooses a scheme of
//! its own, and the accent is the look's, fixed when atomos is built
//! (D-20261223-0742): no key of the person's reaches it. Where the portal
//! does not answer, the window keeps GNOME's default appearance and the
//! failure is told.

use std::fmt;
use std::time::Duration;

use atomos_dbus::dispatch::{Pending, Subscription};
use atomos_dbus::value::{Array, Value};
use atomos_portal_interface::client::{Error, Portal};
use atomos_portal_interface::results::{self, Results};
use atomos_portal_interface::settings::{
    self, APPEARANCE, Changed, ColorScheme, DESKTOP_INTERFACE, DesktopInterface, Namespaces,
};
use atomos_style::{Appearance, Scheme, ScrollBars};
use atomos_view::time::MainLoop;
use atomos_view::{Signal, WriteContext};

/// How long the portal may take to answer the first reading.
pub const ANSWER: Duration = Duration::from_secs(5);

/// The appearance the portal's namespaces `namespaces` say: GNOME's
/// default of each part they do not say.
///
/// # Errors
///
/// [`results::Error::Kind`] for a key of another type than its
/// specification or schema gives it.
pub fn read(namespaces: &Namespaces) -> Result<Appearance, results::Error> {
    let none = Results::default();
    let appearance = settings::Appearance::read(namespaces.namespace(APPEARANCE).unwrap_or(&none))?;
    let interface =
        DesktopInterface::read(namespaces.namespace(DESKTOP_INTERFACE).unwrap_or(&none))?;
    Ok(Appearance {
        scheme: scheme(appearance.color_scheme),
        reduced_motion: appearance.reduced_motion,
        scroll_bars: scroll_bars(interface.overlay_scrolling),
        cursor_size: interface
            .cursor_size
            .unwrap_or(Appearance::DEFAULT.cursor_size),
    })
}

/// `appearance` with the one setting `change` says: the same where the
/// change is of no part of it.
///
/// # Errors
///
/// [`results::Error::Kind`] for a value of another type than the key's.
pub fn changed(appearance: Appearance, change: &Changed) -> Result<Appearance, results::Error> {
    let one = Results::read(&Value::Array(Array::variant_dictionary([(
        change.key.clone(),
        change.value.clone(),
    )])))?;
    let mut now = appearance;
    match (change.namespace.as_str(), change.key.as_str()) {
        (APPEARANCE, "color-scheme") => {
            now.scheme = scheme(settings::Appearance::read(&one)?.color_scheme);
        }
        (APPEARANCE, "reduced-motion") => {
            now.reduced_motion = settings::Appearance::read(&one)?.reduced_motion;
        }
        (DESKTOP_INTERFACE, "cursor-size") => {
            now.cursor_size = DesktopInterface::read(&one)?
                .cursor_size
                .unwrap_or(Appearance::DEFAULT.cursor_size);
        }
        (DESKTOP_INTERFACE, "overlay-scrolling") => {
            now.scroll_bars = scroll_bars(DesktopInterface::read(&one)?.overlay_scrolling);
        }
        _ => {}
    }
    Ok(now)
}

/// The scheme of the person's preferred colour scheme: light where they
/// prefer none.
fn scheme(color_scheme: ColorScheme) -> Scheme {
    match color_scheme {
        ColorScheme::Dark => Scheme::Dark,
        ColorScheme::Light | ColorScheme::NoPreference => Scheme::Light,
    }
}

/// The scroll bars of `overlay_scrolling`: over the content where it is
/// not said.
fn scroll_bars(overlay_scrolling: Option<bool>) -> ScrollBars {
    if overlay_scrolling == Some(false) {
        ScrollBars::Always
    } else {
        ScrollBars::Overlay
    }
}

/// The appearance followed: the first reading asked, and the portal's
/// changes heard, until it is dropped.
pub struct Followed {
    _reading: Pending,
    _changes: Subscription,
}

impl fmt::Debug for Followed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Followed").finish_non_exhaustive()
    }
}

/// The appearance the portal says written into `appearance`, a signal of
/// the window `main_loop` runs, and written again at each change the
/// portal says, each write a handler of the window's state: where the
/// value is the one shown, nothing is written, and nothing runs. Each
/// failure -- no answer, a malformed one, the changes not heard -- is
/// handed to `told`, the appearance shown staying as it is.
///
/// # Errors
///
/// Where the reading or the subscription could not be sent.
pub fn follow<S: 'static>(
    portal: &Portal,
    main_loop: &MainLoop<S>,
    appearance: Signal<Appearance>,
    told: impl Fn(&Error) + Clone + 'static,
) -> Result<Followed, Error> {
    let updater = main_loop.updater();
    let hearing = updater.clone();
    let told_changes = told.clone();
    let changes = portal.follow_settings(move |heard| {
        let told = told_changes.clone();
        hearing.update(move |context| {
            let now = |before| {
                heard.and_then(|change| changed(before, &change).map_err(Error::Malformed))
            };
            // The window's own signal lives as long as its loop.
            let _ = shown(context, appearance, now, &told);
        });
    })?;
    let reading = portal.read_all(&[APPEARANCE, DESKTOP_INTERFACE], ANSWER, move |answer| {
        let read = answer.and_then(|namespaces| read(&namespaces).map_err(Error::Malformed));
        updater.update(move |context| {
            let _ = shown(context, appearance, |_| read, &told);
        });
    })?;
    Ok(Followed {
        _reading: reading,
        _changes: changes,
    })
}

/// The appearance `now` makes of the one `appearance` shows written into
/// it, where it differs, so that nothing runs for a change that changes
/// nothing; where `now` fails, the failure told and the appearance kept.
fn shown<S: 'static>(
    context: &mut WriteContext<'_, S>,
    appearance: Signal<Appearance>,
    now: impl FnOnce(Appearance) -> Result<Appearance, Error>,
    told: &impl Fn(&Error),
) -> Result<(), atomos_view::Error> {
    let before = *context.read(appearance)?;
    match now(before) {
        Ok(now) if now != before => *context.write(appearance)? = now,
        Ok(_) => {}
        Err(error) => told(&error),
    }
    Ok(())
}
