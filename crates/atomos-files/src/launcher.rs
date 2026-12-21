// SPDX-License-Identifier: GPL-3.0-or-later

//! A file opened in its type's app by D-Bus activation (the Desktop Entry
//! Specification, "D-Bus Activation"; GNOME Files 52.alpha's
//! `src/nautilus-mime-actions.c`, which launches through GIO).
//!
//! Files asks the app itself, on the session bus, to open the file:
//! `org.freedesktop.Application.Open` with the file's URI and the
//! activation token, by the desktop's one launcher
//! ([`atomos_desktop_kit::launch`], which the shell's dock and search
//! launch by too). Where the app does not run, the bus starts it through
//! its own installed and confined user unit, which its D-Bus service file
//! names: the app is no process of Files's, and Files makes no unit,
//! command line, environment or folder for it.
//!
//! So Files offers only an app whose desktop entry says
//! `DBusActivatable=true`: the type's default where it is, else the first
//! of the type's other apps that is ([`activatable`]). An app reached by
//! no other way is not started.

use adw::prelude::*;
use atomos_desktop_kit::launch;

use crate::item::Item;
use crate::messages::{self, filled};
use crate::window::Window;

/// Opens `item` in its type's app, or says why it could not.
pub fn open(window: &Window, item: &Item) {
    let content_type = item.content_type();
    let Some((app, bus_name)) = activatable(&content_type) else {
        let message = if gio::AppInfo::default_for_type(&content_type, false).is_some() {
            filled(messages::COULD_NOT_OPEN, &[&item.name()])
        } else {
            filled(messages::NO_APP, &[&item.kind()])
        };
        window.toast(&message, None);
        return;
    };
    let file = gio::File::for_path(item.path());
    let uri = file.uri();
    let context = WidgetExt::display(window).app_launch_context();
    let token = gio::prelude::AppLaunchContextExt::startup_notify_id(
        &context,
        Some(&app),
        std::slice::from_ref(&file),
    );
    gtk::RecentManager::default().add_item(&uri);
    let name = item.name();
    let uris = vec![uri.to_string()];
    glib::spawn_future_local(glib::clone!(
        #[weak]
        window,
        async move {
            if open_in(&bus_name, &uris, token.as_deref()).await.is_err() {
                window.toast(&filled(messages::COULD_NOT_OPEN, &[&name]), None);
            }
        }
    ));
}

/// The app that opens files of `content_type` by D-Bus activation, with
/// its bus name: the type's default where its entry says
/// [`launch::ACTIVATABLE`], else the first of the type's apps that does.
#[must_use]
pub fn activatable(content_type: &str) -> Option<(gio::AppInfo, String)> {
    gio::AppInfo::default_for_type(content_type, false)
        .into_iter()
        .chain(gio::AppInfo::all_for_type(content_type))
        .find_map(|app| launch::activatable(&app).map(|name| (app, name)))
}

/// Asks the app named `bus_name` on the session bus to open `uris`, with
/// the activation `token` where there is one.
///
/// # Errors
///
/// The session bus could not be reached, or the app could not be started
/// or refused.
pub async fn open_in(
    bus_name: &str,
    uris: &[String],
    token: Option<&str>,
) -> Result<(), glib::Error> {
    let bus = gio::bus_get_future(gio::BusType::Session).await?;
    launch::open(&bus, bus_name, uris, token).await
}
