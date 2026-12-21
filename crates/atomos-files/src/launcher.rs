// SPDX-License-Identifier: GPL-3.0-or-later

//! A file opened in its type's app by D-Bus activation (the Desktop Entry
//! Specification, "D-Bus Activation"; GNOME Files 52.alpha's
//! `src/nautilus-mime-actions.c`, which launches through GIO).
//!
//! Files asks the app itself, on the session bus, to open the file:
//! `org.freedesktop.Application.Open` with the file's URI and the
//! activation token ([`open_in`]), at the name and path its desktop file ID
//! makes ([`launch::bus_name`], [`launch::object_path`]). Where the app does
//! not run, the bus starts it through its own installed and confined user
//! unit, which its D-Bus service file names: the app is no process of
//! Files's, and Files makes no unit, command line, environment or folder
//! for it. One way for every launcher of the desktop: the dock and the
//! shell launch alike.
//!
//! So Files offers only an app whose desktop entry says
//! `DBusActivatable=true`: the type's default where it is, else the first
//! of the type's other apps that is ([`activatable`]). An app reached by
//! no other way is not started.

use adw::prelude::*;
use atomos_files_model::launch;

use crate::item::Item;
use crate::messages::{self, filled};
use crate::window::Window;

/// The desktop entry's key that says an app is reached on the bus.
pub const ACTIVATABLE: &str = "DBusActivatable";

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
/// [`ACTIVATABLE`], else the first of the type's apps that does.
#[must_use]
pub fn activatable(content_type: &str) -> Option<(gio::AppInfo, String)> {
    gio::AppInfo::default_for_type(content_type, false)
        .into_iter()
        .chain(gio::AppInfo::all_for_type(content_type))
        .find_map(|app| {
            let entry = app.downcast_ref::<gio_unix::DesktopAppInfo>()?;
            let name = launch::bus_name(&app.id()?)?.to_owned();
            entry.boolean(ACTIVATABLE).then_some((app, name))
        })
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
    let connection = gio::bus_get_future(gio::BusType::Session).await?;
    let platform = glib::VariantDict::new(None);
    if let Some(token) = token.filter(|token| !token.is_empty()) {
        platform.insert(launch::ACTIVATION_TOKEN, token);
        platform.insert(launch::STARTUP_ID, token);
    }
    // `(as a{sv})`: a dictionary built apart is a variant, which a tuple
    // made by `to_variant` would box as `v`.
    let parameters = glib::Variant::tuple_from_iter([uris.to_variant(), platform.end()]);
    connection
        .call_future(
            Some(bus_name),
            &launch::object_path(bus_name),
            launch::INTERFACE,
            launch::OPEN,
            Some(&parameters),
            None,
            gio::DBusCallFlags::NONE,
            -1,
        )
        .await
        .map(drop)
}
