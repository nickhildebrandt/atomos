// SPDX-License-Identifier: GPL-3.0-or-later

//! A file opened in its type's app by D-Bus activation (the Desktop Entry
//! Specification, "D-Bus Activation"; GNOME Files 52.alpha's
//! `src/nautilus-mime-actions.c`, which launches through GIO).
//!
//! Files asks the app itself, on the session bus, to open the file:
//! `org.freedesktop.Application.Open` with the file's URI and the
//! activation token, by the one launcher (`atomos_activation`), at the
//! name and path the app's desktop file ID makes. Where the app does not
//! run, the bus starts it through its own installed user unit, which its
//! D-Bus service file names: the app is no process of Files's, and Files
//! makes no unit, command line, environment or folder for it. One way for
//! every launcher of the desktop: the dock and the shell launch alike.
//!
//! So Files offers only an app whose desktop entry says
//! `DBusActivatable=true`: the type's default where it is, else the first
//! of the type's other apps that is ([`activation::for_content_type`]).
//! An app reached by no other way is not started.

use std::path::Path;

use adw::prelude::*;
use atomos_activation::{self as activation, Request};

use crate::item::Item;
use crate::messages::{self, filled};
use crate::window::Window;

/// Opens `item` in its type's app, or says why it could not.
pub fn open(window: &Window, item: &Item) {
    open_at(
        window,
        &item.path(),
        (&item.name(), &item.content_type(), &item.kind()),
        true,
    );
}

/// Opens the file at `path` in its type's app, its type and name as GIO
/// reads them -- an earlier version of a file, which no view lists and
/// Recent does not keep -- or says why it could not.
pub fn open_path(window: &Window, path: &Path) {
    let file = gio::File::for_path(path);
    let read = file.query_info(
        "standard::content-type,standard::display-name",
        gio::FileQueryInfoFlags::NONE,
        gio::Cancellable::NONE,
    );
    let (name, content_type) = read.map_or_else(
        |_| (path.to_string_lossy().into_owned(), String::new()),
        |info| {
            (
                info.display_name().to_string(),
                info.content_type().map_or_default(|kind| kind.to_string()),
            )
        },
    );
    let kind = gio::content_type_get_description(&content_type).to_string();
    open_at(window, path, (&name, &content_type, &kind), false);
}

/// Opens the file at `path` -- its name, its content type and that type in
/// words -- in its type's app, kept in Recent where `recent` says, or says
/// why it could not.
fn open_at(
    window: &Window,
    path: &Path,
    (name, content_type, kind): (&str, &str, &str),
    recent: bool,
) {
    let Some((app, bus_name)) = activation::for_content_type(content_type) else {
        let message = if gio::AppInfo::default_for_type(content_type, false).is_some() {
            filled(messages::COULD_NOT_OPEN, &[name])
        } else {
            filled(messages::NO_APP, &[kind])
        };
        window.toast(&message, None);
        return;
    };
    let file = gio::File::for_path(path);
    let uri = file.uri();
    let context = WidgetExt::display(window).app_launch_context();
    let token = gio::prelude::AppLaunchContextExt::startup_notify_id(
        &context,
        Some(&app),
        std::slice::from_ref(&file),
    );
    if recent {
        gtk::RecentManager::default().add_item(&uri);
    }
    let name = name.to_owned();
    let uris = vec![uri.to_string()];
    glib::spawn_future_local(glib::clone!(
        #[weak]
        window,
        async move {
            let asked = activation::ask(&bus_name, Request::Open(&uris), token.as_deref()).await;
            if asked.is_err() {
                window.toast(&filled(messages::COULD_NOT_OPEN, &[&name]), None);
            }
        }
    ));
}
