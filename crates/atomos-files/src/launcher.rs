// SPDX-License-Identifier: GPL-3.0-or-later

//! A file opened with its default app, the app started as a unit of its
//! own by the person's user manager (GNOME Files 52.alpha's
//! `src/nautilus-mime-actions.c`, which launches through GIO; the units are
//! roadmap M22.3's `app-atomos-<id>@` services in `app.slice`, and the
//! Desktop Entry Specification's "systemd integration").
//!
//! GIO would start the app as a child of Files. atomos asks systemd's
//! user manager instead, over the session bus
//! (`org.freedesktop.systemd1.Manager.StartTransientUnit`): the app is no
//! process of Files's, outlives it, is accounted, limited and confined as
//! its own unit, and is what the dock and the session see. The app's
//! command line is the desktop entry's `Exec` key, expanded by the model
//! ([`launch::command_line`]); a file is never run, whatever its mode, as
//! upstream main opens an executable with an app too.

use std::path::Path;

use adw::prelude::*;
use atomos_files_model::launch::{self, Target};

use crate::item::Item;
use crate::messages::{self, filled};
use crate::window::Window;

/// The user manager's bus name.
pub const SYSTEMD: &str = "org.freedesktop.systemd1";
/// The user manager's object.
pub const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
/// The user manager's interface.
pub const MANAGER: &str = "org.freedesktop.systemd1.Manager";
/// The slice every app runs in (rules R22.46).
pub const SLICE: &str = "app.slice";
/// What of Files's environment an app is given, beside its activation
/// token: where the display is.
pub const PASSED: [&str; 2] = ["WAYLAND_DISPLAY", "DISPLAY"];

/// Opens `item` with its type's default app, or says why it could not.
pub fn open(window: &Window, item: &Item) {
    let content_type = item.content_type();
    let Some(app) = gio::AppInfo::default_for_type(&content_type, false) else {
        window.toast(&filled(messages::NO_APP, &[&item.kind()]), None);
        return;
    };
    let path = item.path();
    let uri = gio::File::for_path(&path).uri();
    let lines = app
        .downcast_ref::<gio_unix::DesktopAppInfo>()
        .and_then(|entry: &gio_unix::DesktopAppInfo| {
            let exec = entry.string("Exec")?;
            let file = entry.filename();
            launch::command_line(
                &exec,
                &[Target {
                    path: &path,
                    uri: &uri,
                }],
                &app.name(),
                entry.string("Icon").as_deref(),
                file.as_deref(),
            )
            .ok()
        })
        .unwrap_or_default();
    if lines.is_empty() {
        window.toast(&filled(messages::COULD_NOT_OPEN, &[&item.name()]), None);
        return;
    }
    let identifier = app
        .id()
        .map_or_else(String::new, |id| id.trim_end_matches(".desktop").to_owned());
    let context = WidgetExt::display(window).app_launch_context();
    let token = gio::prelude::AppLaunchContextExt::startup_notify_id(
        &context,
        Some(&app),
        &[gio::File::for_path(&path)],
    );
    let environment = environment(token.as_deref());
    gtk::RecentManager::default().add_item(&uri);
    let name = item.name();
    glib::spawn_future_local(glib::clone!(
        #[weak]
        window,
        async move {
            for argv in lines {
                if start(&identifier, &app.name(), argv, &environment)
                    .await
                    .is_err()
                {
                    window.toast(&filled(messages::COULD_NOT_OPEN, &[&name]), None);
                    return;
                }
            }
        }
    ));
}

/// The environment an app is started with: the activation `token`, and
/// where the display is.
#[must_use]
pub fn environment(token: Option<&str>) -> Vec<String> {
    let mut environment: Vec<String> = PASSED
        .iter()
        .filter_map(|name| {
            glib::getenv(name).map(|value| format!("{name}={}", value.to_string_lossy()))
        })
        .collect();
    if let Some(token) = token.filter(|token| !token.is_empty()) {
        environment.push(format!("XDG_ACTIVATION_TOKEN={token}"));
    }
    environment
}

/// Asks the user manager to start `argv` as a unit of the app
/// `identifier`, named `name`, with `environment`; answers the unit's
/// object path.
///
/// # Errors
///
/// The session bus could not be reached, or the user manager refused.
pub async fn start(
    identifier: &str,
    name: &str,
    argv: Vec<String>,
    environment: &[String],
) -> Result<String, glib::Error> {
    let connection = gio::bus_get_future(gio::BusType::Session).await?;
    let instance = (u64::from(glib::random_int()) << 32) | u64::from(glib::random_int());
    let unit = launch::unit_name(identifier, instance);
    let program = argv.first().cloned().unwrap_or_default();
    let directory = glib::home_dir();
    let properties: Vec<(String, glib::Variant)> = vec![
        ("Description".into(), name.to_variant()),
        (
            "ExecStart".into(),
            vec![(program, argv, false)].to_variant(),
        ),
        ("Slice".into(), SLICE.to_variant()),
        ("Type".into(), "exec".to_variant()),
        ("CollectMode".into(), "inactive-or-failed".to_variant()),
        ("ExitType".into(), "cgroup".to_variant()),
        (
            "WorkingDirectory".into(),
            directory_text(&directory).to_variant(),
        ),
        ("Environment".into(), environment.to_vec().to_variant()),
    ];
    let auxiliary: Vec<(String, Vec<(String, glib::Variant)>)> = Vec::new();
    let reply = connection
        .call_future(
            Some(SYSTEMD),
            MANAGER_PATH,
            MANAGER,
            "StartTransientUnit",
            Some(&(unit, "fail", properties, auxiliary).to_variant()),
            Some(glib::VariantTy::new("(o)").unwrap_or(glib::VariantTy::ANY)),
            gio::DBusCallFlags::NONE,
            -1,
        )
        .await?;
    Ok(reply
        .child_value(0)
        .str()
        .map_or_else(String::new, ToOwned::to_owned))
}

/// A folder as the user manager reads a path.
fn directory_text(directory: &Path) -> String {
    directory.to_string_lossy().into_owned()
}
