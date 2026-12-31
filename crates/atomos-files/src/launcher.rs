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
//!
//! A file the person's search service hands over (`atomos-search serve`,
//! roadmap M22.48), which links no GLib and so cannot choose an app, comes
//! as a URI to the application's action `open-file` ([`open_uri`]), with
//! the activation token the shell made for the person's Return or click: a
//! folder, or a link to one, opens in a window of Files -- asked of Files
//! itself by the same launcher, so that the token reaches the window as
//! any launcher's does --, any other file in its type's app as above, the
//! token handed on, so that the window the person asked for takes the
//! keyboard at once (the rulebook's R22.88). The URI is read strictly
//! ([`path_of`]): a `file:` URI of no host and nothing to resolve, of a
//! file beneath the home folder, and nothing else; what is refused, or
//! could not be opened, the journal says -- never which file: a result's
//! URI is a person's document's name, which no line of the journal holds
//! (D-20261225-0413, roadmap M22.439).

use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_activation::{self as activation, Activation, Request};
use atomos_files_model::listing::{self, Kind};

use crate::browser;
use crate::item::Item;
use crate::messages::{self, filled};
use crate::settings::SCHEMA;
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
            let activation = Activation::of_act(token.as_deref());
            let asked = activation::ask(&bus_name, Request::Open(&uris), activation).await;
            if asked.is_err() {
                window.toast(&filled(messages::COULD_NOT_OPEN, &[&name]), None);
            }
        }
    ));
}

/// Why a URI handed to [`open_uri`] names no file it opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The URI is of another scheme than `file:`, or of none.
    #[error("it is not a file: URI")]
    OtherScheme,
    /// The URI names its file other than as written: a dot segment or an
    /// empty one to resolve, or a host.
    #[error("it names its file other than as written")]
    OtherSpelling,
    /// The file is the home folder itself, or not beneath it.
    #[error("it names no file beneath the home folder")]
    OutsideHome,
}

/// The path of the file `uri` names: a `file:` URI of no host, with
/// nothing to resolve -- its path, its percent-encoding read, the very
/// path GIO's file of it has -- of a file beneath `home`. Any
/// percent-encoding is read: the search service encodes every character
/// but the unreserved ones and `/` (decision 0205), where GIO writes some
/// reserved ones plain.
///
/// # Errors
///
/// The [`Refusal`] of any other URI.
pub fn path_of(home: &Path, uri: &str) -> Result<PathBuf, Refusal> {
    let file = gio::File::for_uri(uri);
    if !file.has_uri_scheme("file") {
        return Err(Refusal::OtherScheme);
    }
    match glib::filename_from_uri(uri) {
        // Compared byte for byte: a path's components pass over an empty
        // segment and a `.` alike.
        Ok((written, None))
            if file.path().as_deref().map(Path::as_os_str) == Some(written.as_os_str()) => {}
        _ => return Err(Refusal::OtherSpelling),
    }
    file.path()
        .filter(|path| path != home && path.starts_with(home))
        .ok_or(Refusal::OutsideHome)
}

/// Opens the file `uri` names beneath `home`, as the person's search
/// service asks, on the grounds `activation` says: a folder, or a link to
/// one, in a window of Files -- `Open` asked of Files itself, by its
/// identifier --,
/// any other file in its type's app, each by D-Bus activation with the
/// token of the person's act where there is one. A URI [`path_of`]
/// refuses, a file gone, a file no app opens and an app that does not
/// answer open nothing, and the journal says which of these it was --
/// never which file, nor what an app answered in words of its own.
pub async fn open_uri(home: &Path, uri: &str, activation: Activation) {
    let path = match path_of(home, uri) {
        Ok(path) => path,
        Err(refusal) => {
            crate::journal::search_result_not_opened(format_args!(
                "a result of the search is not opened: {}",
                atomos_desktop_kit::journal::said(&refusal)
            ));
            return;
        }
    };
    let looked = path.clone();
    let looking = gio::spawn_blocking(move || {
        listing::entry(&looked).ok().map(|entry| {
            let folder = matches!(entry.kind, Kind::Folder | Kind::Link { to_folder: true });
            (folder, browser::content_type(&looked, &entry))
        })
    });
    let (bus_name, uris) = match looking.await.ok().flatten() {
        Some((true, _)) => {
            let folder = gio::File::for_path(&path).uri().to_string();
            (SCHEMA.word().to_owned(), [folder])
        }
        Some((false, content_type)) => {
            let Some((_, bus_name)) = activation::for_content_type(&content_type) else {
                crate::journal::search_result_not_opened(unopened(&content_type));
                return;
            };
            (bus_name, [uri.to_owned()])
        }
        None => {
            crate::journal::search_result_not_opened(
                "a result of the search is not opened: the file is gone",
            );
            return;
        }
    };
    if let Err(error) = activation::ask(&bus_name, Request::Open(&uris), activation).await {
        crate::journal::search_result_not_opened(format_args!(
            "a result of the search could not be opened: {}",
            atomos_desktop_kit::journal::said(&error)
        ));
    }
}

/// What the journal says of a result of the search of the type
/// `content_type` that no app opens: its type, never which result -- a
/// result's identifier is its file's URI, a person's document's name
/// (CONTRIBUTING §12d, REQ-SEC-250).
fn unopened(content_type: &str) -> String {
    format!("a result of the search is not opened: no app opens the type {content_type}")
}

#[cfg(test)]
mod tests {
    use super::unopened;

    /// Verifies: REQ-SEC-250. Technique: example, a type no app opens.
    /// Oracle: specification (D-20261225-0413: the type, never which
    /// result).
    #[test]
    fn a_result_no_app_opens_is_said_by_its_type_alone() {
        assert_eq!(
            unopened("application/x-tex"),
            "a result of the search is not opened: no app opens the type application/x-tex"
        );
    }
}
