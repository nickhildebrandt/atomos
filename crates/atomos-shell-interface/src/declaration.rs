// SPDX-License-Identifier: GPL-3.0-or-later

//! What a desktop entry declares by `Implements=` (decision 0262, point
//! 2, as decision 0329 hardens it), read once for the shell's providers
//! and the file actions Files and the viewers offer: only an entry the
//! image installed -- a file beneath its read-only [`INSTALLED`] --
//! declares anything, never one in the person's own data directory nor in
//! one a process added to `XDG_DATA_DIRS`; and it declares it for the app
//! its desktop file ID names, reached on the bus by that name, at the path
//! of that name.
//!
//! The entries are the table of the applications installed
//! (`atomos_desktop_entry::installed`), read once and followed: no entry's
//! file is read here.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use atomos_app_id::AppId;
use atomos_desktop_entry::entry::List;
use atomos_desktop_entry::installed::{App, SUFFIX};
use atomos_shell_model::provided::Kind;

/// The desktop entry's key that lists the interfaces its app serves.
pub const IMPLEMENTS: &str = "Implements";

/// Where the image installs: its `/usr`, read-only beneath the verity of
/// its root, which no process of the person's can write to.
pub const INSTALLED: &str = "/usr";

/// What an installed desktop entry declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    /// The entry's file.
    pub file: PathBuf,
    /// Its desktop file ID.
    pub desktop_id: String,
    /// Its app's name on the bus.
    pub bus_name: String,
    /// Its app's object path.
    pub path: String,
    /// The kinds it declares, at least one.
    pub kinds: BTreeSet<Kind>,
}

/// What `app` declares: where its entry's file lies beneath `installed` --
/// [`INSTALLED`], or a test's own directory -- named without a `..` that
/// could lead out of it, whose ID makes an app's ID, and which declares a
/// kind.
#[must_use]
pub fn of(app: &App, installed: &Path) -> Option<Declaration> {
    let file = app.file();
    let beneath = file.starts_with(installed)
        && !file
            .components()
            .any(|component| component == Component::ParentDir);
    if !beneath {
        return None;
    }
    let kinds = Kind::declared(&app.entry().list(List::Implements));
    if kinds.is_empty() {
        return None;
    }
    let bus_name = bus_name(app.id())?;
    Some(Declaration {
        file: file.to_owned(),
        path: bus_name.object_path(),
        bus_name: bus_name.as_str().to_owned(),
        kinds,
        desktop_id: app.id().to_owned(),
    })
}

/// The app's ID -- its name on the bus -- a desktop file ID makes: the ID
/// without its `.desktop`, where that is an app's ID (decision 0239).
#[must_use]
pub fn bus_name(desktop_id: &str) -> Option<AppId> {
    desktop_id.strip_suffix(SUFFIX)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_desktop_entry::installed::Installed;
    use atomos_shell_model::provided::Kind;

    use super::{bus_name, of};

    /// `text` written at `path`, its directories made.
    fn written(path: &Path, text: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        std::fs::write(path, text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// Verifies: R21.6. Technique: partition (an entry installed that
    /// declares, one that declares nothing, one outside the image, one
    /// whose ID makes no app's ID). Oracle: specification (decision 0262,
    /// point 2; decision 0329).
    #[test]
    fn only_an_installed_entry_whose_id_is_an_app_s_declares() {
        let root =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let image = root.path().join("usr");
        let home = root.path().join("home");
        let entry = |implements: &str| {
            format!(
                "[Desktop Entry]\nType=Application\nName=A\nDBusActivatable=true\n\
                 Implements={implements}\n"
            )
        };
        let applications = image.join("share/applications");
        written(
            &applications.join("org.example.Weather.desktop"),
            &entry("de.ts13.atomos.DesktopShell.DateMenu1;org.gnome.Shell.SearchProvider2;"),
        );
        written(&applications.join("org.example.Plain.desktop"), &entry(""));
        written(
            &applications.join("noname.desktop"),
            &entry("de.ts13.atomos.DesktopShell.DateMenu1;"),
        );
        written(
            &home.join("applications/org.example.Mine.desktop"),
            &entry("de.ts13.atomos.DesktopShell.DateMenu1;"),
        );
        let (installed, _) = Installed::read(&[home.join("applications"), applications]);
        let declared: Vec<_> = installed
            .apps()
            .iter()
            .filter_map(|app| of(app, &image))
            .collect();
        assert_eq!(declared.len(), 1, "{declared:?}");
        let weather = &declared[0];
        assert_eq!(weather.desktop_id, "org.example.Weather.desktop");
        assert_eq!(weather.bus_name, "org.example.Weather");
        assert_eq!(weather.path, "/org/example/Weather");
        assert_eq!(
            weather.kinds.iter().copied().collect::<Vec<_>>(),
            [Kind::Search, Kind::DateMenu]
        );
        // A directory named through `..`: its files begin with the image's
        // path and lie outside it.
        let (outside, _) = Installed::read(&[image.join("share/../../home/applications")]);
        assert_eq!(outside.apps().len(), 1);
        assert!(
            outside.apps().iter().all(|app| of(app, &image).is_none()),
            "a path with .. is no path beneath the image"
        );
        assert_eq!(
            bus_name("org.example.A.desktop")
                .map(|id| id.to_string())
                .as_deref(),
            Some("org.example.A")
        );
        assert!(bus_name("org.example.A").is_none());
    }
}
