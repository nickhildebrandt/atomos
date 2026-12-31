// SPDX-License-Identifier: GPL-3.0-or-later

//! What a desktop entry declares by `Implements=` (decision 0262, point
//! 2, as decision 0329 hardens it), read once for the shell's providers
//! and the file actions Files and the viewers offer: only an entry the
//! image installed -- a file beneath its read-only [`INSTALLED`] --
//! declares anything, never one in the person's own data directory nor in
//! one a process added to `XDG_DATA_DIRS`; and it declares it for the app
//! its desktop file ID names, reached on the bus by that name, at the path
//! of that name. An interface the shell does not take -- GNOME's search,
//! whose signature atomos's own does not keep -- is read beside the kinds
//! ([`Declaration::not_taken`]), so that it is said, never asked.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use atomos_shell_model::provided::{self, Kind};
use gio::prelude::*;

/// The desktop entry's key that lists the interfaces its app serves.
pub const IMPLEMENTS: &str = "Implements";

/// Where the image installs: its `/usr`, read-only beneath the verity of
/// its root, which no process of the person's can write to.
pub const INSTALLED: &str = "/usr";

/// What an installed desktop entry declares.
#[derive(Debug, Clone)]
pub struct Declaration {
    /// The entry's file.
    pub file: PathBuf,
    /// Its desktop file ID.
    pub desktop_id: String,
    /// Its app's name on the bus.
    pub bus_name: String,
    /// Its app's object path.
    pub path: String,
    /// The kinds it declares; none where it names only what the shell
    /// does not take.
    pub kinds: BTreeSet<Kind>,
    /// The interfaces it names that the shell does not take
    /// ([`provided::NOT_TAKEN`]): what it meant to provide by them is asked
    /// of it nowhere.
    pub not_taken: Vec<&'static str>,
}

/// What `info` declares: where it is a desktop entry whose file lies
/// beneath `installed` -- [`INSTALLED`], or a test's own directory --
/// named without a `..` that could lead out of it, whose ID makes a bus
/// name, and which declares a kind or names an interface the shell does
/// not take.
#[must_use]
pub fn of(info: &gio::AppInfo, installed: &Path) -> Option<Declaration> {
    let entry = info.downcast_ref::<gio_unix::DesktopAppInfo>()?;
    let file = entry.filename()?;
    let beneath = file.starts_with(installed)
        && !file
            .components()
            .any(|component| component == Component::ParentDir);
    if !beneath {
        return None;
    }
    let implements: Vec<String> = entry
        .string_list(IMPLEMENTS)
        .iter()
        .map(ToString::to_string)
        .collect();
    let kinds = Kind::declared(&implements);
    let not_taken = provided::not_taken(&implements);
    if kinds.is_empty() && not_taken.is_empty() {
        return None;
    }
    let desktop_id = info.id()?.to_string();
    let bus_name = atomos_activation::bus_name(&desktop_id)?.to_owned();
    Some(Declaration {
        file,
        path: atomos_activation::object_path(&bus_name),
        bus_name,
        kinds,
        not_taken,
        desktop_id,
    })
}
