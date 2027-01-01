// SPDX-License-Identifier: Apache-2.0

//! What the units atomos laid hard-need, and whether the image holds each:
//! a unit that names another by `Requires=`, `Requisite=` or `BindsTo=`,
//! or by a link in its `.requires` directory, is started only with it, and
//! one whose need names a unit the image has no file of fails its start
//! whenever it is started, "Unit ... not found" -- or "... is masked"
//! (systemd.unit(5)) -- a failure nothing at the build would say.
//! `Wants=` and `Upholds=` are soft: what they name may be missing
//! (systemd.unit(5)).
//!
//! Every file and link the unit builder placed ([`Rootfs::placed_units`])
//! is read, by the one reader of unit files: a unit's own file and every
//! drop-in, of the machine's manager and of a person's, each assignment of
//! its `[Unit]` section that says a hard need, its value's names as systemd
//! splits them (`super::unit_names`), each with its specifiers resolved by
//! the unit's table. What only the machine fills in -- a host's name, a
//! template's instance outside the instance's own place -- stays unknown,
//! and a name holding it is held by nothing: the build cannot show it held,
//! so a module names such a need by what the build knows. A unit is held
//! where the first entry of its name along its manager's directories is a
//! file, or a link that reaches one ([`preset::found_in`]); an instance
//! with no entry of its own where its template is held; and a device
//! always: udev names it as the machine runs, and no file is ever there.

use atomos_modulekit::preset::{self, Lookup};
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_unit_file::specifier::specified;

use super::reader::unit_of;
use super::{Manager, Read, lines_of, unit_names};

/// The keys by which a unit hard-needs another (systemd.unit(5)): started
/// only with it, `Requisite=` only where it runs already, and `BindsTo=`
/// stopped with it.
pub(crate) const HARD: [&str; 3] = ["Requires", "Requisite", "BindsTo"];

/// The suffix of the directory whose links a unit hard-needs, as it does
/// what its `Requires=` names (systemd.unit(5)).
const REQUIRES: &str = "requires";

/// The suffix of a device's unit, which no file is ever of.
const DEVICE: &str = ".device";

/// A hard need of a unit atomos laid that names a unit the image does not
/// hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Need {
    /// The file that says it, from the root: a unit's, a drop-in's, or a
    /// link of a `.requires` directory.
    pub(crate) file: String,
    /// How it says it: `Requires=`, `Requisite=`, `BindsTo=`, or
    /// `<unit>.requires/` for a link.
    pub(crate) said: String,
    /// The unit it names, as written.
    pub(crate) name: String,
    /// What systemd says as it fails the start: `Unit <name> not found.`
    /// or `Unit <name> is masked.`
    pub(crate) fails: String,
}

/// Each hard need of a unit the unit builder placed in `image` that names a
/// unit the image does not hold, in the order of the files' paths, a file's
/// in the order it says them.
pub(crate) fn unheld(image: &Rootfs) -> Vec<Need> {
    // Each manager's directories, as paths from the root: what a need said
    // in one of them is held by.
    let managers: Vec<(&[&str], Vec<String>)> = Manager::BOTH
        .iter()
        .map(|manager| {
            let directories = manager.directories();
            let paths = directories
                .iter()
                .map(|directory| format!("/{}", directory.trim_end_matches('/')))
                .collect();
            (directories, paths)
        })
        .collect();
    let mut out = Vec::new();
    for (path, entry) in image.placed_units() {
        let Some((within, paths)) = managers.iter().find_map(|(directories, paths)| {
            directories
                .iter()
                .find_map(|directory| path.strip_prefix(directory))
                .map(|within| (within, paths))
        }) else {
            continue;
        };
        let named: Vec<(String, String)> = match (&entry.content, within.split_once('/')) {
            (Content::File(contents), None) => said(path, contents, Read::Own),
            // A drop-in: systemd reads those named `*.conf` alone.
            (Content::File(contents), Some((directory, file)))
                if suffixed(directory, "d") && !file.contains('/') && suffixed(file, "conf") =>
            {
                said(path, contents, Read::After)
            }
            (Content::Symlink(_), Some((directory, name)))
                if suffixed(directory, REQUIRES) && !name.contains('/') =>
            {
                vec![(format!("{directory}/"), name.to_owned())]
            }
            _ => Vec::new(),
        };
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        for (how, name) in named {
            if let Some(fails) = unheld_one(image, &paths, path, &name) {
                out.push(Need {
                    file: format!("/{path}"),
                    said: how,
                    name,
                    fails,
                });
            }
        }
    }
    out
}

/// Whether `name`'s last dot-separated part is `extension`.
fn suffixed(name: &str, extension: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .is_some_and(|own| own == extension)
}

/// The hard needs the file at `path`, of `contents` and read as `read`,
/// says in its `[Unit]` sections: how each is said, and the name.
fn said(path: &str, contents: &[u8], read: Read) -> Vec<(String, String)> {
    lines_of(path, &String::from_utf8_lossy(contents), "Unit", read)
        .into_iter()
        .filter(|line| HARD.contains(&line.key.as_str()))
        .flat_map(|line| {
            unit_names(&line.value)
                .into_iter()
                .map(move |name| (format!("{}=", line.key), name))
        })
        .collect()
}

/// What systemd says as it fails a start for the unit `name`, said by the
/// file at `path` along `directories`, its manager's: none where the image
/// holds it -- a device, or a unit whose first entry along them is a file
/// or reaches one, or an instance with no entry of its own whose template
/// is so held -- its specifiers resolved by the table of the unit the file
/// is of.
fn unheld_one(image: &Rootfs, directories: &[&str], path: &str, name: &str) -> Option<String> {
    let unit = unit_of(path, path);
    let resolved =
        specified(name, |letter| unit.specifier(letter)).unwrap_or_else(|_| name.to_owned());
    if resolved.ends_with(DEVICE) {
        return None;
    }
    let mut found = preset::found_in(image, directories, &resolved);
    if found == Lookup::Nothing
        && let Some((template, _)) = preset::split_instance(&resolved)
    {
        found = preset::found_in(image, directories, &template);
    }
    match found {
        Lookup::File(_) => None,
        Lookup::Masked => Some(format!("Unit {name} is masked.")),
        Lookup::Nothing => Some(format!("Unit {name} not found.")),
    }
}
