// SPDX-License-Identifier: Apache-2.0

//! The table of the applications installed
//! (`atomos_desktop_entry::installed`) as an app on GLib's loop reads it:
//! from the process's data directories, the person's own before
//! `XDG_DATA_DIRS`, with the person's language and the session's desktops,
//! read at once and again whenever one of the directories changes -- each
//! and each directory below it an ID is read from watched by GIO's file
//! monitor, a directory not there yet by the nearest one above it that
//! is there (never by its own path, which GIO would poll), the changes of
//! one turn of the loop read once; no entry GIO reads: the app
//! holds no source of the event loop's own until it leaves GLib's loop
//! (decision 0393). An entry's icon is made GTK's as GIO makes it.

use std::path::{Path, PathBuf};

use atomos_desktop_entry::installed::{self, App, CURRENT_DESKTOP, Installed, Refusal};
use atomos_desktop_entry::keyfile::Locale;
use atomos_directories::{Base, Directories};
use gio::prelude::*;

use crate::followed;

/// The key of an entry's icon.
const ICON: &str = "Icon";

/// The file types an icon's name may end with, which a themed icon's
/// name is without (GIO's `g_desktop_app_info_load_from_keyfile`).
const ICON_TYPES: [&str; 3] = [".png", ".xpm", ".svg"];

/// The `applications` directories of the process's data directories, in
/// their order of precedence.
#[must_use]
pub fn directories() -> Vec<PathBuf> {
    let directories = Directories::of_this_process();
    installed::directories(&directories.search(Base::Data))
}

/// The person's language of messages, as the process's environment says
/// it; none in the C locale.
#[must_use]
pub fn locale() -> Option<Locale> {
    Locale::of_environment(|variable| std::env::var(variable).ok())
}

/// The session's desktops, as the process's environment names them.
#[must_use]
pub fn desktops() -> Vec<String> {
    installed::current_desktops(std::env::var(CURRENT_DESKTOP).ok().as_deref())
}

/// The table followed: read again while it is held.
#[derive(Debug)]
pub struct Followed {
    /// The follow of the directories, held: dropped, it watches no more.
    _following: followed::Followed,
}

/// `told` the table and what it refused, at once and again whenever one
/// of the [`directories`] changes -- an entry added, removed or written
/// there or in a directory below it, or the directory made --, while the
/// follow is held: what changed within one turn of GLib's loop is read
/// once, as the loop goes idle.
#[must_use]
pub fn follow(told: impl Fn(Installed, Vec<Refusal>) + 'static) -> Followed {
    follow_in(&directories(), told)
}

/// [`follow`] of the table of `directories`, in their order of precedence,
/// on the thread's default main context: what a test follows. Each
/// directory and each directory below it an ID is read from is watched,
/// and a directory not there yet by the nearest one above it that is
/// there ([`installed::watched`]).
#[must_use]
pub fn follow_in(
    directories: &[PathBuf],
    told: impl Fn(Installed, Vec<Refusal>) + 'static,
) -> Followed {
    let (watched, read) = (directories.to_vec(), directories.to_vec());
    let following = followed::follow(
        move || installed::watched(&watched),
        move || {
            let (installed, refused) = Installed::read(&read);
            told(installed, refused);
        },
    );
    Followed {
        _following: following,
    }
}

/// The icon `app`'s entry names, as GIO makes it: a file's where it names
/// an absolute path, else a themed icon's name without its file type.
#[must_use]
pub fn icon(app: &App) -> Option<gio::Icon> {
    let named = app.entry().string(ICON, None)?;
    if named.is_empty() {
        return None;
    }
    let path = Path::new(&named);
    if path.is_absolute() {
        return Some(gio::FileIcon::new(&gio::File::for_path(path)).upcast());
    }
    let name = ICON_TYPES
        .iter()
        .find_map(|kind| named.strip_suffix(kind))
        .unwrap_or(&named);
    Some(gio::ThemedIcon::new(name).upcast())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Instant;

    use atomos_desktop_entry::installed::Installed;
    use atomos_testkit::timeout::Timeout;
    use gio::prelude::*;

    use super::{Base, CURRENT_DESKTOP, Directories, Locale, follow_in, icon, installed};

    /// Verifies: R21.6. Technique: partition (a themed name, one with its
    /// file type, an absolute path, none, an empty one). Oracle:
    /// specification (GIO's reading of an entry's `Icon`).
    #[test]
    fn an_entry_s_icon_is_made_as_gio_makes_it() {
        let folder =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let entry = |id: &str, icon: &str| {
            std::fs::write(
                folder.path().join(id),
                format!("[Desktop Entry]\nType=Application\nName=A\nExec=a\n{icon}"),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        };
        entry("a.desktop", "Icon=edit-copy\n");
        entry("b.desktop", "Icon=edit-copy.png\n");
        entry("c.desktop", "Icon=/usr/share/pixmaps/c.svg\n");
        entry("d.desktop", "");
        entry("e.desktop", "Icon=\n");
        let (installed, _) = Installed::read(&[folder.path().to_owned()]);
        let made = |id: &str| installed.app(id).and_then(icon);
        // The name the icon was made of: GIO lists its symbolic
        // variants after it.
        let themed = |id: &str| {
            made(id)
                .and_downcast::<gio::ThemedIcon>()
                .and_then(|icon| icon.names().first().map(ToString::to_string))
        };
        assert_eq!(themed("a.desktop").as_deref(), Some("edit-copy"));
        assert_eq!(themed("b.desktop").as_deref(), Some("edit-copy"));
        assert_eq!(
            made("c.desktop")
                .and_downcast::<gio::FileIcon>()
                .and_then(|icon| icon.file().path()),
            Some(std::path::PathBuf::from("/usr/share/pixmaps/c.svg"))
        );
        assert!(made("d.desktop").is_none());
        assert!(made("e.desktop").is_none());
    }

    /// Verifies: R12.4. Technique: scenario (an entry added to a directory
    /// that is there, one to a directory made after the follow, two to a
    /// directory made below one followed). Oracle: specification (the
    /// table read again once the directories change, the directories below
    /// them too).
    #[test]
    fn the_table_is_read_again_when_a_directory_changes_while_followed() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let root = tempfile::tempdir()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let (there, later) = (root.path().join("there"), root.path().join("later"));
                std::fs::create_dir(&there)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let entry = "[Desktop Entry]\nType=Application\nName=A\nExec=a\n";
                let told: Rc<RefCell<Vec<Vec<String>>>> = Rc::default();
                let kept = Rc::clone(&told);
                let followed = follow_in(&[there.clone(), later.clone()], move |table, _| {
                    kept.borrow_mut()
                        .push(table.apps().iter().map(|app| app.id().to_owned()).collect());
                });
                // The loop woken at the deadline at the latest, where no
                // change comes.
                let deadline = Instant::now() + Timeout::Answer.duration();
                let wake = glib::timeout_source_new(
                    Timeout::Answer.duration(),
                    None,
                    glib::Priority::DEFAULT,
                    || glib::ControlFlow::Break,
                );
                wake.attach(Some(&context));
                let until = |count: usize| {
                    while told.borrow().len() < count {
                        assert!(Instant::now() < deadline, "not read again: {told:?}");
                        context.iteration(true);
                    }
                };
                assert_eq!(*told.borrow(), [Vec::<String>::new()]);
                let shown = format!("{followed:?}");
                assert!(
                    shown.contains("Watching") && shown.contains("monitors"),
                    "{shown}"
                );
                std::fs::write(there.join("a.desktop"), entry)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                until(2);
                assert_eq!(told.borrow().last(), Some(&vec!["a.desktop".to_owned()]));
                std::fs::create_dir(&later)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                std::fs::write(later.join("b.desktop"), entry)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let before = told.borrow().len();
                until(before + 1);
                while told.borrow().last()
                    != Some(&vec!["a.desktop".to_owned(), "b.desktop".to_owned()])
                {
                    let count = told.borrow().len();
                    until(count + 1);
                }
                // A directory made below one followed, an entry in it, then
                // another: GIO watches a directory's own entries alone, so
                // the second is read only where the new directory is
                // watched too.
                for id in ["c", "d"] {
                    std::fs::create_dir_all(there.join("sub"))
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    std::fs::write(there.join("sub").join(format!("{id}.desktop")), entry)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    let wanted = format!("sub-{id}.desktop");
                    while !told
                        .borrow()
                        .last()
                        .is_some_and(|ids| ids.contains(&wanted))
                    {
                        let count = told.borrow().len();
                        until(count + 1);
                    }
                }
                drop(followed);
                wake.destroy();
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// Verifies: R12.4. Technique: differential (the process's table and
    /// what it is read with, against the readers of `atomos_desktop_entry`
    /// over the process's own environment). Oracle: the readers each
    /// names: the data directories' `applications` directories, the
    /// language of messages and the session's desktops the environment
    /// names, and the table of those directories told at once.
    #[test]
    fn the_process_s_table_is_read_from_its_own_directories_and_environment() {
        let directories = Directories::of_this_process();
        let searched = directories.search(Base::Data);
        assert_eq!(super::directories(), installed::directories(&searched));
        assert!(
            super::directories()
                .iter()
                .all(|directory| directory.ends_with("applications")),
            "{:?}",
            super::directories()
        );
        let variable = |name: &str| std::env::var(name).ok();
        assert_eq!(super::locale(), Locale::of_environment(variable));
        assert_eq!(
            super::desktops(),
            installed::current_desktops(variable(CURRENT_DESKTOP).as_deref())
        );
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let told: Rc<RefCell<Vec<Installed>>> = Rc::default();
                let kept = Rc::clone(&told);
                let followed = super::follow(move |table, _| kept.borrow_mut().push(table));
                assert_eq!(*told.borrow(), [Installed::read(&super::directories()).0]);
                drop(followed);
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}
