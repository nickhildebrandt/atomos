// SPDX-License-Identifier: GPL-3.0-or-later

//! The dialog of a file's or a folder's earlier versions (roadmap M22.23;
//! the owner, 2026-12-18), new in the port: GNOME Files has no such
//! dialog.
//!
//! It lists what the model reads of the snapshots
//! ([`atomos_files_model::versions`]), read off the main thread: a group a
//! day, newest first, each version by the time it was kept ("Kept at
//! 02:00"), with its size and when it was last changed -- a folder's by
//! the items it held, and named for what activating it does ("Show Folder
//! as It Was at 02:00"). Above them, what the backup does on the machine,
//! read from its own files (`atomos_backup_moment::keeping`): how often a
//! version is kept and after how long it is removed, or that the backup
//! takes none of the place, or that the machine has no backup; when the
//! oldest was kept; how many are not shown since they were not the
//! person's to read then; and why only a copy can be saved where the
//! trash takes nothing of the file's file system. Where there is none, a
//! page says why, with the same sentences of the backup.
//!
//! What a version offers is Files's own work, named by the person's goal as
//! Windows's Previous Versions and Time Machine name it: activated, a file
//! opens read-only in its app as any file opens, and a folder is shown in
//! the window, read-only; "Restore", for a file's version where the file is
//! there and the person's trash takes it, puts the file now in the trash
//! and the version in its place; "Save a Copy" copies it beside the file
//! now, named by the moment it was kept at where its own name is taken --
//! under its own name where the file is gone. A folder's version is never
//! put in the folder's place: a copy that stops half-way would leave half a
//! folder there; a dataset's root is only shown. Each closes the dialog;
//! each is undone as a copy or a trashing is. The buttons, repeated in
//! every row, have no access key -- GTK would cycle between them, not press
//! one -- and each is named for assistive technology by its version's day
//! and time. Every day and time is written by the desktop's one scheme in
//! the zone of Files's clock (`crate::format`, roadmap M22.352): a moment
//! by both its names, its date and time and its name on the command line.

mod imp;

use std::path::{Path, PathBuf};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_backup_moment::keeping::{Keeping, LOCAL_KEEP_DAYS};
use atomos_desktop_kit::label::{self, Label};
use atomos_files_model::location::Location;
use atomos_files_model::versions::{self, Error, Kind, Unkept, Version, Versions};
use atomos_gettext::Message;
use atomos_journal::Priority;
use atomos_journal::message::files::FILES_BACKUP_KEEPING_NOT_READ;
use atomos_quantity_notation::Stored;
use atomos_system_clock::SystemClock;

use crate::format;
use crate::messages::{self, counted, filled, translated};
use crate::window::Window;

glib::wrapper! {
    /// The dialog of a file's or a folder's earlier versions.
    pub struct VersionsDialog(ObjectSubclass<imp::VersionsDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// Shows the earlier versions of `path` over `window`, read from the
/// snapshots of its dataset by the mount table the window reads.
pub fn show(window: &Window, path: PathBuf) {
    let dialog: VersionsDialog = glib::Object::new();
    let name = path
        .file_name()
        .map_or_else(|| path.to_string_lossy(), |name| name.to_string_lossy())
        .into_owned();
    let imp = dialog.imp();
    imp.heading
        .set_title(&translated(messages::EARLIER_VERSIONS));
    imp.heading.set_subtitle(&name);
    imp.pages.set_visible_child_name("loading");
    dialog.present(Some(window));
    let table = window.mount_table();
    let backup = window.backup();
    let uid = atomos_syscall::process::getuid().as_raw();
    let asked = path.clone();
    glib::spawn_future_local(glib::clone!(
        #[weak]
        dialog,
        #[weak]
        window,
        async move {
            let read = gio::spawn_blocking(move || {
                let mounts = atomos_mounts::table_at(&table).map_err(|_| None)?;
                let found = versions::of(&asked, uid, &mounts).map_err(Some)?;
                // What cannot be read of the backup's files is left unsaid
                // -- the versions are there whatever it says -- and the
                // journal says why.
                let keeping = match versions::keeping(&asked, &mounts, &backup) {
                    Ok(keeping) => keeping,
                    Err(error) => {
                        atomos_journal::say(
                            Priority::Warning,
                            &FILES_BACKUP_KEEPING_NOT_READ,
                            format_args!(
                                "what the backup keeps could not be read: {}",
                                atomos_desktop_kit::journal::said(&error)
                            ),
                        );
                        None
                    }
                };
                Ok((found, keeping))
            })
            .await;
            match read {
                Ok(Ok((found, keeping))) => dialog.listed(&window, &path, &found, keeping),
                Ok(Err(Some(Error::Unkept(why)))) => dialog.none(unkept(why), None),
                // A table or snapshots that cannot be read, or work that
                // panicked (R12.2).
                Ok(Err(_)) | Err(_) => {
                    dialog.none(translated(messages::VERSIONS_UNREAD), None);
                }
            }
        }
    ));
}

/// Why no versions are offered, in the person's language.
fn unkept(why: Unkept) -> String {
    translated(match why {
        Unkept::NoDataset => messages::NOT_KEPT_HERE,
        Unkept::NotYours => messages::NOT_YOURS,
        Unkept::AVersion => messages::A_VERSION_ITSELF,
    })
}

/// What the backup does of the place, as `keeping` says it, in the
/// person's language: how often a version is kept and how long each stays
/// at the least; or why none is kept -- and, where `before` says versions
/// were kept before, that these stay; nothing where it could not be read.
fn kept(keeping: Option<Keeping>, before: bool) -> Vec<String> {
    match (keeping, before) {
        (None, _) => Vec::new(),
        (Some(Keeping::NoBackup), false) => vec![translated(messages::NO_BACKUP)],
        (Some(Keeping::NoBackup), true) => vec![translated(messages::NO_BACKUP_NOW)],
        (Some(Keeping::Untaken), false) => vec![translated(messages::UNTAKEN)],
        (Some(Keeping::Untaken), true) => vec![translated(messages::UNTAKEN_NOW)],
        (Some(Keeping::Taken { every }), _) => vec![
            match every {
                1 => translated(messages::KEPT_DAILY),
                7 => translated(messages::KEPT_WEEKLY),
                _ => counted(messages::KEPT_EVERY, every, &[]),
            },
            counted(messages::STAYS_FOR, LOCAL_KEEP_DAYS, &[]),
        ],
    }
}

/// The page's description, in the person's language: that none is kept
/// yet where the backup takes the place and has kept none, what the backup
/// does of it, when the oldest version was kept, how many are not shown,
/// and, where `refused`, why only a copy can be saved; its moments by
/// `clock`.
fn description(
    found: &Versions,
    keeping: Option<Keeping>,
    refused: bool,
    clock: &SystemClock,
) -> String {
    let mut said = Vec::new();
    let before = found.kept_from.is_some();
    if !before && matches!(keeping, Some(Keeping::Taken { .. })) {
        said.push(translated(messages::NONE_YET));
    }
    said.extend(kept(keeping, before));
    if let Some(moment) = &found.kept_from {
        said.push(filled(messages::OLDEST, &[&format::kept(moment, clock)]));
    }
    if found.withheld > 0 {
        said.push(counted(
            messages::WITHHELD,
            u64::try_from(found.withheld).unwrap_or(u64::MAX),
            &[],
        ));
    }
    if refused {
        said.push(translated(messages::TRASH_REFUSES));
    }
    said.join(" ")
}

impl VersionsDialog {
    /// Shows why there are no versions, `why`, and since when they are kept
    /// where `kept` says it.
    fn none(&self, why: String, kept: Option<String>) {
        let imp = self.imp();
        imp.none_page
            .set_title(&translated(messages::NO_EARLIER_VERSIONS));
        let said = [why, kept.unwrap_or_default()]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        imp.none_page.set_description(Some(&said));
        imp.pages.set_visible_child_name("none");
    }

    /// Shows `found`, the versions of `path`, offering what `window` does
    /// with each, and what `keeping` says the backup does of the place.
    fn listed(&self, window: &Window, path: &Path, found: &Versions, keeping: Option<Keeping>) {
        // A dataset's root is browsed alone: there is no folder of the
        // dataset's to copy it into, and nothing to put in its place. The
        // file now is put in the trash where it is there, not a folder,
        // and the person's trash takes it -- the home trash on the data
        // directory's file system, a disk's own on another, none on a file
        // system that keeps none, which is then said once for every row.
        let file_now = path.symlink_metadata().is_ok_and(|now| !now.is_dir());
        let copied = (!found.root).then(|| file_now && window.person_trash().takes(path));
        // Said only above versions a copy can be saved of.
        let refused = copied == Some(false) && file_now && !found.versions.is_empty();
        // The window's machine's clock, which its tabs' listings read.
        let clock = window.clock();
        let said = description(found, keeping, refused, &clock);
        if found.versions.is_empty() {
            self.none(String::new(), Some(said));
            return;
        }
        let imp = self.imp();
        imp.versions_page.set_description(&said);
        let day = |version: &Version| format::kept_day(version.moment.seconds(), &clock);
        let mut rows = Vec::with_capacity(found.versions.len());
        for kept in found.versions.chunk_by(|one, next| day(one) == day(next)) {
            let group = adw::PreferencesGroup::new();
            group.set_title(&kept.first().map_or_default(day));
            for version in kept {
                let row = self.row(window, path, version, copied, &clock);
                group.add(&row);
                rows.push(row);
            }
            imp.versions_page.add(&group);
        }
        imp.pages.set_visible_child_name("versions");
        // The newest version has the focus: the arrow keys move between the
        // versions, and Tab into a version's buttons, which have no access
        // key of their own.
        for newest in rows.iter().take(1) {
            newest.grab_focus();
        }
    }

    /// The row of `version` of `path`, its times by `clock`: activated it
    /// opens, as its title says of a folder's; where `copied` says it may
    /// be copied back, a button saves a copy of it, and, a file's version,
    /// one restores it where `copied` says the file now may be put in the
    /// trash. A dataset's root says that it is only shown.
    fn row(
        &self,
        window: &Window,
        path: &Path,
        version: &Version,
        copied: Option<bool>,
        clock: &SystemClock,
    ) -> adw::ActionRow {
        let row = adw::ActionRow::new();
        let time = format::time_of_day(version.moment.seconds(), clock);
        let (title, subtitle) = match version.kind {
            Kind::File { bytes } => (
                filled(messages::KEPT_AT, &[&time]),
                format!(
                    "{} \u{b7} {}",
                    Stored(bytes).written(&atomos_desktop_kit::numbers::notation()),
                    filled(messages::CHANGED, &[&format::date(version.modified, clock)])
                ),
            ),
            Kind::Folder { entries } => {
                let items = counted(
                    messages::ITEMS,
                    u64::try_from(entries).unwrap_or(u64::MAX),
                    &[],
                );
                (
                    filled(messages::SHOW_AS_IT_WAS, &[&time]),
                    if copied.is_none() {
                        format!("{items} \u{b7} {}", translated(messages::SHOWN_WHOLE))
                    } else {
                        items
                    },
                )
            }
        };
        row.set_title(&title);
        row.set_subtitle(&subtitle);
        row.set_activatable(true);
        let folder = matches!(version.kind, Kind::Folder { .. });
        let kept = version.path.clone();
        row.connect_activated(glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            #[weak]
            window,
            move |_| {
                dialog.close();
                if folder {
                    if let Some(browser) = window.browser() {
                        browser.go(Location::Folder(kept.clone()));
                    }
                } else {
                    crate::launcher::open_path(&window, &kept);
                }
            }
        ));
        let Some(restored) = copied else {
            return row;
        };
        let into = path.parent().map_or_default(Path::to_path_buf);
        let moment = version.moment.clone();
        let kept_at = format::kept(&moment, clock);
        let save = button(messages::SAVE_COPY, messages::SAVE_COPY_VERSION, &kept_at);
        let kept = version.path.clone();
        let saved = moment.clone();
        save.connect_clicked(glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            #[weak]
            window,
            move |_| {
                dialog.close();
                window.save_copies(vec![kept.clone()], into.clone(), &saved);
            }
        ));
        row.add_suffix(&save);
        if restored && !folder {
            let restore = button(messages::RESTORE, messages::RESTORE_VERSION, &kept_at);
            let kept = version.path.clone();
            let now = path.to_path_buf();
            restore.connect_clicked(glib::clone!(
                #[weak(rename_to = dialog)]
                self,
                #[weak]
                window,
                move |_| {
                    dialog.close();
                    window.replace_with(kept.clone(), now.clone(), &moment);
                }
            ));
            row.add_suffix(&restore);
        }
        row
    }
}

/// A row's flat button labelled `label`, centred on the row's line, with
/// no access key -- each row has its own -- and named for assistive
/// technology by `named` of `kept_at`, the moment the row's version was
/// kept.
fn button(label: Label, named: Message, kept_at: &str) -> gtk::Button {
    let button = gtk::Button::new();
    label::set_button(&button, label, translated);
    button.set_valign(gtk::Align::Center);
    button.add_css_class("flat");
    button.update_property(&[gtk::accessible::Property::Label(&filled(named, &[kept_at]))]);
    button
}

#[cfg(test)]
mod tests {
    use atomos_backup_moment::keeping::Keeping;
    use atomos_files_model::versions::{Unkept, Versions};

    use super::{description, unkept};
    use crate::application::unset_clock as clock;

    /// Each reason none are offered is said in words of its own.
    #[test]
    fn each_reason_none_are_offered_is_said() {
        assert_eq!(
            unkept(Unkept::NoDataset),
            "Earlier versions are not kept here: they are kept only of the folders this \
             computer's backup includes."
        );
        assert_eq!(
            unkept(Unkept::NotYours),
            "Earlier versions are shown only of your own files."
        );
        assert_eq!(
            unkept(Unkept::AVersion),
            "This is an earlier version. Its own earlier versions are shown where it is now."
        );
    }

    /// What the backup does of a place is said from its files: how often
    /// and how long at the least where it takes the place, and that none is
    /// kept yet where it has taken none; why none are kept where it does
    /// not include the place or the machine has none -- and that those
    /// kept before stay; nothing where they could not be read. How many
    /// are not shown is counted, and why only a copy can be saved said
    /// last; when the oldest was kept the window tests say in the zone.
    #[test]
    fn the_description_says_what_the_backup_does_of_the_place() {
        let none = Versions::default();
        let said = |keeping, refused| description(&none, keeping, refused, &clock());
        assert_eq!(
            said(Some(Keeping::Taken { every: 1 }), false),
            "No version has been kept here yet. A version is kept once a day. Each stays at \
             least 14 days."
        );
        assert_eq!(
            said(Some(Keeping::Taken { every: 7 }), false),
            "No version has been kept here yet. A version is kept once a week. Each stays at \
             least 14 days."
        );
        assert_eq!(
            said(Some(Keeping::Taken { every: 3 }), false),
            "No version has been kept here yet. A version is kept every 3 days. Each stays at \
             least 14 days."
        );
        assert_eq!(
            said(Some(Keeping::NoBackup), false),
            "This computer keeps earlier versions only where a backup is set up, and it has none."
        );
        assert_eq!(
            said(Some(Keeping::Untaken), false),
            "The backup does not include this place, so it keeps no versions of it."
        );
        assert_eq!(said(None, false), "");
        let withheld = Versions {
            withheld: 2,
            ..Versions::default()
        };
        assert_eq!(
            description(&withheld, Some(Keeping::Untaken), true, &clock()),
            "The backup does not include this place, so it keeps no versions of it. 2 earlier \
             versions are not shown: they were not yours to read then. The Trash takes no files \
             from this location, so only a copy can be saved."
        );
        let before = Versions {
            kept_from: "20261220T020000Z".parse().ok(),
            ..Versions::default()
        };
        for (keeping, first) in [
            (
                Keeping::NoBackup,
                "This computer has no backup set up now: no new version is kept, and these are \
                 not removed. The oldest was kept on ",
            ),
            (
                Keeping::Untaken,
                "The backup does not include this place now: no new version is kept, and these \
                 are not removed. The oldest was kept on ",
            ),
            (
                Keeping::Taken { every: 1 },
                "A version is kept once a day. Each stays at least 14 days. The oldest was kept \
                 on ",
            ),
        ] {
            let said = description(&before, Some(keeping), false, &clock());
            assert!(said.starts_with(first), "{said}");
            // The test's clock is in UTC: the moment by both its names.
            assert!(
                said.ends_with(" December 20 2026, 02\u{2236}00 (20261220T020000Z)."),
                "{said}"
            );
        }
    }
}
