// SPDX-License-Identifier: GPL-3.0-or-later

//! The dialog of a file's or a folder's earlier versions (roadmap M22.23;
//! the owner, 2026-12-18), new in the port: GNOME Files has no such
//! dialog.
//!
//! It lists what the model reads of the snapshots
//! ([`atomos_files_model::versions`]), read off the main thread: a group a
//! day, newest first, each version by the time it was kept, with its size
//! -- a folder's by the items it held -- and when it was last modified;
//! above them, since when versions are kept, and how many are not shown
//! since they were not the person's to read then. Where there is none, a
//! page says why, and since when versions are kept.
//!
//! What a version offers is Files's own work: activated, a file opens
//! read-only in its app as any file opens, and a folder is shown in the
//! window, read-only; "Restore" copies it beside the file now under a name
//! kept free -- or to its place where the file is gone -- and "Replace",
//! for a file's version where the file is there and the home trash takes
//! it, puts the file now in the trash and the version in its place. A
//! folder's version is never put in the folder's place: a copy that stops
//! half-way would leave half a folder there. Each closes the dialog; each
//! is undone as a copy or a trashing is. The buttons, repeated in every
//! row, have no access key -- GTK would cycle between them, not press one
//! -- and each is named for assistive technology by its version's day and
//! time.

mod imp;

use std::path::{Path, PathBuf};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::empty_state::Kind as EmptyKind;
use atomos_desktop_kit::label::{self, Label};
use atomos_files_model::location::Location;
use atomos_files_model::trash::Trash;
use atomos_files_model::versions::{self, Error, Kind, Unkept, Version, Versions};
use atomos_gettext::Message;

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
                versions::of(&asked, uid, &mounts).map_err(Some)
            })
            .await;
            match read {
                Ok(Ok(found)) => dialog.listed(&window, &path, &found),
                Ok(Err(Some(Error::Unkept(why)))) => {
                    dialog.none(EmptyKind::Empty, unkept(why), None);
                }
                // A table or snapshots that cannot be read, or work that
                // panicked (R12.2).
                Ok(Err(_)) | Err(_) => {
                    dialog.none(
                        EmptyKind::Failed,
                        translated(messages::VERSIONS_UNREAD),
                        None,
                    );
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

/// Since when versions are kept, and how many are not shown, in the
/// person's language: the page's description.
fn description(found: &Versions) -> String {
    let mut said = found.kept_from.as_ref().map_or_else(
        || translated(messages::NONE_KEPT),
        |moment| filled(messages::KEPT_FROM, &[&day_and_time(moment.seconds())]),
    );
    if found.withheld > 0 {
        said.push(' ');
        said.push_str(&counted(
            messages::WITHHELD,
            u64::try_from(found.withheld).unwrap_or(u64::MAX),
            &[],
        ));
    }
    said
}

/// The local day and time of `seconds` of the Unix clock, as the dialog and
/// the banner say when a version was kept: the weekday, the day, month and
/// year, and the time.
#[must_use]
pub fn day_and_time(seconds: i64) -> String {
    local(seconds, "%A, %-e %B %Y, %R")
}

/// The local time of `seconds` of the Unix clock in GLib's `format`; empty
/// where GLib cannot place it.
fn local(seconds: i64, format: &str) -> String {
    glib::DateTime::from_unix_local(seconds)
        .ok()
        .and_then(|time| time.format(format).ok())
        .map_or_default(String::from)
}

impl VersionsDialog {
    /// Shows why there are no versions, `why`, and since when they are kept
    /// where `kept` says it, as the kit's empty state of `kind`: empty, or
    /// failed where they could not be read (R23.6).
    fn none(&self, kind: EmptyKind, why: String, kept: Option<String>) {
        let imp = self.imp();
        imp.none_page.set_kind(kind);
        imp.none_page
            .set_title(translated(messages::NO_EARLIER_VERSIONS));
        let said = [why, kept.unwrap_or_default()]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        imp.none_page.set_description(said);
        imp.pages.set_visible_child_name("none");
    }

    /// Shows `found`, the versions of `path`, offering what `window` does
    /// with each.
    fn listed(&self, window: &Window, path: &Path, found: &Versions) {
        let said = description(found);
        if found.versions.is_empty() {
            self.none(EmptyKind::Empty, String::new(), Some(said));
            return;
        }
        let imp = self.imp();
        imp.versions_page.set_description(&said);
        // A dataset's root is browsed alone: there is no folder of the
        // dataset's to copy it into, and nothing to put in its place. The
        // file now is put in the trash where it is there, not a folder,
        // and the home trash takes it -- it keeps no file of another file
        // system.
        let copied = (!found.root).then(|| {
            path.symlink_metadata().is_ok_and(|now| !now.is_dir())
                && Trash::home(&glib::user_data_dir()).takes(path)
        });
        let day = |version: &Version| local(version.moment.seconds(), "%A, %-e %B %Y");
        let mut rows = Vec::with_capacity(found.versions.len());
        for kept in found.versions.chunk_by(|one, next| day(one) == day(next)) {
            let group = adw::PreferencesGroup::new();
            group.set_title(&kept.first().map_or_default(day));
            for version in kept {
                let row = self.row(window, path, version, copied);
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

    /// The row of `version` of `path`: activated it opens; where `copied`
    /// says it may be copied back, its buttons restore it, and, a file's
    /// version, replace the file now where `copied` says it may be put in
    /// the trash.
    fn row(
        &self,
        window: &Window,
        path: &Path,
        version: &Version,
        copied: Option<bool>,
    ) -> adw::ActionRow {
        let row = adw::ActionRow::new();
        row.set_title(&local(version.moment.seconds(), "%R"));
        let size = match version.kind {
            Kind::File { bytes } => glib::format_size(bytes).to_string(),
            Kind::Folder { entries } => counted(
                messages::ITEMS,
                u64::try_from(entries).unwrap_or(u64::MAX),
                &[],
            ),
        };
        row.set_subtitle(&format!(
            "{size} \u{b7} {}",
            crate::format::date(version.modified)
        ));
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
                    window.browser().go(Location::Folder(kept.clone()));
                } else {
                    crate::launcher::open_path(&window, &kept);
                }
            }
        ));
        let Some(replaced) = copied else {
            return row;
        };
        let into = path.parent().map_or_default(Path::to_path_buf);
        let kept_at = day_and_time(version.moment.seconds());
        let restore = button(messages::RESTORE, messages::RESTORE_VERSION, &kept_at);
        let kept = version.path.clone();
        restore.connect_clicked(glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            #[weak]
            window,
            move |_| {
                dialog.close();
                window.transfer(vec![kept.clone()], into.clone(), false);
            }
        ));
        row.add_suffix(&restore);
        if replaced && !folder {
            let replace = button(messages::REPLACE, messages::REPLACE_VERSION, &kept_at);
            let kept = version.path.clone();
            let now = path.to_path_buf();
            replace.connect_clicked(glib::clone!(
                #[weak(rename_to = dialog)]
                self,
                #[weak]
                window,
                move |_| {
                    dialog.close();
                    window.replace_with(kept.clone(), now.clone());
                }
            ));
            row.add_suffix(&replace);
        }
        row
    }
}

/// A row's flat button labelled `label`, centred on the row's line, with
/// no access key -- each row has its own -- and named for assistive
/// technology by `named` of `kept_at`, the day and time of the row's
/// version.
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
    use atomos_files_model::versions::{Unkept, Versions};

    use super::{day_and_time, description, local, unkept};

    /// A time GLib cannot place is said as nothing.
    #[test]
    fn a_time_glib_cannot_place_is_said_as_nothing() {
        assert_eq!(local(i64::MAX, "%R"), "");
        assert_ne!(day_and_time(0), "");
    }

    /// Each reason none are offered is said in words of its own.
    #[test]
    fn each_reason_none_are_offered_is_said() {
        assert_eq!(
            unkept(Unkept::NoDataset),
            "Earlier versions are not kept here."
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

    /// That none are kept so far, where no snapshot is there -- promising no
    /// backup, which a machine without a hub never takes -- and how many are
    /// not shown, counted; since when they are kept the window tests say.
    #[test]
    fn the_description_says_none_are_kept_so_far_and_how_many_are_withheld() {
        assert_eq!(
            description(&Versions::default()),
            "No earlier versions have been kept here so far."
        );
        let withheld = Versions {
            withheld: 2,
            ..Versions::default()
        };
        assert_eq!(
            description(&withheld),
            "No earlier versions have been kept here so far. \
             2 earlier versions are not shown: they were not yours to read then."
        );
    }
}
