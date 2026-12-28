// SPDX-License-Identifier: Apache-2.0

//! GTK's own file chooser, which `GtkFileDialog` shows where no portal
//! answers, found and answered as a person answers it: each step once the
//! chooser shows what the step before asked of it.
//!
//! GTK 4.18 takes a chooser's folder late. The folder it is given -- the
//! app's first folder, or one set by `gtk_file_chooser_set_current_folder`
//! -- is asked of GIO on a worker thread and taken, for the chooser's list
//! and as the folder its name is read against, only when GIO's answer is
//! dispatched on the main context (`gtk/gtkfilechooserwidget.c`,
//! `gtk_file_chooser_widget_update_current_folder` and
//! `update_current_folder_get_info_cb`). Its path bar takes the folder
//! later still: from the folder it walks up to the root, asking GIO for each
//! folder on the way, and puts the walk's buttons into the bar only once the
//! walk has reached the root (`gtk/gtkpathbar.c`, `_gtk_path_bar_set_file`).
//! Four things follow, none of them documented:
//!
//! - An accepting answer given before the first folder is taken finds a
//!   name with no folder to read it against (`check_save_entry`: not well
//!   formed), and the dialog stops the answer (`gtk/gtkfilechooserdialog.c`,
//!   `response_cb`): the chooser stays open, and the app hears nothing. The
//!   Document Scanner's window tests answered so, and hung on it once in
//!   about 300 runs under a gate's load (roadmap M0.351).
//! - A folder set while the one before is still being asked cancels that
//!   question, and GTK takes the cancelled answer for a folder it cannot
//!   show: it asks for that folder's parent instead, which may then take
//!   the place of the folder set, and says "The folder contents could not
//!   be displayed" (`update_current_folder_get_info_cb`'s error branch).
//!   GTK asks again for a folder set that it shows already.
//! - A chooser answered in any way is hidden, and hiding it cancels a
//!   question still asked (`gtk_file_chooser_widget_unmap`,
//!   `cancel_all_operations`): GTK says the same refusal, in a window of
//!   its own over the hidden chooser, which outlives the answer.
//! - A path bar's walk cut short -- by another folder taken, or by the
//!   chooser going away -- is ended as GIO's cancelled answer for the
//!   folder it asked last comes, and the walk's buttons made so far are
//!   taken back out of the bar they were never put into
//!   (`gtk_path_bar_set_file_finish`: the walk holds its bar by a bare
//!   pointer, and does not look whether it was cancelled). Cut short by another folder, GTK says
//!   `gtk_box_remove: assertion ... failed` for each button; cut short by
//!   a chooser freed, the bar's box is gone, and the process ends by
//!   `SIGSEGV`, in whatever runs as the answer comes -- the test after,
//!   where the chooser was the last test's (measurement 0461). GTK's `main`
//!   walks so too.
//!
//! A person sees the chooser's place before acting in it, and so does a
//! test: [`Chooser::begun`] waits for the first place -- a folder shown in
//! the list and in the path bar, or Recent -- [`Chooser::moved`] sets
//! another folder once the first is shown and waits until that one is,
//! [`Chooser::selected`] selects a file as much, and [`Chooser::answered`]
//! answers only once the chooser shows its place, then waits until it has
//! closed. Recent's walk makes one button at most, `recent:///` having no
//! parent: cut short, it has made none. Each wait is woken by the
//! dispatch of GIO's answer, the one that changes what it waits for
//! ([`crate::wait`]).
//!
//! GTK 4.10 deprecated the chooser's dialog with the interface it is asked
//! through; a [`Chooser`] asks it, and the tests that hold one name
//! neither.

use std::path::Path;

use gtk::prelude::*;
use gtk::{gio, glib};

use crate::wait::until;
use crate::widgets;

/// A file chooser GTK shows: its window, a `GtkFileChooserDialog`.
#[derive(Debug, Clone)]
pub struct Chooser {
    /// The chooser's window.
    window: gtk::Window,
    /// The chooser asked through GTK's interface of choosers.
    #[expect(
        deprecated,
        reason = "GtkFileChooserDialog is asked only through GtkFileChooser, which GTK 4.10 deprecated with it"
    )]
    asked: gtk::FileChooser,
}

impl Chooser {
    /// The file choosers GTK shows.
    #[must_use]
    #[expect(
        deprecated,
        reason = "GTK's own file chooser is a GtkFileChooserDialog, which GTK 4.10 deprecated"
    )]
    pub fn shown() -> Vec<Self> {
        gtk::Window::list_toplevels()
            .into_iter()
            .filter(WidgetExt::is_visible)
            .filter_map(|toplevel| toplevel.downcast::<gtk::FileChooserDialog>().ok())
            .map(|dialog| Self {
                window: dialog.clone().upcast(),
                asked: dialog.upcast(),
            })
            .collect()
    }

    /// The one file chooser GTK shows, once it shows.
    ///
    /// # Panics
    ///
    /// Where not one alone shows within an answer's bound.
    #[track_caller]
    #[must_use]
    pub fn only() -> Self {
        let one = || <[Self; 1]>::try_from(Self::shown()).ok();
        until("one file chooser shows", || one().is_some());
        let [chooser] = one().unwrap_or_else(|| panic!("not one file chooser shows"));
        chooser
    }

    /// The file chooser GTK shows over `window`, once it shows.
    ///
    /// # Panics
    ///
    /// Where none shows over it within an answer's bound.
    #[track_caller]
    #[must_use]
    pub fn over(window: &impl IsA<gtk::Window>) -> Self {
        let parent = window.upcast_ref::<gtk::Window>();
        let found = || {
            Self::shown()
                .into_iter()
                .find(|chooser| chooser.window.transient_for().as_ref() == Some(parent))
        };
        until("a file chooser shows over the window", || found().is_some());
        found().unwrap_or_else(|| panic!("no file chooser shows over the window"))
    }

    /// The chooser's window: its buttons and its other widgets.
    #[must_use]
    pub const fn window(&self) -> &gtk::Window {
        &self.window
    }

    /// Waits until the chooser shows its first place: the app's first
    /// folder -- or, where that is gone, the nearest folder above it that is
    /// there -- and in a chooser to save that was given none, the working
    /// directory (`switch_to_cwd`), each in the list and in the path bar; a
    /// chooser to open or to choose a folder that was given none begins
    /// where GTK's settings say, in Recent by their default
    /// ([`in_recent`](Self::in_recent)), and takes no folder there: its path
    /// bar's walk of `recent:///` makes one button at most.
    ///
    /// # Panics
    ///
    /// Where the chooser shows no place within an answer's bound.
    #[track_caller]
    #[expect(
        deprecated,
        reason = "GtkFileChooserDialog's folder is read only through GtkFileChooser, which GTK 4.10 deprecated with it"
    )]
    pub fn begun(&self) {
        let asked = &self.asked;
        until("the file chooser shows its first place", || {
            asked
                .current_folder()
                .is_some_and(|folder| self.path_bar_shows(&folder))
                || self.in_recent()
        });
    }

    /// Whether the chooser's path bar shows `folder` as the folder it is in:
    /// holds its button pressed, which it does once its walk up from the
    /// folder has reached the root. Until then the bar keeps the walk
    /// before's buttons, among them, where `folder` is above the folder
    /// shown before, one for `folder` not pressed (`gtk/gtkpathbar.c`,
    /// `gtk_path_bar_set_file_finish`). GTK's own moves within the bar's
    /// trail press a button at once, walking nowhere
    /// (`gtk_path_bar_check_parent_path`); the kit's moves, by
    /// `gtk_file_chooser_set_current_folder`, always walk. Each button
    /// carries its folder as what it drags (`make_directory_button`).
    fn path_bar_shows(&self, folder: &gio::File) -> bool {
        widgets::descendants(self.window.upcast_ref())
            .into_iter()
            .filter(|widget| widget.type_().name() == "GtkPathBar")
            .flat_map(|bar| widgets::all::<gtk::ToggleButton>(&bar))
            .filter(ToggleButtonExt::is_active)
            .flat_map(|button| {
                button
                    .observe_controllers()
                    .into_iter()
                    .filter_map(Result::ok)
                    .filter_map(|controller| controller.downcast::<gtk::DragSource>().ok())
                    .collect::<Vec<_>>()
            })
            .filter_map(|source| source.content())
            .filter_map(|content| content.value(gio::File::static_type()).ok())
            .filter_map(|value| value.get::<gio::File>().ok())
            .any(|shown| shown.equal(folder))
    }

    /// Whether the chooser shows Recent, as its sidebar says it -- the place
    /// it selects, `recent:///` (`operation_mode_set_recent`): GTK's chooser
    /// has no folder there, and says so through nothing else.
    #[must_use]
    pub fn in_recent(&self) -> bool {
        widgets::descendants(self.window.upcast_ref())
            .into_iter()
            .filter(|widget| widget.type_().name() == "GtkPlacesSidebar")
            .filter_map(|sidebar| sidebar.property::<Option<gio::File>>("location"))
            .any(|place| place.uri() == "recent:///")
    }

    /// The folder the chooser shows, once it has [`begun`](Self::begun).
    ///
    /// # Panics
    ///
    /// As [`begun`](Self::begun), and where it shows Recent.
    #[track_caller]
    #[must_use]
    #[expect(
        deprecated,
        reason = "GtkFileChooserDialog's folder is read only through GtkFileChooser, which GTK 4.10 deprecated with it"
    )]
    pub fn folder(&self) -> gio::File {
        self.begun();
        self.asked
            .current_folder()
            .unwrap_or_else(|| panic!("the file chooser shows Recent, no folder"))
    }

    /// The name a chooser to save offers to save under. A chooser to open
    /// has none, and GTK fails an assertion when it is asked for it.
    #[must_use]
    #[expect(
        deprecated,
        reason = "GtkFileChooserDialog's name is read only through GtkFileChooser, which GTK 4.10 deprecated with it"
    )]
    pub fn name(&self) -> String {
        self.asked
            .current_name()
            .map_or_else(String::new, String::from)
    }

    /// Moves the chooser to `folder` once it has [`begun`](Self::begun),
    /// and waits until it shows it, in the list and in the path bar; a
    /// chooser that shows it already is left as it is.
    ///
    /// # Panics
    ///
    /// Where the chooser refuses the folder, or does not show it within an
    /// answer's bound.
    #[track_caller]
    #[expect(
        deprecated,
        reason = "GtkFileChooserDialog's folder is set only through GtkFileChooser, which GTK 4.10 deprecated with it"
    )]
    pub fn moved(&self, folder: &Path) {
        self.begun();
        let folder = gio::File::for_path(folder);
        let asked = &self.asked;
        if asked
            .current_folder()
            .is_some_and(|shown| shown.equal(&folder))
        {
            // Asked again, GTK would ask GIO again for the folder it shows.
            return;
        }
        // GTK 4.18's chooser takes any folder, and says one it cannot show
        // in a window of its own (`gtk_file_chooser_widget_update_current_folder`).
        let taken = asked.set_current_folder(Some(&folder));
        taken.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        until("the file chooser shows the folder it was moved to", || {
            asked
                .current_folder()
                .is_some_and(|shown| shown.equal(&folder))
                && self.path_bar_shows(&folder)
        });
    }

    /// Gives the chooser the name `name` to save under, once it has
    /// [`begun`](Self::begun): the name is read against the folder it shows.
    ///
    /// # Panics
    ///
    /// As [`begun`](Self::begun).
    #[track_caller]
    #[expect(
        deprecated,
        reason = "GtkFileChooserDialog's name is set only through GtkFileChooser, which GTK 4.10 deprecated with it"
    )]
    pub fn named(&self, name: &str) {
        self.begun();
        self.asked.set_current_name(name);
    }

    /// Selects the file at `path` in a chooser to open, once it has
    /// [`begun`](Self::begun), and waits until the chooser shows the file's
    /// folder, in the list and in the path bar, and the file is its one
    /// selection: GTK shows the folder first, then selects the file there
    /// (`gtk_file_chooser_widget_select_file`). A chooser of folders with
    /// nothing selected answers the folder it shows as its selection, so
    /// the selection alone could be the folder before GTK has moved.
    ///
    /// # Panics
    ///
    /// Where the chooser refuses the file, or does not select it within an
    /// answer's bound.
    #[track_caller]
    #[expect(
        deprecated,
        reason = "GtkFileChooserDialog's selection is set and read only through GtkFileChooser, which GTK 4.10 deprecated with it"
    )]
    pub fn selected(&self, path: &Path) {
        self.begun();
        let file = gio::File::for_path(path);
        let asked = &self.asked;
        // GTK 4.18's chooser takes any file, as it takes its folder.
        let taken = asked.set_file(&file);
        taken.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let folder = file.parent();
        until("the file chooser selects the file in its folder", || {
            let files = asked.files();
            folder.as_ref().is_none_or(|folder| {
                asked
                    .current_folder()
                    .is_some_and(|shown| shown.equal(folder))
                    && self.path_bar_shows(folder)
            }) && files.n_items() == 1
                && files
                    .item(0)
                    .and_downcast::<gio::File>()
                    .is_some_and(|chosen| chosen.equal(&file))
        });
    }

    /// Answers the chooser with `response` once it shows its place
    /// ([`begun`](Self::begun)) -- after [`selected`](Self::selected), the
    /// file's folder -- as its buttons and its closing answer it, and waits
    /// until it has closed: an accepting answer is read against the folder
    /// it shows, any answer hides it, which would cancel a question still
    /// asked, and GTK lets go of a chooser answered, which is freed with the
    /// last hold of it -- the test's -- and would cut its path bar's walk
    /// short.
    ///
    /// # Panics
    ///
    /// As [`begun`](Self::begun), and where the chooser does not close
    /// within an answer's bound.
    #[track_caller]
    pub fn answered(&self, response: gtk::ResponseType) {
        use glib::translate::IntoGlib as _;
        self.begun();
        self.window
            .emit_by_name::<()>("response", &[&response.into_glib()]);
        until("the file chooser closes", || !self.window.is_visible());
    }
}
