// SPDX-License-Identifier: GPL-3.0-or-later

//! The window (Loupe 48.1's `LpWindow` and `LpImageWindow`,
//! `src/widgets/window.rs` and `src/widgets/image_window.rs` with its
//! `actions.rs`): its pages bound to its viewer, its actions, a file
//! chooser, and the pictures dropped on it.
//!
//! The window's state is its viewer's (the rulebook, R4.2): the page
//! shown, the title, the zoom level's words and why a picture failed are
//! the viewer's properties, bound here; whether a command may run is its
//! action's enabled state, bound to the viewer's property that says so
//! (R4.4). The bindings are made in code, as the viewer is made with the
//! window (R4.3).

mod imp;

use std::path::{Path, PathBuf};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_image_viewer_model::geometry::Orientation;
use atomos_image_viewer_model::view::folder::Step;
use gtk::gdk;

use crate::messages::{self, translated};
use crate::viewer::Viewer;

glib::wrapper! {
    /// A window of the Image Viewer.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
                    gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

/// The media types the file chooser offers and the window takes dropped:
/// the pictures the decode helper reads.
pub const TYPES: [&str; 2] = ["image/jpeg", "image/png"];

impl Window {
    /// A window of `application`, its pictures decoded by the helper at
    /// `helper`, showing none.
    #[must_use]
    pub fn new(application: &adw::Application, helper: &Path) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .build();
        window.viewer().decode_by(helper);
        window
    }

    /// The window's picture.
    #[must_use]
    pub fn viewer(&self) -> Viewer {
        self.imp().viewer.clone()
    }

    /// The window's parts made whole once its template is: its picture
    /// drawn, its pages bound, its actions and its drop target.
    fn completed(&self) {
        let viewer = self.viewer();
        // Empty, loading, shown and failed are one view's states (R20.6).
        atomos_desktop_kit::motion::content(&self.imp().stack);
        self.imp().picture_view.set_viewer(Some(&viewer));
        self.bound(&viewer);
        self.add_actions(&viewer);
        self.add_drop_target();
    }

    /// Shows the picture at `path`.
    pub fn open(&self, path: &Path) {
        self.viewer().open(path);
    }

    /// Whether the window shows no picture and opens none: one a launch
    /// may put a picture in.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.viewer().path().is_none()
    }

    /// The window's pages, title and buttons bound to `viewer`.
    fn bound(&self, viewer: &Viewer) {
        let imp = self.imp();
        viewer
            .bind_property("page", &*imp.stack, "visible-child-name")
            .sync_create()
            .build();
        viewer
            .bind_property("title", self, "title")
            .sync_create()
            .build();
        viewer
            .bind_property("zoom-label", &*imp.zoom_button, "label")
            .sync_create()
            .build();
        viewer
            .bind_property("failure", &*imp.failed_page, "description")
            .sync_create()
            .build();
        viewer
            .bind_property("has-previous", &*imp.previous_button, "visible")
            .sync_create()
            .build();
        viewer
            .bind_property("has-next", &*imp.next_button, "visible")
            .sync_create()
            .build();
        self.bind_property("fullscreened", &*imp.toolbar_view, "reveal-top-bars")
            .sync_create()
            .invert_boolean()
            .build();
        // The picture's accessible name is its file's: GTK keeps an
        // accessible property outside the GObject properties, so it is
        // written as the title changes (R4.5).
        viewer.connect_title_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |viewer| {
                window
                    .imp()
                    .picture_view
                    .update_property(&[gtk::accessible::Property::Label(&viewer.title())]);
            }
        ));
    }

    /// The window's actions, each enabled by the viewer's property that
    /// says it may run.
    fn add_actions(&self, viewer: &Viewer) {
        let entry = |name: &str, run: fn(&Self)| {
            gio::ActionEntry::builder(name)
                .activate(move |window: &Self, _, _| run(window))
                .build()
        };
        self.add_action_entries([
            entry("open", Self::choose),
            entry("copy-image", Self::copy_image),
            entry("previous", |window| window.viewer().step(Step::Previous)),
            entry("next", |window| window.viewer().step(Step::Next)),
            entry("image-left", |window| {
                window.viewer().step(window.sideways(false));
            }),
            entry("image-right", |window| {
                window.viewer().step(window.sideways(true));
            }),
            entry("first", |window| window.viewer().step(Step::First)),
            entry("last", |window| window.viewer().step(Step::Last)),
            entry("rotate-cw", |window| {
                window.viewer().turn(Orientation::new(1, false));
            }),
            entry("rotate-ccw", |window| {
                window.viewer().turn(Orientation::new(3, false));
            }),
            entry("zoom-in", |window| window.viewer().step_zoom(true)),
            entry("zoom-out", |window| window.viewer().step_zoom(false)),
            entry("zoom-best-fit", |window| window.viewer().fit()),
            entry("zoom-to-exact-100", |window| {
                window.viewer().zoom_to_exact(1.0, None);
            }),
            entry("zoom-to-exact-200", |window| {
                window.viewer().zoom_to_exact(2.0, None);
            }),
            entry("toggle-zoom", |window| window.viewer().toggle_zoom()),
            entry("toggle-fullscreen", |window| {
                window.set_fullscreened(!window.is_fullscreen());
            }),
            entry("leave-fullscreen", |window| window.set_fullscreened(false)),
        ]);
        for (action, property) in [
            ("copy-image", "has-picture"),
            ("rotate-cw", "has-picture"),
            ("rotate-ccw", "has-picture"),
            ("zoom-best-fit", "has-picture"),
            ("zoom-to-exact-100", "has-picture"),
            ("zoom-to-exact-200", "has-picture"),
            ("toggle-zoom", "has-picture"),
            ("zoom-in", "can-zoom-in"),
            ("zoom-out", "can-zoom-out"),
            ("previous", "has-previous"),
            ("next", "has-next"),
            ("first", "has-previous"),
            ("last", "has-next"),
        ] {
            self.enabled_by(action, viewer, property);
        }
        // The arrows move to the picture on their side of the screen.
        let (left, right) = if gtk::Widget::default_direction() == gtk::TextDirection::Rtl {
            ("has-next", "has-previous")
        } else {
            ("has-previous", "has-next")
        };
        self.enabled_by("image-left", viewer, left);
        self.enabled_by("image-right", viewer, right);
        let _ = self.simple_action("leave-fullscreen").map(|action| {
            self.bind_property("fullscreened", &action, "enabled")
                .sync_create()
                .build()
        });
    }

    /// The step the arrow on the screen's right (`right`) or left moves
    /// by: the next picture on the right where text runs left to right.
    fn sideways(&self, right: bool) -> Step {
        let leftwards = self.direction() == gtk::TextDirection::Rtl;
        if right == leftwards {
            Step::Previous
        } else {
            Step::Next
        }
    }

    /// The window's action `name`.
    fn simple_action(&self, name: &str) -> Option<gio::SimpleAction> {
        self.lookup_action(name).and_downcast::<gio::SimpleAction>()
    }

    /// The action `name` enabled while `viewer`'s `property` is true.
    fn enabled_by(&self, name: &str, viewer: &Viewer, property: &str) {
        let _ = self.simple_action(name).map(|action| {
            viewer
                .bind_property(property, &action, "enabled")
                .sync_create()
                .build()
        });
    }

    /// Asks for pictures to open, and opens the first chosen.
    fn choose(&self) {
        let pictures = gtk::FileFilter::new();
        pictures.set_name(Some(&translated(messages::SUPPORTED_FORMATS)));
        for kind in TYPES {
            pictures.add_mime_type(kind);
        }
        let everything = gtk::FileFilter::new();
        everything.set_name(Some(&translated(messages::ALL_FILES)));
        everything.add_pattern("*");
        let filters = gio::ListStore::new::<gtk::FileFilter>();
        filters.append(&pictures);
        filters.append(&everything);
        let dialog = gtk::FileDialog::builder()
            .title(translated(messages::OPEN_IMAGE))
            .modal(true)
            .filters(&filters)
            .default_filter(&pictures)
            .build();
        dialog.open_multiple(
            Some(self),
            gio::Cancellable::NONE,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |chosen| window.open_chosen(chosen)
            ),
        );
    }

    /// Opens the first picture a file chooser chose; nothing where it was
    /// dismissed.
    pub fn open_chosen(&self, chosen: Result<gio::ListModel, glib::Error>) {
        if let Some(path) = chosen.ok().and_then(|files| first_path(&files)) {
            self.open(&path);
        }
    }

    /// Copies the whole picture to the clipboard, and says so.
    fn copy_image(&self) {
        let viewer = self.viewer();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                if let Some(texture) = viewer.whole_texture().await {
                    window.clipboard().set_texture(&texture);
                    window
                        .imp()
                        .toasts
                        .add_toast(adw::Toast::new(&translated(messages::COPIED)));
                }
            }
        ));
    }

    /// Pictures dropped on the window are opened, the first shown.
    fn add_drop_target(&self) {
        let target = gtk::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
        target.connect_drop(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            false,
            move |_, value, _, _| {
                let Some(path) = value
                    .get::<gdk::FileList>()
                    .ok()
                    .and_then(|files| files.files().iter().find_map(gio::File::path))
                else {
                    return false;
                };
                window.open(&path);
                true
            }
        ));
        self.imp().stack.add_controller(target);
    }
}

/// The path of the first local file of `files`.
fn first_path(files: &gio::ListModel) -> Option<PathBuf> {
    files
        .iter::<gio::File>()
        .flatten()
        .find_map(|file| file.path())
}
