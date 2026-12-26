// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's subclass: its template's children and its viewer.

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::picture_view::PictureView;
use crate::viewer::Viewer;

/// The window's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/window.ui")]
pub struct Window {
    /// Where a copied picture is said.
    #[template_child]
    pub(super) toasts: TemplateChild<adw::ToastOverlay>,
    /// The header bar, hidden while the window is fullscreen.
    #[template_child]
    pub(super) toolbar_view: TemplateChild<adw::ToolbarView>,
    /// The pages: empty, loading, shown, failed.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The page of a picture that could not be loaded.
    #[template_child]
    pub(super) failed_page: TemplateChild<adw::StatusPage>,
    /// The picture.
    #[template_child]
    pub(super) picture_view: TemplateChild<PictureView>,
    /// The previous picture's button.
    #[template_child]
    pub(super) previous_button: TemplateChild<gtk::Button>,
    /// The next picture's button.
    #[template_child]
    pub(super) next_button: TemplateChild<gtk::Button>,
    /// The zoom level's button.
    #[template_child]
    pub(super) zoom_button: TemplateChild<gtk::Button>,
    /// The window's picture.
    pub(super) viewer: Viewer,
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosImageViewerWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        PictureView::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().completed();
    }
}
impl WidgetImpl for Window {}
impl WindowImpl for Window {}
impl ApplicationWindowImpl for Window {}
impl AdwApplicationWindowImpl for Window {}
