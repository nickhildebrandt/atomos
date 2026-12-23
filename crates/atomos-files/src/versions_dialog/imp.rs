// SPDX-License-Identifier: GPL-3.0-or-later

//! The versions dialog's subclass.

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::empty_state::EmptyState;

/// The versions dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/versions_dialog.ui")]
pub struct VersionsDialog {
    /// The title, "Earlier Versions", and the file's name below it.
    #[template_child]
    pub(super) heading: TemplateChild<adw::WindowTitle>,
    /// The pages: loading, the versions, or why there are none, given the
    /// content's motion.
    #[template_child]
    pub(super) pages: TemplateChild<adw::ViewStack>,
    /// The versions, a group a day.
    #[template_child]
    pub(super) versions_page: TemplateChild<adw::PreferencesPage>,
    /// Why there are none: the kit's empty state, failed where they could
    /// not be read (R23.6).
    #[template_child]
    pub(super) none_page: TemplateChild<EmptyState>,
}

#[glib::object_subclass]
impl ObjectSubclass for VersionsDialog {
    const NAME: &'static str = "AtomosFilesVersionsDialog";
    type Type = super::VersionsDialog;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        EmptyState::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for VersionsDialog {
    fn constructed(&self) {
        self.parent_constructed();
        atomos_desktop_kit::motion::content(&self.pages);
    }
}

impl WidgetImpl for VersionsDialog {}

impl AdwDialogImpl for VersionsDialog {}
