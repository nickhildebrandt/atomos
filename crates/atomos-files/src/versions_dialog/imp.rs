// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The versions dialog's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use adw::subclass::prelude::*;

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
    /// Why there are none.
    #[template_child]
    pub(super) none_page: TemplateChild<adw::StatusPage>,
}

#[glib::object_subclass]
impl ObjectSubclass for VersionsDialog {
    const NAME: &'static str = "AtomosFilesVersionsDialog";
    type Type = super::VersionsDialog;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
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
