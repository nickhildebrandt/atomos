// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-new-folder-dialog.c`,
//! `src/nautilus-rename-file-popover.c`; ported to Rust as one dialog's
//! subclass for both names.
//!
//! The name dialog's subclass.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_files_model::naming::Subject;

/// The name dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/name_dialog.ui")]
pub struct NameDialog {
    /// Where the name is typed.
    #[template_child]
    pub(super) name_entry: TemplateChild<adw::EntryRow>,
    /// What shows the feedback.
    #[template_child]
    pub(super) feedback_revealer: TemplateChild<gtk::Revealer>,
    /// What is wrong with the name, or what to know of it.
    #[template_child]
    pub(super) feedback: TemplateChild<gtk::Label>,
    /// What accepts the name.
    #[template_child]
    pub(super) accept_button: TemplateChild<gtk::Button>,
    /// Whether a folder is named, not a file.
    pub(super) folder: Cell<bool>,
    /// The names the folder holds, but the one being renamed.
    pub(super) taken: RefCell<BTreeMap<String, Subject>>,
    /// What is done with a name accepted.
    pub(super) accepted: RefCell<Option<Accepted>>,
}

/// What is done with a name accepted.
pub(super) struct Accepted(pub(super) Box<dyn Fn(String)>);

impl std::fmt::Debug for Accepted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Accepted")
    }
}

#[glib::object_subclass]
impl ObjectSubclass for NameDialog {
    const NAME: &'static str = "AtomosFilesNameDialog";
    type Type = super::NameDialog;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for NameDialog {
    fn constructed(&self) {
        self.parent_constructed();
        let dialog = self.obj();
        self.name_entry.connect_changed(glib::clone!(
            #[weak]
            dialog,
            move |_| dialog.judged()
        ));
        self.name_entry.connect_entry_activated(glib::clone!(
            #[weak]
            dialog,
            move |_| dialog.accept()
        ));
        self.accept_button.connect_clicked(glib::clone!(
            #[weak]
            dialog,
            move |_| dialog.accept()
        ));
    }
}

impl WidgetImpl for NameDialog {}

impl AdwDialogImpl for NameDialog {}

#[cfg(test)]
mod tests {
    use super::Accepted;

    /// What is done with a name is said by its name alone.
    #[test]
    fn an_accepted_name_s_work_is_named() {
        assert_eq!(format!("{:?}", Accepted(Box::new(|_| {}))), "Accepted");
    }
}
