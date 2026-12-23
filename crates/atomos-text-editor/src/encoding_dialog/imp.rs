// SPDX-License-Identifier: GPL-3.0-or-later

//! The encoding dialog's subclass.

use std::cell::{OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::empty_state::EmptyState;

use super::row::Row;
use crate::document::Document;

/// The encoding dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::EncodingDialog)]
#[template(file = "../../data/ui/encoding_dialog.ui")]
pub struct EncodingDialog {
    /// The document whose encoding the dialog chooses.
    #[property(get, construct_only)]
    pub(super) document: OnceCell<Document>,
    /// Every encoding's row, in the order shown.
    pub(super) rows: RefCell<Vec<Row>>,
    /// The watch on the document's character set, undone when the dialog
    /// closes.
    pub(super) follow: RefCell<Option<glib::SignalHandlerId>>,
    /// The group of the encodings.
    #[template_child]
    pub(super) group: TemplateChild<adw::PreferencesGroup>,
    /// The encodings.
    #[template_child]
    pub(super) list_box: TemplateChild<gtk::ListBox>,
    /// The search.
    #[template_child]
    pub(super) search_entry: TemplateChild<gtk::SearchEntry>,
    /// The list, or the page that says nothing was found.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
}

#[glib::object_subclass]
impl ObjectSubclass for EncodingDialog {
    const NAME: &'static str = "AtomosTextEditorEncodingDialog";
    type Type = super::EncodingDialog;
    type ParentType = adw::Dialog;

    fn class_init(class: &mut Self::Class) {
        EmptyState::ensure_type();
        class.bind_template();
        class.bind_template_instance_callbacks();
        class.install_action(
            super::ACTION,
            Some(glib::VariantTy::STRING),
            |dialog, _, parameter| {
                if let Some(charset) = parameter.and_then(glib::Variant::str) {
                    dialog.choose(charset);
                }
            },
        );
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for EncodingDialog {
    fn constructed(&self) {
        self.parent_constructed();
        atomos_desktop_kit::motion::content(&self.stack);
        self.obj().fill();
    }
}

impl WidgetImpl for EncodingDialog {}

impl AdwDialogImpl for EncodingDialog {
    fn closed(&self) {
        if let (Some(handler), Some(document)) = (self.follow.take(), self.document.get()) {
            document.disconnect(handler);
        }
        self.parent_closed();
    }
}
