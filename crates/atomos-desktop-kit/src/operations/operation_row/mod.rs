// SPDX-License-Identifier: Apache-2.0

//! One operation as the indicator lists it: in its popover with its pie,
//! title, status and Cancel; at a sidebar's bottom with its pie and title
//! alone. Once the operation has ended the pie gives way to the icon of
//! how it ended, and the Cancel goes.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::translation;

glib::wrapper! {
    /// One operation as the indicator lists it.
    pub struct OperationRow(ObjectSubclass<imp::OperationRow>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl OperationRow {
    /// The row of `operation`, an item of the operations' model: the
    /// popover's, or a sidebar's face's where `compact`.
    pub(super) fn new(operation: &glib::Object, compact: bool) -> Self {
        glib::Object::builder()
            .property("operation", operation)
            .property("compact", compact)
            .build()
    }

    /// Binds its parts to its operation.
    fn bound(&self) {
        let imp = self.imp();
        let operation = self.operation();
        operation
            .bind_property("running", &*imp.mark, "visible-child-name")
            .transform_to(|_, running: bool| Some(if running { "running" } else { "ended" }))
            .sync_create()
            .build();
        operation
            .bind_property("fraction", &*imp.pie, "fraction")
            .sync_create()
            .build();
        operation
            .bind_property("determinate", &*imp.pie, "determinate")
            .sync_create()
            .build();
        operation
            .bind_property("icon-name", &*imp.icon, "icon-name")
            .sync_create()
            .build();
        operation
            .bind_property("title", &*imp.title, "label")
            .sync_create()
            .build();
        operation
            .bind_property("status", &*imp.status, "label")
            .sync_create()
            .build();
        let full = !self.compact();
        imp.status.set_visible(full);
        operation
            .bind_property("running", &*imp.cancel, "visible")
            .transform_to(move |_, running: bool| Some(full && running))
            .sync_create()
            .build();
        if full {
            imp.title.add_css_class("heading");
        }
        // The pie is the operation's progress bar, named by its title.
        imp.pie
            .update_relation(&[gtk::accessible::Relation::LabelledBy(&[imp
                .title
                .upcast_ref()])]);
    }

    /// Names its Cancel in the words of the app whose window it is in.
    fn named(&self) {
        let imp = self.imp();
        let cancel = translation::in_app_of(self, &translation::CANCEL.message());
        imp.cancel.set_tooltip_text(Some(&cancel));
        imp.cancel.update_property(&[
            gtk::accessible::Property::Label(&cancel),
            gtk::accessible::Property::Description(&self.operation().title()),
        ]);
    }
}
