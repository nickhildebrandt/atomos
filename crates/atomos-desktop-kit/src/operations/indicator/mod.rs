// SPDX-License-Identifier: Apache-2.0

//! The one place a window shows the work its app runs (the desktop's
//! rulebook, R23.1 and R23.5), as GNOME Files shows its file operations:
//! a flat button that appears while any operation is shown and opens a
//! popover of every one, each with its pie, its status and its Cancel.
//!
//! It has two placements. In a window with a sidebar it sits at the
//! sidebar's bottom and lists the first three operations by their titles,
//! as Files does since GNOME 46; elsewhere it is a header bar's button at
//! the end, just inside the primary menu, showing one pie of all the work.
//! It finds the operations of the app its window belongs to by itself: a
//! template names it, and nothing more.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::Operations;
use super::operation_row::OperationRow;
use crate::translation;

/// How many operations the sidebar's face lists; more are said by an
/// ellipsis, and the popover lists them all.
const LISTED: u32 = 3;

/// Where an indicator sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosKitIndicatorPlacement")]
pub enum Placement {
    /// At a header bar's end, just inside the primary menu: a pie of all
    /// the work.
    #[default]
    Header,
    /// At a sidebar's bottom: the first operations, each with its pie and
    /// its title.
    Sidebar,
}

glib::wrapper! {
    /// The operations indicator.
    pub struct Indicator(ObjectSubclass<imp::Indicator>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Default for Indicator {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl Indicator {
    /// An indicator for `placement`.
    #[must_use]
    pub fn new(placement: Placement) -> Self {
        glib::Object::builder()
            .property("placement", placement)
            .build()
    }

    /// The operations it shows: those of its window's app, while it is in
    /// one.
    #[must_use]
    pub fn operations(&self) -> Option<Operations> {
        self.imp().operations.borrow().clone()
    }

    /// Opens its list of every operation.
    pub fn popup(&self) {
        self.imp().button.popup();
    }

    /// Names the toggle inside its menu button by the menu button, which
    /// takes the focus and which a screen reader reads: the menu button
    /// is named, the toggle labelled by it.
    fn labelled(&self) {
        let button = &self.imp().button;
        let mut child = button.first_child();
        while let Some(part) = child {
            if part.is::<gtk::ToggleButton>() {
                part.update_relation(&[gtk::accessible::Relation::LabelledBy(&[
                    button.upcast_ref()
                ])]);
            }
            child = part.next_sibling();
        }
    }

    /// Shows the face of its placement.
    fn placed(&self) {
        let imp = self.imp();
        let sidebar = self.placement() == Placement::Sidebar;
        imp.face
            .set_visible_child_name(if sidebar { "sidebar" } else { "header" });
        if sidebar {
            self.add_css_class("sidebar");
        } else {
            self.remove_css_class("sidebar");
        }
    }

    /// Shows the operations of the app whose window it is now in, and says
    /// its name in the app's words.
    fn attached(&self) {
        self.detached();
        let imp = self.imp();
        let name = translation::in_app_of(self, &translation::OPERATIONS);
        imp.button.set_tooltip_text(Some(&name));
        imp.button
            .update_property(&[gtk::accessible::Property::Label(&name)]);
        let Some(operations) = Operations::shown_by(self) else {
            return;
        };
        let model = operations.model();
        imp.list
            .bind_model(Some(&model), |item| OperationRow::new(item, false).upcast());
        let listed = gtk::SliceListModel::new(Some(model.clone()), 0, LISTED);
        imp.summary
            .bind_model(Some(&listed), |item| OperationRow::new(item, true).upcast());
        imp.bindings.replace(vec![
            operations
                .bind_property("active", self, "visible")
                .sync_create()
                .build(),
            operations
                .bind_property("fraction", &*imp.aggregate, "fraction")
                .sync_create()
                .build(),
            operations
                .bind_property("determinate", &*imp.aggregate, "determinate")
                .sync_create()
                .build(),
            model
                .bind_property("n-items", &*imp.overflow, "visible")
                .transform_to(|_, shown: u32| Some(shown > LISTED))
                .sync_create()
                .build(),
        ]);
        imp.operations.replace(Some(operations));
    }

    /// Lets go of the operations it showed, as it leaves its window.
    fn detached(&self) {
        let imp = self.imp();
        imp.bindings.take().iter().for_each(glib::Binding::unbind);
        imp.list
            .bind_model(None::<&gio::ListModel>, |_| gtk::Box::default().upcast());
        imp.summary
            .bind_model(None::<&gio::ListModel>, |_| gtk::Box::default().upcast());
        imp.operations.replace(None);
        self.set_visible(false);
    }
}
