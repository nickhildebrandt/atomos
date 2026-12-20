// SPDX-License-Identifier: Apache-2.0

//! The view options' subclass: the menu button of its template, named in
//! the app's language.

use std::cell::RefCell;

use gtk::accessible::{Property, Relation};
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::application::Watch;
use crate::translation;

/// The view options' subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::ViewOptions)]
#[template(file = "../../../data/ui/view_options.ui")]
pub struct ViewOptions {
    /// The app's menu of its view options, which the button shows.
    #[property(get, set, nullable)]
    pub(super) menu_model: RefCell<Option<gio::MenuModel>>,
    /// The button.
    #[template_child]
    pub(super) button: TemplateChild<gtk::MenuButton>,
    /// The watch of its window's application, which a window made of a
    /// template gets after it is rooted.
    pub(super) watch: Watch,
}

#[glib::object_subclass]
impl ObjectSubclass for ViewOptions {
    const NAME: &'static str = "AtomosKitViewOptions";
    type Type = super::ViewOptions;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.set_layout_manager_type::<gtk::BinLayout>();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for ViewOptions {
    fn constructed(&self) {
        self.parent_constructed();
        // A menu button names itself, not the toggle inside it that takes
        // the focus and that a screen reader reads: the toggle is labelled
        // by its menu button.
        let button = &*self.button;
        let parts = std::iter::successors(button.first_child(), WidgetExt::next_sibling);
        for toggle in parts.filter(ObjectExt::is::<gtk::ToggleButton>) {
            toggle.update_relation(&[Relation::LabelledBy(&[button.upcast_ref()])]);
        }
        self.translate();
    }

    fn dispose(&self) {
        self.button.unparent();
    }
}

impl WidgetImpl for ViewOptions {
    fn root(&self) {
        self.parent_root();
        // In an app's window now: its name in the app's language, said
        // again when the window gets its application.
        self.translate();
        self.watch
            .watch(&*self.obj(), |options: &super::ViewOptions| {
                options.imp().translate();
            });
    }

    fn unroot(&self) {
        self.watch.stop();
        self.parent_unroot();
    }
}

impl ViewOptions {
    /// Says the button's name in the language of the app it is in:
    /// English until it is in one (`translation::in_app_of`).
    fn translate(&self) {
        let named = translation::in_app_of(&*self.obj(), &translation::VIEW_OPTIONS);
        self.button.set_tooltip_text(Some(&named));
        self.button.update_property(&[Property::Label(&named)]);
    }
}
