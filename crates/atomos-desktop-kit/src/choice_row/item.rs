// SPDX-License-Identifier: Apache-2.0

//! One item of the choice row's list: a choice's label, its sentence and
//! its facts under it, dimmed and wrapped, and the mark of the chosen one
//! -- as libadwaita's own list marks it.

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::Choice;

/// The widest a choice's sentence is set in the list, in characters: the
/// list of a phone's width, as the rulebook's narrowest window is.
const SENTENCE_CHARACTERS: i32 = 36;

glib::wrapper! {
    /// An item of the choice row's list.
    pub struct ChoiceItem(ObjectSubclass<imp::ChoiceItem>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl Default for ChoiceItem {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl ChoiceItem {
    /// Shows `choice`: its label, its sentence and its facts, which a
    /// choice without any hides; a screen reader reads the label as the
    /// item's name and the rest as its description.
    pub fn show(&self, choice: &Choice) {
        let imp = self.imp();
        imp.label.set_label(&choice.label);
        imp.sentence.set_label(&choice.sentence);
        imp.facts
            .set_label(choice.facts.as_deref().unwrap_or_default());
        imp.facts.set_visible(choice.facts.is_some());
        self.update_property(&[
            gtk::accessible::Property::Label(&choice.label),
            gtk::accessible::Property::Description(&choice.explanation()),
        ]);
    }

    /// Shows the mark where it is the `chosen` one, and hides it elsewhere.
    pub fn mark(&self, chosen: bool) {
        self.imp().mark.set_opacity(if chosen { 1.0 } else { 0.0 });
    }
}

/// A label of a sentence or of facts: dimmed, in the caption's size,
/// wrapped at [`SENTENCE_CHARACTERS`].
fn explaining(label: &gtk::Label) {
    label.set_xalign(0.0);
    label.set_wrap(true);
    label.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    label.set_max_width_chars(SENTENCE_CHARACTERS);
    label.set_width_chars(SENTENCE_CHARACTERS);
    label.add_css_class("dim-label");
    label.add_css_class("caption");
}

mod imp {
    use adw::prelude::*;
    use adw::subclass::prelude::*;

    /// The item's subclass: its texts and its mark.
    #[derive(Debug)]
    pub struct ChoiceItem {
        /// The choice's label.
        pub(super) label: gtk::Label,
        /// What it does.
        pub(super) sentence: gtk::Label,
        /// Its facts, where it has any.
        pub(super) facts: gtk::Label,
        /// The mark of the chosen one.
        pub(super) mark: gtk::Image,
    }

    impl Default for ChoiceItem {
        fn default() -> Self {
            Self {
                label: gtk::Label::default(),
                sentence: gtk::Label::default(),
                facts: gtk::Label::default(),
                // A mark says nothing a screen reader reads: the chosen
                // one is the row's value.
                mark: gtk::Image::builder()
                    .icon_name("object-select-symbolic")
                    .valign(gtk::Align::Center)
                    .accessible_role(gtk::AccessibleRole::Presentation)
                    .build(),
            }
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ChoiceItem {
        const NAME: &'static str = "AtomosKitChoiceItem";
        type Type = super::ChoiceItem;
        type ParentType = gtk::Box;
    }

    impl ObjectImpl for ChoiceItem {
        fn constructed(&self) {
            self.parent_constructed();
            let item = self.obj();
            item.set_orientation(gtk::Orientation::Horizontal);
            item.set_spacing(12);
            let texts = gtk::Box::new(gtk::Orientation::Vertical, 2);
            texts.set_hexpand(true);
            self.label.set_xalign(0.0);
            super::explaining(&self.sentence);
            super::explaining(&self.facts);
            texts.append(&self.label);
            texts.append(&self.sentence);
            texts.append(&self.facts);
            item.append(&texts);
            item.append(&self.mark);
        }
    }

    impl WidgetImpl for ChoiceItem {}
    impl BoxImpl for ChoiceItem {}
}
