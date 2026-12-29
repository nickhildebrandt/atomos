// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-position-label.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The position label's subclass.

use std::cell::{OnceCell, RefCell};

use gtk::subclass::prelude::*;

/// The position label's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/position_label.ui")]
pub struct PositionLabel {
    /// The line, with the comma after it.
    #[template_child]
    pub(super) line: TemplateChild<gtk::Label>,
    /// The column.
    #[template_child]
    pub(super) column: TemplateChild<gtk::Label>,
    /// The pending start of the fade.
    pub(super) hide_source: RefCell<Option<glib::SourceId>>,
    /// The fade, the kit's, made at the first.
    pub(super) fade: OnceCell<atomos_desktop_kit::motion::FadeOut>,
}

#[glib::object_subclass]
impl ObjectSubclass for PositionLabel {
    const NAME: &'static str = "AtomosTextEditorPositionLabel";
    type Type = super::PositionLabel;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.set_layout_manager_type::<gtk::BinLayout>();
        class.set_css_name("positionlabel");
        // A position that appears where the focus is not: a status, which
        // assistive technology reads as it changes (R11.2, R11.3).
        class.set_accessible_role(gtk::AccessibleRole::Status);
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for PositionLabel {
    fn dispose(&self) {
        if let Some(source) = self.hide_source.take() {
            source.remove();
        }
        if let Some(fade) = self.fade.get() {
            fade.stop();
        }
        self.dispose_template();
        // The box is no template child of its own: unparented here.
        while let Some(child) = gtk::prelude::WidgetExt::first_child(&*self.obj()) {
            gtk::prelude::WidgetExt::unparent(&child);
        }
    }
}

impl WidgetImpl for PositionLabel {}
