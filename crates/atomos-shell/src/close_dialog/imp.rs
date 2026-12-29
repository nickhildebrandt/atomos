// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/closeDialog.js`; ported to Rust, Force Quit and Wait handed to
//! the compositor, Escape always Wait.
//!
//! The close dialog's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::subclass::prelude::*;

use crate::state::State;

/// The close dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/close_dialog.ui")]
#[properties(wrapper_type = super::CloseDialog)]
pub struct CloseDialog {
    /// What it shows.
    #[property(get, construct_only)]
    pub(super) state: RefCell<State>,
    /// Force Quit.
    #[template_child]
    pub(super) force_quit: gtk::TemplateChild<gtk::Button>,
    /// Wait, the default.
    #[template_child]
    pub(super) wait: gtk::TemplateChild<gtk::Button>,
}

#[glib::object_subclass]
impl ObjectSubclass for CloseDialog {
    const NAME: &'static str = "AtomosShellCloseDialog";
    type Type = super::CloseDialog;
    type ParentType = gtk::Window;

    fn class_init(class: &mut Self::Class) {
        State::ensure_type();
        class.bind_template();
        class.bind_template_instance_callbacks();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[gtk::template_callbacks]
impl super::CloseDialog {
    /// Force Quit: the compositor ends the app.
    #[template_callback]
    fn force_quit_clicked(&self) {
        self.state().force_quit_window();
    }

    /// Wait: the compositor asks the app again.
    #[template_callback]
    fn wait_clicked(&self) {
        self.state().wait_for_window();
    }
}

#[glib::derived_properties]
impl ObjectImpl for CloseDialog {}

impl WidgetImpl for CloseDialog {}

impl WindowImpl for CloseDialog {
    /// Escape, or the window asked to close, is Wait, as gnome-shell's
    /// dialog answers Escape: the app is never ended so.
    fn close_request(&self) -> glib::Propagation {
        self.state.borrow().wait_for_window();
        glib::Propagation::Stop
    }
}
