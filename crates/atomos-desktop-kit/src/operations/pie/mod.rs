// SPDX-License-Identifier: Apache-2.0

//! How far work is, as a small pie, as GNOME Files draws an operation's
//! progress: the part done filled in the text's colour, the rest faint;
//! a spinner where the work does not know how far it is.

mod imp;

glib::wrapper! {
    /// How far work is, as a pie.
    pub struct Pie(ObjectSubclass<imp::Pie>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}
