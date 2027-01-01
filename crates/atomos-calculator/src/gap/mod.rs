// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/ui/style.css`; ported to Rust, the converter's two gaps
//! widgets that a short window takes before it scrolls the keys.
//!
//! A gap that gives way: space in the converter that a short window takes
//! first, before it scrolls the keys. Upstream's stylesheet set the two
//! gaps as the converter's top padding and a margin above its second value
//! (`mathconverter textview:not(:first-child)`), which a window can never
//! take; here each is a widget whose natural height is upstream's and whose
//! minimum is none.

mod imp;

glib::wrapper! {
    /// A gap that gives way.
    pub struct Gap(ObjectSubclass<imp::Gap>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}
