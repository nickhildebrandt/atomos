// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What a list box bound to a list model of items makes for each item: the
//! item's row, or, for an object of another kind, which no list of the
//! program holds, an empty label rather than a panic.

use gtk::prelude::*;

/// The row `make` makes of `object` where it is a `T`, an empty label
/// otherwise.
pub fn row_of<T, W>(object: &glib::Object, make: impl Fn(&T) -> W) -> gtk::Widget
where
    T: IsA<glib::Object>,
    W: IsA<gtk::Widget>,
{
    match object.downcast_ref::<T>() {
        Some(item) => make(item).upcast(),
        None => gtk::Label::new(None).upcast(),
    }
}
