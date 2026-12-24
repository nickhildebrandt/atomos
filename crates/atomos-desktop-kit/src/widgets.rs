// SPDX-License-Identifier: Apache-2.0

//! A window's widgets, searched: the kit finds what every window of the
//! atomos Desktop has by the rulebook -- its primary menu's button (R23.2),
//! the toast overlay at its root (R13.2) -- rather than asking each app to
//! hand it over.

use adw::prelude::*;

/// The first widget under `root`, `root` itself included, breadth first --
/// the outermost where several are -- that is a `T` and satisfies
/// `wanted`.
pub(crate) fn find<T: IsA<gtk::Widget>>(
    root: &impl IsA<gtk::Widget>,
    wanted: impl Fn(&T) -> bool,
) -> Option<T> {
    let mut level = vec![root.as_ref().clone()];
    while !level.is_empty() {
        let mut next = Vec::new();
        for widget in level {
            if let Some(found) = widget.downcast_ref::<T>().filter(|found| wanted(found)) {
                return Some(found.clone());
            }
            let mut child = widget.first_child();
            while let Some(current) = child {
                child = current.next_sibling();
                next.push(current);
            }
        }
        level = next;
    }
    None
}

/// Every widget under `root`, `root` itself included, that is a `T`,
/// breadth first.
pub(crate) fn all<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> Vec<T> {
    let mut found = Vec::new();
    let mut level = vec![root.as_ref().clone()];
    while !level.is_empty() {
        let mut next = Vec::new();
        for widget in level {
            if let Some(wanted) = widget.downcast_ref::<T>() {
                found.push(wanted.clone());
            }
            let mut child = widget.first_child();
            while let Some(current) = child {
                child = current.next_sibling();
                next.push(current);
            }
        }
        level = next;
    }
    found
}
