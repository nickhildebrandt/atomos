// SPDX-License-Identifier: Apache-2.0

//! A window's widgets, searched: the kit finds what every window of the
//! atomos Desktop has by the rulebook -- its primary menu's button (R23.2),
//! the toast overlay at its root (R13.2) -- rather than asking each app to
//! hand it over.

use std::collections::VecDeque;

use adw::prelude::*;

/// The first widget under `root`, `root` itself included, breadth first --
/// the outermost where several are -- that is a `T` and satisfies
/// `wanted`.
pub(crate) fn find<T: IsA<gtk::Widget>>(
    root: &impl IsA<gtk::Widget>,
    wanted: impl Fn(&T) -> bool,
) -> Option<T> {
    every(root, wanted).next()
}

/// Every widget under `root`, `root` itself included, breadth first, that
/// is a `T` and satisfies `wanted`, each found as the search reaches it.
pub(crate) fn every<T: IsA<gtk::Widget>>(
    root: &impl IsA<gtk::Widget>,
    wanted: impl Fn(&T) -> bool,
) -> impl Iterator<Item = T> {
    let mut queue = VecDeque::from([root.as_ref().clone()]);
    std::iter::from_fn(move || {
        let widget = queue.pop_front()?;
        let mut child = widget.first_child();
        while let Some(current) = child {
            child = current.next_sibling();
            queue.push_back(current);
        }
        Some(widget)
    })
    .filter_map(|widget| widget.downcast::<T>().ok())
    .filter(move |found| wanted(found))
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
