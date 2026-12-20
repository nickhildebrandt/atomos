// SPDX-License-Identifier: Apache-2.0

//! A window's widgets, walked: what the checks of the rulebook read.

use gtk::prelude::*;

/// Every widget under `root`, depth first.
pub(crate) fn descendants(root: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        found.extend(descendants(&widget));
        found.push(widget);
    }
    found
}

/// Every `T` under `root`, depth first.
pub(crate) fn all<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> Vec<T> {
    descendants(root.as_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<T>().ok())
        .collect()
}

/// Whether `widget` is inside a `T`.
pub(crate) fn within<T: IsA<gtk::Widget>>(widget: &impl IsA<gtk::Widget>) -> bool {
    widget.as_ref().ancestor(T::static_type()).is_some()
}

/// How a check names `widget`: its type, and its identifier where it has
/// one of its own -- a template's widget is known by its class's name.
pub(crate) fn named(widget: &impl IsA<gtk::Widget>) -> String {
    let widget = widget.as_ref();
    let class = widget.type_().name();
    widget
        .buildable_id()
        .filter(|identifier| identifier != class)
        .map_or_else(
            || class.to_owned(),
            |identifier| format!("{class} {identifier}"),
        )
}

/// The sidebar of `split`, where it is a split view with one.
pub(crate) fn sidebar_of(split: &gtk::Widget) -> Option<gtk::Widget> {
    split
        .downcast_ref::<adw::OverlaySplitView>()
        .and_then(adw::OverlaySplitView::sidebar)
        .or_else(|| {
            split
                .downcast_ref::<adw::NavigationSplitView>()
                .and_then(adw::NavigationSplitView::sidebar)
                .map(Cast::upcast)
        })
}
