// SPDX-License-Identifier: Apache-2.0

//! The widgets under a widget, as the kit's test targets that look into a
//! window find them. A module apart from `common`, so that a target that
//! looks into no window compiles none of it (CONTRIBUTING 5d rule 30).

use gtk::prelude::*;

/// Every widget under `root`, depth first, `root` itself not among them.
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
