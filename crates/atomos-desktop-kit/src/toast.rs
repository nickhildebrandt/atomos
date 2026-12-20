// SPDX-License-Identifier: Apache-2.0

//! A toast, shown where every window of the atomos Desktop shows them: the
//! toast overlay at the root of its content (the desktop's rulebook,
//! R13.2: a toast for a failed action a person took).

use adw::prelude::*;

use crate::widgets;

/// Shows `text`, as text, as a toast in `window`'s outermost toast overlay, and
/// whether it had one to show it in.
pub fn show(window: &impl IsA<gtk::Widget>, text: &str) -> bool {
    widgets::find(window, |_: &adw::ToastOverlay| true)
        .map(|overlay| {
            // A message or a name it holds is text, never markup: an `&`
            // in a translation would end the toast.
            overlay.add_toast(adw::Toast::builder().title(text).use_markup(false).build());
        })
        .is_some()
}
