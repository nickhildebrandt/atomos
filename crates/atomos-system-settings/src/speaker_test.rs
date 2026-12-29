// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-control-center`: `panels/sound/cc-output-test-window.c`,
//! `panels/sound/cc-output-test-wheel.c`; ported to Rust, the speakers on a grid in place of
//! a wheel and the test's sound the port's own.
//!
//! The Sound page's speaker test (upstream's `cc-output-test-window` and
//! `cc-output-test-wheel`): a dialog of the output's speakers, each a
//! button that plays the test's sound at its position. Upstream places the
//! buttons on a wheel round the listener; here they stand on the model's
//! plan of the room ([`sound::PLAN`]), five columns and three rows, the
//! same places in a grid.

use adw::prelude::*;
use atomos_journal::Priority;
use atomos_journal::message::system_settings::SYSTEM_SETTINGS_SPEAKER_TEST_NOT_PLAYED;
use atomos_system_settings_model::sound::{self, Speaker, actions, messages};

use crate::page::Page;

/// The dialog testing the speakers of the output named `sink`, each of
/// `speakers` a circular button with upstream's icon and its name as its
/// tooltip and accessible label, which activates the page's
/// [`actions::SPEAKER`] for it. The first speaker's button has the focus
/// as the dialog opens, so that a keyboard plays it at once.
#[must_use]
pub fn dialog(page: &Page, sink: &str, speakers: &[Speaker]) -> adw::Dialog {
    let grid = gtk::Grid::builder()
        .row_spacing(18)
        .column_spacing(18)
        .halign(gtk::Align::Center)
        .valign(gtk::Align::Center)
        .build();
    let mut first = None;
    for speaker in speakers {
        let name = crate::messages::translated(speaker.name);
        let button = gtk::Button::builder()
            .icon_name(speaker.icon)
            .tooltip_text(&name)
            .css_classes(["circular"])
            .build();
        button.update_property(&[gtk::accessible::Property::Label(&name)]);
        // The page held while the dialog is: the dialog stands on the
        // window, not under the page, and holds nothing the page holds.
        let shown = page.clone();
        let target = (sink.to_owned(), speaker.position.0).to_variant();
        button.connect_clicked(move |_| {
            if let Err(error) = shown.activate_action(actions::SPEAKER, Some(&target)) {
                // The page's actions are gone while its connection is.
                atomos_journal::say(
                    Priority::Notice,
                    &SYSTEM_SETTINGS_SPEAKER_TEST_NOT_PLAYED,
                    format_args!(
                        "the speaker test's sound could not be played: {}",
                        atomos_error::said(&error)
                    ),
                );
            }
        });
        grid.attach(
            &button,
            i32::from(speaker.column),
            i32::from(speaker.row),
            1,
            1,
        );
        first.get_or_insert(button);
    }
    let heading = gtk::Label::builder()
        .label(crate::messages::translated(messages::SELECT_SPEAKER))
        .css_classes(["heading"])
        .build();
    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(24)
        .margin_top(12)
        .margin_bottom(24)
        .margin_start(24)
        .margin_end(24)
        .build();
    content.append(&heading);
    content.append(&grid);
    let view = adw::ToolbarView::new();
    view.add_top_bar(&adw::HeaderBar::new());
    view.set_content(Some(&content));
    let dialog = adw::Dialog::builder()
        .title(crate::messages::translated(messages::TEST_SPEAKERS))
        .child(&view)
        .build();
    dialog.set_focus(first.as_ref());
    dialog
}

/// The speakers the test offers for the output named `sink` among
/// `devices`: none for an output the server does not list.
#[must_use]
pub fn offered(devices: &sound::Devices, sink: &str) -> Vec<Speaker> {
    devices
        .outputs
        .iter()
        .find(|device| device.name == sink)
        .map_or_else(Vec::new, sound::speakers)
}
