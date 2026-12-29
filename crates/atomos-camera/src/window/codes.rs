// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/widgets/qr_screen_bin.rs`, `src/widgets/qr_bottom_sheet.rs`; ported
//! to Rust, a code's text cleaned and a link opened only where the model offers it.
//!
//! QR codes, read in the code mode (upstream's `qr_screen_bin.rs` and
//! `qr_bottom_sheet.rs`): the pipeline reads the camera's frames while the
//! mode is on ([`crate::pipeline::Pipeline::read_codes`]), and a code read
//! is shown in a sheet over the viewfinder -- its text without what hides
//! or reorders it ([`crate::codes::visible`]), which part it is of a
//! message cut into several, Copy to Clipboard, and Open Link where it is
//! a link the model offers to open ([`atomos_camera_model::code`]).
//! Nothing is done with a code until the person acts.

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_camera_model::capture::Mode;
use atomos_camera_model::code::{self, Content};
use atomos_journal::Priority;
use atomos_journal::message::camera::CAMERA_NOT_HANDED_ON;

use super::Window;
use crate::codes;
use crate::messages::{self, filled, translated};
use crate::pipeline::Read;

impl Window {
    /// Reads codes from the camera shown in the code mode, and stops
    /// reading them -- the sheet closed and the code forgotten -- in any
    /// other.
    pub(super) fn read_codes(&self) {
        let on = self.mode() == Mode::Code;
        if let Some(pipeline) = self.pipeline() {
            pipeline.read_codes(on);
        }
        if !on {
            self.forget_code();
        }
    }

    /// The code read last forgotten and its sheet closed: nothing copies
    /// or opens it any more, and the next code read is shown anew.
    pub(super) fn forget_code(&self) {
        self.imp().code_sheet.set_open(false);
        self.imp().code.take();
        self.imp().code_part.take();
    }

    /// A code was read: shown, where the code mode is on and the code is
    /// another than the one read last -- its text or its part -- a sheet
    /// the person closed stays closed while the same code is in view,
    /// where upstream opened it again five times a second.
    pub(super) fn code_read(&self, read: &Read) {
        let imp = self.imp();
        if self.mode() != Mode::Code {
            return;
        }
        let content = code::content(&read.text);
        if imp.code.borrow().as_ref() == Some(&content) && imp.code_part.get() == read.part {
            return;
        }
        imp.code_row.set_subtitle(&codes::visible(content.text()));
        let part = read.part.map(|part| {
            let number = (u16::from(part.index) + 1).to_string();
            filled(messages::PART, &[&number, &part.total.to_string()])
        });
        imp.code_group.set_description(part.as_deref());
        imp.open_code_button.set_visible(content.opens());
        imp.code.replace(Some(content));
        imp.code_part.set(read.part);
        imp.code_sheet.set_open(true);
    }

    /// Which part the code read last is of a message cut into several.
    #[must_use]
    pub fn code_part(&self) -> Option<atomos_qr::Part> {
        self.imp().code_part.get()
    }

    /// The code read last.
    #[must_use]
    pub fn code(&self) -> Option<Content> {
        self.imp().code.borrow().clone()
    }

    /// Copies the code's text, as it is, to the clipboard.
    pub(super) fn copy_code(&self) {
        if let Some(content) = self.code() {
            gtk::prelude::WidgetExt::clipboard(self).set_text(content.text());
            self.toast(&translated(messages::COPIED));
        }
    }

    /// Opens the code's link in the person's browser, through the desktop's
    /// standard way to open a URI (GTK's `GtkUriLauncher`: the portal's
    /// `OpenURI`, which asks the person where the portal does).
    pub(super) fn open_code(&self) {
        let Some(Content::Link(link)) = self.code() else {
            return;
        };
        gtk::UriLauncher::new(&link).launch(
            Some(self),
            gio::Cancellable::NONE,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |opened| {
                    if let Err(error) = opened {
                        atomos_journal::say(
                            Priority::Error,
                            &CAMERA_NOT_HANDED_ON,
                            format_args!(
                                "a link read could not be opened: {}",
                                atomos_error::said(&error)
                            ),
                        );
                        window.toast(&translated(messages::LINK_FAILED));
                    }
                }
            ),
        );
    }
}
