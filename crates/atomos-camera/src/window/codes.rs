// SPDX-License-Identifier: GPL-3.0-or-later

//! QR codes, read in the code mode (upstream's `qr_screen_bin.rs` and
//! `qr_bottom_sheet.rs`): the pipeline reads the camera's frames while the
//! mode is on ([`crate::pipeline::Pipeline::read_codes`]), and a code read
//! is shown in a sheet over the viewfinder -- its text, Copy to Clipboard,
//! and Open Link where it is a link the model offers to open
//! ([`atomos_camera_model::code`]). Nothing is done with a code until the
//! person acts.

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_camera_model::capture::Mode;
use atomos_camera_model::code::{self, Content};
use atomos_desktop_kit::journal;
use atomos_journal::Priority;

use super::Window;
use crate::messages::{self, translated};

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
    }

    /// A code was read, its bytes `payload`: shown, where the code mode is
    /// on and the code says something else than the one read last -- a
    /// sheet the person closed stays closed while the same code is in
    /// view, where upstream opened it again five times a second; one that
    /// is not UTF-8 is said in the journal alone.
    pub(super) fn code_read(&self, payload: &[u8]) {
        let imp = self.imp();
        if self.mode() != Mode::Code {
            return;
        }
        let Some(content) = code::content(payload) else {
            journal::say(Priority::Info, "a code that is not UTF-8 was read");
            return;
        };
        if imp.code.borrow().as_ref() == Some(&content) {
            return;
        }
        imp.code_row.set_subtitle(&content.to_string());
        imp.open_code_button.set_visible(content.opens());
        imp.code.replace(Some(content));
        imp.code_sheet.set_open(true);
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
                        journal::failed(Priority::Error, "a link read could not be opened", &error);
                        window.toast(&translated(messages::LINK_FAILED));
                    }
                }
            ),
        );
    }
}
