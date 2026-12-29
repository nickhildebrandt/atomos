// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/widgets/qr_screen_bin.rs`, `src/widgets/qr_bottom_sheet.rs`; ported
//! to Rust, a code's text cleaned and a link opened only where the model offers it.
//!
//! QR codes, read in the code mode (upstream's `qr_screen_bin.rs` and
//! `qr_bottom_sheet.rs`): the pipeline reads the camera's frames while the
//! mode is on ([`crate::pipeline::Pipeline::read_codes`]), and a code read
//! is shown in a sheet over the viewfinder -- its text without what hides
//! or reorders it ([`crate::codes::visible`]), which part it is of a
//! message cut into several, Copy to Clipboard -- marked as a secret where
//! the code's format carries one -- and Open Link where it is a link the
//! model offers to open ([`atomos_camera_model::code`]).
//! Nothing is done with a code until the person acts.

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_camera_model::capture::Mode;
use atomos_camera_model::code::{self, Content};
use atomos_desktop_kit::clipboard;
use atomos_gettext::Message;
use atomos_journal::Priority;
use atomos_journal::message::camera::{CAMERA_CODE_NOT_COPIED, CAMERA_NOT_HANDED_ON};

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

    /// Copies the code's text, as it is, to the clipboard: as a secret
    /// where its format carries one ([`Content::holds_secret`]), so that
    /// the clipboard's history never keeps it.
    pub(super) fn copy_code(&self) {
        if let Some(content) = self.code()
            && let Some(told) = copied_told(self.copied(&content))
        {
            self.toast(&translated(told));
        }
    }

    /// `content`'s text put on the clipboard: as a secret, through the
    /// kit, where its format carries one; as plain text otherwise.
    fn copied(&self, content: &Content) -> Result<(), glib::BoolError> {
        if content.holds_secret() {
            clipboard::copy_secret(self, content.text())
        } else {
            gtk::prelude::WidgetExt::clipboard(self).set_text(content.text());
            Ok(())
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

/// What a person is told of a code's copy: that it was copied, where it
/// was; nothing where the clipboard refused it -- the journal is told
/// instead --, so that nobody pastes what the clipboard held before,
/// believing it the code.
fn copied_told(copied: Result<(), glib::BoolError>) -> Option<Message> {
    match copied {
        Ok(()) => Some(messages::COPIED),
        Err(error) => {
            atomos_journal::say(
                Priority::Warning,
                &CAMERA_CODE_NOT_COPIED,
                format_args!(
                    "a code's secret could not be copied: {}",
                    atomos_error::said(&error)
                ),
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::copied_told;
    use crate::messages;

    /// Verifies: R22.37. Technique: partition. Oracle: specification.
    #[test]
    fn a_copy_is_told_only_where_it_was_made() {
        assert_eq!(copied_told(Ok(())), Some(messages::COPIED));
        assert_eq!(
            copied_told(Err(glib::BoolError::new(
                "the clipboard refused it",
                file!(),
                "a_copy_is_told_only_where_it_was_made",
                line!(),
            ))),
            None
        );
    }
}
