// SPDX-License-Identifier: GPL-3.0-or-later

//! Saving the document to its file by itself (new in the port, roadmap
//! M12.22; upstream saves drafts alone): where the preference `autosave`
//! is on, a document that has a file is saved the preferences' delay
//! (`auto-save-delay`, [`crate::settings::auto_save_delay`], two seconds at
//! first) after its last edit, each edit starting the wait again
//! ([`atomos_text_editor_model::keeping`]), and at once when its window
//! loses the focus while a save is due. Its draft is written as ever
//! (R22.13), within that delay of every edit, also while the person types
//! on: the draft keeps the text as typed, the file what was saved.
//!
//! A document saves itself only where saving by hand would write what the
//! person sees over what they opened, and no decision of theirs is open:
//! it has a file; its text was read whole, and from the file -- a draft
//! restored over it waits for the person's choice in the info bar, and a
//! remnant, the part a read in part took in of a file gone since
//! (`Document::remnant`), is the person's to save or not, as is a text
//! whose bytes were shown as their codes, which a save writes in their
//! place (`Document::shows_codes`); no read
//! runs; the person may write its file; no question about its changes
//! is open -- the window's or the tab's "Save changes?", Discard Changes's
//! -- whose Discard would find the changes written ([`Page::hold_autosave`]);
//! and its file was not changed by another program since it was read or
//! written. That last the document asks of the file itself before it
//! writes (`Document::save_automatically`), the watch's answer arriving
//! late: a file found changed is not written over, and the info bar asks
//! the person; once they answered it -- the file read again, or saved
//! where they name it (Save As; Save is refused over the change as well) --
//! the document saves itself again. Where the page's settings trim (an
//! `.editorconfig`'s `trim_trailing_whitespace`, or the preference), it
//! trims every line but those that hold the cursor or the selection, which
//! a person may be typing on -- a save by hand trims them all -- as one
//! step to undo that moves no cursor (the coordinator, 2026-12-22, as
//! Visual Studio Code trims on its own saves); it puts or takes no byte
//! order mark, which a save by hand does.
//!
//! A save by itself that fails otherwise is said once, in a banner over
//! the text and in the journal, and the document saves itself no more until
//! a save by hand succeeds: a failure that lasts -- a file made read-only, a
//! full disk, characters its encoding cannot hold, which the document
//! refuses to write (`Document::save`) -- is not said again at every
//! pause.

use adw::prelude::*;
use atomos_journal::message::text_editor::TEXT_EDITOR_DOCUMENT_NOT_SAVED;
use gtk::subclass::prelude::*;

use super::Page;
use crate::messages::{self, filled};
use crate::settings::{self, keys};

impl Page {
    /// The text changed: where the document saves itself, it does the
    /// preferences' delay after this edit, unless another comes first,
    /// which starts the wait again (`keeping`).
    pub(super) fn queue_autosave(&self) {
        if !self.autosaves() {
            return;
        }
        let replaced = self.imp().autosave_source.borrow_mut().arm_from_last_edit(
            settings::auto_save_delay(&self.preferences()),
            |wait| {
                crate::keeping::timer(
                    wait,
                    glib::clone!(
                        #[weak(rename_to = page)]
                        self,
                        move || {
                            page.imp().autosave_source.borrow_mut().take();
                            page.autosave();
                        }
                    ),
                )
            },
        );
        if let Some(source) = replaced {
            source.remove();
        }
    }

    /// Whether the document saves itself now (the module's conditions), its
    /// page in a window that is shown: a page closed, or one whose window
    /// was closed -- its changes, it may be, discarded -- saves nothing by
    /// itself; one moved into another window saves itself there.
    fn autosaves(&self) -> bool {
        let document = self.document();
        let imp = self.imp();
        self.root().is_some_and(|root| root.is_mapped())
            && self.preferences().boolean(keys::AUTOSAVE)
            && !imp.autosave_failed.get()
            && imp.autosave_held.get() == 0
            && !document.is_draft()
            && !document.was_restored()
            && !document.read_failed()
            && !document.shows_codes()
            && !document.loading()
            && !document.read_only()
            && !document.externally_modified()
            && !document.remnant()
    }

    /// Makes the save that is due at once, where one is: the window lost
    /// the focus.
    fn autosave_now(&self) {
        let armed = self.imp().autosave_source.borrow_mut().take();
        if let Some(source) = armed {
            source.remove();
            self.autosave();
        }
    }

    /// Saves the document by itself, once no other read or save runs,
    /// where it still saves itself then and has changes.
    fn autosave(&self) {
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            async move {
                let document = page.document();
                document.until_idle().await;
                if page.autosaves() && document.is_modified() {
                    let result = document.save_automatically().await;
                    page.autosaved(result);
                }
            }
        ));
    }

    /// After a save by itself: a failure is said in the banner and the
    /// journal, and the document saves itself no more until a save by hand
    /// succeeds. A file another program changed is no failure: the info bar
    /// asks the person, and the document saves itself again once they
    /// answered.
    fn autosaved(&self, result: Result<(), glib::Error>) {
        let Err(error) = result else {
            return;
        };
        if error.matches(sourceview5::FileSaverError::ExternallyModified) {
            return;
        }
        atomos_journal::say(
            atomos_journal::Priority::Warning,
            &TEXT_EDITOR_DOCUMENT_NOT_SAVED,
            format_args!(
                "a document could not be saved by itself: {}",
                atomos_desktop_kit::journal::said(&error)
            ),
        );
        let imp = self.imp();
        imp.autosave_failed.set(true);
        let banner = imp.autosave_banner.get_or_init(|| {
            let banner = adw::Banner::new("");
            imp.column
                .insert_child_after(&banner, Some(&*imp.info_revealer));
            banner
        });
        banner.set_title(&filled(
            messages::AUTOSAVE_FAILED,
            &[&self.document().title(), &atomos_error::said(&error)],
        ));
        banner.set_revealed(true);
    }

    /// A save by hand succeeded: the document saves itself again, and the
    /// banner of a failed save by itself goes.
    pub(super) fn resume_autosave(&self) {
        let imp = self.imp();
        imp.autosave_failed.set(false);
        if let Some(banner) = imp.autosave_banner.get() {
            banner.set_revealed(false);
        }
    }

    /// A question about the document's changes opens -- whether they are
    /// saved before the page or its window closes, whether they are
    /// discarded: the save due is not made, and none is, until every such
    /// question is answered ([`Self::release_autosave`]). A save by itself
    /// made meanwhile would write the changes the person may be about to
    /// discard.
    pub(crate) fn hold_autosave(&self) {
        let imp = self.imp();
        imp.autosave_held
            .set(imp.autosave_held.get().saturating_add(1));
        let armed = imp.autosave_source.borrow_mut().take();
        if let Some(source) = armed {
            source.remove();
        }
    }

    /// A question of [`Self::hold_autosave`] was answered, and what the
    /// answer asked done: once none is open, a document still modified --
    /// the person cancelled -- is saved a pause later.
    pub(crate) fn release_autosave(&self) {
        let imp = self.imp();
        imp.autosave_held
            .set(imp.autosave_held.get().saturating_sub(1));
        if self.document().is_modified() {
            self.queue_autosave();
        }
    }

    /// The page came into a window: a save that is due is made when the
    /// window loses the focus.
    pub(super) fn follow_window(&self) {
        let followed = self.root().and_downcast::<gtk::Window>().map(|window| {
            let handler = window.connect_is_active_notify(glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |window| {
                    if !window.is_active() {
                        page.autosave_now();
                    }
                }
            ));
            (window.downgrade(), handler)
        });
        self.imp().window_handler.replace(followed);
    }

    /// The page leaves its window: the window is no longer followed.
    pub(super) fn leave_window(&self) {
        if let Some((window, handler)) = self.imp().window_handler.take()
            && let Some(window) = window.upgrade()
        {
            window.disconnect(handler);
        }
    }
}
