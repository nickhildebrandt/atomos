// SPDX-License-Identifier: Apache-2.0

//! The question closing an app's last window asks while work that writes
//! runs (the desktop's rulebook, R23.5; the owner, 2026-12-20, Q-629: "Still
//! running: copy of ... \[Keep running\] \[Cancel operations\] \[Back\]").
//!
//! Every window of a kit app asks it through the kit: `program::application`
//! connects `requested` to the close request of every window the app
//! opens, so that no app has a path of its own, and it runs before the
//! window's own `close_request` -- a window's class handler runs last -- so
//! that a window asks about its unsaved documents only once it will close.
//!
//! - It is asked only by the app's last window shown: while another is
//!   open, the work stays in sight in its indicator, and closing one window
//!   loses nothing.
//! - It is asked only while work that writes runs
//!   ([`Scope::Write`](super::Scope::Write)): work for a view is cancelled
//!   as the app's last window shown goes, as nobody is left to see it, and
//!   an app that only plays or shows -- a video, music -- closes at once.
//! - It names the work that writes in the indicator's rows, each with its
//!   pie, title, progress and Cancel, kept current while it is asked.
//! - **Keep Running** (the default) closes the window and lets the work run
//!   on, the application held until it ends and its end told in one
//!   notification (decision 0140). **Cancel Operations** cancels every
//!   operation of the app and closes the window; the application ends as
//!   the last has stopped. **Back** (Escape) leaves the window open.
//! - Work that ends while it is asked makes it moot: once none that writes
//!   runs, it goes and the window's close is requested anew -- it closes,
//!   or asks about work that writes started in the meantime.
//!
//! `program::quit` (Ctrl+Q) closes every window through its close request,
//! so quitting asks the same question, over the last window.

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::operation_row::OperationRow;
use super::{Operation, Operations};
use crate::translation;

/// The answer that lets the work run on.
pub const KEEP: &str = "keep";

/// The answer that cancels the work.
pub const CANCEL: &str = "cancel";

/// The answer that leaves the window open: the question's close response.
pub const BACK: &str = "back";

/// What becomes of the window once its question has gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Closing {
    /// Back, or gone unanswered: the window stays.
    #[default]
    Stays,
    /// Keep Running or Cancel Operations: the window closes past the
    /// question.
    Closes,
    /// The question went moot: the window's close is requested anew, so
    /// that work that writes started since is asked about.
    Requested,
}

/// The question while it is asked: the dialog, the rows of the work it
/// names, and what becomes of its window.
#[derive(Debug, Clone)]
pub(super) struct Asking {
    dialog: adw::AlertDialog,
    rows: gio::ListStore,
    closing: Rc<Cell<Closing>>,
}

/// What a close request of `window` does: the kit's handler of every kit
/// window's `close-request`.
pub(crate) fn requested(window: &gtk::Window) -> glib::Propagation {
    window
        .application()
        .and_then(|application| Operations::of(&application))
        .map_or(glib::Propagation::Proceed, |operations| {
            operations.closing(window)
        })
}

/// What a kit window's hiding does: where the app shows no window
/// left, see [`unshown`]. A window destroyed has left its application as it
/// hides; the application's `window-removed` tells of it instead.
pub(crate) fn hidden(window: &gtk::Window) {
    if let Some(application) = window.application()
        && !window.is_visible()
    {
        unshown(&application);
    }
}

/// What `application` does as a window of its hides or leaves: once it
/// shows none, its work for views is cancelled, as nobody is left to see
/// it; its work that writes runs on, as its question allowed.
pub(crate) fn unshown(application: &gtk::Application) {
    if let Some(operations) = Operations::of(application)
        && !operations.windowed()
    {
        operations.cancel_views();
    }
}

impl Operations {
    /// The question asked of `window`'s closing, while it is asked.
    #[must_use]
    pub fn asking(&self) -> Option<adw::AlertDialog> {
        self.imp()
            .asking
            .borrow()
            .as_ref()
            .map(|asking| asking.dialog.clone())
    }

    /// Whether `window` closes now, or asks first.
    fn closing(&self, window: &gtk::Window) -> glib::Propagation {
        let imp = self.imp();
        let mut permitted = imp.permitted.borrow_mut();
        permitted.retain(|weak| weak.upgrade().is_some());
        if let Some(position) = permitted
            .iter()
            .position(|weak| weak.upgrade().as_ref() == Some(window))
        {
            permitted.remove(position);
            return glib::Propagation::Proceed;
        }
        drop(permitted);
        let others = window.application().is_some_and(|application| {
            application
                .windows()
                .iter()
                .any(|other| other != window && other.is_visible())
        });
        let writing = self.writing();
        if others || writing.is_empty() {
            return glib::Propagation::Proceed;
        }
        // While it is asked, libadwaita hands the window's close request to
        // the question, which goes as Back: it is never asked twice.
        self.ask(window, &writing);
        glib::Propagation::Stop
    }

    /// Asks `window`'s question about `writing`, over it.
    fn ask(&self, window: &gtk::Window, writing: &[Operation]) {
        let dialog = adw::AlertDialog::new(None, None);
        dialog.add_responses(&[(BACK, ""), (CANCEL, ""), (KEEP, "")]);
        dialog.set_response_label(BACK, &self.words(&translation::BACK));
        dialog.set_response_label(KEEP, &self.words(&translation::KEEP_RUNNING));
        dialog.set_response_appearance(CANCEL, adw::ResponseAppearance::Destructive);
        dialog.set_response_appearance(KEEP, adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some(KEEP));
        dialog.set_close_response(BACK);
        let rows = gio::ListStore::new::<Operation>();
        rows.extend_from_slice(writing);
        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        list.bind_model(Some(&rows), |item| {
            OperationRow::new(item, false).upcast::<gtk::Widget>()
        });
        dialog.set_extra_child(Some(&list));
        self.worded(&dialog, rows.n_items());
        let closing = Rc::new(Cell::new(Closing::Stays));
        dialog.connect_response(
            None,
            glib::clone!(
                #[weak(rename_to = operations)]
                self,
                #[strong]
                closing,
                move |_, response| operations.answered(response, &closing)
            ),
        );
        dialog.connect_closed(glib::clone!(
            #[weak(rename_to = operations)]
            self,
            #[weak]
            window,
            #[strong]
            closing,
            move |dialog| operations.gone(dialog, &window, &closing)
        ));
        self.imp().asking.replace(Some(Asking {
            dialog: dialog.clone(),
            rows,
            closing,
        }));
        dialog.present(Some(window));
    }

    /// Words the question for `count` operations that write.
    fn worded(&self, dialog: &adw::AlertDialog, count: u32) {
        let domain = self.imp().domain.get();
        let count = u64::from(count);
        dialog.set_heading(Some(&translation::counted(
            domain,
            &translation::CLOSING_HEADING,
            count,
        )));
        dialog.set_body(&translation::counted(
            domain,
            &translation::CLOSING_BODY,
            count,
        ));
        dialog.set_response_label(
            CANCEL,
            &translation::counted(domain, &translation::CANCEL_OPERATIONS, count),
        );
    }

    /// Takes `operation`, ended, out of the question's rows, where one
    /// is asked: the model tells it of every end. The last to end makes
    /// the question moot: it goes, and its window's close is requested
    /// anew.
    pub(super) fn ended_while_asked(&self, operation: &Operation) {
        let imp = self.imp();
        let asking = imp.asking.borrow().clone();
        let Some(asking) = asking else {
            return;
        };
        asking
            .rows
            .retain(|row| row != operation.upcast_ref::<glib::Object>());
        if asking.rows.n_items() > 0 {
            self.worded(&asking.dialog, asking.rows.n_items());
            return;
        }
        imp.asking.replace(None);
        asking.closing.set(Closing::Requested);
        asking.dialog.force_close();
    }

    /// Carries out the person's `response` to the question: what becomes
    /// of the window, `closing`, as the question has gone.
    fn answered(&self, response: &str, closing: &Cell<Closing>) {
        match response {
            KEEP => {}
            CANCEL => self.cancel_all(),
            _ => return,
        }
        closing.set(Closing::Closes);
    }

    /// Follows the question's going: it is asked no more, and a main-loop
    /// turn later `window` closes as `closing` says. libadwaita says a
    /// dialog's going (`closed`) before its answer (`response`), and lets
    /// go of it only after both, while a close request is still handed to
    /// it; the turn waits for both, in whichever order they come. A
    /// question gone unanswered -- the window's close request handed to it,
    /// or quitting, which closes the dialogs first -- leaves the window
    /// open, as Back does.
    fn gone(&self, dialog: &adw::AlertDialog, window: &gtk::Window, closing: &Rc<Cell<Closing>>) {
        let imp = self.imp();
        let current = imp
            .asking
            .borrow()
            .as_ref()
            .is_some_and(|asking| &asking.dialog == dialog);
        if current {
            imp.asking.replace(None);
        }
        glib::idle_add_local_once(glib::clone!(
            #[weak(rename_to = operations)]
            self,
            #[weak]
            window,
            #[strong]
            closing,
            move || match closing.get() {
                Closing::Stays => {}
                Closing::Closes => {
                    operations.permitted(&window);
                    window.close();
                }
                Closing::Requested => window.close(),
            }
        ));
    }

    /// Lets `window`'s next close request through unasked.
    fn permitted(&self, window: &gtk::Window) {
        self.imp().permitted.borrow_mut().push(window.downgrade());
    }
}
