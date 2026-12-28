// SPDX-License-Identifier: GPL-3.0-or-later

//! The page of one stopwatch (GNOME Clocks 51.0's `Stopwatch.Face`,
//! `src/stopwatch-face.vala`, `data/ui/stopwatch-face.ui`, as one of
//! several: the owner, 2026-12-20): its time large, the controls directly
//! under it in the shape of the timers' round buttons -- Lap or Reset on
//! the left, Start or Pause in the middle -- and its laps, the newest
//! first, scrolling below; its menu names and colours it (the dialog that
//! adds one, decision 0267), copies its laps as a table
//! a spreadsheet pastes, exports them as a CSV file, and deletes it.
//!
//! The page redraws a running stopwatch's time on every frame while it is
//! shown, and not at all otherwise, as upstream. Escape pauses a running
//! stopwatch, and leaves the page otherwise: it never resets one, where
//! upstream's `escape_pressed` did -- Escape leaves or cancels, and never
//! destroys (the desktop's one key table, R23.9) -- and Reset offers Undo
//! in a toast, which gives the time and the laps back. Below 400 sp the
//! window makes it `compact`, which draws the time smaller, so that it fits
//! a 360 px window (new in the port: upstream's ran past both edges).

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_clocks_model::export;
use atomos_clocks_model::stopwatch::State;
use atomos_journal::Priority;
use atomos_palette::Accent;

use crate::binding;
use crate::lap_row::LapRow;
use crate::messages::{self, translated};
use crate::overview;
use crate::stopwatch_item::StopwatchItem;
use crate::stopwatch_setup_dialog::StopwatchSetupDialog;

glib::wrapper! {
    /// The page of one stopwatch.
    pub struct StopwatchPage(ObjectSubclass<imp::StopwatchPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl StopwatchPage {
    /// Connects the style of the compact breakpoint (from `constructed`).
    fn wire(&self) {
        // The time reads hours, minutes and seconds left to right in every
        // language.
        self.imp()
            .time_container
            .set_direction(gtk::TextDirection::Ltr);
        // A mirror, not a binding: a style class has no property to bind
        // (R4.5).
        self.connect_compact_notify(|page| style(page, "compact", page.compact()));
        atomos_desktop_kit::accessible::name_toggle(&self.imp().menu_button);
        self.show();
    }

    /// Binds the page to the stopwatch shown, and follows it.
    fn hold(&self) {
        let imp = self.imp();
        let Some(item) = self.item() else {
            imp.laps_list
                .bind_model(None::<&gio::ListModel>, |_| gtk::Label::new(None).upcast());
            self.show();
            return;
        };
        let mut bindings = vec![
            item.bind_property("title", &*imp.title, "title")
                .sync_create()
                .build(),
        ];
        for (property, label) in [
            ("hours", &imp.hours_label),
            ("minutes", &imp.minutes_label),
            ("seconds", &imp.seconds_label),
            ("tenths", &imp.tenths_label),
        ] {
            bindings.push(
                item.bind_property(property, &**label, "label")
                    .sync_create()
                    .build(),
            );
        }
        imp.bindings.replace(bindings);
        imp.laps_list.bind_model(Some(item.laps_store()), |item| {
            binding::row_of(item, LapRow::new)
        });
        let mut handlers = Vec::new();
        for property in ["running", "paused", "laps-label"] {
            handlers.push(item.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = page)]
                    self,
                    move |_, _| page.show()
                ),
            ));
        }
        imp.handlers.replace(handlers);
        self.show();
    }

    /// Unbinds the page from the stopwatch it showed.
    fn release(&self) {
        let imp = self.imp();
        for binding in imp.bindings.take() {
            binding.unbind();
        }
        let handlers = imp.handlers.take();
        if let Some(item) = imp.item.borrow().as_ref() {
            for handler in handlers {
                item.disconnect(handler);
            }
        }
        if let Some(id) = imp.ticking.take() {
            id.remove();
        }
    }

    /// Where the stopwatch shown is; reset where none is shown.
    #[must_use]
    pub fn state(&self) -> State {
        self.item().map_or(State::Reset, |item| item.state())
    }

    /// Start, Pause or Resume (`on_start_btn_clicked`); a start takes the
    /// last Reset's toast away, whose Undo would undo nothing now.
    pub fn primary(&self) {
        if let Some(item) = self.item() {
            if item.state() == State::Reset {
                self.dismiss_reset();
            }
            item.primary();
        }
        self.grab_focus();
    }

    /// Takes the last Reset's toast away, where it still shows.
    fn dismiss_reset(&self) {
        if let Some(toast) = self.imp().reset_toast.take() {
            toast.dismiss();
        }
    }

    /// Lap while it runs, Reset while it is paused (`on_clear_btn_clicked`),
    /// which a toast's Undo Reset takes back; a newer Reset takes an older
    /// one's toast away.
    pub fn secondary(&self) {
        let Some(item) = self.item() else { return };
        if item.state() != State::Stopped {
            item.secondary();
            return;
        }
        self.dismiss_reset();
        let reset = item.reset();
        let toast = overview::offer_undo_titled(
            self,
            &translated(messages::STOPWATCH_RESET),
            messages::UNDO_RESET,
            move || item.restore(&reset),
            || {},
        );
        self.imp().reset_toast.replace(toast);
        self.grab_focus();
    }

    /// Escape: pauses a running stopwatch; whether it did (upstream's
    /// `escape_pressed` reset a paused one as well).
    #[must_use]
    pub fn escape(&self) -> bool {
        self.item().is_some_and(|item| item.pause())
    }

    /// Shows the state: the buttons, the actions, the styles, the laps and
    /// the frame callback.
    //
    // A mirror, not a binding: which pages the stacks show, the actions'
    // states and the style classes follow the state at once (R4.5).
    fn show(&self) {
        let imp = self.imp();
        let state = self.state();
        let laps = self.item().is_some_and(|item| !item.laps().is_empty());
        imp.start_stack
            .set_visible_child_name(if state == State::Running {
                "pause"
            } else {
                "start"
            });
        imp.secondary_stack
            .set_visible_child_name(if state == State::Stopped {
                "reset"
            } else {
                "lap"
            });
        self.action_set_enabled("stopwatch.secondary", state != State::Reset);
        self.action_set_enabled("stopwatch.copy-laps", laps);
        self.action_set_enabled("stopwatch.export-laps", laps);
        imp.laps_scroller.set_visible(laps);
        for (class, on) in [
            ("stopped-stopwatch", state == State::Reset),
            ("running-stopwatch", state == State::Running),
            ("paused-stopwatch", state == State::Stopped),
        ] {
            style(&*imp.time_container, class, on);
        }
        self.follow();
    }

    /// Redraws the time on every frame while it runs and is shown.
    fn follow(&self) {
        let imp = self.imp();
        let running = self
            .item()
            .filter(|item| item.state() == State::Running && self.is_mapped());
        let wanted = running.is_some();
        let ticking = imp.ticking.borrow().is_some();
        // The callback redraws the stopwatch it was added for: another one
        // shown releases it first.
        if let Some(item) = running.filter(|_| !ticking) {
            let id = self.add_tick_callback(move |_, _| {
                item.redraw();
                glib::ControlFlow::Continue
            });
            imp.ticking.replace(Some(id));
        } else if !wanted && let Some(id) = imp.ticking.take() {
            id.remove();
        }
        if let Some(item) = self.item().filter(|_| !wanted) {
            item.redraw();
        }
    }

    /// Whether the page redraws its time on every frame.
    #[must_use]
    pub fn is_ticking(&self) -> bool {
        self.imp().ticking.borrow().is_some()
    }

    /// Opens the dialog that names and colours the stopwatch; none where
    /// no stopwatch is shown.
    #[must_use]
    pub fn edit(&self) -> Option<StopwatchSetupDialog> {
        let item = self.item()?;
        let dialog = StopwatchSetupDialog::new(Some(&item));
        dialog.connect_done(move |dialog| {
            item.set_name(dialog.name());
            item.set_colour(dialog.colour().map_or("", Accent::word));
            dialog.close();
        });
        dialog.present(Some(self));
        Some(dialog)
    }

    /// Copies the laps, as a table a spreadsheet pastes, and says so.
    pub fn copy_laps(&self) {
        let Some(item) = self.item() else {
            return;
        };
        let headings = export::HEADINGS.map(translated);
        let table = export::table(
            &item.laps(),
            [&headings[0], &headings[1], &headings[2]],
            item.clock().words().radix,
        );
        self.clipboard().set_text(&table);
        self.toast(messages::LAPS_COPIED);
    }

    /// Asks where to export the laps, and writes them there; nothing where
    /// no stopwatch is shown.
    pub fn export_laps(&self) {
        let Some(item) = self.item() else {
            return;
        };
        let dialog = gtk::FileDialog::builder()
            .title(translated(messages::EXPORT_LAPS))
            .initial_name(file_name(&item))
            .modal(true)
            .build();
        let window = self.root().and_downcast::<gtk::Window>();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            async move {
                match dialog.save_future(window.as_ref()).await {
                    Ok(file) => page.export_to(&file).await,
                    Err(error) if error.matches(gtk::DialogError::Dismissed) => {}
                    Err(error) => {
                        crate::journal::laps_not_exported(
                            &mut atomos_journal::Process,
                            Priority::Warning,
                            format_args!(
                                "no file to export the laps to: {}",
                                atomos_desktop_kit::journal::said(&error)
                            ),
                        );
                    }
                }
            }
        ));
    }

    /// Writes the laps to `file` as RFC 4180's comma-separated values; a
    /// failure is said in a toast and to the journal.
    pub async fn export_to(&self, file: &gio::File) {
        let Some(item) = self.item() else {
            return;
        };
        let text = export::csv(&item.laps());
        let written = file
            .replace_contents_future(
                text.into_bytes(),
                None,
                false,
                gio::FileCreateFlags::REPLACE_DESTINATION,
            )
            .await;
        if let Err((_, error)) = written {
            crate::journal::laps_not_exported(
                &mut atomos_journal::Process,
                Priority::Warning,
                format_args!(
                    "the laps could not be written: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            self.toast(messages::LAPS_NOT_WRITTEN);
        }
    }

    /// Asks the window to delete the stopwatch shown.
    fn delete(&self) {
        if let Some(item) = self.item() {
            self.emit_by_name::<()>("delete", &[&item]);
        }
    }

    /// Calls `then` when Delete is chosen, with the stopwatch.
    pub fn connect_delete<F: Fn(&Self, &StopwatchItem) + 'static>(
        &self,
        then: F,
    ) -> glib::SignalHandlerId {
        self.connect_closure(
            "delete",
            false,
            glib::closure_local!(move |page: &Self, item: &StopwatchItem| then(page, item)),
        )
    }

    /// Says a message in a toast of the window's.
    fn toast(&self, message: atomos_gettext::Message) {
        if let Some(overlay) = self
            .ancestor(adw::ToastOverlay::static_type())
            .and_downcast::<adw::ToastOverlay>()
        {
            overlay.add_toast(adw::Toast::new(&translated(message)));
        }
    }
}

/// The name a stopwatch's laps are exported under at first: its title and
/// the day, `Stopwatch 2024-03-05.csv`, a slash of the title, which no file
/// name holds, written as a hyphen.
#[must_use]
pub fn file_name(item: &StopwatchItem) -> String {
    let title = item.title().replace('/', "-");
    format!("{title} {}.csv", item.clock().now().date())
}

/// Adds or removes a style class.
fn style(widget: &impl IsA<gtk::Widget>, class: &str, on: bool) {
    if on {
        widget.add_css_class(class);
    } else {
        widget.remove_css_class(class);
    }
}
