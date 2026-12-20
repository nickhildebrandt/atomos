// SPDX-License-Identifier: Apache-2.0

//! Long work, shown in one place (the desktop's rulebook, R23.5; the
//! owner, 2026-12-20: "one central, Nautilus-like operations indicator,
//! everywhere"). Work an app runs that can outlast a second -- loading,
//! saving, extracting, printing -- is an [`Operation`] of the application's
//! [`Operations`], which every window of the app shows in its
//! [`Indicator`]:
//!
//! - an operation shows once it has run for [`DELAY`], so that work under
//!   a second never flashes, and stays [`LINGER`] after it ends, so that its
//!   result can be read; the indicator shows while any operation does, and
//!   each has its Cancel;
//! - while any operation runs the application is held, so that it outlives
//!   its last window -- closing a window never stops its work -- and, once
//!   one has been shown, the session's logout is inhibited, as GNOME Files
//!   does: work under a second never asks the session to wait;
//! - work that ends while no window of the app is shown is told in one
//!   notification once the last of it has ended; work that was cancelled
//!   is not, as cancelling is the person's own doing or the app's quitting.
//!
//! The model is a `gio::ListModel` of the operations shown, and its
//! aggregate -- how many run, how far they are together -- is what the
//! dock reads once the shell draws it (the owner, Q4: through
//! `com.canonical.Unity.LauncherEntry`, emitted by the kit, with no change
//! to GTK).

mod imp;
mod indicator;
mod operation;
mod operation_row;
mod pie;

use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::application::{self, Application};
use crate::program::Program;
use crate::translation;

pub use indicator::{Indicator, Placement};
pub use operation::{Operation, State};

/// How long work runs before the indicator shows it: work under a second
/// never flashes. The HIG shows a spinner only after about three; a second
/// tells the person sooner that something long is running.
pub const DELAY: Duration = Duration::from_secs(1);

/// How long an ended operation stays shown, so that its result can be read.
pub const LINGER: Duration = Duration::from_secs(3);

/// The identifier of the one notification of work that ended while no
/// window was shown: a later one replaces it.
pub const NOTIFICATION: &str = "atomos-kit-operations";

glib::wrapper! {
    /// The work an application runs, and what of it the indicator shows.
    pub struct Operations(ObjectSubclass<imp::Operations>);
}

impl Operations {
    /// The operations of `application`, made of `program`.
    pub(crate) fn new(application: &Application, program: &'static Program) -> Self {
        let operations: Self = glib::Object::new();
        let imp = operations.imp();
        imp.application.set(Some(application));
        imp.domain.set(program.domain);
        imp.name.set(program.name);
        operations
    }

    /// The operations of `application`, where the kit made it
    /// (`program::application`).
    #[must_use]
    pub fn of(application: &impl IsA<gio::Application>) -> Option<Self> {
        application
            .as_ref()
            .downcast_ref::<Application>()
            .and_then(Application::operations)
    }

    /// The operations of the app `widget` is shown in.
    #[must_use]
    pub fn shown_by(widget: &impl IsA<gtk::Widget>) -> Option<Self> {
        application::of(widget).and_then(|application| application.operations())
    }

    /// Starts an operation named `title` -- `Extracting “photos.zip”` --
    /// which the app ends with [`Operation::finish`], [`Operation::fail`] or
    /// [`Operation::cancelled`] whatever happens, so that the application is
    /// let go. Its result is the app's to say, in a toast with one action
    /// (R23.5); the indicator says how it ended.
    #[must_use]
    pub fn start(&self, title: &str) -> Operation {
        let operation = Operation::new(title);
        let imp = self.imp();
        if imp.running.borrow().is_empty() {
            self.held();
        }
        imp.running.borrow_mut().push(operation.clone());
        self.counted();
        operation.connect_state_notify(glib::clone!(
            #[weak(rename_to = operations)]
            self,
            move |operation| operations.ended(operation)
        ));
        operation.connect_fraction_notify(glib::clone!(
            #[weak(rename_to = operations)]
            self,
            move |_| operations.aggregated()
        ));
        glib::timeout_add_local_once(
            DELAY,
            glib::clone!(
                #[weak(rename_to = operations)]
                self,
                #[weak]
                operation,
                move || operations.delayed(&operation)
            ),
        );
        operation
    }

    /// Cancels every operation that runs: the application quits.
    pub fn cancel_all(&self) {
        let running = self.imp().running.borrow().clone();
        running.iter().for_each(Operation::cancel);
    }

    /// Whether the application is held for work that runs.
    #[must_use]
    pub fn holds(&self) -> bool {
        self.imp().hold.borrow().is_some()
    }

    /// Shows `operation` once it has run for [`DELAY`], and inhibits the
    /// session's logout as the first is shown; one that has ended before is
    /// never shown.
    fn delayed(&self, operation: &Operation) {
        if operation.running() {
            self.inhibited();
            self.imp().shown.append(operation);
            self.aggregated();
        }
    }

    /// What follows when `operation` ends: it leaves the indicator after
    /// [`LINGER`]; the last to end lets the application go, and tells of
    /// the work that ended unseen.
    fn ended(&self, operation: &Operation) {
        let imp = self.imp();
        match operation.state() {
            State::Finished => operation.said(&self.words(&translation::FINISHED)),
            State::Cancelled => operation.said(&self.words(&translation::CANCELLED)),
            State::Running | State::Failed => {}
        }
        imp.running
            .borrow_mut()
            .retain(|running| running != operation);
        self.counted();
        self.aggregated();
        if imp.shown.find(operation).is_some() {
            glib::timeout_add_local_once(
                LINGER,
                glib::clone!(
                    #[weak(rename_to = operations)]
                    self,
                    #[weak]
                    operation,
                    move || operations.left(&operation)
                ),
            );
        }
        if operation.state() != State::Cancelled && !self.windowed() {
            imp.unseen.borrow_mut().push(operation.clone());
        }
        if imp.running.borrow().is_empty() {
            self.notified();
            self.released();
        }
    }

    /// Takes `operation` out of the indicator.
    fn left(&self, operation: &Operation) {
        // Only an operation shown is left after its linger ([`ended`]).
        let shown = &self.imp().shown;
        shown
            .find(operation)
            .into_iter()
            .for_each(|position| shown.remove(position));
        self.aggregated();
    }

    /// Holds the application, as the first operation starts.
    fn held(&self) {
        let imp = self.imp();
        if let Some(application) = imp.application.upgrade() {
            imp.hold.replace(Some(application.hold()));
        }
    }

    /// Inhibits the session's logout while work is shown, once: as the
    /// first operation is shown.
    fn inhibited(&self) {
        let imp = self.imp();
        if imp.inhibiting.replace(true) {
            return;
        }
        let Some(application) = imp.application.upgrade() else {
            return;
        };
        let reason = self.words(&translation::OPERATIONS_RUNNING);
        imp.inhibited.set(application.inhibit(
            None::<&gtk::Window>,
            gtk::ApplicationInhibitFlags::LOGOUT,
            Some(&reason),
        ));
    }

    /// Lets the application go, as the last operation ends.
    fn released(&self) {
        let imp = self.imp();
        if let Some(application) = imp.application.upgrade() {
            let cookie = imp.inhibited.replace(0);
            if cookie != 0 {
                application.uninhibit(cookie);
            }
        }
        imp.inhibiting.set(false);
        imp.hold.replace(None);
    }

    /// Tells, in one notification, of the work that ended while no window
    /// of the application was shown: one operation by its title and how it
    /// ended, several by how many.
    fn notified(&self) {
        let imp = self.imp();
        let unseen = imp.unseen.take();
        let Some(application) = imp.application.upgrade() else {
            return;
        };
        let domain = imp.domain.get();
        // One operation by its own title and how it ended; several by the
        // app's name and how many.
        let (title, body) = match unseen.as_slice() {
            [] => return,
            [operation] => (operation.title(), operation.status()),
            several => (
                translation::text(domain, imp.name.get()),
                atomos_gettext::filled(
                    &translation::counted(
                        domain,
                        &translation::OPERATIONS_ENDED,
                        u64::try_from(several.len()).unwrap_or(u64::MAX),
                    ),
                    &[&several.len().to_string()],
                ),
            ),
        };
        let notification = gio::Notification::new(&title);
        notification.set_body(Some(&body));
        application.send_notification(Some(NOTIFICATION), &notification);
    }

    /// Whether a window of the application is shown.
    fn windowed(&self) -> bool {
        self.imp().application.upgrade().is_some_and(|application| {
            application
                .windows()
                .iter()
                .any(gtk::prelude::WidgetExt::is_visible)
        })
    }

    /// Says how many operations run: one more as one starts, one fewer as
    /// one ends.
    fn counted(&self) {
        let imp = self.imp();
        imp.count
            .set(u32::try_from(imp.running.borrow().len()).unwrap_or(u32::MAX));
        self.notify_count();
    }

    /// Says what the indicator shows together: whether it shows anything,
    /// and how far the shown work that runs is.
    fn aggregated(&self) {
        let imp = self.imp();
        let shown: Vec<Operation> = imp.shown.iter::<Operation>().flatten().collect();
        let known: Vec<f64> = shown
            .iter()
            .filter(|operation| operation.running() && operation.determinate())
            .map(Operation::fraction)
            .collect();
        let fraction = mean(&known);
        if imp.fraction.replace(fraction).to_bits() != fraction.to_bits() {
            self.notify_fraction();
        }
        let determinate = !known.is_empty();
        if imp.determinate.replace(determinate) != determinate {
            self.notify_determinate();
        }
        let active = !shown.is_empty();
        if imp.active.replace(active) != active {
            self.notify_active();
        }
    }

    /// `message` in the language of the application's program.
    fn words(&self, message: &atomos_gettext::Message) -> String {
        translation::message(self.imp().domain.get(), message)
    }
}

/// The mean of `fractions`; zero for none.
fn mean(fractions: &[f64]) -> f64 {
    if fractions.is_empty() {
        return 0.0;
    }
    let count = u32::try_from(fractions.len()).map_or(f64::from(u32::MAX), f64::from);
    fractions.iter().sum::<f64>() / count
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::mean;

    proptest! {
        /// The indicator's aggregate of fractions lies between the least
        /// and the greatest of them, and is one of them where all are one.
        #[test]
        fn the_mean_lies_between_the_fractions(
            fractions in prop::collection::vec(0.0_f64..=1.0, 1..64),
        ) {
            let mean = mean(&fractions);
            let least = fractions.iter().copied().fold(f64::INFINITY, f64::min);
            let greatest = fractions.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            prop_assert!(least - 1e-9 <= mean && mean <= greatest + 1e-9);
            prop_assert!((0.0..=1.0).contains(&mean));
        }
    }

    #[test]
    fn the_mean_of_no_fraction_is_zero() {
        assert!(mean(&[]).abs() < f64::EPSILON);
    }

    #[test]
    fn the_mean_of_fractions_is_their_average() {
        assert!((mean(&[0.25, 0.75, 0.5]) - 0.5).abs() < f64::EPSILON);
        assert!((mean(&[1.0]) - 1.0).abs() < f64::EPSILON);
    }
}
