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
//!   work that writes ([`Scope::Write`]) has been shown, the session's end
//!   and the machine's sleep are held off by the kit's [`Inhibitor`]
//!   (`crate::inhibit`), as GNOME Files holds the logout: work under a
//!   second never asks the session to wait, and work that only reads for a
//!   view holds nothing off;
//! - closing the app's last window while work that writes runs asks first
//!   ([`closing`]): keep it running, cancel it, or go back;
//! - work that ends while no window of the app is shown is told in one
//!   notification once the last of it has ended; work that was cancelled
//!   is not, as cancelling is the person's own doing or the app's quitting.
//!
//! The model is a `gio::ListModel` of the operations shown, and its
//! aggregate -- how many run, how far they are together, each weighing its
//! size in bytes -- is what the indicator's pie shows and what the dock
//! shows under the app's icon, told it through
//! `com.canonical.Unity.LauncherEntry` ([`launcher`]; the owner,
//! 2026-12-20, Q4 and Q-629).

pub mod closing;
mod imp;
mod indicator;
pub mod launcher;
mod operation;
mod operation_row;
mod pie;

use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::application::{self, Application};
use crate::inhibit::{Inhibitor, Reason};
use crate::program::Program;
use crate::translation;

pub use indicator::{Indicator, Placement};
pub use operation::{Operation, Scope, State};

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
    /// Makes them the operations of `application`, made of `program`, as
    /// the application is made.
    pub(crate) fn made_for(&self, application: &Application, program: &'static Program) {
        let imp = self.imp();
        imp.application.set(Some(application));
        imp.domain.set(program.domain);
        imp.name.set(program.name);
        imp.identifier.set(program.identifier);
    }

    /// The operations of `application`, where the kit made it
    /// (`program::application`).
    #[must_use]
    pub fn of(application: &impl IsA<gio::Application>) -> Option<Self> {
        application
            .as_ref()
            .downcast_ref::<Application>()
            .map(Application::operations)
    }

    /// The operations a window of `application` is given as it is made,
    /// where it loads or writes: the application's, where the kit made it
    /// (`program::application`), as it makes every app's; for an
    /// application made otherwise, operations of the window's own, which
    /// no indicator of the app's and no dock shows.
    #[must_use]
    pub fn for_windows(application: &impl IsA<gio::Application>) -> Self {
        Self::of(application).unwrap_or_else(glib::Object::new)
    }

    /// The operations of the app `widget` is shown in.
    #[must_use]
    pub fn shown_by(widget: &impl IsA<gtk::Widget>) -> Option<Self> {
        application::of(widget).map(|application| application.operations())
    }

    /// Starts an operation named `title` -- `Extracting “photos.zip”` --
    /// of `scope`, which the app ends with [`Operation::finish`],
    /// [`Operation::fail`] or [`Operation::cancelled`] whatever happens, so
    /// that the application is let go. Its result is the app's to say, in a
    /// toast with one action (R23.5); the indicator says how it ended.
    #[must_use]
    pub fn start(&self, title: &str, scope: Scope) -> Operation {
        let operation = Operation::new(title, scope);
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
        self.running().iter().for_each(Operation::cancel);
    }

    /// Cancels the work for views: what an app with no window shown has
    /// nobody left to see.
    fn cancel_views(&self) {
        self.running()
            .iter()
            .filter(|operation| !operation.writes())
            .for_each(Operation::cancel);
    }

    /// Whether the application is held for work that runs.
    #[must_use]
    pub fn holds(&self) -> bool {
        self.imp().hold.borrow().is_some()
    }

    /// Whether the session's end and the machine's sleep are held off for
    /// work that writes.
    #[must_use]
    pub fn inhibits(&self) -> bool {
        self.imp().inhibitor.borrow().is_some()
    }

    /// The operations that run, in the order started: the work for views
    /// and the work that writes.
    #[must_use]
    pub fn running(&self) -> Vec<Operation> {
        self.imp().running.borrow().clone()
    }

    /// The operations that run and write, in the order started: what
    /// closing the app's last window asks about.
    #[must_use]
    pub fn writing(&self) -> Vec<Operation> {
        self.running()
            .into_iter()
            .filter(Operation::writes)
            .collect()
    }

    /// Shows `operation` once it has run for [`DELAY`], and holds the
    /// session's end and the machine's sleep off as the first that writes
    /// is shown; one that has ended before is never shown.
    fn delayed(&self, operation: &Operation) {
        if operation.running() {
            if operation.writes() {
                self.inhibited();
            }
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
        self.ended_while_asked(operation);
        if self.writing().is_empty() {
            // The last work that writes has ended: nothing is held off.
            imp.inhibitor.replace(None);
        }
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
        // Only work that writes outlives its window: the end of work for a
        // view, cancelled with the last window, is nobody's news.
        if operation.writes() && operation.state() != State::Cancelled && !self.windowed() {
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

    /// Holds the session's end and the machine's sleep off while work that
    /// writes runs, once: as the first of it is shown.
    fn inhibited(&self) {
        let imp = self.imp();
        if imp.inhibitor.borrow().is_some() {
            return;
        }
        let Some(application) = imp.application.upgrade() else {
            return;
        };
        let why = self.words(&translation::OPERATIONS_RUNNING);
        imp.inhibitor.replace(Some(Inhibitor::hold(
            &application,
            None::<&gtk::Window>,
            Reason::Writing,
            &why,
        )));
    }

    /// Lets the application go, as the last operation ends.
    fn released(&self) {
        self.imp().hold.replace(None);
    }

    /// Tells, in one notification, of the work that ended while no window
    /// of the application was shown: one operation by its title and how it
    /// ended, several by how many.
    fn notified(&self) {
        let imp = self.imp();
        let unseen = imp.unseen.take();
        // GIO sends a notification of a registered application only.
        let Some(application) = imp
            .application
            .upgrade()
            .filter(gio::prelude::ApplicationExt::is_registered)
        else {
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

    /// Says what the indicator shows together -- whether it shows
    /// anything, and how far the shown work that runs is -- and tells the
    /// dock.
    fn aggregated(&self) {
        let imp = self.imp();
        let shown: Vec<Operation> = imp.shown.iter::<Operation>().flatten().collect();
        let known: Vec<(f64, u64)> = shown
            .iter()
            .filter(|operation| operation.running() && operation.determinate())
            .map(|operation| (operation.fraction(), operation.size()))
            .collect();
        let fraction = weighted(&known);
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
        self.launched();
    }

    /// Tells the dock the progress of all the work, where it has changed
    /// by a percent or more, or shows or goes: the indicator's aggregate,
    /// while the indicator shows work that knows how far it is.
    fn launched(&self) {
        let imp = self.imp();
        let progress = (imp.active.get() && imp.determinate.get())
            .then(|| launcher::percent(imp.fraction.get()));
        if imp.launched.replace(progress) != progress
            && let Some(application) = imp.application.upgrade()
        {
            launcher::told(&application, imp.identifier.get(), progress);
        }
    }

    /// `message` in the language of the application's program.
    fn words(&self, message: &atomos_gettext::Message) -> String {
        translation::message(self.imp().domain.get(), message)
    }
}

/// How far `parts` are together, each a fraction and the size in bytes it
/// weighs, zero where it has said none; zero for no part.
///
/// A part of a known size weighs its size, so that a gigabyte half done
/// beside a kilobyte done is half done, as the person waits for it. A part
/// of no known size weighs what a part of known size weighs on average --
/// the mean of the sizes known, or one where none is -- so that it counts
/// as an average piece of the work rather than as nothing or everything.
fn weighted(parts: &[(f64, u64)]) -> f64 {
    let sized: Vec<u64> = parts
        .iter()
        .map(|&(_, size)| size)
        .filter(|&size| size > 0)
        .collect();
    let typical = if sized.is_empty() {
        1.0
    } else {
        sized.iter().map(|&size| bytes(size)).sum::<f64>() / bytes(sized.len() as u64)
    };
    let weight = |size: u64| if size > 0 { bytes(size) } else { typical };
    let total: f64 = parts.iter().map(|&(_, size)| weight(size)).sum();
    if total <= 0.0 {
        return 0.0;
    }
    let done: f64 = parts
        .iter()
        .map(|&(fraction, size)| fraction * weight(size))
        .sum();
    (done / total).clamp(0.0, 1.0)
}

/// A count of bytes as the floating-point weight it is in [`weighted`].
#[expect(
    clippy::cast_precision_loss,
    reason = "a weight of a progress bar: precision beyond 2^53 bytes is not shown"
)]
const fn bytes(count: u64) -> f64 {
    count as f64
}

#[cfg(test)]
mod tests {
    use atomos_testkit::floats;
    use proptest::prelude::*;

    use super::weighted;

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// The aggregate lies between the least and the greatest fraction,
        /// whatever the sizes, the unknown among them.
        #[test]
        fn the_aggregate_lies_between_the_fractions(
            parts in prop::collection::vec((floats::within(0.0_f64..=1.0), prop_oneof![Just(0_u64), 1_u64..=u64::MAX]), 1..64),
        ) {
            let aggregate = weighted(&parts);
            let least = parts.iter().map(|&(fraction, _)| fraction).fold(f64::INFINITY, f64::min);
            let greatest = parts.iter().map(|&(fraction, _)| fraction).fold(f64::NEG_INFINITY, f64::max);
            prop_assert!(least - 1e-9 <= aggregate && aggregate <= greatest + 1e-9);
            prop_assert!((0.0..=1.0).contains(&aggregate));
        }

        /// Where every size is known, the aggregate is the bytes done of
        /// all the bytes.
        #[test]
        fn known_sizes_give_the_bytes_done_of_all(
            parts in prop::collection::vec((0_u64..=1_000_000, 1_u64..=1_000_000), 1..32),
        ) {
            let parts: Vec<(u64, u64)> = parts.into_iter().map(|(done, size)| (done.min(size), size)).collect();
            let fractions: Vec<(f64, u64)> = parts
                .iter()
                .map(|&(done, size)| (super::operation::fraction(done, size), size))
                .collect();
            let done: u64 = parts.iter().map(|&(done, _)| done).sum();
            let all: u64 = parts.iter().map(|&(_, size)| size).sum();
            prop_assert!((weighted(&fractions) - super::operation::fraction(done, all)).abs() < 1e-9);
        }

        /// Where no size is known, every part weighs alike: the aggregate
        /// is the mean of the fractions.
        #[test]
        fn unknown_sizes_weigh_alike(
            fractions in prop::collection::vec(floats::within(0.0_f64..=1.0), 1..64),
        ) {
            let parts: Vec<(f64, u64)> = fractions.iter().map(|&fraction| (fraction, 0)).collect();
            let mean = fractions.iter().sum::<f64>() / f64::from(u32::try_from(fractions.len()).unwrap_or(u32::MAX));
            prop_assert!((weighted(&parts) - mean).abs() < 1e-9);
        }
    }

    #[test]
    fn the_aggregate_of_no_part_is_zero() {
        assert!(weighted(&[]).abs() < f64::EPSILON);
    }

    #[test]
    fn a_large_part_outweighs_a_small_one() {
        // A gigabyte half done beside a kilobyte done.
        let aggregate = weighted(&[(0.5, 1 << 30), (1.0, 1 << 10)]);
        assert!((aggregate - 0.500_000_5).abs() < 1e-6, "{aggregate}");
    }

    #[test]
    fn a_part_of_unknown_size_weighs_the_mean_known_size() {
        // Sizes 100 and 300 known: the unknown part weighs 200.
        let aggregate = weighted(&[(1.0, 100), (0.0, 300), (0.5, 0)]);
        assert!((aggregate - 200.0 / 600.0).abs() < 1e-9, "{aggregate}");
    }
}
