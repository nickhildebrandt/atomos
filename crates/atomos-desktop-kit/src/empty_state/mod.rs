// SPDX-License-Identifier: Apache-2.0

//! The empty state: the one shape of every view of every app that has
//! nothing to show (the desktop's rulebook, R23.6; the owner, 2026-12-21
//! and 2026-12-22) -- a large symbolic icon, a title, a hint under it where
//! the app gives one, and under them at most one button. Its [`Kind`] says
//! which of them shows, and while the view loads a spinner stands in its
//! place:
//!
//! - [`Kind::Empty`]: nothing is there yet -- the title says what is not
//!   there ("No Alarms"), and the button adds the first of it ("Add
//!   Alarm"), running the same action as the header's "+"; a view a person
//!   adds nothing to (a history) has no button;
//! - [`Kind::NoResults`]: a search found nothing -- the search's icon, the
//!   title ("No Results"), and never a button;
//! - [`Kind::Failed`]: the view cannot be shown -- the title says what
//!   failed, the hint what to do, and the button, where the app has one,
//!   does it ("Open Settings");
//! - loading, which is no kind an app sets: while the view's content
//!   loads, a spinner in the icon's place and the title of the view's
//!   operation, which the operations indicator and the dock show too
//!   (R23.5), and never a button. [`EmptyState::follow`] is the one way a
//!   state loads, so that no view loads but as an operation. The
//!   operation drives it: as the operation ends -- done, failed or
//!   cancelled -- the state shows its kind again, with the app's own
//!   title and hint, which following never changed; setting the kind --
//!   what the load found -- ends it too.
//!
//! The kit carries the shape and no word: the app gives the title, the hint
//! and the label in its own translation domain, in an interface definition
//! or in code. The hint is text, never markup, so that a name or a reason
//! in it is shown as it is. How a label is written -- title case, a
//! mnemonic, no ellipsis after it -- is stated once, in R23.6.
//! `AdwStatusPage` is final, so the state is composed of one, not derived
//! from it.
//!
//! ```xml
//! <object class="AtomosKitEmptyState">
//!   <property name="icon-name">alarm-symbolic</property>
//!   <property name="title" translatable="yes">No Alarms</property>
//!   <property name="label" translatable="yes">_Add Alarm</property>
//!   <property name="action-name">win.new</property>
//! </object>
//! <object class="AtomosKitEmptyState">
//!   <property name="kind">no-results</property>
//!   <property name="title" translatable="yes">No Results</property>
//! </object>
//! ```
//!
//! An app whose template names it registers the type first, with
//! `EmptyState::ensure_type()` in its class's `class_init`, as for any type
//! of its own.

mod imp;

use adw::subclass::prelude::*;

use crate::operations::{Operation, State};

/// The icon of a search that found nothing, the same in every app.
pub const SEARCH_ICON: &str = "edit-find-symbolic";

/// What a view without content is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosKitEmptyStateKind")]
pub enum Kind {
    /// Nothing is there yet: the app's icon, and the button that adds the
    /// first.
    #[default]
    #[enum_value(nick = "empty")]
    Empty,
    /// A search found nothing: the search's icon, no button.
    #[enum_value(nick = "no-results")]
    NoResults,
    /// The view cannot be shown: what failed, what to do, and the button
    /// that does it where there is one.
    #[enum_value(nick = "failed")]
    Failed,
}

impl Kind {
    /// Whether a state of this kind shows its button: an empty view's adds
    /// the first, a failed view's mends it; a search without results has
    /// nothing to do.
    #[must_use]
    pub const fn has_button(self) -> bool {
        matches!(self, Self::Empty | Self::Failed)
    }
}

glib::wrapper! {
    /// The empty state of a view.
    pub struct EmptyState(ObjectSubclass<imp::EmptyState>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl EmptyState {
    /// Shows `operation`, the view's look at what it shows
    /// ([`Scope::View`](crate::operations::Scope::View)), in place of the
    /// operation it followed: a spinner and the operation's title, the
    /// words the operations indicator shows it by, and no hint, while it
    /// runs; the one way a state loads. As it ends, the state shows its
    /// kind again, with the app's title and hint, which following leaves
    /// as they were. An operation that has ended is not shown: the state
    /// stays as it is. The app shows what the operation found, as the
    /// view's content or by setting the state's kind, which lets the
    /// operation go.
    pub fn follow(&self, operation: &Operation) {
        if operation.state() != State::Running {
            return;
        }
        let imp = self.imp();
        imp.let_go();
        let watch = operation.connect_state_notify(glib::clone!(
            #[weak(rename_to = state)]
            self,
            move |_| {
                state.imp().let_go();
                state.imp().shown();
            }
        ));
        imp.operation.replace(Some((operation.clone(), watch)));
        imp.shown();
    }

    /// The operation the state shows while the view loads: none once it
    /// ended, or once the app set what the load found.
    #[must_use]
    pub fn operation(&self) -> Option<Operation> {
        self.imp()
            .operation
            .borrow()
            .as_ref()
            .map(|(operation, _)| operation.clone())
    }

    /// The button that adds the first thing, or mends what failed.
    #[must_use]
    pub fn button(&self) -> gtk::Button {
        self.imp().button.get()
    }

    /// The status page that shows the icon, the title and the hint.
    #[must_use]
    pub fn status_page(&self) -> adw::StatusPage {
        self.imp().status_page.get()
    }
}
