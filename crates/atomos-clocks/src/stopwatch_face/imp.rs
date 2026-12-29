// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/stopwatch-face.vala`; ported to Rust as gtk-rs's subclass, the
//! face a list of several stopwatches.
//!
//! The stopwatch face's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::LazyLock;

use adw::subclass::prelude::*;
use atomos_desktop_kit::empty_state::EmptyState;
use atomos_desktop_kit::motion;
use glib::prelude::*;
use glib::subclass::Signal;
use gtk::prelude::*;

use crate::clock::Clock;
use crate::selection::Selection;
use crate::stopwatch_item::StopwatchItem;

/// Where the stopwatches are kept, once the boot's identity is read.
#[derive(Debug)]
pub(super) struct Keeping {
    /// The file.
    pub(super) file: gio::File,
    /// The identity of the boot the clock's time since boot counts in.
    pub(super) boot: String,
}

/// The stopwatch face's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/stopwatch_face.ui")]
pub struct StopwatchFace {
    /// The list, or the page without stopwatches.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The list of stopwatches.
    #[template_child]
    pub(super) list: TemplateChild<gtk::ListBox>,
    /// The page without stopwatches.
    #[template_child]
    pub(super) empty_view: TemplateChild<EmptyState>,
    /// The stopwatches, in the order they were added.
    pub(super) stopwatches: OnceCell<gio::ListStore>,
    /// The stopwatches deleted whose toast still offers Undo, each with
    /// where it was: kept until the toast ends.
    pub(super) deleted: RefCell<Vec<(u32, StopwatchItem)>>,
    /// The clock they count by.
    pub(super) clock: OnceCell<Clock>,
    /// Where they are kept, once known.
    pub(super) keeping: RefCell<Option<Keeping>>,
    /// The write waiting for the changes to settle.
    pub(super) waiting: RefCell<Option<glib::SourceId>>,
    /// Whether it selects, and how many of its items are selected.
    pub(super) selection: Selection,
    /// Whether a write is under way.
    pub(super) writing: Cell<bool>,
    /// Whether they changed since the last write began.
    pub(super) dirty: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for StopwatchFace {
    const NAME: &'static str = "AtomosClocksStopwatchFace";
    type Type = super::StopwatchFace;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        StopwatchItem::ensure_type();
        EmptyState::ensure_type();
        class.bind_template();
        class.install_action(
            "stopwatch.remove",
            Some(glib::VariantTy::STRING),
            |face, _, stopwatch| {
                face.remove(stopwatch.and_then(glib::Variant::str).unwrap_or_default());
            },
        );
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for StopwatchFace {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            vec![
                // A stopwatch's row was activated: its page is to be shown.
                Signal::builder("show-stopwatch")
                    .param_types([StopwatchItem::static_type()])
                    .build(),
                // A stopwatch was added, taken away or changed: what the
                // shell is told of them is to be told anew (decision 0262).
                Signal::builder("stopwatches-changed").build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        motion::content(&self.stack);
        self.obj().wire();
    }

    fn dispose(&self) {
        if let Some(source) = self.waiting.take() {
            source.remove();
        }
    }
}

impl StopwatchFace {
    /// Moves the focus to the row at `index`; whether there is one and it
    /// took the focus.
    pub(super) fn focus_row(&self, index: i32) -> bool {
        self.list
            .row_at_index(index)
            .is_some_and(|row| row.grab_focus())
    }
}

impl WidgetImpl for StopwatchFace {
    fn grab_focus(&self) -> bool {
        let listed = self.stack.visible_child_name().as_deref() == Some("list");
        (listed && self.focus_row(0)) || self.empty_view.grab_focus()
    }
}

impl BinImpl for StopwatchFace {}
