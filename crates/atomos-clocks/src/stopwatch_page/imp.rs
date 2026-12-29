// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/stopwatch-face.vala`, `data/ui/stopwatch-face.ui`; ported to
//! Rust as gtk-rs's subclass, the page one stopwatch's of several.
//!
//! The stopwatch page's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stacks, held by its widget's struct and each given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, RefCell};
use std::sync::LazyLock;

use adw::subclass::prelude::*;
use atomos_desktop_kit::motion;
use glib::prelude::*;
use glib::subclass::Signal;
use gtk::prelude::*;

use crate::stopwatch_item::StopwatchItem;

/// The stopwatch page's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::StopwatchPage)]
#[template(file = "../../data/ui/stopwatch_page.ui")]
pub struct StopwatchPage {
    /// The page's title: the stopwatch's.
    #[template_child]
    pub(super) title: TemplateChild<adw::WindowTitle>,
    /// The stopwatch's menu.
    #[template_child]
    pub(super) menu_button: TemplateChild<gtk::MenuButton>,
    /// The time's labels.
    #[template_child]
    pub(super) time_container: TemplateChild<gtk::Box>,
    /// The hours.
    #[template_child]
    pub(super) hours_label: TemplateChild<gtk::Label>,
    /// The minutes.
    #[template_child]
    pub(super) minutes_label: TemplateChild<gtk::Label>,
    /// The seconds.
    #[template_child]
    pub(super) seconds_label: TemplateChild<gtk::Label>,
    /// The tenth.
    #[template_child]
    pub(super) tenths_label: TemplateChild<gtk::Label>,
    /// Lap or Reset.
    #[template_child]
    pub(super) secondary_stack: TemplateChild<gtk::Stack>,
    /// Start or Pause.
    #[template_child]
    pub(super) start_stack: TemplateChild<gtk::Stack>,
    /// Start.
    #[template_child]
    pub(super) start_button: TemplateChild<gtk::Button>,
    /// Pause.
    #[template_child]
    pub(super) pause_button: TemplateChild<gtk::Button>,
    /// The laps' scrolled window.
    #[template_child]
    pub(super) laps_scroller: TemplateChild<gtk::ScrolledWindow>,
    /// The list of laps.
    #[template_child]
    pub(super) laps_list: TemplateChild<gtk::ListBox>,
    /// The stopwatch shown; said to have changed only where it did.
    #[property(get, set = Self::set_item, nullable, explicit_notify)]
    pub(super) item: RefCell<Option<StopwatchItem>>,
    /// Whether the time is drawn smaller, as the window's compact
    /// breakpoint sets it.
    #[property(get, set)]
    pub(super) compact: Cell<bool>,
    /// The bindings of the labels to the stopwatch shown.
    pub(super) bindings: RefCell<Vec<glib::Binding>>,
    /// The page's handlers on the stopwatch shown.
    pub(super) handlers: RefCell<Vec<glib::SignalHandlerId>>,
    /// The frame callback that redraws the time while it runs and shows.
    pub(super) ticking: RefCell<Option<gtk::TickCallbackId>>,
}

impl StopwatchPage {
    /// Shows another stopwatch, or none.
    fn set_item(&self, item: Option<StopwatchItem>) {
        if *self.item.borrow() == item {
            return;
        }
        let page = self.obj();
        page.release();
        self.item.replace(item);
        page.hold();
        page.notify_item();
    }
}

#[glib::object_subclass]
impl ObjectSubclass for StopwatchPage {
    const NAME: &'static str = "AtomosClocksStopwatchPage";
    type Type = super::StopwatchPage;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        StopwatchItem::ensure_type();
        class.bind_template();
        class.install_action("stopwatch.primary", None, |page, _, _| page.primary());
        class.install_action("stopwatch.secondary", None, |page, _, _| page.secondary());
        class.install_action("stopwatch.edit", None, |page, _, _| {
            drop(page.edit());
        });
        class.install_action("stopwatch.copy-laps", None, |page, _, _| page.copy_laps());
        class.install_action("stopwatch.export-laps", None, |page, _, _| {
            page.export_laps();
        });
        class.install_action("stopwatch.delete", None, |page, _, _| page.delete());
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for StopwatchPage {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            // Delete was chosen for the stopwatch shown.
            vec![
                Signal::builder("delete")
                    .param_types([StopwatchItem::static_type()])
                    .build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        motion::instant(&self.secondary_stack);
        motion::instant(&self.start_stack);
        self.obj().wire();
    }

    fn dispose(&self) {
        self.obj().release();
    }
}

impl WidgetImpl for StopwatchPage {
    fn map(&self) {
        self.parent_map();
        self.obj().follow();
    }

    fn unmap(&self) {
        self.parent_unmap();
        self.obj().follow();
    }

    fn grab_focus(&self) -> bool {
        if self.start_stack.visible_child_name().as_deref() == Some("pause") {
            self.pause_button.grab_focus()
        } else {
            self.start_button.grab_focus()
        }
    }
}

impl BinImpl for StopwatchPage {}
