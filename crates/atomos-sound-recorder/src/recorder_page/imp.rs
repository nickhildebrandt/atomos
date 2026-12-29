// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/recorderWidget.ts`; ported to Rust as a GTK 4 subclass.
//!
//! The recorder page's subclass: its template's children.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::waveform::Waveform;

/// The recorder page's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/recorder_page.ui")]
pub struct RecorderPage {
    /// The waveform of the sound coming in.
    #[template_child]
    pub(super) waveform: TemplateChild<Waveform>,
    /// The bin of the time, in the destructive colour while paused.
    #[template_child]
    pub(super) time_bin: TemplateChild<adw::Bin>,
    /// The time recorded.
    #[template_child]
    pub(super) time: TemplateChild<gtk::Label>,
    /// Pause or resume.
    #[template_child]
    pub(super) playback_stack: TemplateChild<gtk::Stack>,
    /// Resume.
    #[template_child]
    pub(super) resume_button: TemplateChild<gtk::Button>,
    /// Pause.
    #[template_child]
    pub(super) pause_button: TemplateChild<gtk::Button>,
    /// The time's pulse while paused, the kit's.
    pub(super) blink: OnceCell<atomos_desktop_kit::motion::Pulse>,
    /// Whether the recording is paused.
    pub(super) paused: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for RecorderPage {
    const NAME: &'static str = "AtomosSoundRecorderRecorderPage";
    type Type = super::RecorderPage;
    type ParentType = gtk::Box;

    fn class_init(class: &mut Self::Class) {
        Waveform::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for RecorderPage {
    fn constructed(&self) {
        self.parent_constructed();
        atomos_desktop_kit::motion::instant(&self.playback_stack);
    }
}

impl WidgetImpl for RecorderPage {
    /// Blinks again as the page shows again: libadwaita ended the blink
    /// as it hid.
    fn map(&self) {
        self.parent_map();
        self.obj().blink();
    }
}

impl BoxImpl for RecorderPage {}
