// SPDX-License-Identifier: GPL-3.0-or-later

//! The recorder page's subclass: its template's children.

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
    /// The time's blink while paused.
    pub(super) blink: OnceCell<adw::TimedAnimation>,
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
        let blink = adw::TimedAnimation::builder()
            .widget(&*self.time)
            .target(&adw::PropertyAnimationTarget::new(&*self.time, "opacity"))
            .value_from(super::DIM)
            .value_to(1.0)
            .duration(super::BLINK)
            .easing(adw::Easing::EaseInOutCubic)
            .repeat_count(0)
            .alternate(true)
            .build();
        let _ = self.blink.set(blink);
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
