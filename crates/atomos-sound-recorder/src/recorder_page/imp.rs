// SPDX-License-Identifier: GPL-3.0-or-later

//! The recorder page's subclass: its template's children.

use adw::subclass::prelude::*;
use gtk::prelude::*;

use crate::waveform::Waveform;

/// The recorder page's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/recorder_page.ui")]
pub struct RecorderPage {
    /// The waveform of the sound coming in.
    #[template_child]
    pub(super) waveform: TemplateChild<Waveform>,
    /// The bin of the time, which blinks while paused.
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

impl ObjectImpl for RecorderPage {}

impl WidgetImpl for RecorderPage {}

impl BoxImpl for RecorderPage {}
