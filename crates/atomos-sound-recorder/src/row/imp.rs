// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/row.ts`; ported to Rust as a GTK 4 subclass.
//!
//! The row's subclass: its template's children, its properties, its
//! actions and its signal.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stacks, held by its widget's struct and each given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::LazyLock;

use atomos_sound_recorder_model::playback::Direction;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::player::Player;
use crate::recording::Recording;
use crate::recording_list::RecordingList;
use crate::waveform::Waveform;

/// The row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Row)]
#[template(file = "../../data/ui/row.ui")]
pub struct Row {
    /// The name, or the entry that renames it.
    #[template_child]
    pub(super) main_stack: TemplateChild<gtk::Stack>,
    /// The name.
    #[template_child]
    pub(super) name: TemplateChild<gtk::Label>,
    /// The age.
    #[template_child]
    pub(super) date: TemplateChild<gtk::Label>,
    /// The position, while the player holds the recording (D4).
    #[template_child]
    pub(super) position: TemplateChild<gtk::Label>,
    /// The duration.
    #[template_child]
    pub(super) duration: TemplateChild<gtk::Label>,
    /// The entry that renames it.
    #[template_child]
    pub(super) entry: TemplateChild<gtk::Entry>,
    /// What an opened row shows.
    #[template_child]
    pub(super) revealer: TemplateChild<gtk::Revealer>,
    /// The spinner, or the waveform once read.
    #[template_child]
    pub(super) waveform_stack: TemplateChild<adw::ViewStack>,
    /// The waveform.
    #[template_child]
    pub(super) waveform: TemplateChild<Waveform>,
    /// Play or pause.
    #[template_child]
    pub(super) playback_stack: TemplateChild<gtk::Stack>,
    /// Play.
    #[template_child]
    pub(super) play_button: TemplateChild<gtk::Button>,
    /// Pause.
    #[template_child]
    pub(super) pause_button: TemplateChild<gtk::Button>,
    /// The options, or the save button in edit mode.
    #[template_child]
    pub(super) right_stack: TemplateChild<gtk::Stack>,
    /// The options as buttons, or as a menu where the window is narrow.
    #[template_child]
    pub(super) options_stack: TemplateChild<gtk::Stack>,
    /// The options' menu button.
    #[template_child]
    pub(super) options_button: TemplateChild<gtk::MenuButton>,
    /// The recording.
    #[property(get, set, construct_only)]
    pub(super) recording: OnceCell<Recording>,
    /// The player.
    #[property(get, set, construct_only)]
    pub(super) player: OnceCell<Player>,
    /// Whether the row is open.
    #[property(get, set = Self::set_expanded, explicit_notify)]
    pub(super) expanded: Cell<bool>,
    /// Whether its name is being edited.
    #[property(get, set = Self::set_editing, explicit_notify)]
    pub(super) editing: Cell<bool>,
    /// Whether the window is narrow, and the options a menu.
    #[property(get, set)]
    pub(super) narrow: Cell<bool>,
    /// Whether its recording plays.
    #[property(get, set = Self::set_playing, explicit_notify)]
    pub(super) playing: Cell<bool>,
    /// The list, for the files.
    pub(super) list: RefCell<RecordingList>,
    /// The waveform's tick while the recording plays.
    pub(super) tick: RefCell<Option<gtk::TickCallbackId>>,
    /// The handlers it holds on objects that outlive it -- its recording,
    /// the player -- each with its object: disconnected as it goes.
    pub(super) held: RefCell<Vec<(glib::Object, glib::SignalHandlerId)>>,
}

impl Row {
    /// Opens or closes the row; told only where it changes.
    fn set_expanded(&self, expanded: bool) {
        if self.expanded.replace(expanded) != expanded {
            self.obj().notify_expanded();
        }
    }

    /// Enters or leaves the edit mode; told only where it changes.
    fn set_editing(&self, editing: bool) {
        if self.editing.replace(editing) != editing {
            self.obj().notify_editing();
        }
    }

    /// Sets whether it plays; told only where it changes.
    fn set_playing(&self, playing: bool) {
        if self.playing.replace(playing) != playing {
            self.obj().notify_playing();
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Row {
    const NAME: &'static str = "AtomosSoundRecorderRow";
    type Type = super::Row;
    type ParentType = gtk::ListBoxRow;

    fn class_init(class: &mut Self::Class) {
        Waveform::ensure_type();
        class.bind_template();
        class.install_action("recording.play", None, |row, _, _| row.play());
        class.install_action("recording.pause", None, |row, _, _| row.pause());
        class.install_action("recording.seek-backward", None, |row, _, _| {
            row.seek(Direction::Backward);
        });
        class.install_action("recording.seek-forward", None, |row, _, _| {
            row.seek(Direction::Forward);
        });
        class.install_action("recording.rename", None, |row, _, _| row.set_editing(true));
        class.install_action("recording.save", None, |row, _, _| row.save());
        class.install_action("recording.delete", None, |row, _, _| {
            row.emit_by_name::<()>("deleted", &[]);
        });
        class.install_action("recording.export", None, |row, _, _| row.export());
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Row {
    fn signals() -> &'static [glib::subclass::Signal] {
        static SIGNALS: LazyLock<Vec<glib::subclass::Signal>> = LazyLock::new(|| {
            // The row's recording is to be deleted: the window's to do.
            vec![glib::subclass::Signal::builder("deleted").build()]
        });
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        let row = self.obj();
        // The waveform's loading and the waveform are states of one view;
        // the title and its entry, the playback's and the options' buttons
        // are controls' faces.
        atomos_desktop_kit::motion::content(&self.waveform_stack);
        atomos_desktop_kit::motion::instant(&self.main_stack);
        atomos_desktop_kit::motion::instant(&self.playback_stack);
        atomos_desktop_kit::motion::instant(&self.right_stack);
        atomos_desktop_kit::motion::instant(&self.options_stack);
        // Upstream's: forward, play and back stay in that order, and the
        // clocks read left to right, in every language.
        self.playback_stack
            .parent()
            .iter()
            .for_each(|controls| controls.set_direction(gtk::TextDirection::Ltr));
        // The position before the duration, as the clock reads.
        self.duration
            .parent()
            .iter()
            .for_each(|clocks| clocks.set_direction(gtk::TextDirection::Ltr));
        atomos_desktop_kit::accessible::name_toggle(&self.options_button);
        self.entry.connect_activate(glib::clone!(
            #[weak]
            row,
            move |_| {
                let _ = row.activate_action("recording.save", None);
            }
        ));
        let keys = gtk::EventControllerKey::new();
        keys.connect_key_pressed(glib::clone!(
            #[weak]
            row,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, _| {
                row.refuse(None);
                if key == gtk::gdk::Key::Escape {
                    row.set_editing(false);
                    return glib::Propagation::Stop;
                }
                glib::Propagation::Proceed
            }
        ));
        self.entry.add_controller(keys);
        self.waveform.connect_pressed(glib::clone!(
            #[weak]
            row,
            move |_| row.pause()
        ));
        self.waveform.connect_sought(glib::clone!(
            #[weak]
            row,
            move |_, fraction| {
                let recording = row.recording();
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    clippy::cast_precision_loss,
                    reason = "a fraction from 0 to 1 of a recording's nanoseconds"
                )]
                let position = (fraction * recording.duration() as f64) as u64;
                row.player().seek(&recording, position);
            }
        ));
    }

    fn dispose(&self) {
        if let Some(tick) = self.tick.take() {
            tick.remove();
        }
        for (source, handler) in self.held.take() {
            source.disconnect(handler);
        }
    }
}

impl WidgetImpl for Row {}

impl ListBoxRowImpl for Row {}
