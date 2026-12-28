// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's subclass: its template's children, its properties and its
//! actions (upstream's `Window`, `src/window.ts`).

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::inhibit::Inhibitor;
use atomos_desktop_kit::shortcuts::{self, Shortcut};
use atomos_microphones::Microphones;
use atomos_sound_recorder_model::deletions::Deletions;
use atomos_sound_recorder_model::recorder::Command;

use crate::devices::Devices;
use crate::keys;
use crate::player::Player;
use crate::recorder::Recorder;
use crate::recorder_page::RecorderPage;
use crate::recording::Recording;
use crate::recording_list::RecordingList;
use crate::row::Row;
use crate::settings::{AudioChannel, AudioProfile, AudioQuality};

/// The window's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Window)]
#[template(file = "../../data/ui/window.ui")]
pub struct Window {
    /// Where failures and deletions are said.
    #[template_child]
    pub(super) toasts: TemplateChild<adw::ToastOverlay>,
    /// Record, with its label.
    #[template_child]
    pub(super) record_button: TemplateChild<gtk::Button>,
    /// Record at the compact width, its icon alone.
    #[template_child]
    pub(super) record_icon_button: TemplateChild<gtk::Button>,
    /// Why Record is disabled, where it is.
    #[template_child]
    pub(super) microphone_banner: TemplateChild<adw::Banner>,
    /// The main menu's button.
    #[template_child]
    pub(super) menu_button: TemplateChild<gtk::MenuButton>,
    /// The search toggle.
    #[template_child]
    pub(super) search_button: TemplateChild<gtk::ToggleButton>,
    /// The search bar.
    #[template_child]
    pub(super) search_bar: TemplateChild<gtk::SearchBar>,
    /// What is searched.
    #[template_child]
    pub(super) search_entry: TemplateChild<gtk::SearchEntry>,
    /// The pages: empty, the recordings, nothing found, or the recorder.
    #[template_child]
    pub(super) main_stack: TemplateChild<adw::ViewStack>,
    /// The list of recordings.
    #[template_child]
    pub(super) list: TemplateChild<gtk::ListBox>,
    /// The recorder's page.
    #[template_child]
    pub(super) recorder_page: TemplateChild<RecorderPage>,
    /// The page shown: `empty`, `recordings` or `recorder`.
    #[property(get, set)]
    pub(super) page: RefCell<String>,
    /// Whether the header bar shows: not while a recording runs.
    #[property(get, set)]
    pub(super) header_shown: Cell<bool>,
    /// Whether the window is narrow, and a row's options a menu.
    #[property(get, set)]
    pub(super) narrow: Cell<bool>,
    /// The profile a recording is made in, bound to the settings.
    #[property(get, set, builder(AudioProfile::default()))]
    pub(super) audio_profile: Cell<AudioProfile>,
    /// The step of the encoder's settings, bound to the settings.
    #[property(get, set, builder(AudioQuality::default()))]
    pub(super) audio_quality: Cell<AudioQuality>,
    /// The channels a recording keeps, bound to the settings.
    #[property(get, set, builder(AudioChannel::default()))]
    pub(super) audio_channel: Cell<AudioChannel>,
    /// The window's settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The recorder.
    #[property(get, set, construct_only)]
    pub(super) recorder: OnceCell<Recorder>,
    /// The player.
    #[property(get, set, construct_only)]
    pub(super) player: OnceCell<Player>,
    /// The list of recordings.
    pub(super) recordings: RefCell<RecordingList>,
    /// The devices recorded from.
    pub(super) devices: Cell<Devices>,
    /// The microphones the session has.
    pub(super) microphones: Microphones,
    /// The search's filter of the recordings.
    pub(super) filter: gtk::CustomFilter,
    /// The handler of each listed recording's name, which the search
    /// follows: one a recording, shown or not.
    pub(super) named: RefCell<Vec<(Recording, glib::SignalHandlerId)>>,
    /// The deletions not yet carried out, each put back by time if undone,
    /// which every list of the window leaves unlisted.
    pub(super) deletions: Rc<RefCell<Deletions<Recording>>>,
    /// The session's end and the machine's sleep held off while a
    /// recording runs (the kit's `inhibit`, R23.15).
    pub(super) inhibition: RefCell<Option<Inhibitor>>,
    /// The screen's blanking and the machine's sleep held off while a
    /// recording plays.
    pub(super) playback: RefCell<Option<Inhibitor>>,
    /// Whether the window closes once the recording is finished.
    pub(super) closing: Cell<bool>,
    /// The compact Record's own tooltip, as its template translated it:
    /// given back where a reason it was disabled for is gone.
    pub(super) record_tooltip: OnceCell<Option<glib::GString>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosSoundRecorderWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        RecorderPage::ensure_type();
        class.bind_template();
        for command in Command::ALL {
            class.install_action(
                &format!("recorder.{}", command.word()),
                None,
                move |window, _, _| {
                    window.command(command);
                },
            );
        }
        class.install_action("win.search", None, |window, _, _| window.search());
        class.install_action(
            "win.undo",
            Some(glib::VariantTy::UINT64),
            |window, _, number| {
                number
                    .and_then(glib::Variant::get::<u64>)
                    .iter()
                    .for_each(|number| window.undo(*number));
            },
        );
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    /// Stops the list's work and the search for microphones before the
    /// window goes.
    fn dispose(&self) {
        self.recordings.borrow().close();
        self.microphones.stop();
    }

    fn constructed(&self) {
        self.parent_constructed();
        let window = self.obj();
        atomos_desktop_kit::motion::content(&self.main_stack);
        self.search_bar.connect_entry(&*self.search_entry);
        window.add_controller(keyed());
        self.list.connect_row_activated(glib::clone!(
            #[weak]
            window,
            move |_, row| {
                row.downcast_ref::<Row>()
                    .iter()
                    .for_each(|row| window.activated(row));
            }
        ));
    }
}

impl WidgetImpl for Window {
    /// Stops following the sound server as the window goes from the
    /// screen: a window destroyed may live on a while, held by what still
    /// refers to it.
    fn unrealize(&self) {
        self.microphones.stop();
        self.parent_unrealize();
    }
}

impl WindowImpl for Window {
    fn close_request(&self) -> glib::Propagation {
        match self.obj().closing() {
            glib::Propagation::Stop => glib::Propagation::Stop,
            glib::Propagation::Proceed => self.parent_close_request(),
        }
    }
}

impl ApplicationWindowImpl for Window {}

impl AdwApplicationWindowImpl for Window {}

/// What the window does with one of its own keys, and whether it did.
type Handler = fn(&super::Window) -> bool;

/// The window's own keys, [`keys::RECORD`], [`keys::PLAY_PAUSE`] and
/// [`keys::DELETE`], each
/// carried out by the window: before any widget sees the key, as the
/// application's keys are, and passed on to the focused widget where the
/// window does nothing with it.
fn keyed() -> gtk::ShortcutController {
    let controller = gtk::ShortcutController::new();
    controller.set_propagation_phase(gtk::PropagationPhase::Capture);
    let handlers: [(Shortcut, Handler); 3] = [
        (keys::RECORD, super::Window::record_pressed),
        (keys::PLAY_PAUSE, super::Window::play_pause),
        (keys::DELETE, super::Window::delete_pressed),
    ];
    for (shortcut, handler) in handlers {
        let trigger =
            gtk::ShortcutTrigger::parse_string(&shortcuts::accelerators(shortcut.keys).join("|"));
        let action = gtk::CallbackAction::new(move |widget, _| {
            glib::Propagation::from(widget.downcast_ref().is_some_and(handler))
        });
        controller.add_shortcut(gtk::Shortcut::new(trigger, Some(action)));
    }
    controller
}
