// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's subclass: its template's children and the state behind
//! them (upstream's `Window` and `Camera`, `src/widgets/window.rs` and
//! `src/widgets/camera.rs`).

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_camera_model::capture::State;
use atomos_camera_model::code::Content;
use atomos_camera_model::mode::Wanted;
use atomos_desktop_kit::inhibit::Inhibitor;
use atomos_encoding::recording::{Chosen, Row};
use atomos_encoding::unit::Unit;
use atomos_microphones::Microphones;
use atomos_system_clock::SystemClock;

use crate::devices::{Devices, Listed};
use crate::gallery::Capture;
use crate::pipeline::Pipeline;
use crate::places::Places;
use crate::sound::Sound;

/// The clock a window names its captures by: the machine's, given as the
/// window is made; until then a clock at the epoch in UTC that tells no
/// one, so that no reader of it has an absent case -- as Files' window
/// holds its own.
#[derive(Debug, Clone)]
pub(super) struct Clock(pub(super) SystemClock);

impl Default for Clock {
    fn default() -> Self {
        Self(SystemClock::fixed(
            jiff::Timestamp::UNIX_EPOCH,
            std::time::Duration::ZERO,
            jiff::tz::TimeZone::UTC,
            drop,
        ))
    }
}

/// The window's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/window.ui")]
#[properties(wrapper_type = super::Window)]
pub struct Window {
    /// Where failures are said.
    #[template_child]
    pub(super) toasts: TemplateChild<adw::ToastOverlay>,
    /// The countdown's menu button.
    #[template_child]
    pub(super) countdown_button: TemplateChild<gtk::MenuButton>,
    /// The main menu's button.
    #[template_child]
    pub(super) menu_button: TemplateChild<gtk::MenuButton>,
    /// The pages: `asking`, `refused`, `absent`, `failed` and `camera`.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The failure's page, whose description says why.
    #[template_child]
    pub(super) failed_page: TemplateChild<adw::StatusPage>,
    /// The sheet of a code read, over the camera's page.
    #[template_child]
    pub(super) code_sheet: TemplateChild<adw::BottomSheet>,
    /// The viewfinder.
    #[template_child]
    pub(super) viewfinder: TemplateChild<gtk::Picture>,
    /// The composition guidelines over the viewfinder.
    #[template_child]
    pub(super) guidelines: TemplateChild<gtk::DrawingArea>,
    /// The recording's time, shown while a video is recorded.
    #[template_child]
    pub(super) recording_revealer: TemplateChild<gtk::Revealer>,
    /// The recording's time.
    #[template_child]
    pub(super) recording_label: TemplateChild<gtk::Label>,
    /// The seconds a countdown has still to go.
    #[template_child]
    pub(super) countdown_label: TemplateChild<gtk::Label>,
    /// The flash a picture is taken with.
    #[template_child]
    pub(super) flash: TemplateChild<gtk::Box>,
    /// The flash's fade, the kit's: white, faded out; made at the first
    /// picture.
    pub(super) flashing: OnceCell<atomos_desktop_kit::motion::FadeOut>,
    /// The group of the code read, whose description says which part it
    /// is of a message cut into several.
    #[template_child]
    pub(super) code_group: TemplateChild<adw::PreferencesGroup>,
    /// What the code read says.
    #[template_child]
    pub(super) code_row: TemplateChild<adw::ActionRow>,
    /// The button that opens a link read.
    #[template_child]
    pub(super) open_code_button: TemplateChild<gtk::Button>,
    /// The picture, video and code toggles.
    #[template_child]
    pub(super) mode_toggles: TemplateChild<adw::ToggleGroup>,
    /// The gallery's button.
    #[template_child]
    pub(super) gallery_button: TemplateChild<gtk::Button>,
    /// The last capture's thumbnail, or its kind's icon, in the gallery's
    /// button, at the button's size.
    #[template_child]
    pub(super) gallery_thumbnail: TemplateChild<gtk::Image>,
    /// The shutter.
    #[template_child]
    pub(super) shutter: TemplateChild<gtk::Button>,
    /// The switch between two cameras.
    #[template_child]
    pub(super) switch_button: TemplateChild<gtk::Button>,
    /// The menu of three cameras or more.
    #[template_child]
    pub(super) camera_button: TemplateChild<gtk::MenuButton>,
    /// The cameras, by their names.
    #[template_child]
    pub(super) camera_menu: TemplateChild<gio::Menu>,
    /// The window's settings.
    #[property(get, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// Where pictures and videos go: the person's until the window is made
    /// with its own.
    pub(super) places: RefCell<Places>,
    /// The devices the cameras and the microphone come from.
    pub(super) devices: Cell<Devices>,
    /// The clock a capture's file is named by.
    pub(super) clock: RefCell<Clock>,
    /// The sound server's microphones, followed from the window's first
    /// frame: what a video's sound captures from.
    pub(super) microphones: Microphones,
    /// The state of capture.
    pub(super) state: Cell<State>,
    /// The portal awaited, where the session bus had none.
    pub(super) appearance: RefCell<Option<crate::portal::Appearance>>,
    /// The `PipeWire` remote the portal opened, held as long as anything
    /// made on it lives.
    pub(super) remote: RefCell<Option<OwnedFd>>,
    /// The device provider, started on the remote.
    pub(super) provider: RefCell<Option<gstreamer::DeviceProvider>>,
    /// The watch of the provider's bus.
    pub(super) provider_watch: RefCell<Option<gstreamer::bus::BusWatchGuard>>,
    /// The cameras listed, in the model's order.
    pub(super) cameras: RefCell<Vec<Listed>>,
    /// The key of the camera shown.
    pub(super) current: RefCell<Option<String>>,
    /// The pipeline of the shown camera.
    pub(super) pipeline: RefCell<Option<Rc<Pipeline>>>,
    /// The tick of the recording's time, once a second while it runs.
    pub(super) ticking: RefCell<Option<glib::SourceId>>,
    /// The tick of a countdown, while it runs.
    pub(super) counting: RefCell<Option<glib::SourceId>>,
    /// Whether the window closes once its recording is finished.
    pub(super) closing: Cell<bool>,
    /// The viewfinder's paintable and its handler of the first frame, while
    /// a camera opens.
    pub(super) first_frame: RefCell<Option<(gtk::gdk::Paintable, glib::SignalHandlerId)>>,
    /// The camera that failed last, which the window opens again only where
    /// no other is listed.
    pub(super) failed: RefCell<Option<String>>,
    /// Who decodes the camera being opened, until its first frame.
    pub(super) decoding: Cell<Option<Unit>>,
    /// The cameras the graphics processor's decoder failed, decoded by the
    /// processor since.
    pub(super) decoded_by_processor: RefCell<BTreeSet<String>>,
    /// The mode the person chose for each camera while the window is open,
    /// by its `PipeWire` node name; a camera not named is read in the
    /// automatic mode.
    pub(super) wanted: RefCell<BTreeMap<String, Wanted>>,
    /// The encoders still to be tried for the video being recorded, where
    /// the one recording it fails before its first frame.
    pub(super) untried: RefCell<Vec<Chosen>>,
    /// The rows of the table of encodings whose encoder was handed no
    /// frame while the window is open (`pipeline::Happened::Untaken`):
    /// passed over by every video after, so that the next does not wait a
    /// second for one again.
    pub(super) given_way: RefCell<Vec<Row>>,
    /// The shutter's keys held down, each with whether the shutter took
    /// its first press.
    pub(super) held_keys: RefCell<BTreeMap<&'static str, bool>>,
    /// Whether the window is suspended, as the compositor last said.
    pub(super) suspended: Cell<bool>,
    /// Whether the camera shown was stopped for the window's suspension,
    /// to be opened again on its return.
    pub(super) resting: Cell<bool>,
    /// The screen held on while the viewfinder shows a camera.
    pub(super) viewing: RefCell<Option<Inhibitor>>,
    /// The session's end and sleep held off while a video is recorded.
    pub(super) recording: RefCell<Option<Inhibitor>>,
    /// The shutter's sound, while it plays.
    pub(super) sound: RefCell<Option<Sound>>,
    /// The capture the gallery opens.
    pub(super) gallery: RefCell<Option<Capture>>,
    /// The thumbnail of the frame the viewfinder showed as the capture
    /// under way began: the gallery's once it is written.
    pub(super) thumbnail: RefCell<Option<gtk::gdk::Texture>>,
    /// The code read last, shown in the sheet.
    pub(super) code: RefCell<Option<Content>>,
    /// Which part the code read last is of a message cut into several.
    pub(super) code_part: Cell<Option<atomos_qr::Part>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosCameraWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.install_action("win.shutter", None, |window, _, _| window.shutter());
        class.install_action("win.switch-camera", None, |window, _, _| {
            window.switch_camera();
        });
        class.install_action(
            "win.mode",
            Some(glib::VariantTy::STRING),
            |window, _, target| {
                // GTK hands the action a string, as its type says.
                window.choose_mode(target.and_then(glib::Variant::str).unwrap_or_default());
            },
        );
        class.install_action("win.gallery", None, |window, _, _| window.open_gallery());
        class.install_action("win.copy-code", None, |window, _, _| window.copy_code());
        class.install_action("win.open-code", None, |window, _, _| window.open_code());
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        // Asking, unserved, refused, absent, failed and the camera are states of
        // one view: one crossfades into another.
        atomos_desktop_kit::motion::content(&self.stack);
        // The gallery's thumbnail and icon at the button's size, whatever
        // the size of what they show.
        self.gallery_thumbnail
            .set_pixel_size(i32::from(atomos_camera_model::thumbnail::SIDE));
    }

    /// A window destroyed rather than closed awaits no portal, and gives
    /// its camera up as a closed one does: a video it records is finished
    /// first, the pipeline living on until it is (`Pipeline::retire`),
    /// rather than cut off as the pipeline's own drop would cut it.
    fn dispose(&self) {
        self.appearance.take();
        self.obj().stop_camera();
    }
}

impl WidgetImpl for Window {}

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
