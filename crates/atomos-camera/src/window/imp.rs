// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's subclass: its template's children and the state behind
//! them (upstream's `Window` and `Camera`, `src/widgets/window.rs` and
//! `src/widgets/camera.rs`).

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_camera_model::capture::State;
use atomos_camera_model::path::Unit;
use atomos_desktop_kit::empty_state::EmptyState;

use crate::devices::{Devices, Listed};
use crate::pipeline::Pipeline;
use crate::places::Places;

/// The window's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/window.ui")]
#[properties(wrapper_type = super::Window)]
pub struct Window {
    /// Where failures are said.
    #[template_child]
    pub(super) toasts: TemplateChild<adw::ToastOverlay>,
    /// The main menu's button.
    #[template_child]
    pub(super) menu_button: TemplateChild<gtk::MenuButton>,
    /// The pages: `asking`, `refused`, `absent`, `failed` and `camera`.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The failure's page, the kit's state of a view that cannot be shown,
    /// whose description says why.
    #[template_child]
    pub(super) failed_page: TemplateChild<EmptyState>,
    /// The viewfinder.
    #[template_child]
    pub(super) viewfinder: TemplateChild<gtk::Picture>,
    /// The recording's time, shown while a video is recorded.
    #[template_child]
    pub(super) recording_revealer: TemplateChild<gtk::Revealer>,
    /// The recording's time.
    #[template_child]
    pub(super) recording_label: TemplateChild<gtk::Label>,
    /// The flash a picture is taken with.
    #[template_child]
    pub(super) flash: TemplateChild<gtk::Box>,
    /// The flash's fade, the kit's: white, faded out; made at the first
    /// picture.
    pub(super) flashing: OnceCell<atomos_desktop_kit::motion::FadeOut>,
    /// The picture and video toggles.
    #[template_child]
    pub(super) mode_toggles: TemplateChild<adw::ToggleGroup>,
    /// The shutter.
    #[template_child]
    pub(super) shutter: TemplateChild<gtk::Button>,
    /// The camera's switch.
    #[template_child]
    pub(super) switch_button: TemplateChild<gtk::Button>,
    /// The window's settings.
    #[property(get, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// Where pictures and videos go: the person's until the window is made
    /// with its own.
    pub(super) places: RefCell<Places>,
    /// The devices the cameras and the microphone come from.
    pub(super) devices: Cell<Devices>,
    /// The state of capture.
    pub(super) state: Cell<State>,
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
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosCameraWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        EmptyState::ensure_type();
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
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        // Asking, refused, absent, failed and the camera are states of
        // one view: one crossfades into another.
        atomos_desktop_kit::motion::content(&self.stack);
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
