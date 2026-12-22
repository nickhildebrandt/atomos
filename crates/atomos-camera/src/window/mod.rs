// SPDX-License-Identifier: GPL-3.0-or-later

//! The window: the viewfinder, the mode toggles, the shutter and the
//! camera's switch, and the pages where there is no camera to show
//! (upstream's `Window` and `Camera`, `src/widgets/window.rs` and
//! `src/widgets/camera.rs`).
//!
//! The window asks the [`crate::portal`] for the camera after its first
//! frame, starts the device provider on the remote the portal opened on a
//! worker thread, and shows the camera the model chooses
//! ([`atomos_camera_model::camera::chosen`]): the one used last, else the
//! front one, else the first. Every step is an event of the model's states
//! ([`atomos_camera_model::capture`]), and what the window shows -- its
//! page, the shutter's look and which actions are enabled -- follows from
//! the state alone.
//!
//! What upstream did not: a camera's mounting rotation is applied (#364);
//! a recording in progress when the window closes is finished before it
//! closes, within a bound (#314); a picture or a video never writes over a
//! file; and every failure reaches the journal whole and the person as a
//! toast or a page.

mod imp;

use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_camera_model::camera;
use atomos_camera_model::capture::{self, Command, Event, Mode, State};
use atomos_camera_model::mode;
use atomos_camera_model::naming::{self, Kind, Moment};
use atomos_camera_model::orientation;
use atomos_camera_model::path::{self, Drawing, Path, Unit};
use atomos_camera_model::profile;
use atomos_desktop_kit::journal;
use atomos_journal::Priority;
use gstreamer::prelude::DeviceExt as _;
use gstreamer::prelude::*;

use crate::devices::{self, Devices, Listed};
use crate::messages::{self, translated};
use crate::modes;
use crate::pipeline::{self, Happened, Pipeline};
use crate::places::{self, Places};
use crate::portal;
use crate::settings::{SCHEMA, keys};

glib::wrapper! {
    /// The Camera's window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl Window {
    /// A window of `application` keeping its choices in `settings`, writing
    /// to `places` and taking its cameras and microphone from `devices`.
    /// It asks for the camera once [`Self::open`] is called.
    #[must_use]
    pub fn new(
        application: &adw::Application,
        settings: &gio::Settings,
        places: Places,
        devices: Devices,
    ) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("settings", settings)
            .build();
        let imp = window.imp();
        imp.places.replace(places);
        imp.devices.set(devices);
        settings
            .bind(keys::CAPTURE_MODE, &*imp.mode_toggles, "active-name")
            .build();
        settings.connect_changed(
            Some(keys::CAPTURE_MODE),
            glib::clone!(
                #[weak]
                window,
                move |_, _| window.shown()
            ),
        );
        name_toggle(&imp.menu_button);
        window.shown();
        window
    }

    /// The state of capture.
    #[must_use]
    pub fn state(&self) -> State {
        self.imp().state.get()
    }

    /// The mode the settings choose.
    #[must_use]
    pub fn mode(&self) -> Mode {
        match self.settings().string(keys::CAPTURE_MODE).as_str() {
            "video" => Mode::Video,
            _ => Mode::Picture,
        }
    }

    /// The page shown: `asking`, `refused`, `absent`, `failed` or `camera`.
    #[must_use]
    pub fn page(&self) -> String {
        self.imp()
            .stack
            .visible_child_name()
            .map_or_default(String::from)
    }

    /// The cameras listed, in the model's order.
    #[must_use]
    pub fn cameras(&self) -> Vec<camera::Camera> {
        self.imp()
            .cameras
            .borrow()
            .iter()
            .map(|listed| listed.camera.clone())
            .collect()
    }

    /// The key of the camera shown.
    #[must_use]
    pub fn current(&self) -> Option<String> {
        self.imp().current.borrow().clone()
    }

    /// The pipeline of the camera shown.
    #[must_use]
    pub fn pipeline(&self) -> Option<Rc<Pipeline>> {
        self.imp().pipeline.borrow().clone()
    }

    /// The way the shown camera's frames take to the screen: nothing before
    /// its first frame.
    #[must_use]
    pub fn path(&self) -> Option<Path> {
        self.pipeline()
            .and_then(|pipeline| pipeline.path(self.drawing()))
    }

    /// How the window reaches the screen: drawn by the processor where
    /// GTK's renderer is Cairo, or where the compositor offers neither of
    /// the protocols Mesa draws a Wayland client's GL on the graphics
    /// processor through (Mesa's Wayland platform: `zwp_linux_dmabuf_v1`,
    /// `wl_drm`; its software rasteriser otherwise).
    #[must_use]
    pub fn drawing(&self) -> Drawing {
        let cairo = self
            .renderer()
            .is_some_and(|renderer| renderer.is::<gtk::gsk::CairoRenderer>());
        let dmabuf = WidgetExt::display(self)
            .downcast_ref::<gdk4_wayland::WaylandDisplay>()
            .is_none_or(|display| {
                display.query_registry("zwp_linux_dmabuf_v1") || display.query_registry("wl_drm")
            });
        path::drawing(cairo, dmabuf)
    }

    /// Asks the portal for the camera, after the window's first frame.
    pub fn open(&self) {
        let Some(connection) = self
            .application()
            .and_then(|application| application.dbus_connection())
        else {
            self.unreachable(&portal::Error::Disconnected);
            return;
        };
        portal::access(
            &connection,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |answer| window.answered(answer)
            ),
        );
    }

    /// What the portal answered.
    fn answered(&self, answer: portal::Answer) {
        match answer {
            Ok(remote) => self.start(remote),
            Err(portal::Error::Refused { .. }) => self.happen(Event::Denied),
            Err(error) => self.unreachable(&error),
        }
    }

    /// The portal could not be asked: said, and the failure's page shown.
    fn unreachable(&self, error: &dyn std::error::Error) {
        journal::failed(
            Priority::Error,
            "the camera portal could not be asked",
            error,
        );
        self.imp()
            .failed_page
            .set_description(Some(&translated(messages::PORTAL_MISSING)));
        self.happen(Event::Failure);
    }

    /// Starts the device provider on `remote`, off the main thread, and
    /// lists its cameras.
    fn start(&self, remote: OwnedFd) {
        let devices = self.imp().devices.get();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                let started = gio::spawn_blocking(move || {
                    let started = gstreamer::init()
                        .map_err(|error| atomos_error::said(&error))
                        .and_then(|()| {
                            devices::started(devices, &remote)
                                .map_err(|error| atomos_error::said(&error))
                        });
                    (started, remote)
                })
                .await;
                match started {
                    Ok((Ok(provider), remote)) => window.follow(provider, remote),
                    Ok((Err(why), _)) => {
                        journal::say(
                            Priority::Error,
                            &format!("the cameras could not be listed: {why}"),
                        );
                        window.happen(Event::Failure);
                    }
                    Err(_) => window.happen(Event::Failure),
                }
            }
        ));
    }

    /// Follows `provider`: its cameras now, and each one plugged in or out.
    fn follow(&self, provider: gstreamer::DeviceProvider, remote: OwnedFd) {
        let imp = self.imp();
        // A window closed while the provider started lets it go at once.
        if !self.is_visible() {
            provider.stop();
            return;
        }
        let watch = provider.bus().add_watch_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[strong]
            provider,
            #[upgrade_or]
            glib::ControlFlow::Break,
            move |_, message| {
                if matches!(
                    message.view(),
                    gstreamer::MessageView::DeviceAdded(_)
                        | gstreamer::MessageView::DeviceRemoved(_)
                ) {
                    window.relisted(&provider);
                }
                glib::ControlFlow::Continue
            }
        ));
        let watch = match watch {
            Ok(watch) => watch,
            Err(error) => {
                // A bus takes one watch: another window's still on it.
                journal::failed(Priority::Error, "the cameras cannot be followed", &error);
                provider.stop();
                self.happen(Event::Failure);
                return;
            }
        };
        imp.provider_watch.replace(Some(watch));
        imp.remote.replace(Some(remote));
        imp.cameras.replace(devices::cameras(&provider));
        imp.provider.replace(Some(provider));
        let cameras = imp.cameras.borrow().len();
        self.happen(Event::Granted { cameras });
        self.show_chosen();
    }

    /// Lists the cameras again, a camera plugged in or out: the one shown
    /// stays where it is still listed; where it is gone, whatever it was
    /// capturing ends with it, and the chosen one is shown. A message that
    /// changes nothing -- the provider announces the cameras it starts
    /// with, which [`Self::follow`] has listed -- moves nothing.
    fn relisted(&self, provider: &gstreamer::DeviceProvider) {
        let imp = self.imp();
        let listed = devices::cameras(provider);
        let keys = |cameras: &[Listed]| -> Vec<String> {
            cameras
                .iter()
                .map(|listed| listed.camera.key.clone())
                .collect()
        };
        if keys(&listed) == keys(&imp.cameras.borrow()) {
            return;
        }
        let cameras = listed.len();
        imp.cameras.replace(listed);
        let lost = self
            .current()
            .is_some_and(|key| self.listed(&key).is_none());
        if lost {
            self.close_camera();
            self.happen(Event::Lost { cameras });
        } else {
            self.happen(Event::Cameras(cameras));
        }
        self.show_chosen();
    }

    /// Shows the camera the model chooses, where one is to be opened and
    /// none plays.
    fn show_chosen(&self) {
        let opening = self.state() == State::Opening && self.pipeline().is_none();
        let last = self.settings().string(keys::LAST_CAMERA);
        let failed = self.imp().failed.borrow().clone().unwrap_or_default();
        let chosen = camera::chosen(&self.cameras(), &last, &failed)
            .filter(|_| opening)
            .and_then(|camera| self.listed(&camera.key));
        if let Some(listed) = chosen {
            self.show_camera(&listed);
        }
    }

    /// The camera listed under `key`.
    fn listed(&self, key: &str) -> Option<Listed> {
        self.imp()
            .cameras
            .borrow()
            .iter()
            .find(|listed| listed.camera.key == key)
            .cloned()
    }

    /// Shows `listed`.
    fn show_camera(&self, listed: &Listed) {
        let imp = self.imp();
        self.close_camera();
        imp.current.replace(Some(listed.camera.key.clone()));
        if let Err(error) = self.play(listed) {
            // Only the decoder's own failure is left to another decoder: a
            // camera that fails otherwise fails with any.
            if matches!(error, pipeline::Error::Decoding(_)) && self.decoded_again(&error) {
                return;
            }
            journal::failed(Priority::Error, "the camera could not be shown", &error);
            imp.failed.replace(Some(listed.camera.key.clone()));
            self.stop_camera();
            self.happen(Event::Failure);
        }
    }

    /// Plays `listed` in the viewfinder.
    fn play(&self, listed: &Listed) -> Result<(), crate::pipeline::Error> {
        let imp = self.imp();
        // Who decodes is known once the pipeline is built: a failure before
        // it is no decoder's.
        imp.decoding.set(None);
        let offers = listed
            .device
            .caps()
            .map_or_default(|caps| modes::offers(&caps));
        let choice = mode::chosen(&offers).ok_or(crate::pipeline::Error::NoMode)?;
        let decoder = pipeline::decoder(&choice, &self.decoders(&listed.camera.key));
        let source = listed.device.create_element(None)?;
        // PipeWire's source names its client by the app; a source of
        // another kind is named by no one.
        if source.has_property_with_type("client-name", String::static_type()) {
            source.set_property("client-name", SCHEMA);
        }
        imp.decoding.set(decoder.map(|(_, by)| by));
        let pipeline = Pipeline::new(
            &source,
            &choice,
            decoder,
            imp.devices.get().converters,
            orientation::saved(&listed.camera),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |happened| window.pipeline_happened(happened)
            ),
        )?;
        let paintable = pipeline.paintable();
        // The first frame drawn is the camera streaming; a camera is the
        // last one used once it streams, so that one that fails is not
        // chosen again for it.
        let key = listed.camera.key.clone();
        let handler = paintable.connect_invalidate_contents(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.first_frame(&key)
        ));
        imp.first_frame.replace(Some((paintable.clone(), handler)));
        imp.viewfinder.set_paintable(Some(&paintable));
        pipeline::orient(&paintable, orientation::viewfinder(&listed.camera))?;
        imp.pipeline.replace(Some(pipeline.clone()));
        pipeline.play()
    }

    /// The decoders of JPEG the camera of `key` may use: the devices', the
    /// graphics processor's left out once one failed it.
    fn decoders(&self, key: &str) -> Vec<(&'static str, Unit)> {
        let imp = self.imp();
        let processor = imp.decoded_by_processor.borrow().contains(key);
        imp.devices
            .get()
            .jpeg_decoders
            .iter()
            .copied()
            .filter(|(_, by)| !processor || *by == Unit::Processor)
            .collect()
    }

    /// Whether the camera shown failed in its decoder before its first
    /// frame while the graphics processor decoded it -- the decoder not
    /// made, linked or started (`pipeline::Error::Decoding`), or the stream
    /// failed in it (`Happened::Undecoded`), its caps refused among that:
    /// it is played again, decoded by the processor, and the journal is
    /// told. The callers pass the decoder's failures alone; a camera that
    /// fails elsewhere is the camera's failure.
    fn decoded_again(&self, error: &dyn std::error::Error) -> bool {
        let imp = self.imp();
        let listed = self
            .current()
            .filter(|_| imp.decoding.take() == Some(Unit::Graphics))
            .and_then(|key| self.listed(&key));
        let Some(listed) = listed else {
            return false;
        };
        journal::failed(
            Priority::Notice,
            "the graphics processor's decoder of JPEG failed before the first frame; the processor decodes this camera",
            error,
        );
        imp.decoded_by_processor
            .borrow_mut()
            .insert(listed.camera.key.clone());
        self.show_camera(&listed);
        true
    }

    /// Closes the camera shown, if any, and forgets it.
    fn close_camera(&self) {
        self.stop_camera();
        self.imp().current.replace(None);
    }

    /// The first frame of the camera of `key` is drawn: it streams, and is
    /// the last camera used.
    fn first_frame(&self, key: &str) {
        // A frame is drawn once one has taken the way to the sink: an
        // invalidation of the paintable before -- one of its own -- is not
        // the first frame, and the window waits on.
        let Some(path) = self.path() else {
            return;
        };
        let imp = self.imp();
        self.forget_first_frame();
        imp.decoding.set(None);
        // The way the frames take is said once, as the first is shown.
        journal::say(pipeline::priority(&path), &path.said());
        imp.failed.replace(None);
        let _ = self.settings().set_string(keys::LAST_CAMERA, key);
        self.happen(Event::Streaming);
    }

    /// Stops waiting for the first frame, where the window waits.
    fn forget_first_frame(&self) {
        if let Some((paintable, handler)) = self.imp().first_frame.take() {
            paintable.disconnect(handler);
        }
    }

    /// Stops the camera shown, if any -- a video it records is finished
    /// first -- and keeps its key: the camera the switch moves on from
    /// where it failed.
    fn stop_camera(&self) {
        let imp = self.imp();
        self.forget_first_frame();
        if let Some(pipeline) = imp.pipeline.take() {
            pipeline.retire();
        }
        if let Some(ticking) = imp.ticking.take() {
            ticking.remove();
        }
        imp.viewfinder.set_paintable(gtk::gdk::Paintable::NONE);
    }

    /// The shutter: a picture, or a video started or stopped, by the mode.
    pub fn shutter(&self) {
        let command = match (self.mode(), self.state()) {
            (_, State::Recording) => Command::StopRecording,
            (Mode::Picture, _) => Command::TakePicture,
            (Mode::Video, _) => Command::StartRecording,
        };
        let pipeline = self
            .pipeline()
            .filter(|_| capture::allows(self.state(), self.mode(), command));
        if let Some(pipeline) = pipeline {
            match command {
                Command::TakePicture => self.photograph(&pipeline),
                Command::StartRecording => self.record(&pipeline),
                _ => {
                    pipeline.stop_recording();
                    self.happen(Event::Command(Command::StopRecording));
                }
            }
        }
    }

    /// Takes a picture.
    fn photograph(&self, pipeline: &Rc<Pipeline>) {
        let taken = self.captured(Kind::Picture, messages::PICTURE_FAILED, |path| {
            pipeline.photograph(path)
        });
        if taken {
            self.happen(Event::Command(Command::TakePicture));
            // The flash, upstream's: white fading out over 400 ms.
            let flash = &*self.imp().flash;
            adw::TimedAnimation::new(
                flash,
                1.0,
                0.0,
                400,
                adw::PropertyAnimationTarget::new(flash, "opacity"),
            )
            .play();
        }
    }

    /// Starts a capture of `kind` with `start` on a file reserved for it:
    /// whether it started. Where it did not, `message` is said, and the
    /// file given back.
    fn captured(
        &self,
        kind: Kind,
        message: atomos_gettext::Message,
        start: impl FnOnce(&std::path::Path) -> Result<(), crate::pipeline::Error>,
    ) -> bool {
        let path = match self.reserved(kind) {
            Ok(path) => path,
            Err(error) => {
                self.capture_failed(message, &atomos_error::said(&error));
                return false;
            }
        };
        match start(&path) {
            Ok(()) => true,
            Err(error) => {
                places::released(&path);
                self.capture_failed(message, &atomos_error::said(&error));
                false
            }
        }
    }

    /// Starts a video.
    fn record(&self, pipeline: &Rc<Pipeline>) {
        let imp = self.imp();
        let processors = std::thread::available_parallelism().map_or(1, |processors| {
            u32::try_from(processors.get()).unwrap_or(u32::MAX)
        });
        let video = profile::video(pipeline.choice(), processors);
        let microphone = imp.devices.get().microphone;
        let started = self.captured(Kind::Video, messages::VIDEO_FAILED, |path| {
            pipeline.record(path, microphone()?, &video)
        });
        if started {
            self.happen(Event::Command(Command::StartRecording));
            let tick = glib::timeout_add_seconds_local(
                1,
                glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    #[upgrade_or]
                    glib::ControlFlow::Break,
                    move || {
                        window.tick();
                        glib::ControlFlow::Continue
                    }
                ),
            );
            imp.ticking.replace(Some(tick));
            self.tick();
        }
    }

    /// The recording's time, as upstream writes it: minutes and seconds
    /// apart by U+2236 RATIO.
    fn tick(&self) {
        let seconds = self
            .pipeline()
            .and_then(|pipeline| pipeline.recorded())
            .map_or(0, gstreamer::ClockTime::seconds);
        self.imp().recording_label.set_label(&format!(
            "{}\u{2236}{:02}",
            seconds / 60,
            seconds % 60
        ));
    }

    /// A new file of `kind` in its directory, named by the time now.
    fn reserved(&self, kind: Kind) -> Result<PathBuf, Unreserved> {
        let template = translated(kind.message());
        let stamp = naming::stamp(&now().map_err(Unreserved::Clock)?);
        self.imp()
            .places
            .borrow()
            .reserved(kind, &template, &stamp)
            .map_err(Unreserved::Places)
    }

    /// A capture that failed: said to the journal and to the person.
    fn capture_failed(&self, message: atomos_gettext::Message, why: &str) {
        journal::say(Priority::Error, &format!("{}: {why}", message.identifier));
        self.imp()
            .toasts
            .add_toast(adw::Toast::new(&translated(message)));
    }

    /// What the pipeline says.
    fn pipeline_happened(&self, happened: Happened) {
        match happened {
            Happened::Photographed(_) | Happened::Recorded(_) => self.happen(Event::Written),
            Happened::Unphotographed(path, error) => {
                places::discarded(&path);
                self.capture_failed(messages::PICTURE_FAILED, &atomos_error::said(&error));
                self.happen(Event::Written);
            }
            Happened::Unrecorded(path, error) => {
                places::released(&path);
                self.capture_failed(messages::VIDEO_FAILED, &atomos_error::said(&error));
                self.happen(Event::Written);
            }
            Happened::Undecoded(error) if self.decoded_again(&error) => return,
            Happened::Failed(error) | Happened::Undecoded(error) => {
                journal::failed(Priority::Error, "the camera's stream failed", &error);
                self.imp().failed_page.set_description(None);
                self.imp().failed.replace(self.current());
                self.stop_camera();
                self.happen(Event::Failure);
            }
        }
        if self.imp().closing.get()
            && self
                .pipeline()
                .is_none_or(|pipeline| !pipeline.is_recording())
        {
            self.close();
        }
    }

    /// Shows the next camera.
    pub fn switch_camera(&self) {
        let allowed = capture::allows(self.state(), self.mode(), Command::SwitchCamera);
        let current = self.current().unwrap_or_default();
        let next = camera::following(&self.cameras(), &current)
            .filter(|_| allowed)
            .and_then(|camera| self.listed(&camera.key));
        if let Some(listed) = next {
            self.happen(Event::Command(Command::SwitchCamera));
            self.show_camera(&listed);
        }
    }

    /// Chooses the mode named `mode`: the action is enabled only where
    /// the state allows a change (`shown`), and the setting's schema takes
    /// only the modes it names.
    fn choose_mode(&self, mode: &str) {
        let _ = self.settings().set_string(keys::CAPTURE_MODE, mode);
    }

    /// Applies `event` to the state, and shows the state.
    fn happen(&self, event: Event) {
        let imp = self.imp();
        let state = capture::after(self.state(), self.mode(), event);
        imp.state.set(state);
        self.shown();
    }

    /// Shows the state: the page, the shutter, the controls.
    fn shown(&self) {
        let imp = self.imp();
        let (state, mode) = (self.state(), self.mode());
        let page = match state {
            State::Asking => "asking",
            State::Refused => "refused",
            State::Absent => "absent",
            State::Failed => "failed",
            _ => "camera",
        };
        imp.stack.set_visible_child_name(page);
        let recording = matches!(state, State::Recording | State::Finishing);
        let (icon, message) = match (mode, recording) {
            (_, true) => ("media-playback-stop-symbolic", messages::STOP_RECORDING),
            (Mode::Picture, false) => ("camera-photo-symbolic", messages::TAKE_PICTURE),
            (Mode::Video, false) => ("media-record-symbolic", messages::START_RECORDING),
        };
        let shutter = &*imp.shutter;
        shutter.set_icon_name(icon);
        let words = translated(message);
        shutter.set_tooltip_text(Some(&words));
        shutter.update_property(&[gtk::accessible::Property::Label(&words)]);
        if recording {
            shutter.add_css_class("recording");
        } else {
            shutter.remove_css_class("recording");
            if let Some(ticking) = imp.ticking.take() {
                ticking.remove();
            }
        }
        imp.recording_revealer
            .set_reveal_child(state == State::Recording);
        let command = if state == State::Recording {
            Command::StopRecording
        } else if mode == Mode::Picture {
            Command::TakePicture
        } else {
            Command::StartRecording
        };
        self.action_set_enabled("win.shutter", capture::allows(state, mode, command));
        let switchable =
            imp.cameras.borrow().len() > 1 && capture::allows(state, mode, Command::SwitchCamera);
        self.action_set_enabled("win.switch-camera", switchable);
        imp.switch_button
            .set_visible(imp.cameras.borrow().len() > 1);
        let changeable = capture::allows(state, mode, Command::ChangeMode);
        self.action_set_enabled("win.mode", changeable);
        imp.mode_toggles.set_sensitive(changeable);
    }

    /// Whether the window may close now: not while a recording is
    /// finished, which closes it when it is -- the pipeline ends it within
    /// [`crate::pipeline::FINISHING`].
    fn closing(&self) -> glib::Propagation {
        let imp = self.imp();
        let recording = self
            .pipeline()
            .is_some_and(|pipeline| pipeline.is_recording());
        if !recording {
            self.close_camera();
            // The provider, its watch and the remote go with the window.
            imp.provider_watch.take();
            if let Some(provider) = imp.provider.take() {
                provider.stop();
            }
            imp.remote.take();
            return glib::Propagation::Proceed;
        }
        if !imp.closing.replace(true) && self.state() == State::Recording {
            self.shutter();
        }
        glib::Propagation::Stop
    }
}

/// Names `button`'s inner toggle button by `button` itself, which the
/// template labels: GTK 4.18 makes the toggle an accessible of its own, the
/// one the focus is on, and names only the menu button around it (as the
/// Sound Recorder, the Calculator and the Clocks name theirs; the kit is
/// to do it once for every app, roadmap M22.91's note).
fn name_toggle(button: &gtk::MenuButton) {
    let mut child = button.first_child();
    while let Some(widget) = child {
        if widget.is::<gtk::ToggleButton>() {
            widget.update_relation(&[gtk::accessible::Relation::LabelledBy(&[button
                .upcast_ref::<gtk::Accessible>(
            )])]);
        }
        child = widget.next_sibling();
    }
}

/// Why no file could be reserved for a capture.
#[derive(Debug, thiserror::Error)]
enum Unreserved {
    /// The local time could not be read, which names the file.
    #[error("the local time could not be read")]
    Clock(#[source] glib::BoolError),
    /// The file or its directory could not be made.
    #[error("the capture's file could not be made")]
    Places(#[source] places::Error),
}

/// The local time now, as the model names files by it.
fn now() -> Result<Moment, glib::BoolError> {
    let now = glib::DateTime::now_local()?;
    Ok(Moment {
        year: now.year(),
        month: u8::try_from(now.month()).unwrap_or(1),
        day: u8::try_from(now.day_of_month()).unwrap_or(1),
        hour: u8::try_from(now.hour()).unwrap_or(0),
        minute: u8::try_from(now.minute()).unwrap_or(0),
        second: u8::try_from(now.second()).unwrap_or(0),
        microsecond: u32::try_from(now.microsecond()).unwrap_or(0),
    })
}
