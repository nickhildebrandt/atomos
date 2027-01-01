// SPDX-License-Identifier: GPL-3.0-or-later

//! The window: the viewfinder, the mode toggles, the gallery, the shutter
//! and the camera's switch, the countdown and the main menu, and the pages
//! where there is no camera to show (upstream's `Window` and `Camera`,
//! `src/widgets/window.rs` and `src/widgets/camera.rs`).
//!
//! The window asks the [`crate::portal`] for the camera after its first
//! frame, starts the device provider on the remote the portal opened on a
//! worker thread, and shows the camera the model chooses
//! ([`atomos_camera_model::camera::chosen`]): the one used last, else the
//! front one, else the first. Every step is an event of the model's states
//! ([`atomos_camera_model::capture`]), and what the window shows -- its
//! page, the shutter's look and which actions are enabled -- follows from
//! the state alone; each state it comes to it says in the journal
//! ([`State::said`]).
//!
//! The window is split by concern: this module follows the cameras and
//! shows the state; `capture` takes pictures and videos, after a
//! countdown where one is set, with the shutter's sound and the gallery;
//! `codes` reads QR codes in the code mode; `view` draws what lies over
//! the viewfinder and lists the cameras to choose from; `suspension`
//! stops the camera while the window is suspended.
//!
//! What upstream did not: a camera's mounting rotation is applied (#364);
//! a recording in progress when the window closes is finished before it
//! closes, within a bound (#314); a picture or a video never writes over a
//! file; and every failure reaches the journal whole and the person as a
//! toast or a page.

mod capture;
mod codes;
mod imp;
mod suspension;
mod view;

use std::os::fd::OwnedFd;
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_camera_model::capture::{self as states, Command, Event, Mode, State};
use atomos_camera_model::mode::Wanted;
use atomos_camera_model::path::{self, Drawing, Path};
use atomos_camera_model::{camera, mode, orientation};
use atomos_desktop_kit::inhibit::{Inhibitor, Reason};
use atomos_encoding::unit::Unit;
use atomos_journal::Priority;
use atomos_journal::message::camera::{
    CAMERA_CAMERAS_NOT_LISTED, CAMERA_DECODER_REPLACED, CAMERA_FAILED, CAMERA_FRAME_PATH,
    CAMERA_FRAMES_COUNTED, CAMERA_PORTAL_ABSENT, CAMERA_PORTAL_APPEARED, CAMERA_PORTAL_NOT_ASKED,
    CAMERA_WINDOW_STATE, Counted, said_frames,
};
use atomos_microphones::Microphones;
use atomos_system_clock::SystemClock;
use gstreamer::prelude::DeviceExt as _;
use gstreamer::prelude::*;

use crate::devices::{self, Devices, Listed};
use crate::messages::{self, translated};
use crate::modes;
use crate::pipeline::{self, Pipeline};
use crate::places::Places;
use crate::portal;
use crate::settings::keys;

glib::wrapper! {
    /// The Camera's window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl Window {
    /// A window of `application` keeping its choices in `settings`, writing
    /// to `places`, taking its cameras and microphone from `devices` and
    /// naming its captures by `clock`'s time in the machine's zone. It asks
    /// for the camera once [`Self::open`] is called.
    #[must_use]
    pub fn new(
        application: &adw::Application,
        settings: &gio::Settings,
        places: Places,
        devices: Devices,
        clock: SystemClock,
    ) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("settings", settings)
            .build();
        let imp = window.imp();
        imp.places.replace(places);
        imp.devices.set(devices);
        imp.clock.replace(imp::Clock(clock));
        settings
            .bind(keys::CAPTURE_MODE, &*imp.mode_toggles, "active-name")
            .build();
        settings
            .bind(keys::GUIDELINES, &*imp.guidelines, "visible")
            .get()
            .build();
        // The countdown's menu and the guidelines' key change the settings
        // themselves.
        atomos_desktop_kit::settings::action(&window, settings, keys::COUNTDOWN);
        atomos_desktop_kit::settings::action(&window, settings, keys::GUIDELINES);
        window.add_action(&window.camera_action());
        let changed = |key: &str, then: fn(&Self)| {
            settings.connect_changed(
                Some(key),
                glib::clone!(
                    #[weak]
                    window,
                    move |_, _| then(&window)
                ),
            );
        };
        changed(keys::CAPTURE_MODE, Self::mode_changed);
        changed(keys::MIRROR, Self::mirrored);
        window.connect_suspended_notify(|window| {
            window.suspension_changed(window.is_suspended());
        });
        window.add_controller(Self::shutter_keys());
        window.add_controller(window.shutter_releases());
        window.prepare_view();
        window.found_gallery();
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
        Mode::of(&self.settings().string(keys::CAPTURE_MODE))
    }

    /// The page shown: `asking`, `unserved`, `refused`, `absent`, `failed`
    /// or `camera`.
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

    /// The camera shown, with the device that makes its source.
    #[must_use]
    pub fn current_listed(&self) -> Option<Listed> {
        self.current().and_then(|key| self.listed(&key))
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
    /// The devices the window takes its cameras and microphones from.
    #[must_use]
    pub fn devices(&self) -> Devices {
        self.imp().devices.get()
    }

    /// Whether the screen is held on, as it is while the viewfinder shows
    /// a camera in a window that is not suspended.
    #[must_use]
    pub fn holds_the_screen(&self) -> bool {
        self.imp().viewing.borrow().is_some()
    }

    /// The sound server's microphones the window follows.
    #[must_use]
    pub fn microphones(&self) -> Microphones {
        self.imp().microphones.clone()
    }

    /// Asks the portal for the camera, and starts following the
    /// microphones, after the window's first frame. The window's first
    /// state, asking, is said in the journal as the asking begins -- it is
    /// no state the window comes to, so no change says it --, so that
    /// whoever reads the journal (the hardware harness answering the
    /// portal's dialog as the machine's person, `camera-path`) knows the
    /// asking from its start, not only once it is answered.
    pub fn open(&self) {
        self.imp().microphones.start(self.devices().microphones);
        let Some(connection) = self
            .application()
            .and_then(|application| application.dbus_connection())
        else {
            self.unreachable(&portal::Error::Disconnected);
            return;
        };
        atomos_journal::say(Priority::Info, &CAMERA_WINDOW_STATE, self.state().said());
        self.ask(&connection);
    }

    /// Asks the portal on `connection` for the camera.
    fn ask(&self, connection: &gio::DBusConnection) {
        portal::access(
            connection,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[strong]
                connection,
                move |answer| window.answered(&connection, answer)
            ),
        );
    }

    /// What the portal on `connection` answered.
    fn answered(&self, connection: &gio::DBusConnection, answer: portal::Answer) {
        match answer {
            Ok(remote) => self.start(remote),
            Err(portal::Error::Refused { .. }) => self.happen(Event::Denied),
            Err(error @ portal::Error::Unserved(_)) => self.unserved(connection, &error),
            Err(error) => self.unreachable(&error),
        }
    }

    /// The session bus on `connection` has no Camera portal: a state of
    /// the system, said once as a warning with its cause, and shown on a
    /// page of its own; the portal that comes on the bus is asked -- by a
    /// window still open: one closed while the bus was asked awaits none.
    fn unserved(&self, connection: &gio::DBusConnection, error: &portal::Error) {
        atomos_journal::say(
            error.priority(),
            &CAMERA_PORTAL_ABSENT,
            atomos_desktop_kit::journal::said(error),
        );
        self.happen(Event::Unserved);
        if !self.is_visible() {
            return;
        }
        let awaited = portal::appearance(
            connection,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[strong]
                connection,
                move || window.served(&connection)
            ),
        );
        self.imp().appearance.replace(Some(awaited));
    }

    /// A Camera portal came on the bus of `connection`: it is asked.
    fn served(&self, connection: &gio::DBusConnection) {
        self.imp().appearance.take();
        atomos_journal::say(
            Priority::Notice,
            &CAMERA_PORTAL_APPEARED,
            "a camera portal came on the session bus: it is asked for the camera",
        );
        self.happen(Event::Served);
        self.ask(connection);
    }

    /// The portal could not be asked: said, and the failure's page shown,
    /// its sentence the missing bus's where there is none to ask it on.
    fn unreachable(&self, error: &portal::Error) {
        atomos_journal::say(
            error.priority(),
            &CAMERA_PORTAL_NOT_ASKED,
            atomos_desktop_kit::journal::said(error),
        );
        self.imp()
            .failed_page
            .set_description(Some(&translated(match error {
                portal::Error::Disconnected => messages::NO_SESSION_BUS,
                _ => messages::PORTAL_FAILED,
            })));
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
                    // Said to the journal alone, GLib's text withheld.
                    let started = atomos_gstreamer::started()
                        .map_err(|error| atomos_desktop_kit::journal::said(&error))
                        .and_then(|()| {
                            devices::started(devices, &remote)
                                .map_err(|error| atomos_desktop_kit::journal::said(&error))
                        });
                    (started, remote)
                })
                .await;
                match started {
                    Ok((Ok(provider), remote)) => window.follow(provider, remote),
                    Ok((Err(why), _)) => {
                        atomos_journal::say(
                            Priority::Error,
                            &CAMERA_CAMERAS_NOT_LISTED,
                            format_args!("the cameras could not be listed: {why}"),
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
                atomos_journal::say(
                    Priority::Error,
                    &CAMERA_CAMERAS_NOT_LISTED,
                    format_args!(
                        "the cameras cannot be followed: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                provider.stop();
                self.happen(Event::Failure);
                return;
            }
        };
        imp.provider_watch.replace(Some(watch));
        imp.remote.replace(Some(remote));
        imp.cameras.replace(devices::cameras(&provider));
        imp.provider.replace(Some(provider));
        self.cameras_listed();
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
        self.cameras_listed();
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
        self.camera_chosen();
        if let Err(error) = self.play(listed) {
            // Only the decoder's own failure is left to another decoder: a
            // camera that fails otherwise fails with any.
            if matches!(error, pipeline::Error::Decoding(_)) && self.decoded_again(&error) {
                return;
            }
            atomos_journal::say(
                Priority::Error,
                &CAMERA_FAILED,
                format_args!(
                    "the camera could not be shown: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            imp.failed.replace(Some(listed.camera.key.clone()));
            self.stop_camera();
            self.happen(Event::Failure);
        }
    }

    /// Plays `listed` in the viewfinder, in the mode the person chose for
    /// it where it still offers it.
    fn play(&self, listed: &Listed) -> Result<(), crate::pipeline::Error> {
        let imp = self.imp();
        // Who decodes is known once the pipeline is built: a failure before
        // it is no decoder's.
        imp.decoding.set(None);
        let offers = listed
            .device
            .caps()
            .map_or_default(|caps| modes::offers(&caps));
        let wanted = self.wanted(&listed.camera.key);
        let choice =
            mode::preferred(&offers, wanted.as_ref()).ok_or(crate::pipeline::Error::NoMode)?;
        let decoder = pipeline::decoder(&choice, &self.decoders(&listed.camera.key));
        let source = listed.device.create_element(None)?;
        // The stream says what it is, by which the session manager finds
        // it the camera; a source that cannot say it is not played.
        devices::declared(&source)?;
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
        let mirror = self.settings().boolean(keys::MIRROR);
        pipeline::orient(&paintable, orientation::viewfinder(&listed.camera, mirror))?;
        imp.pipeline.replace(Some(pipeline.clone()));
        pipeline.play();
        Ok(())
    }

    /// Turns the viewfinder of the camera shown as its mounting, and the
    /// person's mirror setting now, say: a transform of the paintable's
    /// drawing ([`pipeline::orient`]), so that the frames still reach the
    /// screen untouched.
    fn mirrored(&self) {
        let mirror = self.settings().boolean(keys::MIRROR);
        let shown = self.pipeline().zip(self.current_listed());
        if let Some((pipeline, listed)) = shown {
            let turned = orientation::viewfinder(&listed.camera, mirror);
            // The paintable is the one [`Self::play`] turned before the
            // camera played, which a refusal would have failed: it has the
            // orientation, and every turn of it.
            let _ = pipeline::orient(&pipeline.paintable(), turned);
        }
    }

    /// The mode the person chose for the camera of `key` while the window
    /// is open; none for the automatic mode.
    #[must_use]
    pub fn wanted(&self, key: &str) -> Option<Wanted> {
        self.imp().wanted.borrow().get(key).copied()
    }

    /// Holds the camera of `key` to `wanted` while the window is open, or
    /// to the automatic mode where it is none. Every mode the camera offers
    /// is offered in the preferences; none is kept beyond the window (the
    /// coordinator on archreview-r31, 2026-12-23: no setting without a
    /// person's need, decision D-20261223-0251-3).
    pub fn want(&self, key: &str, wanted: Option<Wanted>) {
        {
            let mut chosen = self.imp().wanted.borrow_mut();
            match wanted {
                Some(wanted) => chosen.insert(key.to_owned(), wanted),
                None => chosen.remove(key),
            };
        }
        self.modes_changed();
    }

    /// The person chose another mode for a camera: the camera shown opens
    /// again in it where it could be switched -- nothing is being
    /// captured, and one still opening opens again in the new mode; else
    /// it keeps its mode until it next opens.
    fn modes_changed(&self) {
        let allowed = states::allows(self.state(), self.mode(), Command::SwitchCamera);
        if let Some(listed) = self.current_listed().filter(|_| allowed) {
            self.happen(Event::Command(Command::SwitchCamera));
            self.show_camera(&listed);
        }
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
    fn decoded_again(&self, error: &(dyn std::error::Error + 'static)) -> bool {
        let imp = self.imp();
        let listed = self
            .current()
            .filter(|_| imp.decoding.take() == Some(Unit::Graphics))
            .and_then(|key| self.listed(&key));
        let Some(listed) = listed else {
            return false;
        };
        atomos_journal::say(
            Priority::Notice,
            &CAMERA_DECODER_REPLACED,
            format_args!(
                "the graphics processor's decoder of JPEG failed before the first frame; the processor decodes this camera: {}",
                atomos_desktop_kit::journal::said(error)
            ),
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
        let shown = self.pipeline().and_then(|pipeline| {
            let path = pipeline.path(self.drawing())?;
            Some((pipeline, path))
        });
        let Some((pipeline, path)) = shown else {
            return;
        };
        let imp = self.imp();
        self.forget_first_frame();
        imp.decoding.set(None);
        // The way the frames take is said once, as the first is shown.
        atomos_journal::say(pipeline::priority(&path), &CAMERA_FRAME_PATH, path.said());
        imp.failed.replace(None);
        let _ = self.settings().set_string(keys::LAST_CAMERA, key);
        // From its first frame on, a camera that stops sending frames
        // fails, and the window says so.
        pipeline.detect_stalls();
        self.happen(Event::Streaming);
        self.read_codes();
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
        self.stop_counting();
        if let Some(pipeline) = imp.pipeline.take() {
            pipeline.retire();
        }
        if let Some(ticking) = imp.ticking.take() {
            ticking.remove();
        }
        imp.viewfinder.set_paintable(gtk::gdk::Paintable::NONE);
    }

    /// Shows the next camera.
    pub fn switch_camera(&self) {
        let current = self.current().unwrap_or_default();
        let next = camera::following(&self.cameras(), &current).map(|camera| camera.key.clone());
        if let Some(key) = next {
            self.choose_camera(&key);
        }
    }

    /// Shows the camera of `key`, where the state allows a switch and it
    /// is listed.
    pub fn choose_camera(&self, key: &str) {
        let allowed = states::allows(self.state(), self.mode(), Command::SwitchCamera);
        let chosen = self.listed(key).filter(|_| allowed);
        if let Some(listed) = chosen {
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

    /// The mode changed: codes are read in the code mode alone, and the
    /// controls follow. The frames the camera sent the viewfinder so far
    /// are said ([`CAMERA_FRAMES_COUNTED`]), so that a reader of the
    /// journal -- the hardware harness's `camera-path`, which changes the
    /// mode as a person does -- holds them against the frames the screen
    /// showed.
    fn mode_changed(&self) {
        if let Some(pipeline) = self.pipeline() {
            atomos_journal::say(
                Priority::Info,
                &CAMERA_FRAMES_COUNTED,
                said_frames(Counted::Viewed {
                    sent: pipeline.received(),
                }),
            );
        }
        self.read_codes();
        self.shown();
    }

    /// Applies `event` to the state, says the state it comes to in the
    /// journal, and shows the state.
    fn happen(&self, event: Event) {
        let imp = self.imp();
        let before = self.state();
        let state = states::after(before, self.mode(), event);
        imp.state.set(state);
        if state != before {
            atomos_journal::say(Priority::Info, &CAMERA_WINDOW_STATE, state.said());
        }
        self.rested();
        self.shown();
    }

    /// Shows the state: the page, the shutter, the controls, and what the
    /// session is held off from.
    fn shown(&self) {
        let imp = self.imp();
        let (state, mode) = (self.state(), self.mode());
        let page = match state {
            State::Asking => "asking",
            State::Unserved => "unserved",
            State::Refused => "refused",
            State::Absent => "absent",
            State::Failed => "failed",
            _ => "camera",
        };
        imp.stack.set_visible_child_name(page);
        // A code's sheet belongs to the camera shown: where none is, it
        // closes, and its code is forgotten, so that nothing copies or
        // opens what a camera gone read.
        if page != "camera" {
            self.forget_code();
        }
        self.shown_shutter(state, mode);
        imp.recording_revealer
            .set_reveal_child(state == State::Recording);
        imp.countdown_label.set_visible(state == State::Counting);
        let switchable = states::allows(state, mode, Command::SwitchCamera);
        let cameras = imp.cameras.borrow().len();
        self.action_set_enabled("win.switch-camera", cameras > 1 && switchable);
        self.action_set_enabled("win.camera", switchable);
        imp.switch_button.set_visible(cameras == 2);
        imp.camera_button.set_visible(cameras > 2);
        let changeable = states::allows(state, mode, Command::ChangeMode);
        self.action_set_enabled("win.mode", changeable);
        imp.mode_toggles.set_sensitive(changeable);
        imp.countdown_button.set_visible(mode != Mode::Code);
        self.action_set_enabled("win.gallery", imp.gallery.borrow().is_some());
        self.held(state);
    }

    /// The shutter's look and whether it takes a command, by the state.
    fn shown_shutter(&self, state: State, mode: Mode) {
        let imp = self.imp();
        let recording = matches!(state, State::Recording | State::Finishing);
        let (icon, message) = match (state, mode, recording) {
            (State::Counting, _, _) => ("process-stop-symbolic", messages::CANCEL_COUNTDOWN),
            (_, _, true) => ("media-playback-stop-symbolic", messages::STOP_RECORDING),
            (_, Mode::Video, false) => ("media-record-symbolic", messages::START_RECORDING),
            (_, Mode::Picture | Mode::Code, false) => {
                ("camera-photo-symbolic", messages::TAKE_PICTURE)
            }
        };
        let shutter = &*imp.shutter;
        shutter.set_icon_name(icon);
        let words = translated(message);
        shutter.set_tooltip_text(Some(&words));
        shutter.update_property(&[gtk::accessible::Property::Label(&words)]);
        shutter.set_visible(mode != Mode::Code);
        if recording {
            shutter.add_css_class("recording");
        } else {
            shutter.remove_css_class("recording");
            if let Some(ticking) = imp.ticking.take() {
                ticking.remove();
            }
        }
        let command = match (state, mode) {
            (State::Counting, _) => Command::Cancel,
            (State::Recording, _) => Command::StopRecording,
            (_, Mode::Video) => Command::StartRecording,
            (_, Mode::Picture | Mode::Code) => Command::TakePicture,
        };
        self.action_set_enabled("win.shutter", states::allows(state, mode, command));
    }

    /// Holds the screen on while the viewfinder shows a camera in a window
    /// that is not suspended (upstream 51, `src/widgets/camera.rs:585`),
    /// and the session's end and sleep off while a video is recorded,
    /// through the kit's one way ([`atomos_desktop_kit::inhibit`]); lets
    /// each go as its reason ends.
    fn held(&self, state: State) {
        let imp = self.imp();
        let showing = matches!(
            state,
            State::Viewing
                | State::Counting
                | State::Photographing
                | State::Recording
                | State::Finishing
        ) && !imp.suspended.get();
        let recording = matches!(state, State::Recording | State::Finishing);
        let hold = |held: &std::cell::RefCell<Option<Inhibitor>>,
                    wanted: bool,
                    reason,
                    why: atomos_gettext::Message| {
            if !wanted {
                held.take();
            } else if held.borrow().is_none()
                && let Some(application) = self.application()
            {
                held.replace(Some(Inhibitor::hold(
                    &application,
                    Some(self),
                    reason,
                    &translated(why),
                )));
            }
        };
        hold(&imp.viewing, showing, Reason::Playing, messages::SHOWING);
        hold(
            &imp.recording,
            recording,
            Reason::Writing,
            messages::RECORDING,
        );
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
            imp.viewing.take();
            imp.recording.take();
            imp.sound.take();
            imp.microphones.stop();
            // The portal awaited, the provider, its watch and the remote go
            // with the window: a portal that comes later asks for nothing.
            imp.appearance.take();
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
