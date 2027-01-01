// SPDX-License-Identifier: GPL-3.0-or-later

//! Pictures and videos: the shutter, the countdown before it, the files a
//! capture writes, the shutter's sound and the gallery the last capture
//! opens in (upstream's `src/widgets/window.rs`, `camera.rs` and
//! `shutter_button.rs`).
//!
//! The countdown defers the shutter's command (the model's
//! [`Command::Count`]): the seconds still to go are shown over the
//! viewfinder, the shutter pressed again cancels it, and once it elapsed
//! the command the mode gives is given. A picture is taken in the format
//! the person chose at the quality step they chose, a video by the first
//! row of the catalogue of encodings' table the machine has and plays --
//! the codec the person chose first ([`recording::encoders`]) -- at the
//! steps they chose, said in the journal as it starts, with the chosen microphone's sound where the person records
//! sound.

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_camera_model::capture::{self as states, Command, Event, Mode, State};
use atomos_camera_model::countdown::{self, Countdown};
use atomos_camera_model::naming::{self, Kind, Moment};
use atomos_camera_model::thumbnail;
use atomos_encoding::codec::SoundCodec;
use atomos_encoding::recording::{self, Chosen, Recording};
use atomos_encoding::step;
use atomos_journal::Priority;
use atomos_journal::message::camera::{
    CAMERA_CAPTURE_FAILED, CAMERA_FAILED, CAMERA_NOT_HANDED_ON, CAMERA_SHUTTER_SOUND_NOT_PLAYED,
    CAMERA_VIDEO_ENCODER_CHOSEN, CAMERA_VIDEO_ENCODER_FAILED,
};
use gtk::graphene;

use super::Window;
use crate::gallery::{self, Capture};
use crate::messages::{self, filled, translated};
use crate::pipeline::{self, Happened, Pipeline};
use crate::places;
use crate::settings::{self, keys};
use crate::sound::Sound;

/// How often a countdown's seconds are looked at: often enough that each
/// shows within a tenth of a second of its time.
const COUNTDOWN_TICK: Duration = Duration::from_millis(100);

impl Window {
    /// The shutter: a countdown started or cancelled, a picture, or a
    /// video started or stopped, by the mode, the state and the countdown
    /// set.
    pub fn shutter(&self) {
        let (state, mode) = (self.state(), self.mode());
        if state == State::Counting {
            self.stop_counting();
            self.happen(Event::Command(Command::Cancel));
            return;
        }
        let countdown = self.countdown();
        let counts = countdown != Countdown::Off && states::allows(state, mode, Command::Count);
        if counts {
            self.count(countdown);
        } else {
            self.give();
        }
    }

    /// The shutter's keys, [`keys::SHUTTER`], each its own shortcut, taken
    /// by the window before any widget sees them, as an application's keys
    /// are, and passed on where [`Self::shutter_pressed`] does not take
    /// them.
    ///
    /// [`keys::SHUTTER`]: crate::keys::SHUTTER
    pub(super) fn shutter_keys() -> gtk::ShortcutController {
        let controller = gtk::ShortcutController::new();
        controller.set_propagation_phase(gtk::PropagationPhase::Capture);
        for &key in crate::keys::SHUTTER.keys {
            let action = gtk::CallbackAction::new(move |widget, _| {
                glib::Propagation::from(
                    widget
                        .downcast_ref::<Self>()
                        .is_some_and(|window| window.shutter_pressed(key)),
                )
            });
            controller.add_shortcut(gtk::Shortcut::new(
                gtk::ShortcutTrigger::parse_string(key),
                Some(action),
            ));
        }
        controller
    }

    /// The shutter's `key` pressed, one of [`keys::SHUTTER`]'s: the
    /// shutter, where it takes a command now; whether it did, so that a key
    /// it does not take goes on to the focused widget. A dialog's keys are
    /// the dialog's, and a control the person moved to by the keyboard
    /// takes Space, the key that presses it.
    ///
    /// [`keys::SHUTTER`]: crate::keys::SHUTTER
    ///
    /// A key held down repeats its press: each repetition is taken, or
    /// passed on, as its first press was, and gives the shutter nothing
    /// more -- a countdown just started is not cancelled, nor a recording
    /// just started stopped -- until the key is released
    /// ([`Self::shutter_released`]).
    #[must_use]
    pub fn shutter_pressed(&self, key: &'static str) -> bool {
        let held = self.imp().held_keys.borrow().get(key).copied();
        if let Some(taken) = held {
            return taken;
        }
        let taken = self.shutter_taken(key);
        self.imp().held_keys.borrow_mut().insert(key, taken);
        taken
    }

    /// The shutter's key `keyval` released, or every key where the window
    /// is no longer active, which hears no release: the next press is a
    /// new one.
    pub fn shutter_released(&self, keyval: Option<gtk::gdk::Key>) {
        let mut held = self.imp().held_keys.borrow_mut();
        match keyval.and_then(|keyval| keyval.to_lower().name()) {
            Some(name) => held.retain(|key, _| *key != name.as_str()),
            None => held.clear(),
        }
    }

    /// The releases of the shutter's keys, and the window's activity, that
    /// end a key held down: a controller named `shutter-releases`, beside
    /// the ones GTK gives a window.
    pub(super) fn shutter_releases(&self) -> gtk::EventControllerKey {
        let releases = gtk::EventControllerKey::builder()
            .name("shutter-releases")
            .propagation_phase(gtk::PropagationPhase::Capture)
            .build();
        releases.connect_key_released(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, keyval, _, _| window.shutter_released(Some(keyval))
        ));
        self.connect_is_active_notify(|window| window.shutter_released(None));
        releases
    }

    /// The first press of the shutter's `key`: whether the shutter took it.
    fn shutter_taken(&self, key: &str) -> bool {
        let shutter = &*self.imp().shutter;
        let presses = key == "space";
        let elsewhere = gtk::prelude::GtkWindowExt::focus(self).is_some_and(|focus| {
            focus.ancestor(adw::Dialog::static_type()).is_some()
                || (presses
                    && self.gets_focus_visible()
                    && &focus != shutter.upcast_ref::<gtk::Widget>())
        });
        if elsewhere || !shutter.get_visible() || !shutter.is_sensitive() {
            return false;
        }
        self.shutter();
        true
    }

    /// The countdown the settings set.
    #[must_use]
    pub fn countdown(&self) -> Countdown {
        Countdown::of(&self.settings().string(keys::COUNTDOWN))
    }

    /// Gives the shutter's command: a picture, or a video started or
    /// stopped.
    fn give(&self) {
        let command = match (self.mode(), self.state()) {
            (_, State::Recording) => Command::StopRecording,
            (Mode::Video, _) => Command::StartRecording,
            (Mode::Picture | Mode::Code, _) => Command::TakePicture,
        };
        let pipeline = self
            .pipeline()
            .filter(|_| states::allows(self.state(), self.mode(), command));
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

    /// Starts `countdown`: its seconds shown over the viewfinder, and the
    /// command given once it elapsed.
    fn count(&self, countdown: Countdown) {
        self.happen(Event::Command(Command::Count));
        let began = Instant::now();
        self.counted(countdown, began);
        let tick = glib::timeout_add_local(
            COUNTDOWN_TICK,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[upgrade_or]
                glib::ControlFlow::Break,
                move || window.counted(countdown, began)
            ),
        );
        self.imp().counting.replace(Some(tick));
    }

    /// Shows the seconds `countdown` begun at `began` has still to go, and
    /// gives the shutter's command once none are left.
    fn counted(&self, countdown: Countdown, began: Instant) -> glib::ControlFlow {
        let left = countdown::remaining(countdown, began.elapsed());
        self.imp().countdown_label.set_label(&left.to_string());
        if left > 0 {
            return glib::ControlFlow::Continue;
        }
        // The source ends by its own answer: it is forgotten, not removed.
        self.imp().counting.take();
        self.happen(Event::Elapsed);
        self.give();
        glib::ControlFlow::Break
    }

    /// Stops a countdown that runs, without its command.
    pub(super) fn stop_counting(&self) {
        if let Some(tick) = self.imp().counting.take() {
            tick.remove();
        }
    }

    /// Takes a picture.
    fn photograph(&self, pipeline: &Rc<Pipeline>) {
        let settings = self.settings();
        let format = settings::picture_format(&settings);
        let step = settings::step(&settings, step::Kind::Picture);
        let taken = self.captured(
            Kind::Picture,
            format.extension(),
            messages::PICTURE_FAILED,
            |path| pipeline.photograph(path, format, step),
        );
        if taken {
            self.happen(Event::Command(Command::TakePicture));
            self.sound_the_shutter();
            // The flash: white, faded out by the kit (R20.6's fade out).
            let imp = self.imp();
            imp.flashing
                .get_or_init(|| atomos_desktop_kit::motion::FadeOut::new(&*imp.flash))
                .play();
        }
    }

    /// Plays the shutter's sound, where the person keeps it on; a sound
    /// that cannot be played is said in the journal alone.
    fn sound_the_shutter(&self) {
        if !self.settings().boolean(keys::SHUTTER_SOUND) {
            return;
        }
        match Sound::shutter(self.devices().speaker) {
            Ok(sound) => {
                self.imp().sound.replace(Some(sound));
            }
            Err(error) => {
                atomos_journal::say(
                    Priority::Warning,
                    &CAMERA_SHUTTER_SOUND_NOT_PLAYED,
                    atomos_desktop_kit::journal::said(&error),
                );
            }
        }
    }

    /// The shutter's sound, while it plays.
    #[must_use]
    pub fn sounds(&self) -> bool {
        self.imp()
            .sound
            .borrow()
            .as_ref()
            .is_some_and(Sound::is_playing)
    }

    /// Starts a capture of `kind` in a format of `extension` with `start`
    /// on a file reserved for it: whether it started. Where it did not,
    /// `message` is said, and the file given back. The thumbnail of the
    /// viewfinder's frame as it starts is kept for the gallery.
    fn captured(
        &self,
        kind: Kind,
        extension: &str,
        message: atomos_gettext::Message,
        start: impl FnOnce(&Path) -> Result<(), crate::pipeline::Error>,
    ) -> bool {
        let path = match self.reserved(kind, extension) {
            Ok(path) => path,
            Err(error) => {
                self.capture_failed(message, &error);
                return false;
            }
        };
        match start(&path) {
            Ok(()) => {
                let thumbnail = self.thumbnail();
                self.imp().thumbnail.replace(thumbnail);
                true
            }
            Err(error) => {
                places::released(&path);
                self.capture_failed(message, &error);
                false
            }
        }
    }

    /// Starts a video by the first encoder of the catalogue's table the
    /// machine has and plays, the others kept to be tried in turn
    /// ([`recording::encoders`]), the codec the person chose first; an
    /// encoder that gave way while the window is open is passed over.
    fn record(&self, pipeline: &Rc<Pipeline>) {
        // The graphics processor's rows need its post-processor to turn a
        // turned camera's frames; where it cannot, they are passed over.
        let turns = pipeline::turns_on_card(pipeline.orientation());
        let present = |element: &str| pipeline::recordable(element, turns);
        let wanted = settings::video_codec(&self.settings());
        let given_way = self.imp().given_way.borrow().clone();
        self.record_with(
            pipeline,
            recording::encoders(present, pipeline::plays, wanted)
                .into_iter()
                .filter(|chosen| !given_way.contains(&chosen.row))
                .collect(),
        );
    }

    /// Starts a video with `pipeline` by the first of `encoders`, the rest
    /// tried in turn where one fails before anything reached its file
    /// ([`Happened::Unstarted`]); where `encoders` is empty, the machine has
    /// no encoder, and the person is told.
    pub fn record_with(&self, pipeline: &Rc<Pipeline>, encoders: Vec<Chosen>) {
        let imp = self.imp();
        if self.started_by(pipeline, encoders) {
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

    /// Starts the video's branch by the first of `encoders`, all of them
    /// kept for a failure before its first frame: whether it started.
    /// Where it did not, the person is told.
    fn started_by(&self, pipeline: &Rc<Pipeline>, encoders: Vec<Chosen>) -> bool {
        let imp = self.imp();
        let Some(&chosen) = encoders.first() else {
            let error = pipeline::Error::NoEncoder;
            self.capture_failed(messages::VIDEO_FAILED, &error);
            return false;
        };
        imp.untried.replace(encoders);
        let processors = std::thread::available_parallelism().map_or(1, |processors| {
            u32::try_from(processors.get()).unwrap_or(u32::MAX)
        });
        let sound_codec = chosen
            .row
            .sound(gstreamer::ElementFactory::find(SoundCodec::Aac.encoder()).is_some());
        let settings = self.settings();
        let sound = settings.boolean(keys::RECORD_SOUND);
        atomos_journal::say(
            if chosen.plays {
                Priority::Info
            } else {
                Priority::Warning
            },
            &CAMERA_VIDEO_ENCODER_CHOSEN,
            chosen.said(sound.then_some(sound_codec)),
        );
        let steps = (
            settings::step(&settings, step::Kind::Video),
            settings::step(&settings, step::Kind::Sound),
        );
        let frames = pipeline.choice().frames();
        let video = Recording::new(chosen.row, sound_codec, steps, &frames, processors);
        let devices = self.devices();
        // The chosen microphone where it is connected, else the default,
        // said in a toast: a video is never lost to a microphone unplugged
        // since it was chosen.
        let (chosen, description) = settings::microphone(&self.settings());
        let captured = imp.microphones.capture(&chosen);
        if sound && captured.missing {
            self.toast(&filled(messages::MICROPHONE_MISSING, &[&description]));
        }
        let device = captured.device.as_deref();
        self.captured(
            Kind::Video,
            video.row.format().extension(),
            messages::VIDEO_FAILED,
            |path| {
                let microphone = if sound {
                    Some((devices.microphone)(device)?)
                } else {
                    None
                };
                pipeline.record(path, microphone, &video)
            },
        )
    }

    /// A video its encoder failed before anything reached its file:
    /// recorded again by the next encoder where one is left and the window
    /// is not closing, said in the journal with why the one before failed
    /// -- GStreamer's error by its code's name, as its text names the
    /// capture's file (CONTRIBUTING §12d) --; else failed, said to the
    /// person. An encoder that was handed no frame (`untaken`,
    /// [`Happened::Untaken`]) is passed over while the window is open; one
    /// that failed for another reason -- its microphone's, say, which the
    /// branch holds too -- is tried again with the next video.
    fn unstarted(&self, error: &(dyn std::error::Error + 'static), untaken: bool) {
        let imp = self.imp();
        let mut untried = imp.untried.take();
        let failed = (!untried.is_empty()).then(|| untried.remove(0));
        if let Some(failed) = failed.filter(|_| untaken) {
            imp.given_way.borrow_mut().push(failed.row);
        }
        let pipeline = self.pipeline().filter(|_| !imp.closing.get());
        if let (Some(failed), Some(next), Some(pipeline)) = (failed, untried.first(), pipeline) {
            atomos_journal::say(
                Priority::Warning,
                &CAMERA_VIDEO_ENCODER_FAILED,
                failed.failed(&atomos_desktop_kit::journal::said(error), next),
            );
            if !self.started_by(&pipeline, untried) {
                self.happen(Event::Written);
            }
            return;
        }
        self.capture_failed(messages::VIDEO_FAILED, error);
        self.happen(Event::Written);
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

    /// A new file of `kind` in a format of `extension` in its directory,
    /// named by the time now.
    fn reserved(&self, kind: Kind, extension: &str) -> Result<PathBuf, Unreserved> {
        let template = translated(kind.message());
        let stamp = naming::stamp(&now().map_err(Unreserved::Clock)?);
        self.imp()
            .places
            .borrow()
            .reserved(kind, extension, &template, &stamp)
            .map_err(Unreserved::Places)
    }

    /// A capture that failed for `error`: said to the journal, by the
    /// message's identifier and the error with every cause under it -- an
    /// error of GStreamer's by its code's name, as its text names the
    /// capture's file (CONTRIBUTING §12d) -- and to the person.
    pub(super) fn capture_failed(
        &self,
        message: atomos_gettext::Message,
        error: &(dyn std::error::Error + 'static),
    ) {
        atomos_journal::say(
            Priority::Error,
            &CAMERA_CAPTURE_FAILED,
            format_args!(
                "{}: {}",
                message.identifier,
                atomos_desktop_kit::journal::said(error)
            ),
        );
        self.toast(&translated(message));
    }

    /// Says `words` to the person, in a toast.
    pub(super) fn toast(&self, words: &str) {
        // Plain text: a microphone's description is not markup.
        let toast = adw::Toast::builder().title(words).use_markup(false).build();
        self.imp().toasts.add_toast(toast);
    }

    /// What the pipeline says.
    pub(super) fn pipeline_happened(&self, happened: Happened) {
        match happened {
            Happened::Photographed(capture) | Happened::Recorded(capture) => {
                self.written(capture);
                self.happen(Event::Written);
            }
            Happened::Unphotographed(path, error) => {
                places::discarded(&path);
                self.capture_failed(messages::PICTURE_FAILED, &error);
                self.happen(Event::Written);
            }
            Happened::Unstarted(path, error) => {
                places::released(&path);
                self.unstarted(&error, false);
            }
            Happened::Untaken(path, error) => {
                // Its file holds no picture, whatever its muxer wrote of
                // the header or the sound: it goes whole.
                places::discarded(&path);
                self.unstarted(&error, true);
            }
            Happened::Unrecorded(path, error) => {
                places::released(&path);
                self.capture_failed(messages::VIDEO_FAILED, &error);
                self.happen(Event::Written);
            }
            Happened::Code(read) => self.code_read(&read),
            Happened::Undecoded(error) if self.decoded_again(&error) => return,
            Happened::Failed(error) => self.stream_failed(&error),
            Happened::Undecoded(error) => self.stream_failed(&error),
        }
        if self.imp().closing.get()
            && self
                .pipeline()
                .is_none_or(|pipeline| !pipeline.is_recording())
        {
            self.close();
        }
    }

    /// The camera's stream failed for `error`: said to the journal, and
    /// the window shows the camera as failed.
    fn stream_failed(&self, error: &(dyn std::error::Error + 'static)) {
        atomos_journal::say(
            Priority::Error,
            &CAMERA_FAILED,
            format_args!(
                "the camera's stream failed: {}",
                atomos_desktop_kit::journal::said(error)
            ),
        );
        self.imp().failed_page.set_description(None);
        self.imp().failed.replace(self.current());
        self.stop_camera();
        self.happen(Event::Failure);
    }

    /// `capture` is written: the gallery's from now on, shown by the
    /// thumbnail of the frame it began with.
    fn written(&self, capture: Capture) {
        let thumbnail = self.imp().thumbnail.take();
        self.show_gallery(capture, thumbnail);
    }

    /// The thumbnail of the frame the viewfinder shows now: its middle,
    /// cut to the gallery's button ([`thumbnail::cover`]) and drawn at the
    /// window's scale by the window's own renderer. A texture of the
    /// button's pixels alone is kept, never the frame: the frame at its
    /// size made the button grow with it, and a frame kept would hold a
    /// buffer of the camera's. None where the viewfinder shows no frame or
    /// the window has no renderer: the capture's icon is shown then.
    fn thumbnail(&self) -> Option<gtk::gdk::Texture> {
        let frame = self.imp().viewfinder.paintable()?.current_image();
        let side = u16::try_from(self.scale_factor())
            .ok()
            .and_then(|scale| thumbnail::SIDE.checked_mul(scale))?;
        let cover = thumbnail::cover(
            u16::try_from(frame.intrinsic_width()).ok()?,
            u16::try_from(frame.intrinsic_height()).ok()?,
            side,
        )?;
        let renderer = self.renderer()?;
        let snapshot = gtk::Snapshot::new();
        snapshot.translate(&graphene::Point::new(-cover.left, -cover.top));
        frame.snapshot(&snapshot, f64::from(cover.width), f64::from(cover.height));
        let square = f32::from(side);
        snapshot.to_node().map(|node| {
            renderer.render_texture(&node, Some(&graphene::Rect::new(0.0, 0.0, square, square)))
        })
    }

    /// The gallery at the window's start: the newest capture of the
    /// person's folders, shown by its kind's icon.
    pub(super) fn found_gallery(&self) {
        let newest = gallery::newest(&self.imp().places.borrow());
        if let Some(capture) = newest {
            self.show_gallery(capture, None);
        }
    }

    /// Makes `capture` the gallery's, shown by `thumbnail`, or by its
    /// kind's icon where there is none.
    fn show_gallery(&self, capture: Capture, thumbnail: Option<gtk::gdk::Texture>) {
        let imp = self.imp();
        match thumbnail {
            Some(thumbnail) => imp.gallery_thumbnail.set_paintable(Some(&thumbnail)),
            None => imp.gallery_thumbnail.set_icon_name(Some(capture.icon())),
        }
        imp.gallery_button.set_visible(true);
        imp.gallery.replace(Some(capture));
        self.shown();
    }

    /// The capture the gallery opens.
    #[must_use]
    pub fn gallery(&self) -> Option<Capture> {
        self.imp().gallery.borrow().clone()
    }

    /// Opens the gallery's capture in its type's app, or says why it could
    /// not.
    pub(super) fn open_gallery(&self) {
        let Some(capture) = self.gallery() else {
            return;
        };
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                if let Err(error) = gallery::open(&window, &capture).await {
                    atomos_journal::say(
                        Priority::Error,
                        &CAMERA_NOT_HANDED_ON,
                        format_args!(
                            "the last capture could not be opened: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ),
                    );
                    window.toast(&translated(messages::GALLERY_FAILED));
                }
            }
        ));
    }
}

atomos_error::error! {
    /// Why no file could be reserved for a capture.
    #[derive(Debug)]
    enum Unreserved {
        /// The local time could not be read, which names the file.
        #[error("the local time could not be read")]
        Clock(#[source] glib::BoolError),
        /// The file or its directory could not be made.
        #[error("the capture's file could not be made")]
        Places(#[source] places::Error),
    }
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
