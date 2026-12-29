// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/widgets/preferences_window.rs`,
//! `data/resources/ui/preferences_window.ui`; ported to Rust, every choice what the machine
//! and the camera offer.
//!
//! The preferences (upstream's `PreferencesWindow`,
//! `src/widgets/preferences_window.rs`): the shutter's sound, the
//! composition guidelines, the viewfinder's mirror, the resolution and
//! frame rate of the camera shown, the picture's format and quality, and a
//! video's format, quality, sound and microphone.
//!
//! Every choice is what the machine and the camera offer, asked of them
//! as the dialog opens -- the owner's "by capability negotiation"
//! (2026-12-22): the camera's sizes and rates from its device's caps
//! ([`atomos_camera_model::mode::sizes`]), the video formats the machine
//! records and plays from the catalogue of encodings' table
//! ([`atomos_encoding::recording::choices`]), and the microphones the
//! sound server lists, followed while the dialog is open
//! ([`crate::window::Window::microphones`], the apps' shared follower,
//! [`atomos_microphones::Microphones`]).
//!
//! Every choice of an encoding -- format, quality, size and rate -- is
//! offered "Automatic (recommended)" first (the rate as long as the size
//! is automatic: a size chosen offers its own rates, the fastest first)
//! and explained beside it by its
//! effect on quality, size and the machine's load (the owner, 2026-12-24
//! 01:45, D-20261224-0145-3): the kit's choice row
//! ([`atomos_desktop_kit::choice_row`]) with the catalogue's sentences
//! ([`atomos_encoding::explanation`]) and the size a minute or a picture
//! of the camera's mode takes at the steps chosen. Each choice is written
//! at once -- an encoding's to the settings, a camera's mode to the
//! window, which holds it while it is open ([`Window::want`]) -- and every
//! explanation follows, since a choice changes the others' sizes.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_camera_model::mode::{self, Offer, Rate, Wanted};
use atomos_desktop_kit::choice_row::{Choice, ChoiceRow};
use atomos_desktop_kit::numbers;
use atomos_encoding::codec::{SoundCodec, VideoCodec};
use atomos_encoding::explanation::{self, AUTOMATIC, Explanation, Size};
use atomos_encoding::picture::PictureFormat;
use atomos_encoding::recording::{self, Chosen, Frames, Recording};
use atomos_encoding::step::{Kind, Step};
use atomos_microphones::Microphones;
use atomos_quantity_notation::Stored;
use gstreamer::prelude::DeviceExt as _;

use crate::messages::{self, filled, translated};
use crate::modes;
use crate::pipeline;
use crate::settings::{self, keys, written};
use crate::window::Window;

glib::wrapper! {
    /// The Camera's preferences.
    pub struct Preferences(ObjectSubclass<imp::Preferences>)
        @extends adw::PreferencesDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// Presents the preferences over `window`, the Camera's: the kit's
/// `app.preferences`.
pub fn present(window: &gtk::Window) {
    if let Some(window) = window.downcast_ref::<Window>() {
        Preferences::new(window).present(Some(window));
    }
}

/// `explanation`'s choice labelled `label`: its sentence and its facts
/// translated in the program's domain, a file's size by the one writer of
/// what is stored, in decimal units (§5d rule 55).
fn explained(label: &str, explanation: &Explanation) -> Choice {
    let notation = numbers::notation();
    let facts = explanation.facts(translated, |bytes| Stored(bytes).written(&notation));
    Choice::new(label, &translated(explanation.effect), facts.as_deref())
}

/// The choice "Automatic (recommended)", explained as what it chooses.
fn automatic(explanation: &Explanation) -> Choice {
    explained(&translated(AUTOMATIC), explanation)
}

/// The place of the item `chosen` stands for among `items` after
/// "Automatic": 0 for "Automatic", where nothing is chosen or it is not
/// offered.
fn place_of<T: PartialEq>(items: &[T], chosen: Option<&T>) -> u32 {
    chosen
        .and_then(|chosen| items.iter().position(|item| item == chosen))
        .map_or(0, |place| u32::try_from(place + 1).unwrap_or(0))
}

/// What a person chose of a row of an encoding's choices: its place, none
/// for "Automatic".
fn chosen_place(row: &ChoiceRow) -> Option<usize> {
    usize::try_from(row.selected())
        .ok()
        .and_then(|place| place.checked_sub(1))
}

/// What the explanations are reckoned by: the camera's mode, the steps and
/// the machine's first row for the person's format.
#[derive(Clone, Copy)]
struct Reckoning {
    /// The frames a video of the camera's mode is fed, where a camera is
    /// shown.
    frames: Option<Frames>,
    /// The width and height of a picture of it.
    size: Option<(u32, u32)>,
    /// Whether a video records sound.
    voiced: bool,
    /// The steps of a video's picture, its sound and a picture.
    steps: (Step, Step, Step),
    /// The row a video starts with, where the machine records any.
    first: Option<Chosen>,
    /// Whether the machine encodes AAC, a video's sound in MP4
    /// ([`atomos_encoding::recording::Row::sound`]).
    aac: bool,
    /// Whether the graphics processor turns the camera's frames, as a
    /// recording asks it ([`pipeline::turns_on_card`]): where it does not,
    /// its rows are passed over, as a recording passes them over.
    turns: bool,
}

impl Reckoning {
    /// The size a minute of a video by `chosen` at `step` takes, sound
    /// included where it is recorded, at the camera's mode.
    fn minute(&self, chosen: Option<Chosen>, step: Step) -> Option<Size> {
        let frames = self.frames?;
        let chosen = chosen?;
        let video = Recording::new(
            chosen.row,
            chosen.row.sound(self.aac),
            (step, self.steps.1),
            &frames,
            1,
        );
        Some(Size::Minute(video.bytes_a_minute(self.voiced)))
    }

    /// The size a minute of the sound at `step` takes.
    fn sound_minute(&self, step: Step) -> Option<Size> {
        let codec = self.first?.row.sound(self.aac);
        codec
            .bitrate(step)
            .map(|bits| Size::Minute(u64::from(bits) * 60 / 8))
    }

    /// The size a picture in `format` at `step` takes.
    fn picture(&self, format: PictureFormat, step: Step) -> Option<Size> {
        self.size
            .map(|(width, height)| Size::Picture(format.expected_bytes(step, width, height)))
    }
}

impl Preferences {
    /// The preferences of `window`'s settings, for the camera it shows.
    #[must_use]
    pub fn new(window: &Window) -> Self {
        let settings = window.settings();
        let preferences: Self = glib::Object::builder()
            .property("settings", &settings)
            .build();
        let imp = preferences.imp();
        for (key, row) in [
            (keys::SHUTTER_SOUND, &*imp.shutter_sound),
            (keys::GUIDELINES, &*imp.guidelines),
            (keys::MIRROR, &*imp.mirror),
            (keys::RECORD_SOUND, &*imp.record_sound),
        ] {
            settings.bind(key, row, "active").build();
        }
        for row in [
            imp.microphone.upcast_ref::<gtk::Widget>(),
            imp.sound_quality.upcast_ref(),
        ] {
            imp.record_sound
                .bind_property("active", row, "sensitive")
                .sync_create()
                .build();
        }
        preferences.fill_camera(window);
        preferences.explain(window);
        preferences.follow_microphones(&window.microphones());
        preferences.follow(window);
        preferences
    }

    /// Writes what the person chose in the combo rows -- an encoding's
    /// choice to the settings, a camera's mode to `window` -- and explains
    /// every choice again.
    fn follow(&self, window: &Window) {
        let imp = self.imp();
        let followed = |row: &adw::ComboRow, then: fn(&Self, &Window)| {
            row.connect_selected_notify(glib::clone!(
                #[weak(rename_to = preferences)]
                self,
                #[weak]
                window,
                move |_| {
                    if !preferences.imp().filling.get() {
                        then(&preferences, &window);
                    }
                }
            ));
        };
        followed(&imp.microphone, Self::microphone_chosen);
        followed(imp.resolution.upcast_ref(), Self::resolution_chosen);
        followed(imp.rate.upcast_ref(), Self::rate_chosen);
        followed(imp.picture_format.upcast_ref(), |preferences, window| {
            let words = PictureFormat::ALL.map(PictureFormat::word);
            preferences.write_chosen(
                &preferences.imp().picture_format,
                keys::PICTURE_FORMAT,
                &words,
            );
            preferences.explain(window);
        });
        followed(imp.video_format.upcast_ref(), |preferences, window| {
            let codecs = preferences.imp().codecs.borrow().clone();
            let words: Vec<&str> = codecs.iter().map(|codec| codec.word()).collect();
            preferences.write_chosen(&preferences.imp().video_format, keys::VIDEO_FORMAT, &words);
            preferences.explain(window);
        });
        for (row, key) in [
            (&imp.picture_quality, keys::PICTURE_QUALITY),
            (&imp.video_quality, keys::VIDEO_QUALITY),
            (&imp.sound_quality, keys::SOUND_QUALITY),
        ] {
            row.connect_selected_notify(glib::clone!(
                #[weak(rename_to = preferences)]
                self,
                #[weak]
                window,
                move |row| {
                    if !preferences.imp().filling.get() {
                        preferences.write_chosen(row, key, &Step::ALL.map(Step::word));
                        preferences.explain(&window);
                    }
                }
            ));
        }
        imp.record_sound.connect_active_notify(glib::clone!(
            #[weak(rename_to = preferences)]
            self,
            #[weak]
            window,
            move |_| preferences.explain(&window)
        ));
    }

    /// Writes the word of `row`'s choice, one of `words` after "Automatic",
    /// to the settings' `key`: `automatic` for the first.
    fn write_chosen(&self, row: &ChoiceRow, key: &str, words: &[&str]) {
        let word = chosen_place(row)
            .and_then(|place| words.get(place))
            .copied()
            .unwrap_or(atomos_encoding::AUTOMATIC);
        written(self.settings().set_string(key, word));
    }

    /// Fills the rows with `fill`, a change made then not the person's.
    fn filled_by(&self, fill: impl FnOnce()) {
        self.imp().filling.set(true);
        fill();
        self.imp().filling.set(false);
    }

    /// What every explanation is reckoned by now.
    fn reckoning(&self, window: &Window) -> Reckoning {
        let imp = self.imp();
        let settings = self.settings();
        let wanted = window.wanted(&imp.camera.borrow());
        let mode = mode::preferred(&imp.offers.borrow(), wanted.as_ref());
        let turns = window
            .pipeline()
            .is_none_or(|shown| pipeline::turns_on_card(shown.orientation()));
        let first = recording::encoders(
            |element| pipeline::recordable(element, turns),
            pipeline::plays,
            settings::video_codec(&settings),
        )
        .first()
        .copied();
        Reckoning {
            frames: mode.as_ref().map(mode::Choice::frames),
            size: mode.map(|mode| (mode.width, mode.height)),
            voiced: settings.boolean(keys::RECORD_SOUND),
            steps: (
                settings::step(&settings, Kind::Video),
                settings::step(&settings, Kind::Sound),
                settings::step(&settings, Kind::Picture),
            ),
            first,
            aac: pipeline::recordable(SoundCodec::Aac.encoder(), turns),
            turns,
        }
    }

    /// Offers every choice of an encoding and of the camera's mode with its
    /// explanation, the one the settings and the window hold selected.
    fn explain(&self, window: &Window) {
        let reckoning = self.reckoning(window);
        self.filled_by(|| {
            self.explain_camera(window, &reckoning);
            self.explain_pictures(&reckoning);
            self.explain_videos(&reckoning);
        });
    }

    /// The picture's format and quality, the quality only for a format that
    /// has one.
    fn explain_pictures(&self, reckoning: &Reckoning) {
        let imp = self.imp();
        let settings = self.settings();
        let word = settings.string(keys::PICTURE_FORMAT);
        let chosen = PictureFormat::chosen(&word);
        let step = reckoning.steps.2;
        let of = |format: PictureFormat| Explanation {
            effect: explanation::picture_format(format),
            size: reckoning.picture(format, step),
            work: None,
        };
        let mut choices = vec![automatic(&of(PictureFormat::RECOMMENDED))];
        choices.extend(
            PictureFormat::ALL
                .into_iter()
                .map(|format| explained(format.named(), &of(format))),
        );
        imp.picture_format
            .set_choices(&choices, place_of(&PictureFormat::ALL, chosen.as_ref()));
        let format = chosen.unwrap_or(PictureFormat::RECOMMENDED);
        let steps = steps(Kind::Picture, |step| {
            reckoning.picture(PictureFormat::Jpeg, step)
        });
        let wanted = Step::chosen(&settings.string(keys::PICTURE_QUALITY));
        imp.picture_quality
            .set_choices(&steps, place_of(&Step::ALL, wanted.as_ref()));
        imp.picture_quality.set_sensitive(!format.lossless());
    }

    /// The video's format, its quality and its sound's quality.
    fn explain_videos(&self, reckoning: &Reckoning) {
        let imp = self.imp();
        let settings = self.settings();
        let present = |element: &str| pipeline::recordable(element, reckoning.turns);
        let codecs = recording::choices(present, pipeline::plays);
        let first_of = |codec: VideoCodec| {
            recording::encoders(present, pipeline::plays, Some(codec))
                .first()
                .copied()
        };
        let of = |chosen: Option<Chosen>| -> Explanation {
            Explanation {
                effect: chosen.map_or(messages::VIDEO_FAILED, |chosen| {
                    explanation::video_codec(chosen.row.encoder.codec)
                }),
                size: reckoning.minute(chosen, reckoning.steps.0),
                work: chosen.map(|chosen| chosen.row.encoder.library.work()),
            }
        };
        let mut choices = vec![automatic(&of(recording::encoders(
            present,
            pipeline::plays,
            None,
        )
        .first()
        .copied()))];
        for codec in &codecs {
            let chosen = first_of(*codec);
            let container = chosen.map_or("", |chosen| chosen.row.container.named());
            let label = format!("{container} ({})", codec.named());
            choices.push(explained(&label, &of(chosen)));
        }
        let wanted = settings::video_codec(&settings);
        imp.video_format
            .set_choices(&choices, place_of(&codecs, wanted.as_ref()));
        imp.codecs.replace(codecs);
        let video = steps(Kind::Video, |step| reckoning.minute(reckoning.first, step));
        let wanted = Step::chosen(&settings.string(keys::VIDEO_QUALITY));
        imp.video_quality
            .set_choices(&video, place_of(&Step::ALL, wanted.as_ref()));
        let sound = steps(Kind::Sound, |step| reckoning.sound_minute(step));
        let wanted = Step::chosen(&settings.string(keys::SOUND_QUALITY));
        imp.sound_quality
            .set_choices(&sound, place_of(&Step::ALL, wanted.as_ref()));
    }

    /// The camera's sizes after "Automatic" and the rates of the size
    /// chosen, each with the size a minute of video takes in it; the group
    /// hidden where no camera is shown.
    fn explain_camera(&self, window: &Window, reckoning: &Reckoning) {
        let imp = self.imp();
        let offers = imp.offers.borrow().clone();
        let wanted = window.wanted(&imp.camera.borrow());
        let minute = |choice: Option<mode::Choice>| -> Option<Size> {
            let frames = choice?.frames();
            let at = Reckoning {
                frames: Some(frames),
                ..*reckoning
            };
            at.minute(reckoning.first, reckoning.steps.0)
        };
        let sizes = imp.sizes.borrow().clone();
        let mut choices = vec![automatic(&Explanation {
            effect: messages::SIZE_AUTOMATIC,
            size: minute(mode::chosen(&offers)),
            work: None,
        })];
        for (place, (width, height)) in sizes.iter().enumerate() {
            let fastest = mode::rates(&offers, *width, *height).first().copied();
            let at = fastest.map(|rate| Wanted {
                width: *width,
                height: *height,
                rate,
            });
            choices.push(explained(
                &format!("{width} \u{00d7} {height}"),
                &Explanation {
                    effect: if place == 0 {
                        messages::SIZE_LARGEST
                    } else {
                        messages::SIZE_SMALLER
                    },
                    size: minute(at.and_then(|at| mode::preferred(&offers, Some(&at)))),
                    work: None,
                },
            ));
        }
        let size = wanted.map(|wanted| (wanted.width, wanted.height));
        imp.resolution
            .set_choices(&choices, place_of(&sizes, size.as_ref()));
        let rates = size.map_or_else(Vec::new, |(width, height)| {
            mode::rates(&offers, width, height)
        });
        let choices = if rates.is_empty() {
            vec![automatic(&Explanation {
                effect: messages::RATE_AUTOMATIC,
                size: minute(mode::preferred(&offers, wanted.as_ref())),
                work: None,
            })]
        } else {
            rates
                .iter()
                .enumerate()
                .map(|(place, rate)| {
                    let at = size.map(|(width, height)| Wanted {
                        width,
                        height,
                        rate: *rate,
                    });
                    explained(
                        &filled(
                            messages::FRAMES_PER_SECOND,
                            &[&rate_text(*rate, numbers::radix())],
                        ),
                        &Explanation {
                            effect: if place == 0 {
                                messages::RATE_FASTEST
                            } else {
                                messages::RATE_SLOWER
                            },
                            size: minute(at.and_then(|at| mode::preferred(&offers, Some(&at)))),
                            work: None,
                        },
                    )
                })
                .collect()
        };
        let place = wanted
            .and_then(|wanted| rates.iter().position(|rate| *rate == wanted.rate))
            .unwrap_or_default();
        imp.rate
            .set_choices(&choices, u32::try_from(place).unwrap_or_default());
        imp.rate.set_sensitive(!rates.is_empty());
        imp.rate_items.replace(rates);
    }

    /// Lists the microphones `microphones` offer, and follows them while
    /// the preferences are open.
    fn follow_microphones(&self, microphones: &Microphones) {
        self.microphones_found(microphones);
        let handler = microphones.connect_changed(glib::clone!(
            #[weak(rename_to = preferences)]
            self,
            move |microphones| preferences.microphones_found(microphones)
        ));
        self.imp()
            .followed
            .replace(vec![(microphones.clone(), handler)]);
    }

    /// The microphone row's items: the default, the microphones
    /// `microphones` offer, and the one chosen where it is not connected
    /// -- by the description it was chosen by; the chosen one selected.
    fn microphones_found(&self, microphones: &Microphones) {
        let imp = self.imp();
        let (chosen, description) = settings::microphone(&self.settings());
        let mut items = vec![(String::new(), String::new())];
        let mut labels = vec![translated(messages::DEFAULT_MICROPHONE)];
        for found in microphones.offered() {
            labels.push(found.description.clone());
            items.push((found.name, found.description));
        }
        if !items.iter().any(|(name, _)| *name == chosen) {
            labels.push(filled(messages::NOT_CONNECTED, &[&description]));
            items.push((chosen.clone(), description));
        }
        let place = items
            .iter()
            .position(|(name, _)| *name == chosen)
            .unwrap_or_default();
        self.filled_by(|| {
            let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
            imp.microphones
                .splice(0, imp.microphones.n_items(), &labels);
            imp.microphone
                .set_selected(u32::try_from(place).unwrap_or_default());
        });
        imp.microphone_items.replace(items);
    }

    /// The person chose a microphone: the default, or one by its name and
    /// description.
    fn microphone_chosen(&self, _: &Window) {
        let imp = self.imp();
        let place = usize::try_from(imp.microphone.selected()).unwrap_or_default();
        let (name, description) = imp
            .microphone_items
            .borrow()
            .get(place)
            .cloned()
            .unwrap_or_default();
        written(
            self.settings()
                .set(keys::MICROPHONE, (name.as_str(), description.as_str())),
        );
    }

    /// The camera `window` shows: its name over its rows, and the modes and
    /// sizes it offers. The group is hidden where no camera is shown.
    fn fill_camera(&self, window: &Window) {
        let imp = self.imp();
        let Some(listed) = window.current_listed() else {
            imp.camera_group.set_visible(false);
            return;
        };
        imp.camera_group.set_title(&listed.camera.name);
        imp.camera.replace(listed.camera.key.clone());
        let offers: Vec<Offer> = listed
            .device
            .caps()
            .map_or_default(|caps| modes::offers(&caps));
        imp.sizes.replace(mode::sizes(&offers));
        imp.offers.replace(offers);
    }

    /// The size the resolution's row selects; none for "Automatic".
    fn chosen_size(&self) -> Option<(u32, u32)> {
        let imp = self.imp();
        chosen_place(&imp.resolution).and_then(|place| imp.sizes.borrow().get(place).copied())
    }

    /// The person chose a resolution: the automatic mode, or the size at
    /// its fastest rate.
    fn resolution_chosen(&self, window: &Window) {
        let imp = self.imp();
        let rate = self.chosen_size().and_then(|(width, height)| {
            mode::rates(&imp.offers.borrow(), width, height)
                .first()
                .copied()
        });
        self.keep_mode(window, rate);
    }

    /// The person chose a frame rate.
    fn rate_chosen(&self, window: &Window) {
        let imp = self.imp();
        let rate = usize::try_from(imp.rate.selected())
            .ok()
            .and_then(|place| imp.rate_items.borrow().get(place).copied());
        self.keep_mode(window, rate);
    }

    /// Holds `window`'s camera to the size the resolution's row selects at
    /// `rate`, or to the automatic mode, and explains every choice again.
    fn keep_mode(&self, window: &Window, rate: Option<Rate>) {
        let wanted = self
            .chosen_size()
            .zip(rate)
            .map(|((width, height), rate)| Wanted {
                width,
                height,
                rate,
            });
        let camera = self.imp().camera.borrow().clone();
        window.want(&camera, wanted);
        self.explain(window);
    }
}

/// The steps of `kind` after "Automatic", each labelled and explained with
/// the size `size` gives it; "Automatic" explained as the kind's
/// recommended step.
fn steps(kind: Kind, size: impl Fn(Step) -> Option<Size>) -> Vec<Choice> {
    let of = |step: Step| Explanation {
        effect: explanation::step(kind, step),
        size: size(step),
        work: None,
    };
    let mut choices = vec![automatic(&of(Step::recommended(kind)))];
    choices.extend(
        Step::ALL
            .into_iter()
            .map(|step| explained(&translated(explanation::step_label(step)), &of(step))),
    );
    choices
}

/// A rate as a person reads it: whole frames a second, or to two places
/// where it is a fraction (30000/1001 is 29.97), after `radix`, the
/// locale's (29,97 in German).
#[must_use]
pub fn rate_text(rate: Rate, radix: char) -> String {
    let (numerator, denominator) = (u64::from(rate.numerator), u64::from(rate.denominator));
    if numerator.checked_rem(denominator) == Some(0) {
        (numerator / denominator).to_string()
    } else {
        let hundredths = (numerator * 100 + denominator / 2) / denominator.max(1);
        format!("{}{radix}{:02}", hundredths / 100, hundredths % 100)
    }
}
