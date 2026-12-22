// SPDX-License-Identifier: GPL-3.0-or-later

//! The preferences (upstream's `PreferencesWindow`,
//! `src/widgets/preferences_window.rs`): the shutter's sound, the
//! composition guidelines, the viewfinder's mirror, the resolution and
//! frame rate of the camera shown, the picture format, and a video's
//! sound, microphone and format.
//!
//! Every choice is what the machine and the camera offer, asked of them
//! as the dialog opens -- the owner's "by capability negotiation"
//! (2026-12-22): the camera's sizes and rates from its device's caps
//! ([`atomos_camera_model::mode::sizes`]), the video formats whose encoder
//! `GStreamer` has ([`VideoFormat::available`]), and the microphones the
//! sound server lists, followed while the dialog is open
//! ([`crate::window::Window::microphones`], the apps' shared follower,
//! [`atomos_microphones::Microphones`]). A choice is written to the settings
//! at once; the window follows them -- the camera shown opens again in a
//! new mode, and the next capture takes the new formats.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_camera_model::mode::{self, Rate, Wanted};
use atomos_camera_model::profile::{PictureFormat, VideoFormat};
use atomos_microphones::Microphones;
use gstreamer::prelude::DeviceExt as _;

use crate::messages::{self, filled, translated};
use crate::modes;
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
        imp.record_sound
            .bind_property("active", &*imp.microphone, "sensitive")
            .sync_create()
            .build();
        preferences.fill_picture_format();
        preferences.fill_video_formats();
        preferences.fill_camera(window);
        preferences.follow_microphones(&window.microphones());
        preferences.follow();
        preferences
    }

    /// Writes what the person chose in the combo rows to the settings.
    fn follow(&self) {
        let imp = self.imp();
        let followed = |row: &adw::ComboRow, then: fn(&Self)| {
            row.connect_selected_notify(glib::clone!(
                #[weak(rename_to = preferences)]
                self,
                move |_| {
                    if !preferences.imp().filling.get() {
                        then(&preferences);
                    }
                }
            ));
        };
        followed(&imp.microphone, Self::microphone_chosen);
        followed(&imp.resolution, Self::resolution_chosen);
        followed(&imp.rate, Self::rate_chosen);
    }

    /// Writes the word of the item `row` selects, one of `words`, to the
    /// settings' `key` as the person chooses it: the formats' rows. A row
    /// always selects an item (its selection selects one by itself).
    fn follow_words(&self, row: &adw::ComboRow, key: &'static str, words: Vec<&'static str>) {
        row.connect_selected_notify(glib::clone!(
            #[weak(rename_to = preferences)]
            self,
            move |row| {
                let place = usize::try_from(row.selected()).ok();
                let word = place.and_then(|place| words.get(place));
                if !preferences.imp().filling.get() {
                    let settings = preferences.settings();
                    written(word.map_or(Ok(()), |word| settings.set_string(key, word)));
                }
            }
        ));
    }

    /// Fills the rows with `fill`, a change made then not the person's.
    fn filled_by(&self, fill: impl FnOnce()) {
        self.imp().filling.set(true);
        fill();
        self.imp().filling.set(false);
    }

    /// The picture format the settings choose, selected, and the one the
    /// person chooses written.
    fn fill_picture_format(&self) {
        let format = PictureFormat::of(&self.settings().string(keys::PICTURE_FORMAT));
        let place = PictureFormat::ALL
            .iter()
            .position(|known| *known == format)
            .unwrap_or_default();
        self.filled_by(|| {
            self.imp()
                .picture_format
                .set_selected(u32::try_from(place).unwrap_or_default());
        });
        let words = PictureFormat::ALL.iter().map(|format| format.word());
        self.follow_words(
            &self.imp().picture_format,
            keys::PICTURE_FORMAT,
            words.collect(),
        );
    }

    /// The video formats the machine encodes, the one the settings choose
    /// selected -- the default where it encodes not that one -- and the
    /// one the person chooses written.
    fn fill_video_formats(&self) {
        let imp = self.imp();
        let present = |encoder: &str| gstreamer::ElementFactory::find(encoder).is_some();
        let formats = VideoFormat::available(present);
        let chosen = VideoFormat::of(&self.settings().string(keys::VIDEO_FORMAT)).usable(present);
        self.filled_by(|| {
            for format in &formats {
                imp.video_formats.append(match format {
                    VideoFormat::Vp9 => "VP9",
                    VideoFormat::Av1 => "AV1",
                });
            }
            let place = formats.iter().position(|format| *format == chosen);
            imp.video_format.set_selected(
                place
                    .and_then(|place| u32::try_from(place).ok())
                    .unwrap_or_default(),
            );
        });
        imp.video_format.set_sensitive(formats.len() > 1);
        let words = formats.iter().map(|format| format.word());
        self.follow_words(&imp.video_format, keys::VIDEO_FORMAT, words.collect());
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
    fn microphone_chosen(&self) {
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

    /// The camera `window` shows: its name over its rows, its sizes after
    /// "Automatic", and the size and rate the person chose for it
    /// selected. The group is hidden where no camera is shown.
    fn fill_camera(&self, window: &Window) {
        let imp = self.imp();
        let Some(listed) = window.current_listed() else {
            imp.camera_group.set_visible(false);
            return;
        };
        imp.camera_group.set_title(&listed.camera.name);
        imp.camera.replace(listed.camera.key.clone());
        let offers = listed
            .device
            .caps()
            .map_or_default(|caps| modes::offers(&caps));
        let sizes = mode::sizes(&offers);
        let wanted = modes::wanted(&self.settings(), &listed.camera.key);
        self.filled_by(|| {
            imp.resolutions.append(&translated(messages::AUTOMATIC));
            for (width, height) in &sizes {
                imp.resolutions
                    .append(&format!("{width} \u{00d7} {height}"));
            }
            let place = wanted
                .and_then(|wanted| {
                    sizes
                        .iter()
                        .position(|size| *size == (wanted.width, wanted.height))
                })
                .map_or(0, |place| place + 1);
            imp.resolution
                .set_selected(u32::try_from(place).unwrap_or_default());
        });
        imp.sizes.replace(sizes);
        self.fill_rates(&offers, wanted);
        imp.offers.replace(offers);
    }

    /// The rates of the size selected: none but "Automatic" where the
    /// automatic mode is; the rate the person chose selected, else the
    /// fastest.
    fn fill_rates(&self, offers: &[mode::Offer], wanted: Option<Wanted>) {
        let imp = self.imp();
        let size = self.chosen_size();
        let rates = size.map_or_else(Vec::new, |(width, height)| {
            mode::rates(offers, width, height)
        });
        self.filled_by(|| {
            imp.rates.splice(0, imp.rates.n_items(), &[] as &[&str]);
            if rates.is_empty() {
                imp.rates.append(&translated(messages::AUTOMATIC));
            }
            for rate in &rates {
                imp.rates
                    .append(&filled(messages::FRAMES_PER_SECOND, &[&rate_text(*rate)]));
            }
            let place = wanted
                .and_then(|wanted| rates.iter().position(|rate| *rate == wanted.rate))
                .unwrap_or_default();
            imp.rate
                .set_selected(u32::try_from(place).unwrap_or_default());
        });
        imp.rate.set_sensitive(!rates.is_empty());
        imp.rate_items.replace(rates);
    }

    /// The size the resolution's row selects; none for "Automatic".
    fn chosen_size(&self) -> Option<(u32, u32)> {
        let imp = self.imp();
        let place = usize::try_from(imp.resolution.selected()).unwrap_or_default();
        place
            .checked_sub(1)
            .and_then(|place| imp.sizes.borrow().get(place).copied())
    }

    /// The person chose a resolution: the automatic mode, or the size at
    /// its fastest rate.
    fn resolution_chosen(&self) {
        let offers = self.imp().offers.borrow().clone();
        self.fill_rates(&offers, None);
        self.keep_mode();
    }

    /// The person chose a frame rate.
    fn rate_chosen(&self) {
        self.keep_mode();
    }

    /// Keeps the size and rate the rows select as the camera's mode, or the
    /// automatic mode.
    fn keep_mode(&self) {
        let imp = self.imp();
        let rate = usize::try_from(imp.rate.selected())
            .ok()
            .and_then(|place| imp.rate_items.borrow().get(place).copied());
        let wanted = self
            .chosen_size()
            .zip(rate)
            .map(|((width, height), rate)| Wanted {
                width,
                height,
                rate,
            });
        let camera = imp.camera.borrow().clone();
        written(modes::want(&self.settings(), &camera, wanted.as_ref()));
    }
}

/// A rate as a person reads it: whole frames a second, or to two places
/// where it is a fraction (30000/1001 is 29.97).
#[must_use]
pub fn rate_text(rate: Rate) -> String {
    let (numerator, denominator) = (u64::from(rate.numerator), u64::from(rate.denominator));
    if numerator.checked_rem(denominator) == Some(0) {
        (numerator / denominator).to_string()
    } else {
        let hundredths = (numerator * 100 + denominator / 2) / denominator.max(1);
        format!("{}.{:02}", hundredths / 100, hundredths % 100)
    }
}
