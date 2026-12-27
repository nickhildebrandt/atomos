// SPDX-License-Identifier: GPL-3.0-or-later

//! The preferences (the rulebook, R23.10; the design's §5.3; decision
//! 0143): the settings that change how a recording is made, which
//! upstream's main menu held as its Format and Channel submenus -- a
//! primary menu has no submenu and no setting (R23.2). The dialog is
//! libadwaita's `AdwPreferencesDialog`, one page and three groups:
//!
//! - **Microphone**: the source recorded from -- the system's default
//!   first, then the session's microphones by name, and the one chosen
//!   where it is not connected, so that unplugging it does not undo the
//!   choice -- and its level, measured only while the dialog is shown
//!   ([`crate::meter`]);
//! - **Recording**: the format and the quality, each "Automatic
//!   (recommended)" first and then the one catalogue of encodings' choices
//!   (`atomos_encoding`; decision 0296, roadmap M22.223) -- the formats
//!   Opus, FLAC, Vorbis and MP3, the steps Smallest, Standard and Best --
//!   each explained beside it by its effect on the sound and the size a
//!   minute takes, in the kit's choice row
//!   ([`atomos_desktop_kit::choice_row`]) as the Camera's encodings are
//!   (the owner, 2026-12-24 01:45, D-20261224-0145-3); the quality not for
//!   FLAC, which is lossless; and the channels, automatic by default (the
//!   owner's answer to Q11);
//! - **Location**: the folder, `Recordings` in the music folder by default
//!   (the owner's answer to Q10), another chosen in the file chooser, and
//!   the default restored by its button.
//!
//! The format and the quality are written the moment a person chooses
//! (R8.3), and offered anew, each choice explained again, when either
//! changes -- a format changes every step's size, a step every format's;
//! a change from elsewhere shows. The channels' combo row is bound to its
//! key both ways: [`Choice`] names its items' values, the schema's nicks
//! in the row's order. The microphone and the folder are no enumerations,
//! and are written by their rows' code.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::choice_row::{self, ChoiceRow};
use atomos_encoding::codec::SoundCodec;
use atomos_encoding::explanation::{self, AUTOMATIC, Explanation, Size, Work};
use atomos_encoding::step::{Kind, Step};
use atomos_microphones::Microphones;
use atomos_sound_recorder_model::encoding::{Channels, Encoding, FORMATS, RECOMMENDED, STEPS};
use atomos_sound_recorder_model::text::Text;

use crate::devices::Devices;
use crate::messages::{self, translated};
use crate::meter::{self, Meter};
use crate::settings::{self, keys};
use crate::window::Window;

glib::wrapper! {
    /// The preferences.
    pub struct Preferences(ObjectSubclass<imp::Preferences>)
        @extends adw::PreferencesDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

/// A setting a row chooses: its key, and the values of the row's items,
/// the schema's nicks, in the row's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice {
    /// The key.
    pub key: &'static str,
    /// The nick of each item.
    pub nicks: &'static [&'static str],
}

/// The format: the machine's own choice, then Opus, the recommended one,
/// FLAC, the lossless one, and the older Vorbis and MP3 -- the catalogue's
/// words of [`FORMATS`].
pub const FORMAT: Choice = Choice {
    key: keys::AUDIO_FORMAT,
    nicks: &[atomos_encoding::AUTOMATIC, "opus", "flac", "vorbis", "mp3"],
};

/// The quality: the machine's own choice, then from the smallest files to
/// the largest -- the catalogue's words of [`STEPS`].
pub const QUALITY: Choice = Choice {
    key: keys::AUDIO_QUALITY,
    nicks: &[atomos_encoding::AUTOMATIC, "smallest", "standard", "best"],
};

/// The channels: automatic, the default, then mono, the fewer.
pub const CHANNELS: Choice = Choice {
    key: keys::AUDIO_CHANNEL,
    nicks: &["automatic", "mono", "stereo"],
};

impl Preferences {
    /// The preferences of `settings`, each row bound to its key, offering
    /// the `microphones` and measuring them on `devices`.
    #[must_use]
    pub fn new(settings: &gio::Settings, microphones: &Microphones, devices: Devices) -> Self {
        let preferences: Self = glib::Object::builder()
            .property("settings", settings)
            .build();
        let imp = preferences.imp();
        let _ = imp.sources.set(microphones.clone());
        imp.devices.set(devices);
        bound(settings, &imp.channels, CHANNELS);
        preferences.follow(settings, microphones);
        preferences.fill();
        preferences.explain();
        preferences.placed();
        preferences
    }

    /// Each combo row of an enumeration and the setting it chooses.
    #[must_use]
    pub fn rows(&self) -> [(adw::ComboRow, Choice); 3] {
        let imp = self.imp();
        [
            (imp.format.get().upcast(), FORMAT),
            (imp.quality.get().upcast(), QUALITY),
            (imp.channels.get(), CHANNELS),
        ]
    }

    /// The microphone row.
    #[must_use]
    pub fn microphone_row(&self) -> adw::ComboRow {
        self.imp().microphone.get()
    }

    /// What each of its items stands for: a microphone's name, empty for
    /// the default, and its description.
    #[must_use]
    pub fn offered(&self) -> Vec<(String, String)> {
        self.imp().offered.borrow().clone()
    }

    /// The level bar.
    #[must_use]
    pub fn level(&self) -> gtk::LevelBar {
        self.imp().level.get()
    }

    /// The folder's row.
    #[must_use]
    pub fn folder_row(&self) -> adw::ActionRow {
        self.imp().folder.get()
    }

    /// The button that restores the default folder.
    #[must_use]
    pub fn reset_button(&self) -> gtk::Button {
        self.imp().reset_folder.get()
    }

    /// Whether the meter runs.
    #[must_use]
    pub fn measuring(&self) -> bool {
        self.imp().meter.borrow().is_some()
    }

    /// Follows the settings and the microphones where no binding can: the
    /// microphone row's items, the format's and the quality's choices and
    /// explanations, the folder's row, and the meter; and the rows' own
    /// choices.
    fn follow(&self, settings: &gio::Settings, microphones: &Microphones) {
        let imp = self.imp();
        let changed = settings.connect_changed(
            None,
            glib::clone!(
                #[weak(rename_to = preferences)]
                self,
                move |_, key| match key {
                    keys::MICROPHONE => {
                        preferences.fill();
                        preferences.measure();
                    }
                    keys::AUDIO_FORMAT | keys::AUDIO_QUALITY => preferences.explain(),
                    keys::RECORDINGS_FOLDER => preferences.placed(),
                    _ => {}
                }
            ),
        );
        let listed = microphones.connect_changed(glib::clone!(
            #[weak(rename_to = preferences)]
            self,
            move |_| {
                preferences.fill();
                preferences.measure();
            }
        ));
        imp.held.replace(vec![
            (settings.clone().upcast(), changed),
            (microphones.clone().upcast(), listed),
        ]);
        imp.microphone.connect_selected_notify(glib::clone!(
            #[weak(rename_to = preferences)]
            self,
            move |row| preferences.chosen(row.selected())
        ));
        for (row, choice) in [(&*imp.format, FORMAT), (&*imp.quality, QUALITY)] {
            row.connect_selected_notify(glib::clone!(
                #[weak(rename_to = preferences)]
                self,
                move |row| preferences.written(row, choice)
            ));
        }
        imp.choose_folder.connect_clicked(glib::clone!(
            #[weak(rename_to = preferences)]
            self,
            move |_| preferences.choose_folder()
        ));
        imp.reset_folder.connect_clicked(glib::clone!(
            #[weak(rename_to = preferences)]
            self,
            move |_| {
                // A key of the schema, which cannot fail to be reset.
                preferences.settings().reset(keys::RECORDINGS_FOLDER);
            }
        ));
    }

    /// Makes the microphone row's items: the default, the microphones the
    /// session offers, and the one chosen where it is not connected; the
    /// chosen one selected.
    fn fill(&self) {
        let imp = self.imp();
        let (chosen, description) = settings::microphone(&self.settings());
        let mut offered: Vec<(String, String)> = vec![(String::new(), String::new())];
        let mut labels = vec![translated(messages::SYSTEM_DEFAULT)];
        for found in imp
            .sources
            .get()
            .map_or_else(Vec::new, Microphones::offered)
        {
            labels.push(found.description.clone());
            offered.push((found.name, found.description));
        }
        if !offered.iter().any(|(name, _)| *name == chosen) {
            labels.push(messages::text(&Text::with(
                messages::NOT_CONNECTED,
                &[&description],
            )));
            offered.push((chosen.clone(), description));
        }
        let selected = offered
            .iter()
            .position(|(name, _)| *name == chosen)
            .and_then(|position| u32::try_from(position).ok())
            .unwrap_or(0);
        imp.filling.set(true);
        let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
        imp.microphones
            .splice(0, imp.microphones.n_items(), &labels);
        imp.offered.replace(offered);
        imp.microphone.set_selected(selected);
        imp.filling.set(false);
    }

    /// Writes the microphone of the row's item `position`, as a person
    /// chose it; the default where there is no such item, which GTK's
    /// combo row never reports.
    fn chosen(&self, position: u32) {
        if self.imp().filling.get() {
            return;
        }
        // No item -- GTK's position of none -- is the default's.
        let (name, description) = usize::try_from(position)
            .ok()
            .and_then(|position| self.imp().offered.borrow().get(position).cloned())
            .unwrap_or_default();
        // The key's type is the value's, `(ss)`.
        let _ = self
            .settings()
            .set(keys::MICROPHONE, (name.as_str(), description.as_str()));
    }

    /// Writes the nick of `row`'s item a person chose to `choice`'s key;
    /// nothing while the rows are being made.
    fn written(&self, row: &ChoiceRow, choice: Choice) {
        if self.imp().filling.get() {
            return;
        }
        let nick = usize::try_from(row.selected())
            .ok()
            .and_then(|place| choice.nicks.get(place))
            .copied()
            .unwrap_or(atomos_encoding::AUTOMATIC);
        // A key of the schema, whose enumeration holds every nick.
        let _ = self.settings().set_string(choice.key, nick);
    }

    /// Offers the formats and the steps, each explained by what it does
    /// and the size a minute of it takes at the other's choice, the ones
    /// the settings hold selected; the quality only for a format that has
    /// steps.
    fn explain(&self) {
        let imp = self.imp();
        let settings = self.settings();
        let format = settings.string(keys::AUDIO_FORMAT);
        let quality = settings.string(keys::AUDIO_QUALITY);
        // The catalogue says one size a minute whatever the channels.
        let chosen = Encoding::chosen(&format, &quality, Channels::default());
        let of_format = |codec: SoundCodec| Explanation {
            effect: explanation::sound_codec(codec),
            size: codec.bytes_a_minute(chosen.step).map(Size::Minute),
            work: Some(Work::Light),
        };
        let of_step = |step: Step| Explanation {
            effect: explanation::step(Kind::Sound, step),
            size: chosen.codec.bytes_a_minute(step).map(Size::Minute),
            work: Some(Work::Light),
        };
        let mut formats = vec![explained(&translated(AUTOMATIC), &of_format(RECOMMENDED))];
        formats.extend(
            FORMATS
                .into_iter()
                .map(|codec| explained(codec.named(), &of_format(codec))),
        );
        let mut steps = vec![explained(
            &translated(AUTOMATIC),
            &of_step(Step::recommended(Kind::Sound)),
        )];
        steps.extend(
            STEPS
                .into_iter()
                .map(|step| explained(&translated(explanation::step_label(step)), &of_step(step))),
        );
        imp.filling.set(true);
        imp.format
            .set_choices(&formats, place(FORMAT, format.as_str()));
        imp.quality
            .set_choices(&steps, place(QUALITY, quality.as_str()));
        imp.filling.set(false);
        imp.quality.set_sensitive(!chosen.codec.lossless());
    }

    /// Shows the folder the settings choose, and the reset button where
    /// it is not the default.
    fn placed(&self) {
        let imp = self.imp();
        let settings = self.settings();
        imp.folder
            .set_subtitle(&settings::recordings_folder(&settings).display().to_string());
        imp.reset_folder
            .set_visible(!settings.string(keys::RECORDINGS_FOLDER).is_empty());
    }

    /// Asks for another folder of recordings.
    fn choose_folder(&self) {
        let current = settings::recordings_folder(&self.settings());
        let dialog = gtk::FileDialog::builder()
            .title(translated(messages::FOLDER_TITLE))
            .accept_label(translated(messages::FOLDER_SELECT))
            .initial_folder(&gio::File::for_path(&current))
            .modal(true)
            .build();
        let window = self.root().and_downcast::<gtk::Window>();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = preferences)]
            self,
            async move {
                let chosen = dialog.select_folder_future(window.as_ref()).await;
                preferences.folder_chosen(chosen);
            }
        ));
    }

    /// Takes the folder `chosen` in the file chooser: written where it is
    /// a folder of this computer, refused in a toast where it is not, and
    /// nothing where the chooser was dismissed.
    pub fn folder_chosen(&self, chosen: Result<gio::File, glib::Error>) {
        let Ok(folder) = chosen else { return };
        // A remote folder GVfs mounts has a path too, under its own mount:
        // not native.
        let local = folder
            .path()
            .filter(|path| folder.is_native() && path.is_absolute());
        if let Some(path) = local {
            // A key of the schema, of type `s`.
            let _ = self
                .settings()
                .set_string(keys::RECORDINGS_FOLDER, &gio::File::for_path(path).uri());
        } else {
            self.add_toast(adw::Toast::new(&translated(messages::FOLDER_NOT_LOCAL)));
        }
    }

    /// Starts the meter on the microphone a recording would capture from,
    /// where the dialog is shown; the meter of an earlier choice stops,
    /// and one of the same microphone goes on, whatever else was plugged
    /// in or out.
    fn measure(&self) {
        let imp = self.imp();
        let (chosen, _) = settings::microphone(&self.settings());
        let device = imp
            .sources
            .get()
            .and_then(|sources| sources.capture(&chosen).device);
        let measuring = imp
            .meter
            .borrow()
            .as_ref()
            .map(|meter| meter.device().map(str::to_owned));
        if self.is_mapped() && measuring == Some(device.clone()) {
            return;
        }
        imp.meter.replace(None);
        if !self.is_mapped() {
            return;
        }
        let level = imp.level.get();
        let heard = move |peak: f32| level.set_value(f64::from(peak));
        let measured = atomos_gstreamer::started()
            .map_err(meter::Error::Started)
            .and_then(|()| Meter::start(imp.devices.get(), device.as_deref(), heard));
        match measured {
            Ok(meter) => {
                imp.meter.replace(Some(meter));
            }
            Err(error) => atomos_desktop_kit::journal::failed(
                atomos_journal::Priority::Warning,
                "a microphone's level cannot be measured",
                &error,
            ),
        }
    }
}

/// Shows the preferences over `window`, the Sound Recorder's window, of its
/// settings and microphones: the program's `preferences`. Nothing is shown
/// over another window, which has no settings of the Sound Recorder's.
pub fn present(window: &gtk::Window) {
    if let Some(window) = window.downcast_ref::<Window>() {
        Preferences::new(&window.settings(), &window.microphones(), window.devices())
            .present(Some(window));
    }
}

/// Binds `row`'s selected item to `choice`'s key, both ways: the item of
/// the key's nick is selected, and the nick of the item selected written.
fn bound(settings: &gio::Settings, row: &adw::ComboRow, choice: Choice) {
    let nicks = choice.nicks;
    settings
        .bind(choice.key, row, "selected")
        .mapping(move |variant, _| {
            let nick = variant.str()?;
            let position = nicks.iter().position(|known| *known == nick)?;
            u32::try_from(position)
                .ok()
                .map(|position| position.to_value())
        })
        .set_mapping(move |value, _| {
            let position = usize::try_from(value.get::<u32>().ok()?).ok()?;
            nicks.get(position).map(ToVariant::to_variant)
        })
        .build();
}

/// `explanation`'s choice labelled `label`: its sentence and its facts
/// translated in the program's domain, a size as `GLib` writes it.
fn explained(label: &str, explanation: &Explanation) -> choice_row::Choice {
    let facts = explanation.facts(translated, |bytes| glib::format_size(bytes).to_string());
    choice_row::Choice::new(label, &translated(explanation.effect), facts.as_deref())
}

/// The place of the item of `choice` whose nick is `nick`: the first, the
/// machine's own choice, where none is.
fn place(choice: Choice, nick: &str) -> u32 {
    choice
        .nicks
        .iter()
        .position(|known| *known == nick)
        .and_then(|place| u32::try_from(place).ok())
        .unwrap_or(0)
}
