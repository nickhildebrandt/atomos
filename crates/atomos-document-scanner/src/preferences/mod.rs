// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/preferences-dialog.vala`; ported to Rust on libadwaita, every row
//! bound to its key both ways, without brightness, contrast and post-processing.
//!
//! The preferences (upstream's `PreferencesDialog`,
//! `src/preferences-dialog.vala`; the rulebook, R23.10): how a scan is
//! taken -- the sides the feeder scans, the paper's size, the delay
//! between the pages of a batch -- and its quality -- the resolutions of
//! text and of an image, and the compression of a saved document.
//!
//! Every row is bound to its key both ways, so that a choice is written
//! the moment it is made (R8.3) and a change from elsewhere shows: a row's
//! items stand for the values of [`Values`], in the row's order. A value
//! the settings hold that no item stands for is kept as written: a
//! resolution's row shows its key's default, the paper's row the item it
//! showed before, as a combo row always shows one. The
//! resolutions are upstream's list; a scanner that has not the one chosen
//! scans at its own nearest (`options::nearest`).

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::numbers;
use atomos_quantity_notation::{Count, Notation, Resolution, paper};

use crate::messages;
use crate::settings::keys;
use crate::window::Window;

glib::wrapper! {
    /// The preferences.
    pub struct Preferences(ObjectSubclass<imp::Preferences>)
        @extends adw::PreferencesDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

/// The resolutions offered, upstream's (`set_dpi_combo`).
pub const RESOLUTIONS: [i32; 7] = [75, 150, 200, 300, 600, 1200, 2400];

/// The papers offered, each its width and height in tenths of a
/// millimetre as the settings keep them: first none, the whole of what the
/// scanner scans, then the one catalogue's (§5d rule 55), in its order.
#[must_use]
pub fn papers() -> Vec<(i32, i32)> {
    let tenths = |hundredths: u32| i32::try_from((hundredths + 5) / 10).unwrap_or(i32::MAX);
    std::iter::once((0, 0))
        .chain(paper::PAPERS.iter().map(|paper| {
            let (width, height) = paper.size();
            (tenths(width), tenths(height))
        }))
        .collect()
}

/// The labels of [`papers`], in the person's language: "Automatic", then
/// each paper's name as the catalogue has it.
#[must_use]
pub fn paper_labels(notation: &Notation<'_>) -> Vec<String> {
    std::iter::once(messages::translated(messages::PAPER_AUTOMATIC))
        .chain(paper::PAPERS.iter().map(|paper| paper.titled(notation)))
        .collect()
}

/// The delays between pages offered, in milliseconds.
pub const DELAYS: [i32; 5] = [0, 3000, 6000, 10_000, 15_000];

/// The sides offered, the schema's choices.
pub const SIDES: [&str; 2] = ["front", "both"];

/// The values a row's items stand for, in the row's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Values {
    /// Strings, a key of type `s`.
    Words(&'static [&'static str]),
    /// Whole numbers, a key of type `i`.
    Numbers(&'static [i32]),
}

impl Preferences {
    /// The preferences of `settings`, each row bound to its key.
    #[must_use]
    pub fn new(settings: &gio::Settings) -> Self {
        let preferences: Self = glib::Object::builder()
            .property("settings", settings)
            .build();
        let imp = preferences.imp();
        let notation = numbers::notation();
        for (list, default) in [(&imp.text_resolutions, 150), (&imp.photo_resolutions, 300)] {
            let labels: Vec<String> = RESOLUTIONS
                .iter()
                .map(|dpi| resolution_label(*dpi, default, &notation))
                .collect();
            let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
            list.splice(0, list.n_items(), &labels);
        }
        let labels = paper_labels(&notation);
        let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
        imp.paper_sizes
            .splice(0, imp.paper_sizes.n_items(), &labels);
        bound(
            settings,
            keys::PAGE_SIDE,
            &imp.page_side,
            Values::Words(&SIDES),
        );
        bound(
            settings,
            keys::PAGE_DELAY,
            &imp.page_delay,
            Values::Numbers(&DELAYS),
        );
        bound(
            settings,
            keys::TEXT_DPI,
            &imp.text_dpi,
            Values::Numbers(&RESOLUTIONS),
        );
        bound(
            settings,
            keys::PHOTO_DPI,
            &imp.photo_dpi,
            Values::Numbers(&RESOLUTIONS),
        );
        paper_bound(settings, &imp.paper_size);
        settings
            .bind(keys::JPEG_QUALITY, &imp.quality.adjustment(), "value")
            .mapping(|variant, _| {
                variant
                    .get::<i32>()
                    .map(|quality| f64::from(quality).to_value())
            })
            .set_mapping(|value, _| {
                value
                    .get::<f64>()
                    .ok()
                    .map(|quality| rounded(quality).to_variant())
            })
            .build();
        // The ends are marked, and their words stand under them in labels
        // of their own, which wrap where a mark's label cannot (R23.7).
        imp.quality.add_mark(0.0, gtk::PositionType::Bottom, None);
        imp.quality.add_mark(100.0, gtk::PositionType::Bottom, None);
        imp.minimum_size
            .set_label(&messages::translated(messages::MINIMUM_SIZE));
        imp.full_detail
            .set_label(&messages::translated(messages::FULL_DETAIL));
        preferences
    }

    /// Each combo row and the key it writes.
    #[must_use]
    pub fn rows(&self) -> [(adw::ComboRow, &'static str); 5] {
        let imp = self.imp();
        [
            (imp.page_side.get(), keys::PAGE_SIDE),
            (imp.paper_size.get(), keys::PAPER_WIDTH),
            (imp.page_delay.get(), keys::PAGE_DELAY),
            (imp.text_dpi.get(), keys::TEXT_DPI),
            (imp.photo_dpi.get(), keys::PHOTO_DPI),
        ]
    }

    /// The compression's scale.
    #[must_use]
    pub fn quality(&self) -> gtk::Scale {
        self.imp().quality.get()
    }
}

/// Shows the preferences of `window`'s settings over it: the program's
/// `preferences`. Nothing is shown over another window.
pub fn present(window: &gtk::Window) {
    if let Some(window) = window.downcast_ref::<Window>() {
        Preferences::new(&window.settings()).present(Some(window));
    }
}

/// The label of `dpi` in a list whose default is `default`, in
/// `notation`: upstream's labels of the default, the draft and the high
/// resolution, their number in the locale's digit groups; any other by the
/// one writer of a resolution (§5d rule 55).
#[must_use]
pub fn resolution_label(dpi: i32, default: i32, notation: &Notation<'_>) -> String {
    let dots = dpi.unsigned_abs();
    let message = if dpi == default {
        messages::DPI_DEFAULT
    } else if dpi == 75 {
        messages::DPI_DRAFT
    } else if dpi == 1200 {
        messages::DPI_HIGH
    } else {
        return Resolution(dots).written(notation);
    };
    messages::filled(message, &[&Count(u64::from(dots)).written(notation)])
}

/// Binds `row`'s selected item to `key`, both ways: the item of the key's
/// value is selected, and the value of the item selected written.
fn bound(settings: &gio::Settings, key: &str, row: &adw::ComboRow, values: Values) {
    settings
        .bind(key, row, "selected")
        .mapping(move |variant, _| {
            let position = match values {
                Values::Words(words) => {
                    let word = variant.str()?;
                    words.iter().position(|known| *known == word)?
                }
                Values::Numbers(numbers) => {
                    let number = variant.get::<i32>()?;
                    numbers.iter().position(|known| *known == number)?
                }
            };
            u32::try_from(position)
                .ok()
                .map(|position| position.to_value())
        })
        .set_mapping(move |value, _| {
            let position = usize::try_from(value.get::<u32>().ok()?).ok()?;
            match values {
                Values::Words(words) => words.get(position).map(ToVariant::to_variant),
                Values::Numbers(numbers) => numbers.get(position).map(ToVariant::to_variant),
            }
        })
        .build();
}

/// Binds the paper row to the paper's two keys: the item of their pair is
/// selected, and the pair of the item selected written, the height first
/// read back after the width.
fn paper_bound(settings: &gio::Settings, row: &adw::ComboRow) {
    let shown = glib::clone!(
        #[weak]
        row,
        #[weak]
        settings,
        move || {
            let pair = (
                settings.int(keys::PAPER_WIDTH),
                settings.int(keys::PAPER_HEIGHT),
            );
            // A pair no item stands for leaves the row as it was: a combo
            // row always shows an item, and showing another would write it.
            if let Some(position) = papers()
                .iter()
                .position(|paper| *paper == pair)
                .and_then(|position| u32::try_from(position).ok())
                && row.selected() != position
            {
                row.set_selected(position);
            }
        }
    );
    shown();
    settings.connect_changed(Some(keys::PAPER_HEIGHT), move |_, _| shown());
    row.connect_selected_notify(glib::clone!(
        #[weak]
        settings,
        move |row| {
            let chosen = usize::try_from(row.selected())
                .ok()
                .and_then(|position| papers().get(position).copied());
            if let Some((width, height)) = chosen {
                let _ = settings.set_int(keys::PAPER_WIDTH, width);
                let _ = settings.set_int(keys::PAPER_HEIGHT, height);
            }
        }
    ));
}

/// `value` rounded to a whole number within the scale's range.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the scale's values lie between 0 and 100"
)]
fn rounded(value: f64) -> i32 {
    value.round().clamp(0.0, 100.0) as i32
}
