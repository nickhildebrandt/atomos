// SPDX-License-Identifier: GPL-3.0-or-later

//! The preferences: shown over the window by the application's action;
//! each row bound to its key both ways -- a choice written at once, a
//! change from elsewhere shown -- the paper's row to its two keys, the
//! compression's scale to the JPEG quality; and the resolutions labelled
//! as upstream labels them.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_document_scanner::messages;
use atomos_document_scanner::preferences::{
    self, DELAYS, Preferences, RESOLUTIONS, SIDES, resolution_label,
};
use atomos_document_scanner::settings::keys;
use atomos_quantity_notation::{Notation, Numbers};

use super::service::{ScanService, Script};
use super::{dialog_of, drained, fresh_settings, opened, registered, said, text};

/// The tests of this module.
pub(crate) fn preferences_tests() -> Vec<Test> {
    vec![
        Test::new("every_row_writes_its_setting_and_shows_it", rows_bound),
        Test::new("the_paper_row_writes_both_of_its_keys", paper_bound),
        Test::new(
            "the_compression_scale_writes_the_jpeg_quality",
            quality_bound,
        ),
        Test::new(
            "the_resolutions_are_labelled_as_upstream_labels_them",
            labelled,
        ),
        Test::new(
            "each_page_delay_is_the_span_the_desktop_s_writer_writes",
            delays_written,
        ),
        Test::new(
            "the_preferences_are_shown_over_the_scanner_s_window_alone",
            shown,
        ),
    ]
}

/// The strings `row` offers.
fn items_offered(row: &adw::ComboRow) -> Vec<String> {
    let model = row
        .model()
        .and_downcast::<gtk::StringList>()
        .unwrap_or_else(|| panic!("a row of strings"));
    (0..model.n_items())
        .filter_map(|position| model.string(position))
        .map(String::from)
        .collect()
}

/// Each delay between pages, data of the interface definition, is the span
/// the desktop's one writer of spans writes for its value (roadmap
/// M22.352): `3 s`, a no-break space before the second's symbol.
fn delays_written() {
    let shown = Preferences::new(&fresh_settings());
    let (row, _) = shown
        .rows()
        .into_iter()
        .find(|(_, key)| *key == keys::PAGE_DELAY)
        .unwrap_or_else(|| panic!("no delay row"));
    let written: Vec<String> = DELAYS
        .iter()
        .map(|milliseconds| {
            atomos_time_notation::duration::span(
                std::time::Duration::from_millis(u64::try_from(*milliseconds).unwrap_or_default()),
                atomos_time_notation::duration::Precision::Seconds,
                &atomos_gettext::English,
                '.',
            )
        })
        .collect();
    assert_eq!(items_offered(&row), written);
    assert_eq!(written[1], "3\u{a0}s");
}

/// Each row's choice is written to its key at once, and a value written
/// elsewhere selects its item; a value no item stands for selects the
/// default's.
fn rows_bound() {
    let settings = fresh_settings();
    let shown = Preferences::new(&settings);
    for (row, key) in shown.rows() {
        match key {
            keys::PAPER_WIDTH => {}
            keys::PAGE_SIDE => words_bound(&settings, &row, key, &SIDES),
            keys::PAGE_DELAY => numbers_bound(&settings, &row, key, &DELAYS),
            _ => numbers_bound(&settings, &row, key, &RESOLUTIONS),
        }
        settings.reset(key);
    }
}

/// `row` bound to the string `key`, its items standing for `words`.
fn words_bound(settings: &gio::Settings, row: &adw::ComboRow, key: &str, words: &[&str]) {
    assert_eq!(items_offered(row).len(), words.len(), "{key}");
    for (position, word) in words.iter().enumerate().rev() {
        row.set_selected(u32::try_from(position).unwrap_or_default());
        assert_eq!(settings.string(key), *word, "{key}");
    }
    for (position, word) in words.iter().enumerate() {
        settings
            .set_string(key, word)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        drained();
        assert_eq!(
            usize::try_from(row.selected()).ok(),
            Some(position),
            "{key}"
        );
    }
    row.set_selected(gtk::INVALID_LIST_POSITION);
    assert_eq!(settings.string(key), *words.last().unwrap_or(&""), "{key}");
}

/// `row` bound to the number `key`, its items standing for `numbers`.
fn numbers_bound(settings: &gio::Settings, row: &adw::ComboRow, key: &str, numbers: &[i32]) {
    assert_eq!(items_offered(row).len(), numbers.len(), "{key}");
    for (position, number) in numbers.iter().enumerate().rev() {
        row.set_selected(u32::try_from(position).unwrap_or_default());
        assert_eq!(settings.int(key), *number, "{key}");
    }
    for (position, number) in numbers.iter().enumerate() {
        settings
            .set_int(key, *number)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        drained();
        assert_eq!(
            usize::try_from(row.selected()).ok(),
            Some(position),
            "{key}"
        );
    }
    settings
        .set_int(key, 123)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let default = settings
        .default_value(key)
        .and_then(|value| value.get::<i32>())
        .unwrap_or_default();
    assert_eq!(
        usize::try_from(row.selected()).ok(),
        numbers.iter().position(|number| *number == default),
        "{key}"
    );
    row.set_selected(gtk::INVALID_LIST_POSITION);
    assert_eq!(settings.int(key), 123, "{key}");
}

/// The paper's row writes the width and the height of the paper chosen;
/// a pair written elsewhere selects its paper, once its height is
/// written; a pair of no paper offered is kept as written.
fn paper_bound() {
    let settings = fresh_settings();
    let shown = Preferences::new(&settings);
    let (row, key) = shown
        .rows()
        .into_iter()
        .find(|(_, key)| *key == keys::PAPER_WIDTH)
        .unwrap_or_else(|| panic!("the paper's row"));
    assert_eq!(key, keys::PAPER_WIDTH);
    let papers = preferences::papers();
    // The papers are the one catalogue's, by its names, and the sizes the
    // settings keep in tenths of a millimetre upstream's (§5d rule 55).
    assert_eq!(
        items_offered(&row),
        [
            "Automatic",
            "A6",
            "A5",
            "A4",
            "A3",
            "US Letter",
            "US Legal",
            "10 \u{d7} 15 cm (4 \u{d7} 6 in)",
        ]
    );
    assert_eq!(
        papers,
        [
            (0, 0),
            (1050, 1480),
            (1480, 2100),
            (2100, 2970),
            (2970, 4200),
            (2159, 2794),
            (2159, 3556),
            (1016, 1524),
        ]
    );
    assert_eq!(row.selected(), 0);
    for (position, (width, height)) in papers.iter().enumerate().rev() {
        row.set_selected(u32::try_from(position).unwrap_or_default());
        assert_eq!(
            (
                settings.int(keys::PAPER_WIDTH),
                settings.int(keys::PAPER_HEIGHT)
            ),
            (*width, *height)
        );
    }
    for (position, (width, height)) in papers.iter().enumerate() {
        settings
            .set_int(keys::PAPER_WIDTH, *width)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        settings
            .set_int(keys::PAPER_HEIGHT, *height)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        drained();
        assert_eq!(usize::try_from(row.selected()).ok(), Some(position));
    }
    settings
        .set_int(keys::PAPER_HEIGHT, 1234)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(settings.int(keys::PAPER_WIDTH), 1016);
    assert_eq!(settings.int(keys::PAPER_HEIGHT), 1234);
    settings.reset(keys::PAPER_WIDTH);
    settings.reset(keys::PAPER_HEIGHT);
}

/// The compression's scale shows the JPEG quality, and writes the value it
/// is moved to, whole.
fn quality_bound() {
    let settings = fresh_settings();
    let shown = Preferences::new(&settings);
    let scale = shown.quality();
    assert!((scale.value() - 75.0).abs() < f64::EPSILON);
    settings
        .set_int(keys::JPEG_QUALITY, 40)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!((scale.value() - 40.0).abs() < f64::EPSILON);
    scale.set_value(62.6);
    assert_eq!(settings.int(keys::JPEG_QUALITY), 63);
    scale.set_value(100.0);
    assert_eq!(settings.int(keys::JPEG_QUALITY), 100);
    settings.reset(keys::JPEG_QUALITY);
}

/// The text resolutions name 150 dpi the default, the image resolutions
/// 300 dpi; the lowest is a draft's and 1200 dpi high resolution.
fn labelled() {
    let settings = fresh_settings();
    let shown = Preferences::new(&settings);
    let rows = shown.rows();
    let row_of = |wanted: &str| {
        rows.iter()
            .find(|(_, key)| *key == wanted)
            .map_or_else(|| panic!("the row of {wanted}"), |(row, _)| row.clone())
    };
    let text_labels: Vec<String> = RESOLUTIONS
        .iter()
        .map(|dpi| resolution_label(*dpi, 150, &Notation::ENGLISH))
        .collect();
    assert_eq!(items_offered(&row_of(keys::TEXT_DPI)), text_labels);
    let photo_labels: Vec<String> = RESOLUTIONS
        .iter()
        .map(|dpi| resolution_label(*dpi, 300, &Notation::ENGLISH))
        .collect();
    assert_eq!(items_offered(&row_of(keys::PHOTO_DPI)), photo_labels);
    assert_eq!(
        text_labels,
        [
            messages::filled(messages::DPI_DRAFT, &["75"]),
            messages::filled(messages::DPI_DEFAULT, &["150"]),
            "200\u{a0}dpi".to_owned(),
            "300\u{a0}dpi".to_owned(),
            "600\u{a0}dpi".to_owned(),
            messages::filled(messages::DPI_HIGH, &["1200"]),
            "2400\u{a0}dpi".to_owned(),
        ]
    );
    assert_eq!(
        resolution_label(300, 300, &Notation::ENGLISH),
        "300 dpi (default)"
    );
    // In a locale that groups its digits, the number is grouped in every
    // label alike: German's full stop.
    let german = Notation {
        numbers: Numbers {
            radix: ',',
            group_separator: Some('.'),
        },
        ..Notation::ENGLISH
    };
    assert_eq!(
        resolution_label(1200, 300, &german),
        "1.200 dpi (high resolution)"
    );
    assert_eq!(resolution_label(2400, 300, &german), "2.400\u{a0}dpi");
}

/// The application's preferences action shows them over the scanner's
/// window, the compression's ends worded under its scale, the smallest
/// end's first, each in a label that wraps where a language makes it
/// long; over any other window, nothing is shown.
fn shown() {
    let service = ScanService::serving(Script::one_scanner());
    let window = opened(&service);
    registered().activate_action("preferences", None);
    let dialog = dialog_of::<Preferences>(&window);
    assert_eq!(dialog.settings(), window.settings());
    let under = dialog
        .quality()
        .next_sibling()
        .unwrap_or_else(|| panic!("nothing stands under the compression's scale"));
    let ends: Vec<(String, bool)> =
        std::iter::successors(under.first_child(), gtk::Widget::next_sibling)
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .map(|label| (label.label().to_string(), label.wraps()))
            .collect();
    assert_eq!(
        ends,
        [
            (text(messages::MINIMUM_SIZE), true),
            (text(messages::FULL_DETAIL), true)
        ]
    );
    dialog.close();
    drained();
    let other = gtk::Window::new();
    preferences::present(&other);
    drained();
    assert!(window.visible_dialog().is_none());
    other.destroy();
    window.destroy();
}
