// SPDX-License-Identifier: Apache-2.0

//! The contrast of a reference picture (R11.7), measured where a
//! comparison keeps its evidence, on a planted picture whose colours are
//! known.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_testkit::picture;

use super::{directory, shown};

/// The record's heading, its columns' names.
const HEADING: [&str; 13] = [
    "reference",
    "test",
    "style",
    "kind",
    "widget",
    "text",
    "bounds",
    "foreground",
    "background",
    "ratio",
    "required",
    "surrounding",
    "boundary",
];

/// The rows of every record in `evidence`'s `contrast/`, each its columns,
/// each record's heading checked and left out.
pub(crate) fn recorded_rows(evidence: &Path) -> Vec<Vec<String>> {
    let directory = evidence.join("contrast");
    let mut rows = Vec::new();
    let mut records: Vec<_> = std::fs::read_dir(&directory)
        .unwrap_or_else(|error| panic!("{}: {}", directory.display(), atomos_error::said(&error)))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .path()
        })
        .collect();
    records.sort();
    for record in records {
        let written = std::fs::read_to_string(&record)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut lines = written.lines();
        assert_eq!(
            lines
                .next()
                .map(|line| line.split('\t').collect::<Vec<_>>()),
            Some(HEADING.to_vec())
        );
        rows.extend(lines.map(|line| line.split('\t').map(str::to_owned).collect()));
    }
    rows
}

/// The row whose `column` is `value`.
fn row_where<'a>(rows: &'a [Vec<String>], column: usize, value: &str) -> &'a [String] {
    rows.iter()
        .find(|row| row[column] == value)
        .unwrap_or_else(|| panic!("no row with {value:?}: {rows:?}"))
}

/// The test's name, which the processes it starts run alone.
const NAME: &str = "a_reference_picture_s_contrast_is_recorded_where_its_evidence_is_kept";

/// The variable that tells a process the test starts which part it runs:
/// `run`, in a run of the CI driver, or `outside`, outside one.
const PART: &str = "ATOMOS_DESKTOP_TEST_CONTRAST";

/// Verifies: R11.7. Technique: partition. Oracle: specification.
///
/// A picture is noted, and its contrast measured, only in a run of the CI
/// driver, which [`picture::RUN`] names: each part in a process of its
/// own, with the variable set and without it.
pub(crate) fn recorded() {
    match std::env::var(PART).as_deref() {
        Ok("run") => measured_in_a_run(),
        Ok(_) => unnoted_outside_a_run(),
        Err(_) => {
            let run = directory();
            for (part, inside) in [("run", Some(run.path())), ("outside", None)] {
                let binary = std::env::current_exe()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let mut command = atomos_testkit::run::command(binary);
                command.args(["--exact", NAME]).env(PART, part);
                match inside {
                    Some(run) => command.env(picture::RUN, run),
                    None => command.env_remove(picture::RUN),
                };
                let output = command
                    .output()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                assert!(
                    output.status.success(),
                    "{part}: {}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}

/// Outside a run a picture is not noted: compared with evidence kept all
/// the same, it is measured nowhere.
fn unnoted_outside_a_run() {
    let (content, _) = measured_content();
    let window = shown(&content);
    let drawn = picture::rendered(&content)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let evidence = directory();
    let reference = evidence.path().join("reference.png");
    drawn
        .save_to_png(&reference)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    picture::compare_keeping(&drawn, &reference, evidence.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!evidence.path().join("contrast").exists());
    window.destroy();
}

/// In a run, the planted picture's contrast is WCAG's own values.
fn measured_in_a_run() {
    // Black on white, and a grey button with white words: WCAG's own
    // values, 21:1 and 4.54:1. Both texts large and bold, so that every
    // stem covers whole pixels and its core has the text's colour.
    let provider = gtk::CssProvider::new();
    provider.load_from_string(
        ".measured { background-color: #ffffff; padding: 12px; }
         .measured label.ink { color: #000000; font-size: 32px; font-weight: bold; }
         .measured button { background: #767676; color: #ffffff; box-shadow: none; }
         .measured button label { font-size: 24px; font-weight: bold; }",
    );
    let display = gtk::gdk::Display::default().unwrap_or_else(|| panic!("no display"));
    gtk::style_context_add_provider_for_display(
        &display,
        &provider,
        gtk::STYLE_PROVIDER_PRIORITY_USER,
    );
    let (content, button) = measured_content();
    let window = shown(&content);
    let drawn = picture::rendered(&content)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let evidence = directory();
    let reference = evidence.path().join("reference.png");
    drawn
        .save_to_png(&reference)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    picture::compare_keeping(&drawn, &reference, evidence.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let rows = recorded_rows(evidence.path());
    let reference = reference.display().to_string();
    let ink = row_where(&rows, 5, "Ink");
    assert_eq!(
        ink[..6].to_vec(),
        [
            reference.as_str(),
            "a_reference_picture_s_contrast_is_recorded_where_its_evidence_is_kept",
            "light",
            "large text",
            "GtkLabel",
            "Ink"
        ]
    );
    assert_eq!(
        ink[7..].to_vec(),
        ["#000000", "#ffffff", "21.00", "3.0", "-", "-"]
    );
    let act = row_where(&rows, 5, "Act");
    assert_eq!(
        act[3..]
            .iter()
            .filter(|column| !column.contains(','))
            .collect::<Vec<_>>(),
        [
            "large text",
            "GtkLabel",
            "Act",
            "#ffffff",
            "#767676",
            "4.54",
            "3.0",
            "-",
            "-"
        ]
    );
    let control = row_where(&rows, 3, "control");
    assert_eq!(
        control[4..]
            .iter()
            .filter(|column| !column.contains(','))
            .collect::<Vec<_>>(),
        [
            "GtkButton",
            "",
            "#ffffff",
            "#767676",
            "4.54",
            "3.0",
            "#ffffff",
            "4.54"
        ]
    );
    // Its bounds are the button's in the picture, which begins at the
    // corner of the content's border: 12 pixels of padding left of and
    // above the content's own origin.
    let bounds = button
        .compute_bounds(&content)
        .unwrap_or_else(|| panic!("the button has no bounds"));
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a widget's bounds lie far within an i32's range"
    )]
    let expected = format!(
        "{},{},{},{}",
        (bounds.x() + 12.0).floor() as i32,
        (bounds.y() + 12.0).floor() as i32,
        (bounds.x() + 12.0 + bounds.width()).ceil() as i32,
        (bounds.y() + 12.0 + bounds.height()).ceil() as i32
    );
    assert_eq!(control[6], expected);
    assert_eq!(rows.len(), 3, "{rows:?}");
    added_unwritten_and_unnoted(&content, evidence.path(), &rows);
    gtk::style_context_remove_provider_for_display(&display, &provider);
    window.destroy();
}

/// The record of `content`'s picture in `evidence` after its first,
/// `rows`: a second picture added to it, an unwritable record failing
/// nothing, and a picture the kit did not render measured nowhere.
fn added_unwritten_and_unnoted(content: &gtk::Box, evidence: &Path, rows: &[Vec<String>]) {
    // The process's next picture is added to its record, under the one
    // heading (which recorded_rows holds the first line to).
    let picture_path = evidence.join("reference.png");
    let again =
        picture::rendered(content).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    picture::compare_keeping(&again, &picture_path, evidence)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let twice = recorded_rows(evidence);
    assert_eq!(twice[3..], rows[..], "{twice:?}");
    // A record that cannot be written fails nothing: the measurement is
    // no gate, and the comparison holds.
    let drawn =
        picture::rendered(content).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    picture::compare_keeping(&drawn, &picture_path, &picture_path)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(recorded_rows(evidence).len(), 6);
    // A picture rendered elsewhere than by the kit has no regions noted,
    // and is measured nowhere; a comparison without evidence neither.
    let elsewhere = directory();
    let loaded = gtk::gdk::Texture::from_filename(evidence.join("reference.png"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    picture::compare_keeping(&loaded, &evidence.join("reference.png"), elsewhere.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!elsewhere.path().join("contrast").exists());
}

/// The planted content, `measured` by the style: a large black label, a
/// grey button with white words, an empty label and an inactive button;
/// and its button.
fn measured_content() -> (gtk::Box, gtk::Button) {
    let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
    content.add_css_class("measured");
    let ink = gtk::Label::new(Some("Ink"));
    ink.add_css_class("ink");
    content.append(&ink);
    let button = gtk::Button::with_label("Act");
    button.set_halign(gtk::Align::Center);
    content.append(&button);
    // A label without a text shows nothing to measure.
    content.append(&gtk::Label::new(None));
    // An inactive control is asked no contrast, nor is its text.
    let inactive = gtk::Button::with_label("Inactive");
    inactive.set_sensitive(false);
    content.append(&inactive);
    (content, button)
}
