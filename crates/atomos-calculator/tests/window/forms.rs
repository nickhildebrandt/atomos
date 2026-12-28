// SPDX-License-Identifier: GPL-3.0-or-later

//! A result's forms and its marker in the window: the owner's decision
//! Q-601 of 2026-12-20 -- an exact result switched between a decimal, an
//! improper fraction and a mixed number, and a value marked "\u{2248}"
//! where its text is not its value -- by the switch beside the display
//! and its key, into the history and the worksheet, drawn in every style,
//! in German and at the narrowest width; and roadmap M12.83's second part,
//! the recurring decimal as a fourth form and the continued fraction and
//! the best fraction that the functions `cfrac` and `bestfrac` show. GNOME
//! Calculator had none of them.

use std::path::Path;

use adw::prelude::*;
use atomos_calculator::application;
use atomos_calculator::history_entry::HistoryEntry;
use atomos_calculator::settings::View;
use atomos_calculator::window::Window;
use atomos_calculator_model::form::Form;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::{accessibility, layout, picture, translations};

use super::{descendants, drained, golden, keyed, on, part, registered, said, window};

/// The display's marker, and whether it is shown.
fn marker(window: &Window) -> gtk::Label {
    part(&on(window).display(), "approximate_marker")
}

/// The switch of the result's form.
fn switch(window: &Window) -> gtk::Button {
    part(&on(window).display(), "form_button")
}

/// Switches the result's form as the switch and its key do.
fn switched(window: &Window) {
    WidgetExt::activate_action(window, "win.switch-form", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
}

/// The display's text, the history's newest answer, its form and its
/// marker.
fn display_and_newest(window: &Window) -> (String, String, Form, bool) {
    let sheet = on(window);
    let newest = sheet
        .history()
        .get(0)
        .unwrap_or_else(|| panic!("no calculation in the history"));
    (
        sheet.equation().display(),
        newest.answer,
        newest.form,
        newest.approximate,
    )
}

/// Verifies: Q-601 (the toggle). Technique: state transition -- a result,
/// the switch round its forms, undo and redo of a switch, the switch in
/// the Conversion view, a result of one form, a new result.
/// Oracle: Q-601's example (1.75, 7/4, 1 3/4); the switch is shown, and
/// its action enabled, only for a result that offers another form; the
/// history's newest calculation, and the worksheet, keep the form shown;
/// its key is Shift+Ctrl+F.
pub(crate) fn switched_round_its_forms() {
    let window = window(View::Basic);
    assert_eq!(
        registered().accels_for_action("win.switch-form"),
        ["<Shift><Control>f"]
    );
    assert!(!switch(&window).is_visible());
    keyed(&window, "7\u{f7}4=");
    let button = switch(&window);
    assert!(button.is_visible());
    assert_eq!(button.tooltip_text().as_deref(), Some("Show as Fraction"));
    assert_eq!(button.action_name().as_deref(), Some("win.switch-form"));
    let mut seen = vec![display_and_newest(&window)];
    for _ in 0..3 {
        switched(&window);
        seen.push(display_and_newest(&window));
    }
    let decimal = ("1.75".to_owned(), "1.75".to_owned(), Form::Decimal, false);
    assert_eq!(
        seen,
        [
            decimal.clone(),
            (
                "7\u{2044}4".to_owned(),
                "7\u{2044}4".to_owned(),
                Form::ImproperFraction,
                false
            ),
            (
                "1\u{2009}3\u{2044}4".to_owned(),
                "1\u{2009}3\u{2044}4".to_owned(),
                Form::MixedNumber,
                false
            ),
            decimal,
        ]
    );
    switched(&window);
    assert_eq!(
        switch(&window).tooltip_text().as_deref(),
        Some("Show as Mixed Number")
    );
    let kept = on(&window).worksheet().calculations;
    assert_eq!(
        (
            kept[0].form,
            kept[0].value.as_ref().map(ToString::to_string)
        ),
        (Form::ImproperFraction, Some("7/4".to_owned()))
    );
    let mut undone = Vec::new();
    for action in ["win.undo", "win.redo"] {
        WidgetExt::activate_action(&window, action, None)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        drained();
        undone.push((
            display_and_newest(&window),
            on(&window).worksheet().calculations[0].form,
        ));
    }
    assert_eq!(
        undone,
        [
            (
                ("1.75".to_owned(), "1.75".to_owned(), Form::Decimal, false),
                Form::Decimal
            ),
            (
                (
                    "7\u{2044}4".to_owned(),
                    "7\u{2044}4".to_owned(),
                    Form::ImproperFraction,
                    false
                ),
                Form::ImproperFraction
            ),
        ],
        "undo and redo take the history and the worksheet with them"
    );
    window.set_view(View::Conversion);
    drained();
    switched(&window);
    window.set_view(View::Basic);
    drained();
    assert_eq!(
        display_and_newest(&window).2,
        Form::ImproperFraction,
        "the Conversion view shows no display to switch"
    );
    keyed(&window, "\u{d7}4=");
    assert_eq!(on(&window).equation().display(), "7");
    assert!(!switch(&window).is_visible(), "an integer has no fraction");
    assert_eq!(
        window
            .lookup_action("switch-form")
            .map(|action| action.is_enabled()),
        Some(false)
    );
    window.destroy();
}

/// Verifies: Q-601 (marked where rounded). Technique: partition -- a
/// rounded decimal, its fraction, and a value without an exact rational.
/// Oracle: Q-601's definition; the marker is shown with the text it marks,
/// in the display and in the history's row, its accessible description
/// "Approximately", and Copy Calculation relates the two by "\u{2248}".
pub(crate) fn marked_where_rounded() {
    let window = window(View::Basic);
    keyed(&window, "1\u{f7}3=");
    let shown_marker = marker(&window);
    assert!(shown_marker.is_visible());
    assert_eq!(shown_marker.label(), "\u{2248}");
    assert!(gtk::test_accessible_has_property(
        &shown_marker,
        gtk::AccessibleProperty::Description
    ));
    assert_eq!(
        shown_marker.tooltip_text().as_deref(),
        Some("Approximately")
    );
    let row_marker = descendants(on(&window).history_view().upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<HistoryEntry>().ok())
        .map(|entry| part::<gtk::Label>(&entry, "approximate_marker"))
        .next();
    assert!(row_marker.is_some_and(|label| label.is_visible()));
    let newest = on(&window).history().get(0);
    assert_eq!(
        newest.map(|calculation| calculation.to_string()),
        Some("1\u{f7}3 \u{2248} 0.333333333".to_owned())
    );
    switched(&window);
    assert!(!marker(&window).is_visible(), "a fraction is exact");
    assert_eq!(on(&window).equation().display(), "1\u{2044}3");
    switched(&window);
    assert!(
        !marker(&window).is_visible(),
        "a recurring decimal is exact"
    );
    assert_eq!(on(&window).equation().display(), "0.3\u{305}");
    switched(&window);
    assert!(marker(&window).is_visible());
    on(&window).equation().insert("+1");
    drained();
    assert!(
        !marker(&window).is_visible(),
        "the marker is the result's, not an expression's"
    );
    window.destroy();
}

/// The window with a result shown as a mixed number, drawn.
fn drawn_mixed(size: Option<(i32, i32)>) -> (gtk::gdk::Texture, String) {
    let window = window(View::Basic);
    if let Some((width, height)) = size {
        assert_eq!(
            layout::fits(&window, width, height),
            Vec::<String>::new(),
            "{width} by {height}"
        );
    }
    keyed(&window, "22\u{f7}7=");
    switched(&window);
    switched(&window);
    assert_eq!(
        on(&window).equation().display(),
        "3\u{2009}1\u{2044}7",
        "the mixed number"
    );
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let tree = accessibility::tree(&window);
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    window.destroy();
    (drawn, tree)
}

/// The window with a rounded result, marked, drawn.
fn drawn_marked() -> gtk::gdk::Texture {
    let window = window(View::Basic);
    keyed(&window, "2\u{f7}3=");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    drawn
}

/// Compares a drawing with its golden of the topic `fractions`.
fn compared(drawn: &gtk::gdk::Texture, file: &str) {
    picture::compare(drawn, &golden("fractions", file))
        .unwrap_or_else(|error| panic!("{file}: {}", said(&error)));
}

/// Verifies: Q-601 and Q-628 (the HIG's polish). Technique: reference
/// pictures -- a mixed number with its switch, and a marked decimal, in the
/// light style, at the narrowest width, in the dark style and in high
/// contrast, and the accessibility tree. Oracle: the reviewed reference
/// pictures and tree, nothing unnamed.
pub(crate) fn drawn_in_every_style() {
    let (drawn, tree) = drawn_mixed(None);
    compared(&drawn, "mixed.png");
    accessibility::compare(&tree, &golden("fractions", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    compared(&drawn_marked(), "marked.png");
    compared(&drawn_mixed(Some((360, 294))).0, "narrowest.png");
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    drained();
    let dark = (drawn_mixed(None).0, drawn_marked());
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
    compared(&dark.0, "mixed-dark.png");
    compared(&dark.1, "marked-dark.png");
    let contrast = gio::Settings::new("org.gnome.desktop.a11y.interface");
    contrast
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let high = (drawn_mixed(None).0, drawn_marked());
    contrast.reset("high-contrast");
    drained();
    compared(&high.0, "mixed-high-contrast.png");
    compared(&high.1, "marked-high-contrast.png");
}

/// Solves an expression typed into the emptied display, and the display's
/// text.
fn answer_shown(window: &Window, expression: &str) -> String {
    on(window).equation().clear();
    on(window).equation().insert(expression);
    drained();
    keyed(window, "=");
    on(window).equation().display()
}

/// The window with 1/7 switched to its recurring decimal, drawn.
fn drawn_recurring() -> gtk::gdk::Texture {
    let window = window(View::Basic);
    keyed(&window, "1\u{f7}7=");
    switched(&window);
    switched(&window);
    assert_eq!(
        on(&window).equation().display(),
        "0.1\u{305}4\u{305}2\u{305}8\u{305}5\u{305}7\u{305}",
        "1/7's period"
    );
    let row = descendants(on(&window).history_view().upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<HistoryEntry>().ok())
        .map(|entry| {
            part::<gtk::Label>(&entry, "answer_label")
                .label()
                .to_string()
        })
        .next();
    assert_eq!(
        row.as_deref(),
        Some("0.142857"),
        "the row draws the period by a line, not by its marks"
    );
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    drawn
}

/// The window with the continued fraction of \u{3c0}, drawn.
fn drawn_continued() -> gtk::gdk::Texture {
    let window = window(View::Basic);
    assert_eq!(
        answer_shown(&window, "cfrac(\u{3c0})"),
        "[3; 7, 15, 1, 292, \u{2026}]"
    );
    assert!(marker(&window).is_visible(), "a cut continued fraction");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    on(&window).equation().clear();
    super::history::activated(&window, 0);
    assert_eq!(
        on(&window).equation().display(),
        "fromcfrac(3; 7; 15; 1; 292)",
        "the row goes back as a calculation takes it"
    );
    window.destroy();
    drawn
}

/// Verifies: M12.83 part 2 (Q-601's first set: continued fractions, the
/// best fraction, recurring decimals). Technique: state transition -- a
/// continued fraction asked for by `cfrac`, the switch leaving it for the
/// decimal and cycling without it, the best fraction `bestfrac` shows, the
/// history's row drawn and put back; and reference pictures, a recurring
/// decimal and a cut
/// continued fraction in the light and the dark style. Oracle: the forms'
/// documentation: 7/4 is `[1; 1, 3]` unmarked, \u{3c0} `[3; 7, 15, 1, 292,
/// \u{2026}]` marked at nine digits, the best fraction of \u{3c0} with a
/// denominator at most 1000 is 355/113 (its convergent), 1/7's period is
/// 142857, and a continued fraction's row goes back as the call of
/// `fromcfrac` on its terms; the reviewed reference pictures.
pub(crate) fn continued_best_and_recurring_drawn() {
    let window = window(View::Basic);
    assert_eq!(answer_shown(&window, "cfrac(7\u{f7}4)"), "[1; 1, 3]");
    assert!(!marker(&window).is_visible(), "an exact continued fraction");
    assert_eq!(
        (
            switch(&window).tooltip_text().as_deref().map(str::to_owned),
            display_and_newest(&window).2
        ),
        (Some("Show as Decimal".to_owned()), Form::ContinuedFraction)
    );
    let mut seen = Vec::new();
    for _ in 0..4 {
        switched(&window);
        seen.push(on(&window).equation().display());
    }
    assert_eq!(
        seen,
        ["1.75", "7\u{2044}4", "1\u{2009}3\u{2044}4", "1.75"],
        "the switch leaves the continued fraction for the forms it cycles"
    );
    assert_eq!(
        answer_shown(&window, "bestfrac(\u{3c0};1000)"),
        "355\u{2044}113"
    );
    assert_eq!(display_and_newest(&window).2, Form::ImproperFraction);
    window.destroy();
    let light = (drawn_recurring(), drawn_continued());
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    drained();
    let dark = (drawn_recurring(), drawn_continued());
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
    compared(&light.0, "recurring.png");
    compared(&light.1, "continued.png");
    compared(&dark.0, "recurring-dark.png");
    compared(&dark.1, "continued-dark.png");
}

/// Verifies: Q-601 in the person's language (R9.3, R9.4), as the German
/// result format's test goes on (`conformance::result_format_german`).
/// Technique: partition, the German catalogue. Oracle: the German
/// catalogue's translations: the switch says the form it switches to, the
/// marker "Ungef\u{e4}hr", and the drawn window shows them, with 22/7 as
/// its recurring decimal; the Fractions functions' refusals (`cfrac` of a
/// complex number, `bestfrac` past its float's precision) are German. The numbers
/// are written as the C locale writes them until the test kit's private
/// locale has German numbers (roadmap M12.107); till then the decimal
/// comma is the model's to prove (`tests/form.rs`, every format with the
/// radix `,`).
pub(crate) fn in_german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_calculator::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::PROGRAM.translate_from(compiled.path());
    let window = window(View::Basic);
    keyed(&window, "22\u{f7}7=");
    let mut labels = vec![switch(&window).tooltip_text().map(String::from)];
    for _ in 0..3 {
        switched(&window);
        labels.push(switch(&window).tooltip_text().map(String::from));
    }
    let recurring = on(&window).equation().display();
    let marker_tooltip = marker(&window).tooltip_text().map(String::from);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window);
    let refusal = |expression: &str| {
        answer_shown(&window, expression);
        let equation = on(&window).equation();
        super::until("the refusal", || !equation.status().is_empty());
        equation.status()
    };
    let refusals = [refusal("cfrac(i)"), refusal("bestfrac(\u{3c0};10^700)")];
    window.destroy();
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    assert_eq!(
        refusals[0], "Kettenbruch ist nur f\u{fc}r reelle Zahlen definiert",
        "a refusal of the Fractions category, translated"
    );
    assert!(
        refusals[1]
            .starts_with("Diese Zahl bestimmt ihren besten Bruch nur bis zu einem Nenner von "),
        "the refusal past the float's precision, translated: {}",
        refusals[1]
    );
    assert_eq!(
        labels,
        [
            Some("Als Bruch anzeigen".to_owned()),
            Some("Als gemischte Zahl anzeigen".to_owned()),
            Some("Als periodische Dezimalzahl anzeigen".to_owned()),
            Some("Als Dezimalzahl anzeigen".to_owned()),
        ]
    );
    assert_eq!(
        recurring, "3.1\u{305}4\u{305}2\u{305}8\u{305}5\u{305}7\u{305}",
        "22/7's period"
    );
    assert_eq!(marker_tooltip.as_deref(), Some("Ungef\u{e4}hr"));
    compared(
        &drawn.unwrap_or_else(|error| panic!("{}", said(&error))),
        "german.png",
    );
}

/// Verifies: Q-601 (the history follows the display's form by the solve
/// that made the answer, not by its value). Technique: state transition --
/// a result switched to its fraction, a second calculation of the same
/// value, undo back to the first result. Oracle: Q-601: the history keeps
/// the form each answer was shown in; the second calculation was never
/// switched, so it stays a decimal, and the first keeps its fraction.
pub(crate) fn followed_by_its_own_solve() {
    let window = window(View::Basic);
    keyed(&window, "7\u{f7}4=");
    switched(&window);
    keyed(&window, "3.5\u{f7}2=");
    assert_eq!(on(&window).equation().display(), "1.75");
    let mut undone = 0;
    while on(&window).equation().display() != "7\u{2044}4" && undone < 8 {
        WidgetExt::activate_action(&window, "win.undo", None)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        drained();
        undone += 1;
    }
    let forms: Vec<(String, Form)> = on(&window)
        .worksheet()
        .calculations
        .into_iter()
        .map(|calculation| (calculation.answer, calculation.form))
        .collect();
    window.destroy();
    assert_eq!(
        forms,
        [
            ("7\u{2044}4".to_owned(), Form::ImproperFraction),
            ("1.75".to_owned(), Form::Decimal),
        ],
        "oldest first: the first switched, the second never"
    );
}
