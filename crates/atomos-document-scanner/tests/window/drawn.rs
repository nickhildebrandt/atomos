// SPDX-License-Identifier: GPL-3.0-or-later

//! The window as a person and a screen reader meet it, held to its
//! reference pictures and accessibility trees: the status page with no
//! scanner and ready, the document of a turned page and a cropped one, the
//! banner of a source that loses detail, the key's confirmation, a scan
//! refused, the question before a page's file is replaced and the
//! preferences; in German, in the dark and the high-contrast styles and at
//! the smallest size; and the window held to the rulebook's interaction
//! patterns (§23).

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::help;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, conformance, layout, picture, translations};
use atomos_document_scanner::application::{self, PROGRAM};
use atomos_document_scanner::keys;
use atomos_document_scanner::messages;
use atomos_document_scanner::preferences::Preferences;
use atomos_document_scanner::settings;
use atomos_document_scanner::window::Window;
use atomos_document_scanner_model::advice;
use atomos_document_scanner_model::export;
use atomos_document_scanner_model::page::{CropChoice, PaperSize};
use atomos_document_scanner_model::scanner::Condition;
use serde_json::json;

use super::editing::with_pages;
use super::service::{
    PAPER_DPI, ScanService, Script, Shade, Step, capabilities, key_shown, refusal, source,
};
use super::{
    act, alert, chooser_answered, dialog_of, dismissed, golden, idle, opened, registered, respond,
    said, scratch, select, settled, text,
};

/// The tests of this module.
pub(crate) fn drawn_tests() -> Vec<Test> {
    vec![
        Test::new("the_status_page_is_drawn_and_named", status_page),
        Test::new("the_document_is_drawn_and_named", document_drawn),
        Test::new("the_lossy_banner_is_drawn_and_named", lossy),
        Test::new("the_key_s_confirmation_is_drawn_and_named", confirmation),
        Test::new("a_refused_scan_s_dialog_is_drawn_and_named", refused),
        Test::new(
            "the_question_before_a_file_is_replaced_is_drawn_and_named",
            replace_question,
        ),
        Test::new("the_preferences_are_drawn_and_named", preferences),
        Test::new("the_window_is_drawn_and_named_in_german", german),
        Test::new(
            "the_compression_s_words_wrap_under_its_ends_in_polish",
            compression_wrapped,
        ),
        Test::new("the_dark_style_is_drawn", dark),
        Test::new("the_high_contrast_style_is_drawn", high_contrast),
        Test::new("every_view_fits_the_smallest_window", smallest),
        Test::new("the_window_keeps_the_interaction_patterns", conforms),
        Test::new(
            "every_view_fits_the_smallest_window_in_every_shipped_language",
            every_language,
        ),
        Test::new(
            "the_primary_menu_holds_the_document_s_actions",
            primary_menu,
        ),
    ]
}

/// `window` drawn and named, compared with the goldens `name` of `topic`.
pub(crate) fn compared(window: &Window, topic: &str, name: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, &format!("{name}.png")))
        .unwrap_or_else(|error| panic!("{topic} {name}: {}", said(&error)));
    let tree = accessibility::tree(window);
    accessibility::compare(&tree, &golden(topic, &format!("{name}.txt")))
        .unwrap_or_else(|error| panic!("{topic} {name}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(window),
        Vec::<String>::new(),
        "{topic} {name}"
    );
}

/// A window ready to scan from the tests' one scanner.
fn ready(service: &ScanService) -> Window {
    opened(service)
}

/// A window of two pages: the first turned a quarter right, the second
/// cropped to A5 and selected.
fn two_pages(service: &ScanService) -> Window {
    let window = with_pages(service, &[Shade::Blue, Shade::Red], false);
    select(&window, 0);
    act(&window, "win.rotate-right", None);
    select(&window, 1);
    act(&window, "win.crop", Some(&"A5".to_variant()));
    assert_eq!(
        window
            .pages()
            .get(1)
            .map(atomos_document_scanner_model::page::Page::crop_choice),
        Some(CropChoice::Paper(PaperSize::A5))
    );
    idle(&window);
    window
}

/// The status page, with no scanner and with one ready.
fn status_page() {
    let none = ScanService::serving(Script::no_scanner());
    let window = opened(&none);
    compared(&window, "startup", "no-scanners");
    window.destroy();
    let one = ScanService::serving(Script::one_scanner());
    let window = ready(&one);
    compared(&window, "startup", "ready");
    window.destroy();
}

/// The document of a turned page and a cropped one.
fn document_drawn() {
    let service = ScanService::serving(Script::one_scanner());
    let window = two_pages(&service);
    compared(&window, "document", "window");
    window.destroy();
}

/// A scanner whose feeder loses detail, the feeder chosen.
fn lossy_scanner() -> Script {
    let mut script = Script::one_scanner();
    script.answer_capabilities(
        "office",
        capabilities(&[
            source("platen", false, true, &[PAPER_DPI]),
            source("feeder", false, false, &[PAPER_DPI]),
        ]),
    );
    script
}

/// The banner over the status page.
fn lossy() {
    let service = ScanService::serving(lossy_scanner());
    let window = opened(&service);
    act(&window, "win.scan-type", Some(&"adf".to_variant()));
    compared(&window, "lossy", "window");
    window.destroy();
}

/// The confirmation of a scanner's key nobody confirmed.
fn confirmation() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| {
        script.scans.push_back(vec![Step::Refused(refusal(
            "KeyUnconfirmed",
            key_shown("office"),
        ))]);
    });
    let window = opened(&service);
    act(&window, "win.scan", Some(&"single".to_variant()));
    let _ = dialog_of::<adw::AlertDialog>(&window);
    compared(&window, "confirm", "window");
    window.destroy();
}

/// A scan from the feeder refused because the feeder is empty, as a person
/// sees it: a dialog over the status page, its heading saying what failed,
/// its body what to do, and its Close; no page is taken.
fn refused() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| {
        script.scans.push_back(vec![Step::Refused(refusal(
            "Condition",
            json!({ "scanner": "office", "condition": Condition::FeederEmpty.word() }),
        ))]);
    });
    let window = opened(&service);
    act(&window, "win.scan", Some(&"adf".to_variant()));
    assert_eq!(
        alert(&window),
        (
            text(advice::FEEDER_EMPTY),
            text(advice::CONDITION_FEEDER_EMPTY)
        )
    );
    idle(&window);
    assert_eq!(window.pages(), []);
    compared(&window, "refused", "window");
    dismissed(&window);
    window.destroy();
}

/// The question before a page's file is replaced, as a person sees it: a
/// document of two pages saved as PNG under `letter.png`, where the first
/// page's file, `letter-1.png`, is there already; the dialog names that
/// file, Cancel is its default and Replace is drawn as destructive.
/// Cancelled, the file is left as it was.
fn replace_question() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green], false);
    window
        .settings()
        .set_string(settings::keys::SAVE_FORMAT, "image/png")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let directory = scratch("replace-drawn-");
    let chosen = directory.path().join("letter.png");
    let first = export::indexed(&chosen, 0, 2);
    assert_eq!(first, directory.path().join("letter-1.png"));
    std::fs::write(&first, b"kept").unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.save", None);
    chooser_answered(
        gtk::ResponseType::Accept,
        Some(directory.path()),
        Some("letter.png"),
    );
    let dialog = dialog_of::<adw::AlertDialog>(&window);
    let heading = messages::filled(messages::REPLACE_HEADING, &["letter-1.png"]);
    assert_eq!(dialog.heading(), Some(heading.into()));
    assert_eq!(dialog.default_response().as_deref(), Some("cancel"));
    assert_eq!(
        dialog.response_appearance("replace"),
        adw::ResponseAppearance::Destructive
    );
    compared(&window, "replace", "window");
    respond(&window, &text(messages::CANCEL));
    settled();
    assert_eq!(
        std::fs::read(&first).unwrap_or_else(|error| panic!("{}", said(&error))),
        b"kept"
    );
    assert!(window.changed());
    window.destroy();
}

/// The preferences over the window.
fn preferences() {
    let service = ScanService::serving(Script::one_scanner());
    let window = opened(&service);
    registered().activate_action("preferences", None);
    let _ = dialog_of::<Preferences>(&window);
    compared(&window, "preferences", "window");
    window.destroy();
}

/// The document, the key's confirmation and the preferences, in German.
fn german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::translate_from(compiled.path());
    let drawn = std::panic::catch_unwind(|| {
        let service = ScanService::serving(Script::one_scanner());
        let window = two_pages(&service);
        compared(&window, "german", "document");
        window.destroy();
        service.script(|script| {
            script.scans.push_back(vec![Step::Refused(refusal(
                "KeyUnconfirmed",
                key_shown("office"),
            ))]);
        });
        let window = opened(&service);
        act(&window, "win.scan", Some(&"single".to_variant()));
        let _ = dialog_of::<adw::AlertDialog>(&window);
        compared(&window, "german", "confirm");
        window.destroy();
        let window = opened(&service);
        registered().activate_action("preferences", None);
        let _ = dialog_of::<Preferences>(&window);
        compared(&window, "german", "preferences");
        window.destroy();
    });
    application::translate_from(Path::new(program::LOCALE_DIRECTORY));
    if let Err(panic) = drawn {
        std::panic::resume_unwind(panic);
    }
}

/// Verifies: R23.7. Technique: scenario, the language whose words for the
/// compression's ends are the longest the Document Scanner ships. Oracle:
/// reference picture. The preferences in Polish at the smallest width,
/// tall enough to show the Compression row: the scale across the row under
/// its title, and the Polish words for its ends, the longest shipped,
/// each wrapping under its end.
fn compression_wrapped() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/pl.po"),
        messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::translate_from(compiled.path());
    let drawn = std::panic::catch_unwind(|| {
        let service = ScanService::serving(Script::one_scanner());
        let window = opened(&service);
        registered().activate_action("preferences", None);
        let _ = dialog_of::<Preferences>(&window);
        assert_eq!(layout::fits(&window, 360, 640), Vec::<String>::new());
        compared(&window, "polish", "preferences");
        window.destroy();
    });
    application::translate_from(Path::new(program::LOCALE_DIRECTORY));
    if let Err(panic) = drawn {
        std::panic::resume_unwind(panic);
    }
}

/// The status page ready and the document, dark.
fn dark() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    settled();
    assert!(styles.is_dark());
    let drawn = std::panic::catch_unwind(|| {
        let service = ScanService::serving(Script::one_scanner());
        let window = ready(&service);
        compared(&window, "dark", "ready");
        window.destroy();
        let window = two_pages(&service);
        compared(&window, "dark", "document");
        window.destroy();
    });
    styles.set_color_scheme(adw::ColorScheme::Default);
    settled();
    if let Err(panic) = drawn {
        std::panic::resume_unwind(panic);
    }
}

/// The status page ready and the document, in high contrast.
fn high_contrast() {
    // Without a portal, libadwaita reads the desktop's own setting.
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    settings
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    assert!(adw::StyleManager::default().is_high_contrast());
    let drawn = std::panic::catch_unwind(|| {
        let service = ScanService::serving(lossy_scanner());
        let window = ready(&service);
        act(&window, "win.scan-type", Some(&"adf".to_variant()));
        compared(&window, "high-contrast", "lossy");
        window.destroy();
        let window = two_pages(&service);
        compared(&window, "high-contrast", "document");
        window.destroy();
    });
    settings.reset("high-contrast");
    settled();
    if let Err(panic) = drawn {
        std::panic::resume_unwind(panic);
    }
}

/// Every view works at the kit's smallest size: nothing drawn beyond it,
/// nothing warned of.
fn smallest() {
    let service = ScanService::serving(lossy_scanner());
    let window = ready(&service);
    act(&window, "win.scan-type", Some(&"adf".to_variant()));
    assert_eq!(layout::fits(&window, 360, 294), Vec::<String>::new());
    compared(&window, "narrow", "ready");
    window.destroy();
    let service = ScanService::serving(Script::one_scanner());
    let window = two_pages(&service);
    assert_eq!(layout::fits(&window, 360, 294), Vec::<String>::new());
    compared(&window, "narrow", "document");
    registered().activate_action("preferences", None);
    let _ = dialog_of::<Preferences>(&window);
    assert_eq!(layout::fits(&window, 360, 294), Vec::<String>::new());
    compared(&window, "narrow", "preferences");
    window.destroy();
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| {
        script.scans.push_back(vec![Step::Refused(refusal(
            "KeyUnconfirmed",
            key_shown("office"),
        ))]);
    });
    let window = opened(&service);
    act(&window, "win.scan", Some(&"single".to_variant()));
    let _ = dialog_of::<adw::AlertDialog>(&window);
    assert_eq!(layout::fits(&window, 360, 294), Vec::<String>::new());
    compared(&window, "narrow", "confirm");
    window.destroy();
}

/// Verifies: R23.7. Technique: partition. Oracle: specification.
/// Every view at 360 by 294 in every language the Document Scanner ships
/// -- ready to scan from a feeder, a document of two pages, and its
/// preferences over it, the Compression row's words under its scale's
/// ends wrapping where a language makes them long -- held by the test
/// kit's `conformance::every_language`, which finds nothing too wide. Each
/// window keeps its scanner's service until the test ends.
fn every_language() {
    let services = std::cell::RefCell::new(Vec::new());
    let kept = |service: ScanService, window: Window| {
        services.borrow_mut().push(service);
        window
    };
    let feeder = || {
        let service = ScanService::serving(lossy_scanner());
        let window = ready(&service);
        act(&window, "win.scan-type", Some(&"adf".to_variant()));
        kept(service, window)
    };
    let document = || {
        let service = ScanService::serving(Script::one_scanner());
        let window = two_pages(&service);
        kept(service, window)
    };
    let preferences = || {
        let service = ScanService::serving(Script::one_scanner());
        let window = two_pages(&service);
        registered().activate_action("preferences", None);
        let _ = dialog_of::<Preferences>(&window);
        kept(service, window)
    };
    let views: [conformance::View<'_, Window>; 3] = [
        ("ready", &feeder),
        ("a document", &document),
        ("the preferences", &preferences),
    ];
    let found = conformance::every_language(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &views,
    );
    assert_eq!(found, Vec::<String>::new());
}

/// The Document Scanner keeps every rule the test kit checks: its menu,
/// its key table with every common key and F10, its widths, its page of
/// the manual.
fn conforms() {
    let application = registered();
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Green], false);
    assert_eq!(
        conformance::violations(
            &PROGRAM,
            &application,
            &window,
            Path::new(env!("CARGO_MANIFEST_DIR"))
        ),
        Vec::<String>::new()
    );
    assert!(
        keys::TABLE
            .iter()
            .any(|row| row.action.is_none() && row.keys == ["F10"]),
        "the table lists the primary menu's key"
    );
    assert_eq!(
        help::page(Path::new(help::DIRECTORY), &PROGRAM),
        Path::new("/usr/share/doc/atomos/html/desktop/document-scanner.html")
    );
    window.destroy();
}

/// The actions of each group of a menu.
fn groups(menu: &gio::MenuModel) -> Vec<Vec<String>> {
    (0..menu.n_items())
        .filter_map(|index| menu.item_link(index, gio::MENU_LINK_SECTION))
        .map(|group| {
            (0..group.n_items())
                .filter_map(|index| {
                    group.item_attribute_value(index, gio::MENU_ATTRIBUTE_ACTION, None)
                })
                .filter_map(|action| action.get::<String>())
                .collect()
        })
        .collect()
}

/// The primary menu is New Document and Reorder Pages, then the kit's
/// standard group, the preferences first.
fn primary_menu() {
    let service = ScanService::serving(Script::one_scanner());
    let window = opened(&service);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let model = atomos_desktop_kit::menu::primary(&window)
        .and_then(|button| button.menu_model())
        .unwrap_or_else(|| panic!("no primary menu"));
    assert_eq!(
        groups(&model),
        [
            vec!["win.new-document", "win.reorder"],
            vec!["app.preferences", "app.shortcuts", "app.help", "app.about"],
        ]
    );
    window.destroy();
}
