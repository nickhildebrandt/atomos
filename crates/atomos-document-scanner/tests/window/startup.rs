// SPDX-License-Identifier: GPL-3.0-or-later

//! The startup page, the kit's empty state: the scanners searched for, as
//! an operation it follows, none found, one or two found and one chosen,
//! the choice remembered and chosen again, the list refreshed, a listing
//! refused, no service at all; and the banner of a source that loses
//! detail.

use adw::prelude::*;
use atomos_desktop_kit::empty_state::{EmptyState, Kind};
use atomos_desktop_kit::operations::{Scope, State as OperationState};
use atomos_desktop_testkit::harness::Test;
use atomos_document_scanner::messages;
use atomos_document_scanner::scanning::Scanning;
use atomos_document_scanner::settings::keys;
use atomos_document_scanner::window::Window;
use atomos_document_scanner_model::advice;
use serde_json::json;

use super::service::{PAPER_DPI, ScanService, Script, capabilities, listing, refusal, source};
use super::{
    act, alert, closed_whole, dialog_of, dismissed, drained, enabled, first, fresh_settings, idle,
    labels, opened, opened_with, registered, scratch, text, until,
};

/// The tests of this module.
pub(crate) fn startup_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_status_page_searches_then_says_no_scanner_is_found",
            nothing_found,
        ),
        Test::new("a_found_scanner_is_chosen_and_remembered", one_found),
        Test::new("the_scanner_last_chosen_is_chosen_again", chosen_again),
        Test::new(
            "another_scanner_chosen_is_asked_and_remembered",
            another_chosen,
        ),
        Test::new("a_refresh_finds_the_scanners_anew", refreshed),
        Test::new("a_choice_of_no_scanner_asks_none", chosen_none),
        Test::new(
            "an_answer_for_a_scanner_no_longer_chosen_is_passed_over",
            stale_answer,
        ),
        Test::new(
            "a_scanner_s_name_is_shown_without_its_control_characters",
            names_shown,
        ),
        Test::new("a_refused_listing_is_said_as_advice", listing_refused),
        Test::new(
            "a_search_cancelled_says_so_and_offers_the_search_again",
            search_cancelled,
        ),
        Test::new(
            "a_listing_the_service_cancelled_ends_the_search_as_cancelled",
            listing_cancelled,
        ),
        Test::new(
            "a_window_closed_while_it_searches_ends_the_search_as_cancelled",
            closed_searching,
        ),
        Test::new("without_a_scan_service_the_window_says_so", serviceless),
        Test::new(
            "the_lossy_banner_follows_the_source_scanned_from",
            lossy_banner,
        ),
    ]
}

/// Two scanners, `office` and `lab`, each scanning from its glass alone,
/// lossless.
pub(crate) fn two_scanners() -> Script {
    let mut script = Script {
        listing: listing(&[("office", "Office Scanner"), ("lab", "Lab Scanner")]),
        ..Script::default()
    };
    for id in ["office", "lab"] {
        script.answer_capabilities(
            id,
            capabilities(&[source("platen", false, true, &[PAPER_DPI])]),
        );
    }
    script
}

/// The names the scanners' drop-down offers, and the one chosen.
fn scanners_offered(window: &Window) -> (Vec<String>, u32) {
    let drop_down = first::<gtk::DropDown>(window);
    let model = drop_down
        .model()
        .and_downcast::<gtk::StringList>()
        .unwrap_or_else(|| panic!("the scanners are offered by name"));
    (
        (0..model.n_items())
            .filter_map(|position| model.string(position))
            .map(String::from)
            .collect(),
        drop_down.selected(),
    )
}

/// Whether the scanners' choice is shown.
fn choice_shown(window: &Window) -> bool {
    first::<gtk::DropDown>(window)
        .parent()
        .is_some_and(|choice| choice.is_visible())
}

/// The startup page's state: the kit's empty state (R23.6).
fn status_state(window: &Window) -> EmptyState {
    first::<EmptyState>(window)
}

/// The startup page's title.
fn status_title(window: &Window) -> String {
    status_state(window).status_page().title().to_string()
}

/// While the scanners are searched for, the startup page follows the
/// search, an operation for the view (R23.5); none found, it says so as a
/// failure, what to check, and offers the search again, and nothing can be
/// scanned.
fn nothing_found() {
    let service = ScanService::serving(Script::no_scanner());
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        Scanning::at(service.socket()),
    );
    window.present();
    let state = status_state(&window);
    assert!(
        state
            .status_page()
            .paintable()
            .is_some_and(|paintable| paintable.is::<adw::SpinnerPaintable>()),
        "a spinner while the search runs"
    );
    assert_eq!(status_title(&window), text(messages::SEARCHING));
    let search = state
        .operation()
        .unwrap_or_else(|| panic!("the search is no operation"));
    assert_eq!(search.title(), text(messages::SEARCHING));
    assert_eq!(search.scope(), Scope::View);
    assert_eq!(search.state(), OperationState::Running);
    assert!(!choice_shown(&window));
    idle(&window);
    assert_eq!(search.state(), OperationState::Finished);
    assert_eq!(window.stack_page(), "startup");
    assert_eq!(state.kind(), Kind::Failed);
    assert_eq!(status_title(&window), text(messages::NO_SCANNERS));
    assert_eq!(state.description(), text(messages::CHECK_SCANNER));
    assert!(labels(&window).contains(&text(messages::CHECK_SCANNER)));
    assert_eq!(state.label(), "_Refresh Device List");
    assert_eq!(state.action_name().as_deref(), Some("win.refresh-devices"));
    assert!(state.button().is_visible());
    assert!(!choice_shown(&window));
    assert!(!enabled(&window, "win.scan"));
    assert!(!enabled(&window, "win.save"));
    assert_eq!(service.calls("ListScanners").len(), 1);
    assert_eq!(service.calls("GetCapabilities"), []);
    window.destroy();
}

/// One scanner found is chosen at once, its capabilities asked, and
/// remembered; the window is ready to scan.
fn one_found() {
    let service = ScanService::serving(Script::one_scanner());
    let window = opened(&service);
    assert_eq!(status_state(&window).kind(), Kind::Empty);
    assert_eq!(status_title(&window), text(messages::READY));
    assert!(!labels(&window).contains(&text(messages::CHECK_SCANNER)));
    assert!(choice_shown(&window));
    assert_eq!(
        scanners_offered(&window),
        (vec!["Office Scanner".to_owned()], 0)
    );
    assert_eq!(
        service.calls("GetCapabilities"),
        [json!({ "scanner": "office" })
            .as_object()
            .cloned()
            .unwrap_or_default()]
    );
    assert_eq!(window.settings().string(keys::SELECTED_DEVICE), "office");
    assert!(enabled(&window, "win.scan"));
    assert!(!enabled(&window, "win.stop"));
    closed_whole(window, &[]);
}

/// The scanner the settings remember is chosen again among those found.
fn chosen_again() {
    let service = ScanService::serving(two_scanners());
    let settings = fresh_settings();
    settings
        .set_string(keys::SELECTED_DEVICE, "lab")
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    let window = opened_with(&service, &settings);
    assert_eq!(
        scanners_offered(&window),
        (
            vec!["Office Scanner".to_owned(), "Lab Scanner".to_owned()],
            1
        )
    );
    let asked: Vec<String> = service
        .calls("GetCapabilities")
        .iter()
        .filter_map(|call| {
            call.get("scanner")
                .and_then(|id| id.as_str())
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(asked.last().map(String::as_str), Some("lab"));
    assert!(enabled(&window, "win.scan"));
    window.destroy();
}

/// Another scanner chosen in the drop-down is asked what it can do, and
/// remembered.
fn another_chosen() {
    let service = ScanService::serving(two_scanners());
    let window = opened(&service);
    assert_eq!(window.settings().string(keys::SELECTED_DEVICE), "office");
    first::<gtk::DropDown>(&window).set_selected(1);
    idle(&window);
    assert_eq!(window.settings().string(keys::SELECTED_DEVICE), "lab");
    assert_eq!(service.calls("GetCapabilities").len(), 2);
    assert!(enabled(&window, "win.scan"));
    window.destroy();
}

/// Refreshing the list asks the service again: scanners gone leave the
/// status page saying none are found, and nothing chosen; a refresh asked
/// while one runs asks once.
fn refreshed() {
    let service = ScanService::serving(two_scanners());
    let window = opened(&service);
    window.browse();
    window.browse();
    idle(&window);
    assert_eq!(service.calls("ListScanners").len(), 2);
    service.script(|script| script.listing = listing(&[]));
    act(&window, "win.refresh-devices", None);
    idle(&window);
    assert_eq!(service.calls("ListScanners").len(), 3);
    assert_eq!(status_title(&window), text(messages::NO_SCANNERS));
    assert_eq!(
        scanners_offered(&window),
        (Vec::new(), gtk::INVALID_LIST_POSITION)
    );
    assert!(!enabled(&window, "win.scan"));
    service.script(|script| {
        script.listing = listing(&[("office", "Office Scanner")]);
    });
    act(&window, "win.refresh-devices", None);
    idle(&window);
    assert_eq!(status_title(&window), text(messages::READY));
    assert!(enabled(&window, "win.scan"));
    window.destroy();
}

/// A listing the service refuses is said with what to do, and no scanner
/// is offered.
fn listing_refused() {
    let service = ScanService::serving(Script {
        listing: refusal("KeysUnavailable", json!({ "scanner": "" })),
        ..Script::default()
    });
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        Scanning::at(service.socket()),
    );
    window.present();
    let advised =
        advice::of_refusal(&atomos_document_scanner_model::scanner::Refusal::KeysUnavailable)
            .unwrap_or_else(|| panic!("a refusal is advised"));
    assert_eq!(
        alert(&window),
        (
            super::advice_text(&advised.heading),
            super::advice_text(&advised.advice)
        )
    );
    let shown = dialog_of::<adw::AlertDialog>(&window)
        .upcast::<adw::Dialog>()
        .downgrade();
    dismissed(&window);
    assert_eq!(status_title(&window), text(messages::NO_SCANNERS));
    closed_whole(window, &[shown]);
}

/// A search for scanners the person cancels in the operations indicator
/// (R23.5) says so on the startup page -- the kit's failed state,
/// "Cancelled" as the indicator says it -- and offers the search again
/// (R23.6); its late answer is dropped, and a Cancel that comes after a
/// search ended changes nothing. Oracle: the rulebook's R23.5 and R23.6;
/// technique: state-transition testing.
fn search_cancelled() {
    let service = ScanService::serving(Script::one_scanner());
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        Scanning::at(service.socket()),
    );
    window.present();
    let state = status_state(&window);
    let search = state
        .operation()
        .unwrap_or_else(|| panic!("the search is no operation"));
    // The Cancel comes before the service's answer is taken.
    search.cancel();
    assert_eq!(search.state(), OperationState::Cancelled);
    assert_eq!(state.kind(), Kind::Failed);
    assert_eq!(status_title(&window), "Cancelled");
    assert_eq!(state.description(), "");
    assert_eq!(state.action_name().as_deref(), Some("win.refresh-devices"));
    assert!(state.button().is_visible());
    // The window waits for nothing once cancelled, but the search it sent
    // is still on its way: its late answer is the one dropped.
    until("the cancelled search reached the service", || {
        service.calls("ListScanners").len() == 1
    });
    assert_eq!(
        status_title(&window),
        "Cancelled",
        "the late answer dropped"
    );
    assert!(!choice_shown(&window));
    // Searched again, found: the search's operation read as it starts,
    // before its answer is taken.
    WidgetExt::activate_action(&window, "win.refresh-devices", None)
        .unwrap_or_else(|error| panic!("win.refresh-devices: {}", atomos_error::said(&error)));
    let again = state
        .operation()
        .unwrap_or_else(|| panic!("the search is no operation"));
    idle(&window);
    assert_eq!(again.state(), OperationState::Finished);
    assert_eq!(status_title(&window), text(messages::READY));
    // A Cancel after the search ended is nobody's.
    again.cancel();
    assert_eq!(again.state(), OperationState::Finished);
    assert_eq!(status_title(&window), text(messages::READY));
    window.destroy();
}

/// A listing the service answers as cancelled -- a refusal with no advice,
/// as a scan the person stopped -- ends the search as cancelled, not as
/// failed; no scanner is offered. Oracle: the scan
/// service's protocol (`Cancelled` has no advice); technique: equivalence
/// partitioning over the listing's answers.
fn listing_cancelled() {
    let service = ScanService::serving(Script {
        listing: refusal("Cancelled", json!({})),
        ..Script::default()
    });
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        Scanning::at(service.socket()),
    );
    window.present();
    let search = status_state(&window)
        .operation()
        .unwrap_or_else(|| panic!("the search is no operation"));
    idle(&window);
    assert_eq!(search.state(), OperationState::Cancelled);
    assert_eq!(status_title(&window), text(messages::NO_SCANNERS));
    window.destroy();
}

/// A window closed while its search for scanners runs ends the search
/// as cancelled, so that the operations indicator lists it no longer
/// (R23.5), while another window of the app stays shown -- the kit
/// cancels a view's work itself only as the app's last window goes; the
/// window is freed whole. Oracle: the rulebook's R23.5; technique:
/// state-transition testing (running, then the window gone).
fn closed_searching() {
    let service = ScanService::serving(Script::one_scanner());
    let other = opened_with(&service, &fresh_settings());
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        Scanning::at(service.socket()),
    );
    window.present();
    let search = status_state(&window)
        .operation()
        .unwrap_or_else(|| panic!("the search is no operation"));
    assert_eq!(search.state(), OperationState::Running);
    closed_whole(window, &[]);
    assert_eq!(search.state(), OperationState::Cancelled);
    assert!(other.is_visible());
    other.destroy();
}

/// Where no scan service listens, the window says it cannot connect and
/// that the service is not running.
fn serviceless() {
    let directory = scratch("serviceless-");
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        Scanning::at(&directory.path().join("absent")),
    );
    window.present();
    let shown = dialog_of::<adw::AlertDialog>(&window)
        .upcast::<adw::Dialog>()
        .downgrade();
    assert_eq!(
        alert(&window),
        (
            text(advice::UNABLE_TO_CONNECT),
            text(advice::SERVICE_MISSING)
        )
    );
    dismissed(&window);
    idle(&window);
    assert_eq!(status_title(&window), text(messages::NO_SCANNERS));
    closed_whole(window, &[shown]);
}

/// The banner shows while the Scan button takes from a source that loses
/// detail -- here the feeder -- and not otherwise; the button's tooltip
/// says a page or several. A scan type the menu does not name changes
/// nothing.
fn lossy_banner() {
    let mut script = Script::one_scanner();
    script.answer_capabilities(
        "office",
        capabilities(&[
            source("platen", false, true, &[PAPER_DPI]),
            source("feeder", false, false, &[PAPER_DPI]),
        ]),
    );
    let service = ScanService::serving(script);
    let window = opened(&service);
    let banner = first::<adw::Banner>(&window);
    let button = first::<adw::SplitButton>(&window);
    let state = || {
        window
            .action_state("scan-type")
            .and_then(|state| state.get::<String>())
    };
    assert!(!banner.is_revealed());
    assert_eq!(
        button.tooltip_text().as_deref(),
        Some(text(messages::SCAN_SINGLE).as_str())
    );
    act(&window, "win.scan-type", Some(&"adf".to_variant()));
    assert_eq!(state().as_deref(), Some("adf"));
    assert!(banner.is_revealed());
    assert_eq!(banner.title(), text(messages::LOSSY_ONLY));
    assert_eq!(
        button.tooltip_text().as_deref(),
        Some(text(messages::SCAN_MULTIPLE).as_str())
    );
    act(&window, "win.scan-type", Some(&"sideways".to_variant()));
    assert_eq!(state().as_deref(), Some("adf"));
    assert!(banner.is_revealed());
    act(&window, "win.scan-type", Some(&"batch".to_variant()));
    assert!(!banner.is_revealed());
    assert_eq!(
        button.tooltip_text().as_deref(),
        Some(text(messages::SCAN_MULTIPLE).as_str())
    );
    drained();
    until("the banner is drawn hidden", || !banner.is_revealed());
    window.destroy();
}

/// The drop-down left with no scanner chosen asks no scanner what it can
/// do.
fn chosen_none() {
    let service = ScanService::serving(two_scanners());
    let window = opened(&service);
    assert_eq!(service.calls("GetCapabilities").len(), 1);
    let drop_down = first::<gtk::DropDown>(&window);
    drop_down.set_model(Some(&gtk::StringList::new(&[])));
    idle(&window);
    assert_eq!(drop_down.selected(), gtk::INVALID_LIST_POSITION);
    assert_eq!(service.calls("GetCapabilities").len(), 1);
    window.destroy();
}

/// An answer of what a scanner can do that comes after another scanner
/// was chosen is not that one's: the window neither takes it nor says its
/// refusal, and scans from the scanner chosen.
fn stale_answer() {
    let mut script = two_scanners();
    script.answer_capabilities(
        "office",
        refusal("NoSuchScanner", json!({ "scanner": "office" })),
    );
    script.withheld.push("office".to_owned());
    let service = ScanService::serving(script);
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        Scanning::at(service.socket()),
    );
    window.present();
    until("the office scanner is asked", || {
        service.calls("GetCapabilities").len() == 1
    });
    let drop_down = first::<gtk::DropDown>(&window);
    assert_eq!(drop_down.selected(), 0);
    drop_down.set_selected(1);
    until("the lab scanner answers", || {
        service.capabilities_answered() == 1
    });
    service.let_go();
    until("the office scanner answers", || {
        service.capabilities_answered() == 2
    });
    idle(&window);
    drained();
    assert_eq!(window.visible_dialog(), None);
    assert_eq!(window.settings().string(keys::SELECTED_DEVICE), "lab");
    assert!(enabled(&window, "win.scan"));
    super::scanned(&window, "single");
    let scanned_from: Vec<Option<String>> = service
        .calls("Scan")
        .iter()
        .map(|call| {
            call.get("scanner")
                .and_then(|id| id.as_str())
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(scanned_from, [Some("lab".to_owned())]);
    window.destroy();
}

/// A scanner's name is shown without the characters that would turn,
/// break or hide it: in the drop-down and in the key's confirmation.
fn names_shown() {
    let mut script = Script {
        listing: listing(&[("office", "Office\u{2028}\u{202e}X\u{200b}")]),
        ..Script::default()
    };
    script.answer_capabilities(
        "office",
        capabilities(&[source("platen", false, true, &[PAPER_DPI])]),
    );
    script
        .scans
        .push_back(vec![super::service::Step::Refused(refusal(
            "KeyUnconfirmed",
            super::service::key_shown("office"),
        ))]);
    let service = ScanService::serving(script);
    let window = opened(&service);
    assert_eq!(scanners_offered(&window), (vec!["OfficeX".to_owned()], 0));
    act(&window, "win.scan", Some(&"single".to_variant()));
    let dialog = dialog_of::<adw::AlertDialog>(&window);
    let body = dialog.body();
    assert!(body.contains("\u{201c}OfficeX\u{201d}"), "{body}");
    super::respond(&window, &text(messages::CANCEL.message()));
    window.destroy();
}
