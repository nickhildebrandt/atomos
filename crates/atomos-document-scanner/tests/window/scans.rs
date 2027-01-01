// SPDX-License-Identifier: GPL-3.0-or-later

//! Scans as a person makes them: a page from the glass, text in grey on
//! the paper chosen, every page of the feeder on one side or both, a JPEG
//! page, a batch scanned page after page until it is stopped -- while a
//! page comes or in the pause between two -- and a scan stopped while the
//! scanner holds its page; pages the app cannot show, a source the scanner
//! lacks, and a service gone before the scan.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_document_scanner::page_item::PageItem;
use atomos_document_scanner::settings::keys;
use atomos_document_scanner::window::Window;
use atomos_document_scanner_model::advice;
use atomos_document_scanner_model::pixels::Colour;
use atomos_document_scanner_model::text::Text;
use atomos_journal::Priority;
use atomos_json::{Map, Value, json};

use super::service::{
    PAPER_DPI, PAPER_HEIGHT, PAPER_WIDTH, ScanService, Script, Shade, Step, capabilities,
    damaged_png, grey_png, paper, photo_jpeg, source,
};
use super::startup::two_scanners;
use super::{
    act, advice_text, alert, closed_whole, descendants, dialog_of, dismissed, drained, enabled,
    fresh_settings, idle, opened, opened_with, said, scanned, text, until,
};

/// The tests of this module.
pub(crate) fn scans_tests() -> Vec<Test> {
    vec![
        Test::new("a_single_scan_brings_its_page_in_colour", single),
        Test::new("a_text_scan_asks_grey_on_the_paper_chosen", text_on_paper),
        Test::new("the_feeder_scans_one_side_or_both", feeder),
        Test::new("a_jpeg_page_is_taken_and_shown", jpeg_taken),
        Test::new("a_batch_scans_again_until_it_is_stopped", batch),
        Test::new(
            "a_batch_stopped_in_its_pause_scans_no_more",
            batch_stopped_in_pause,
        ),
        Test::new("a_stopped_scan_keeps_no_page_and_says_nothing", stopped),
        Test::new("a_page_in_tiff_is_said_to_be_unshowable", tiff),
        Test::new("a_damaged_page_is_said_once_it_is_decoded", damaged),
        Test::new(
            "a_source_the_scanner_lacks_is_refused_before_scanning",
            source_lacking,
        ),
        Test::new("a_scan_whose_service_went_away_is_said", service_gone),
        Test::new("a_scan_asked_while_another_runs_begins_none", guarded),
        Test::new(
            "the_scanning_state_set_as_it_is_changes_nothing",
            scanning_unchanged,
        ),
        Test::new("a_scan_stopped_as_it_begins_takes_nothing", stopped_at_once),
        Test::new(
            "a_scan_s_type_is_shown_chosen_in_the_menu",
            scan_type_chosen,
        ),
        Test::new("a_batch_that_brings_no_page_is_not_repeated", batch_empty),
    ]
}

/// `value`'s fields.
fn fields(value: &Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

/// The stop button of `window`.
fn stop_button(window: &Window) -> gtk::Widget {
    descendants(window.upcast_ref())
        .into_iter()
        .find(|widget| {
            widget
                .dynamic_cast_ref::<gtk::Actionable>()
                .and_then(ActionableExt::action_name)
                .is_some_and(|name| name == "win.stop")
        })
        .unwrap_or_else(|| panic!("no stop button"))
}

/// The size of each page's picture shown.
fn pictures(window: &Window) -> Vec<(i32, i32)> {
    window
        .items()
        .iter()
        .filter_map(PageItem::texture)
        .map(|texture| (texture.width(), texture.height()))
        .collect()
}

/// A page from the glass, in colour at the scanner's resolution, of the
/// whole glass: taken in, shown and selected, the document unsaved, and
/// every page action enabled.
fn single() {
    let service = ScanService::serving(Script::one_scanner());
    let window = opened(&service);
    assert!(!window.changed());
    scanned(&window, "current");
    assert_eq!(
        service.calls("Scan"),
        [fields(&json!({
            "scanner": "office",
            "input": "platen",
            "mode": "rgb24",
            "resolution": PAPER_DPI,
        }))]
    );
    assert_eq!(window.stack_page(), "document");
    assert_eq!(
        pictures(&window),
        [(
            i32::try_from(PAPER_WIDTH).unwrap_or_default(),
            i32::try_from(PAPER_HEIGHT).unwrap_or_default()
        )]
    );
    assert_eq!(window.pages().len(), 1);
    assert_eq!(super::selected(&window), 0);
    assert!(window.changed());
    assert!(!window.scanning());
    assert!(!stop_button(&window).is_visible());
    for action in [
        "win.scan",
        "win.save",
        "win.new-document",
        "win.rotate-left",
        "win.rotate-right",
        "win.delete-page",
    ] {
        assert!(enabled(&window, action), "{action}");
    }
    window.destroy();
}

/// Verifies: REQ-SEC-183: text is scanned in grey at the text resolution
/// nearest the one chosen, on the paper chosen -- A4, a region of the
/// glass in 1/300 inch -- and its page, decoded in a process of its own
/// through the decode helper's protocol, is grey and shown. Technique: a
/// scenario against the tests' service, the helper's stand-in decoding.
/// Oracle: the service's calls and the page's colour as the frame
/// answered names it.
fn text_on_paper() {
    let mut script = Script::one_scanner();
    script.answer_capabilities(
        "office",
        capabilities(&[source("platen", false, true, &[50, 150, 600])]),
    );
    // The scanner answers grey, as it is asked.
    let grey: Vec<u8> = (0..PAPER_WIDTH * PAPER_HEIGHT)
        .map(|index| u8::try_from(index % 251).unwrap_or_default())
        .collect();
    script.scans.push_back(vec![
        Step::Page("image/png", grey_png(PAPER_WIDTH, PAPER_HEIGHT, &grey)),
        Step::Finished(false),
    ]);
    let service = ScanService::serving(script);
    let settings = fresh_settings();
    for (key, value) in [(keys::PAPER_WIDTH, 2100), (keys::PAPER_HEIGHT, 2970)] {
        settings
            .set_int(key, value)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let window = opened_with(&service, &settings);
    act(&window, "win.document-type", Some(&"text".to_variant()));
    assert_eq!(settings.string(keys::DOCUMENT_TYPE), "text");
    scanned(&window, "single");
    assert_eq!(
        service.calls("Scan"),
        [fields(&json!({
            "scanner": "office",
            "input": "platen",
            "mode": "greyscale8",
            "resolution": 150,
            "region": { "x": 0, "y": 0, "width": 2480, "height": 3508 },
        }))]
    );
    let colours: Vec<Option<Colour>> = window
        .pages()
        .iter()
        .map(|page| {
            page.scan()
                .decoded(&crate::decode_helper())
                .ok()
                .map(|pixels| pixels.colour)
        })
        .collect();
    assert_eq!(colours, [Some(Colour::Grey)]);
    until("the grey page is shown", || pictures(&window).len() == 1);
    let formats: Vec<gtk::gdk::MemoryFormat> = window
        .items()
        .iter()
        .filter_map(PageItem::texture)
        .map(|texture| texture.format())
        .collect();
    assert_eq!(formats, [gtk::gdk::MemoryFormat::G8]);
    window.destroy();
}

/// The feeder scans every page it holds: both sides where the settings
/// say both and the feeder turns the sheet, the front alone where they say
/// the front.
fn feeder() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| {
        script.scans.push_back(vec![
            Step::Page("image/png", paper(Shade::Blue)),
            Step::Page("image/png", paper(Shade::Green)),
            Step::Page("image/png", paper(Shade::Red)),
            Step::Finished(false),
        ]);
    });
    let window = opened(&service);
    scanned(&window, "adf");
    assert_eq!(window.pages().len(), 3);
    assert_eq!(super::selected(&window), 2);
    window
        .settings()
        .set_string(keys::PAGE_SIDE, "front")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    scanned(&window, "current");
    assert_eq!(window.pages().len(), 4);
    let asked: Vec<(Option<Value>, Option<Value>)> = service
        .calls("Scan")
        .iter()
        .map(|call| (call.get("input").cloned(), call.get("duplex").cloned()))
        .collect();
    assert_eq!(
        asked,
        [
            (Some(json!("feeder")), Some(json!(true))),
            (Some(json!("feeder")), Some(json!(false))),
        ]
    );
    window.destroy();
}

/// A page the scanner hands over as JPEG is taken in and shown.
fn jpeg_taken() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| {
        script.scans.push_back(vec![
            Step::Page("image/jpeg", photo_jpeg()),
            Step::Finished(true),
        ]);
    });
    let window = opened(&service);
    scanned(&window, "single");
    assert_eq!(pictures(&window), [(120, 170)]);
    assert_eq!(
        window
            .pages()
            .first()
            .map(|page| page.scan().media().to_owned()),
        Some("image/jpeg".to_owned())
    );
    window.destroy();
}

/// A batch scans again after its pause -- none here -- until it is
/// stopped, while the scanner holds its second page: the page stopped is
/// thrown away, and nothing is said.
fn batch() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| {
        script.scans.push_back(vec![
            Step::Page("image/png", paper(Shade::Red)),
            Step::Finished(false),
        ]);
        script.scans.push_back(vec![Step::Held]);
    });
    let settings = fresh_settings();
    settings
        .set_int(keys::PAGE_DELAY, 0)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = opened_with(&service, &settings);
    act(&window, "win.scan", Some(&"batch".to_variant()));
    until("the second page is held", || service.holding());
    assert!(window.scanning());
    assert!(stop_button(&window).is_visible());
    assert!(enabled(&window, "win.stop"));
    act(&window, "win.stop", None);
    until("the scan stops", || !window.scanning());
    idle(&window);
    assert_eq!(service.calls("Scan").len(), 2);
    assert_eq!(window.pages().len(), 1);
    assert!(window.visible_dialog().is_none());
    assert!(!stop_button(&window).is_visible());
    window.destroy();
}

/// A batch stopped in the pause between two scans ends with the pause, and
/// scans no more.
fn batch_stopped_in_pause() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| {
        script.scans.push_back(vec![
            Step::Page("image/png", paper(Shade::Green)),
            Step::Finished(false),
        ]);
    });
    let window = opened(&service);
    act(&window, "win.scan", Some(&"batch".to_variant()));
    until("the first scan has ended", || service.scans_ended() == 1);
    assert!(window.scanning());
    act(&window, "win.stop", None);
    until("the pause ends", || !window.scanning());
    idle(&window);
    assert_eq!(service.calls("Scan").len(), 1);
    assert_eq!(window.pages().len(), 1);
    window.destroy();
}

/// A scan stopped while the scanner holds its page keeps no page and says
/// nothing in the window; the journal says the scan's end, the service's
/// refusal of a cancelled scan; the status page stays.
fn stopped() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| script.scans.push_back(vec![Step::Held]));
    let window = opened(&service);
    act(&window, "win.scan", Some(&"single".to_variant()));
    until("the page is held", || service.holding());
    assert!(!enabled(&window, "win.scan"));
    assert!(!enabled(&window, "win.save"));
    act(&window, "win.stop", None);
    until("the scan stops", || !window.scanning());
    let cancelled = journal::awaited(Sought::Failure("the scan service refused"));
    assert_eq!(cancelled.priority, Priority::Warning);
    until("the service sees the app go", || !service.holding());
    idle(&window);
    assert_eq!(window.pages(), []);
    assert!(window.visible_dialog().is_none());
    assert_eq!(window.stack_page(), "startup");
    window.destroy();
}

/// A page in a format the app cannot show is said, by its media type, and
/// not taken in.
fn tiff() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| {
        script.scans.push_back(vec![
            Step::Page("image/tiff", b"II*\0".to_vec()),
            Step::Finished(false),
        ]);
    });
    let window = opened(&service);
    act(&window, "win.scan", Some(&"single".to_variant()));
    assert_eq!(
        alert(&window),
        (
            text(advice::FAILED_TO_SCAN),
            advice_text(&Text::with(advice::PAGE_FORMAT, &["image/tiff"]))
        )
    );
    let shown = dialog_of::<adw::AlertDialog>(&window)
        .upcast::<adw::Dialog>()
        .downgrade();
    dismissed(&window);
    idle(&window);
    assert_eq!(window.pages(), []);
    closed_whole(window, &[shown]);
}

/// A page whose header is whole and whose pixels are cut short is taken
/// in, said damaged as its picture is decoded, and dropped: no page of the
/// document, shown or saved.
fn damaged() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| {
        script.scans.push_back(vec![
            Step::Page("image/png", damaged_png()),
            Step::Finished(false),
        ]);
    });
    let window = opened(&service);
    act(&window, "win.scan", Some(&"single".to_variant()));
    assert_eq!(
        alert(&window),
        (text(advice::FAILED_TO_SCAN), text(advice::PAGE_CORRUPT))
    );
    dismissed(&window);
    until("the scan ends", || !window.scanning());
    idle(&window);
    assert_eq!(window.pages(), []);
    assert_eq!(window.items(), Vec::<PageItem>::new());
    assert!(!enabled(&window, "win.save"));
    window.destroy();
}

/// A scanner with no feeder is not asked to scan from one: the window says
/// what to choose instead.
fn source_lacking() {
    let service = ScanService::serving(two_scanners());
    let window = opened(&service);
    act(&window, "win.scan", Some(&"adf".to_variant()));
    assert_eq!(
        alert(&window),
        (
            text(advice::UNABLE_TO_START),
            text(advice::UNSUPPORTED_INPUT)
        )
    );
    dismissed(&window);
    assert_eq!(service.calls("Scan"), []);
    assert!(!window.scanning());
    window.destroy();
}

/// The service gone between the scanner's answer and the scan: the window
/// says it cannot connect, the journal holds it as a warning, and nothing
/// is scanned.
fn service_gone() {
    let mut service = ScanService::serving(Script::one_scanner());
    let window = opened(&service);
    service.close();
    act(&window, "win.scan", Some(&"single".to_variant()));
    assert_eq!(
        alert(&window),
        (
            text(advice::UNABLE_TO_CONNECT),
            text(advice::SERVICE_MISSING)
        )
    );
    let refusal = journal::awaited(Sought::Failure("the scan service refused"));
    assert_eq!(refusal.priority, Priority::Warning);
    dismissed(&window);
    assert!(!window.scanning());
    assert!(enabled(&window, "win.scan"));
    window.destroy();
}

/// A scan asked while another runs, or before the scanner said what it
/// can do -- as an action enabled a moment too long would ask it -- begins
/// none.
fn guarded() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| script.scans.push_back(vec![Step::Held]));
    let window = opened(&service);
    act(&window, "win.scan", Some(&"single".to_variant()));
    until("the page is held", || service.holding());
    window.action_set_enabled("win.scan", true);
    act(&window, "win.scan", Some(&"single".to_variant()));
    assert_eq!(service.calls("Scan").len(), 1);
    act(&window, "win.stop", None);
    until("the scan stops", || !window.scanning());
    window.destroy();
    let nothing = ScanService::serving(Script::no_scanner());
    let window = opened(&nothing);
    window.action_set_enabled("win.scan", true);
    act(&window, "win.scan", Some(&"single".to_variant()));
    assert_eq!(nothing.calls("Scan"), []);
    assert!(!window.scanning());
    window.destroy();
}

/// The scanning state set to what it is already notifies nothing and
/// leaves Scan shown and enabled.
fn scanning_unchanged() {
    let service = ScanService::serving(Script::one_scanner());
    let window = opened(&service);
    let notified = std::rc::Rc::new(std::cell::Cell::new(0_u32));
    let handler = window.connect_scanning_notify({
        let notified = notified.clone();
        move |_| notified.set(notified.get() + 1)
    });
    window.set_scanning(false);
    window.disconnect(handler);
    assert_eq!(notified.get(), 0);
    assert!(!window.scanning());
    assert!(!stop_button(&window).is_visible());
    assert!(enabled(&window, "win.scan"));
    window.destroy();
}

/// Stop pressed before the scan's beginning is answered ends the scan as
/// it begins: no page taken, nothing said.
fn stopped_at_once() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| script.scans.push_back(vec![Step::Held]));
    let window = opened(&service);
    WidgetExt::activate_action(&window, "win.scan", Some(&"single".to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(window.scanning());
    WidgetExt::activate_action(&window, "win.stop", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the scan stops", || !window.scanning());
    until("the service sees the app go", || service.scans_ended() == 1);
    idle(&window);
    assert_eq!(service.calls("Scan").len(), 1);
    assert_eq!(window.pages(), []);
    assert!(window.visible_dialog().is_none());
    window.destroy();
}

/// The state of `window`'s scan type action.
fn scan_type_state(window: &Window) -> Option<String> {
    window
        .lookup_action("scan-type")
        .and_then(|action| action.state())
        .and_then(|state| state.get::<String>())
}

/// A scan of a type chosen through the Scan button's word shows that type
/// chosen in the Scan Options menu; `current` changes none.
fn scan_type_chosen() {
    let service = ScanService::serving(Script::one_scanner());
    let window = opened(&service);
    scanned(&window, "adf");
    assert_eq!(scan_type_state(&window).as_deref(), Some("adf"));
    scanned(&window, "current");
    assert_eq!(scan_type_state(&window).as_deref(), Some("adf"));
    let inputs: Vec<Option<String>> = service
        .calls("Scan")
        .iter()
        .map(|call| call.get("input").and_then(Value::as_str).map(str::to_owned))
        .collect();
    assert_eq!(
        inputs,
        [Some("feeder".to_owned()), Some("feeder".to_owned())]
    );
    window.destroy();
}

/// A batch whose scan brings no page ends: it would ask for nothing again
/// and again.
fn batch_empty() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| script.scans.push_back(vec![Step::Finished(false)]));
    let settings = fresh_settings();
    settings
        .set_int(keys::PAGE_DELAY, 0)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = opened_with(&service, &settings);
    act(&window, "win.scan", Some(&"batch".to_variant()));
    until("the batch ends", || !window.scanning());
    idle(&window);
    drained();
    assert!(!window.scanning());
    assert_eq!(service.calls("Scan").len(), 1);
    assert_eq!(window.pages(), []);
    window.destroy();
}
