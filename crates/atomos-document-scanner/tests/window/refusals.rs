// SPDX-License-Identifier: GPL-3.0-or-later

//! Every way the scan service refuses, as the window says it: each error
//! of a scan with what to do, a scan the service says was cancelled said
//! as nothing, a reply not of the interface; a scanner's key nobody
//! confirmed or that changed, compared in a dialog and confirmed -- the
//! scan begun again, or the scanner asked again -- or not, and a
//! confirmation refused; and a worker's panic in each call the window
//! makes, said as its step's failure while the window lives on.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_document_scanner::messages;
use atomos_document_scanner::scanning::Call;
use atomos_document_scanner::window::Window;
use atomos_document_scanner_model::advice;
use atomos_document_scanner_model::scanner::{Condition, Key, Refusal};
use atomos_document_scanner_model::text::Text;
use atomos_journal::Priority;
use atomos_json::{Value, json};
use atomos_varlink::message::Reply;

use super::service::{
    PAPER_DPI, ScanService, Script, Step, capabilities, grey_png, key_shown, refusal, source,
};
use super::{
    act, advice_text, alert, dialog_of, dismissed, idle, opened, registered, respond, scratch,
    text, until,
};

/// The tests of this module.
pub(crate) fn refusals_tests() -> Vec<Test> {
    vec![
        Test::new("every_refusal_of_a_scan_is_said_with_advice", every_refusal),
        Test::new(
            "a_refusal_of_what_a_scanner_can_do_is_said",
            capabilities_refused,
        ),
        Test::new(
            "a_page_too_large_is_said_with_a_resolution_from_the_one_it_was_scanned_at",
            too_large_named,
        ),
        Test::new(
            "an_unconfirmed_key_is_confirmed_and_the_scan_begun_again",
            confirmed_and_scanned,
        ),
        Test::new(
            "a_confirmation_cancelled_scans_nothing",
            confirmation_cancelled,
        ),
        Test::new(
            "a_changed_key_is_confirmed_and_the_scanner_asked_again",
            changed_key,
        ),
        Test::new(
            "a_refused_confirmation_is_said_with_advice",
            confirmation_refused,
        ),
        Test::new(
            "a_worker_s_panic_in_each_call_is_said_and_the_window_lives_on",
            worker_panics,
        ),
    ]
}

/// The key `key_shown` names, as the model reads it.
pub(crate) fn key_read() -> Key {
    let shown = key_shown("office");
    let field = |name: &str| {
        shown
            .get(name)
            .and_then(Value::as_str)
            .map_or_else(String::new, str::to_owned)
    };
    Key {
        fingerprint: field("fingerprint"),
        key_sha256: field("keySha256"),
        certificate_sha256: field("certificateSha256"),
    }
}

/// The confirmation's body for the scanner `name`.
pub(crate) fn confirmation_body(name: &str) -> String {
    let key = key_read();
    messages::filled(
        messages::CONFIRM_BODY,
        &[name, &key.certificate_sha256, &key.key_sha256],
    )
}

/// The service's refusals of a scan, each with the refusal the app reads.
fn scan_refusals() -> Vec<(Reply, Refusal)> {
    let mut refusals = vec![
        (
            refusal("NoSuchScanner", json!({ "scanner": "office" })),
            Refusal::NoSuchScanner,
        ),
        (
            refusal("Busy", json!({ "scanner": "office", "user": 1001 })),
            Refusal::Busy { user: 1001 },
        ),
        (
            refusal("Unencrypted", json!({ "scanner": "office" })),
            Refusal::Unencrypted,
        ),
        (
            refusal("Unreachable", json!({ "scanner": "office" })),
            Refusal::Unreachable,
        ),
        (
            refusal("DeviceFailed", json!({ "scanner": "office" })),
            Refusal::DeviceFailed,
        ),
        (refusal("ReaderStalled", json!({})), Refusal::ReaderStalled),
        (
            refusal("KeysUnavailable", json!({ "scanner": "office" })),
            Refusal::KeysUnavailable,
        ),
        (
            refusal("SomethingNewer", json!({})),
            Refusal::Other {
                error: "de.ts13.atomos.Scanner.SomethingNewer".to_owned(),
            },
        ),
        (
            refusal(
                "Condition",
                json!({ "scanner": "office", "condition": "onFire" }),
            ),
            Refusal::Condition(None),
        ),
    ];
    for setting in ["input", "duplex", "mode", "resolution", "region", "format"] {
        refusals.push((
            refusal("Unsupported", json!({ "setting": setting })),
            Refusal::Unsupported {
                setting: setting.to_owned(),
            },
        ));
    }
    for condition in Condition::ALL {
        refusals.push((
            refusal(
                "Condition",
                json!({ "scanner": "office", "condition": condition.word() }),
            ),
            Refusal::Condition(Some(condition)),
        ));
    }
    refusals
}

/// The alert of `refused`, as the model advises it.
fn advised(refused: &Refusal) -> (String, String) {
    let advised = advice::of_refusal(refused).unwrap_or_else(|| panic!("{refused:?} is advised"));
    (advice_text(&advised.heading), advice_text(&advised.advice))
}

/// Scans once, and waits until the scan has ended.
fn scan_once(window: &Window) {
    act(window, "win.scan", Some(&"single".to_variant()));
    until("the scan ends", || !window.scanning());
}

/// Waits for the scan service's refusal said to the journal, a warning.
fn refusal_said() {
    let refusal = journal::awaited(Sought::Failure("the scan service refused"));
    assert_eq!(refusal.priority, Priority::Warning);
}

/// Each refusal of a scan is said with its heading and what to do, and
/// leaves no page; a reply not of the interface is said as a service not
/// understood; one the service says was cancelled is said as nothing in
/// the window. The journal holds each, the cancelled one too, as a
/// warning.
fn every_refusal() {
    let refusals = scan_refusals();
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| {
        for (reply, _) in &refusals {
            script.scans.push_back(vec![Step::Refused(reply.clone())]);
        }
        script.scans.push_back(vec![Step::Refused(refusal(
            "Busy",
            json!({ "scanner": "office" }),
        ))]);
        script
            .scans
            .push_back(vec![Step::Refused(refusal("Cancelled", json!({})))]);
    });
    let window = opened(&service);
    for (_, refused) in &refusals {
        scan_once(&window);
        assert_eq!(alert(&window), advised(refused), "{refused:?}");
        refusal_said();
        dismissed(&window);
    }
    scan_once(&window);
    assert_eq!(
        alert(&window),
        (
            text(advice::ERROR_COMMUNICATING),
            text(advice::SERVICE_FAILED)
        )
    );
    refusal_said();
    dismissed(&window);
    scan_once(&window);
    refusal_said();
    idle(&window);
    assert!(window.visible_dialog().is_none());
    assert_eq!(window.pages(), []);
    assert_eq!(service.calls("Scan").len(), refusals.len() + 2);
    window.destroy();
}

/// Verifies: a scanner whose capabilities the service refuses is said so,
/// in the window and in the journal as a warning, and its scan stays
/// disabled. Technique: error guessing, the tests' service refusing the
/// capabilities. Oracle: the alert's advice, the journal's warning and
/// the scan action's state.
fn capabilities_refused() {
    let mut script = Script::one_scanner();
    script.answer_capabilities(
        "office",
        refusal("Unreachable", json!({ "scanner": "office" })),
    );
    let service = ScanService::serving(script);
    let window = Window::new(
        &registered(),
        &super::fresh_settings(),
        crate::scanning_at(service.socket()),
        super::clock(),
    );
    window.present();
    assert_eq!(alert(&window), advised(&Refusal::Unreachable));
    refusal_said();
    dismissed(&window);
    assert!(!super::enabled(&window, "win.scan"));
    window.destroy();
}

/// A scan refused for a key nobody confirmed shows the key's fingerprints
/// to compare; confirmed, the key is confirmed by its fingerprint and the
/// scan begun again.
fn confirmed_and_scanned() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| {
        script.scans.push_back(vec![Step::Refused(refusal(
            "KeyUnconfirmed",
            key_shown("office"),
        ))]);
    });
    let window = opened(&service);
    act(&window, "win.scan", Some(&"single".to_variant()));
    let dialog = dialog_of::<adw::AlertDialog>(&window);
    assert_eq!(
        dialog.heading().as_deref(),
        Some(text(messages::CONFIRM_HEADING).as_str())
    );
    assert_eq!(dialog.body(), confirmation_body("Office Scanner"));
    assert_eq!(dialog.default_response().as_deref(), Some("cancel"));
    assert_eq!(
        dialog.response_appearance("confirm"),
        adw::ResponseAppearance::Default
    );
    respond(&window, &text(messages::CONFIRM.message()));
    until("the scan begun again brings its page", || {
        window.pages().len() == 1
    });
    idle(&window);
    assert_eq!(
        service.calls("ConfirmKey"),
        [
            json!({ "scanner": "office", "fingerprint": key_read().fingerprint })
                .as_object()
                .cloned()
                .unwrap_or_default()
        ]
    );
    assert_eq!(service.calls("Scan").len(), 2);
    assert_eq!(window.pages().len(), 1);
    window.destroy();
}

/// A confirmation cancelled confirms nothing and scans nothing.
fn confirmation_cancelled() {
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| {
        script.scans.push_back(vec![Step::Refused(refusal(
            "KeyUnconfirmed",
            key_shown("office"),
        ))]);
    });
    let window = opened(&service);
    act(&window, "win.scan", Some(&"single".to_variant()));
    respond(&window, &text(messages::CANCEL.message()));
    idle(&window);
    assert_eq!(service.calls("ConfirmKey"), []);
    assert_eq!(service.calls("Scan").len(), 1);
    assert_eq!(window.pages(), []);
    window.destroy();
}

/// Verifies: a scanner whose key changed is shown with the key it shows
/// now; once confirmed, it is asked again what it can do, and the window
/// is ready (decision 0224). Technique: a scenario against the tests'
/// service. Oracle: the key shown and the service's calls.
fn changed_key() {
    let mut script = Script::one_scanner();
    let mut changed = key_shown("office");
    if let Some(fields) = changed.as_object_mut() {
        fields.insert("confirmed".to_owned(), json!("SHA256:before"));
    }
    script.capabilities = vec![(
        "office".to_owned(),
        [
            refusal("KeyChanged", changed),
            capabilities(&[source("platen", false, true, &[PAPER_DPI])]),
        ]
        .into(),
    )];
    let service = ScanService::serving(script);
    let window = Window::new(
        &registered(),
        &super::fresh_settings(),
        crate::scanning_at(service.socket()),
        super::clock(),
    );
    window.present();
    let dialog = dialog_of::<adw::AlertDialog>(&window);
    assert_eq!(
        dialog.body(),
        format!(
            "{}\n\n{}",
            text(advice::KEY_CHANGED),
            confirmation_body("Office Scanner")
        )
    );
    assert_eq!(
        dialog.response_appearance("confirm"),
        adw::ResponseAppearance::Destructive
    );
    respond(&window, &text(messages::CONFIRM.message()));
    until("the scanner is asked again", || {
        service.calls("GetCapabilities").len() == 2
    });
    idle(&window);
    assert_eq!(service.calls("ConfirmKey").len(), 1);
    assert_eq!(service.calls("GetCapabilities").len(), 2);
    assert!(super::enabled(&window, "win.scan"));
    window.destroy();
}

/// Verifies: a confirmation the service refuses is said with what to do,
/// and the journal holds the key's refusal and the confirmation's as
/// warnings (decision 0224). Technique: error guessing, the tests'
/// service refusing the confirmation. Oracle: the alert's advice, the
/// journal's warnings and the service's calls.
fn confirmation_refused() {
    let mut script = Script::one_scanner();
    script.capabilities = vec![(
        "office".to_owned(),
        [
            refusal("KeyUnconfirmed", key_shown("office")),
            capabilities(&[source("platen", false, true, &[PAPER_DPI])]),
        ]
        .into(),
    )];
    script
        .confirmations
        .push_back(refusal("KeysUnavailable", json!({ "scanner": "office" })));
    let service = ScanService::serving(script);
    let window = Window::new(
        &registered(),
        &super::fresh_settings(),
        crate::scanning_at(service.socket()),
        super::clock(),
    );
    window.present();
    // The key nobody confirmed, said before the confirmation is asked.
    refusal_said();
    respond(&window, &text(messages::CONFIRM.message()));
    assert_eq!(alert(&window), advised(&Refusal::KeysUnavailable));
    refusal_said();
    dismissed(&window);
    assert_eq!(service.calls("GetCapabilities").len(), 1);
    window.destroy();
}

/// A window scanning through `service` whose worker of every `call` is
/// made to panic, shown.
fn opened_panicking(service: &ScanService, call: Call) -> Window {
    let window = Window::new(
        &registered(),
        &super::fresh_settings(),
        crate::scanning_at(service.socket()).panicking_in(call),
        super::clock(),
    );
    window.present();
    window
}

/// A worker made to panic in each call the window makes (the rulebook,
/// R12.2; archreview-r45 P-4, where such a panic ended the app and lost
/// the pages scanned): said as the failure of its step, the window alive
/// after it -- no scan left running, a page it could not show not kept,
/// and the pages of a document it could not save kept and still unsaved.
fn worker_panics() {
    let service = ScanService::serving(Script::one_scanner());
    let scan_failed = (
        text(advice::ERROR_COMMUNICATING),
        text(advice::SERVICE_FAILED),
    );
    // The browse, and what the scanner can do: nothing to scan with.
    for call in [Call::Scanners, Call::Capabilities] {
        let window = opened_panicking(&service, call);
        assert_eq!(alert(&window), scan_failed, "{call:?}");
        dismissed(&window);
        assert!(!super::enabled(&window, "win.scan"), "{call:?}");
        window.destroy();
    }
    // A scan's beginning and its next page: the scan ended, no page.
    for call in [Call::Begin, Call::NextPage] {
        let window = opened_panicking(&service, call);
        idle(&window);
        scan_once(&window);
        assert_eq!(alert(&window), scan_failed, "{call:?}");
        dismissed(&window);
        assert!(!window.scanning(), "{call:?}");
        assert_eq!(window.pages(), [], "{call:?}");
        window.destroy();
    }
    // A key confirmed: said, and nothing scanned again.
    service.script(|script| {
        script.scans.push_back(vec![Step::Refused(refusal(
            "KeyUnconfirmed",
            key_shown("office"),
        ))]);
    });
    let window = opened_panicking(&service, Call::ConfirmKey);
    idle(&window);
    act(&window, "win.scan", Some(&"single".to_variant()));
    let _ = dialog_of::<adw::AlertDialog>(&window);
    respond(&window, &text(messages::CONFIRM.message()));
    assert_eq!(alert(&window), scan_failed);
    dismissed(&window);
    assert_eq!(window.pages(), []);
    window.destroy();
    // A page decoded as it is taken in: the page is no page of the
    // document, the scan ended as the scanner ends it.
    let window = opened_panicking(&service, Call::Take);
    idle(&window);
    scan_once(&window);
    assert_eq!(
        alert(&window),
        (text(advice::FAILED_TO_SCAN), text(advice::PAGE_CORRUPT))
    );
    dismissed(&window);
    until("the page is dropped", || window.pages().is_empty());
    window.destroy();
    // Saving: the page kept, the document still unsaved.
    let window = opened_panicking(&service, Call::Save);
    idle(&window);
    scan_once(&window);
    idle(&window);
    assert_eq!(window.pages().len(), 1);
    let directory = scratch("panicked-");
    window.save_to(&directory.path().join("letter.pdf"));
    assert_eq!(
        alert(&window),
        (text(advice::FAILED_TO_SAVE), text(advice::ENCODE_FAILED))
    );
    dismissed(&window);
    assert!(window.changed());
    assert_eq!(window.pages().len(), 1);
    assert!(!directory.path().join("letter.pdf").exists());
    window.destroy();
}

/// Verifies: the coordinator's ruling of 2026-12-31 on the interdiff
/// review's decision 1, as the window says it (interdiff review 3, finding
/// 1): a page the decode helper refuses for its size is said with the
/// resolution at which it is taken, worked out from the resolution the
/// page was scanned at -- the text type's, 150 dpi, of a scanner offering
/// 50, 150 and 600 -- and dropped. Technique: a scenario against the
/// tests' service, the helper's stand-in refusing a grey page of 70,000 by
/// 10 for its side, as the helper does. Oracle: the scan the service was
/// asked, at 150 dpi, and the arithmetic of `pixels::fitting`: at 140 dpi
/// the page's longer side is 65,333 pixels, within 65,535, at 141 65,800.
fn too_large_named() {
    let mut script = Script::one_scanner();
    script.answer_capabilities(
        "office",
        capabilities(&[source("platen", false, true, &[50, 150, 600])]),
    );
    script.scans.push_back(vec![
        Step::Page("image/png", grey_png(70_000, 10, &vec![0; 700_000])),
        Step::Finished(false),
    ]);
    let service = ScanService::serving(script);
    let window = opened(&service);
    act(&window, "win.document-type", Some(&"text".to_variant()));
    act(&window, "win.scan", Some(&"single".to_variant()));
    assert_eq!(
        alert(&window),
        (
            text(advice::FAILED_TO_SCAN),
            advice_text(&Text::with(advice::PAGE_TOO_LARGE_AT, &["140"]))
        )
    );
    assert_eq!(
        service
            .calls("Scan")
            .first()
            .and_then(|call| call.get("resolution"))
            .and_then(Value::as_u64),
        Some(150)
    );
    dismissed(&window);
    until("the scan ends", || !window.scanning());
    idle(&window);
    assert_eq!(window.pages(), []);
    window.destroy();
}
