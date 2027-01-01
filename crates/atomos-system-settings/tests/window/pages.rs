// SPDX-License-Identifier: GPL-3.0-or-later

//! Every page as a person and a screen reader meet it, fed by its service:
//! the power modes chosen and asked of the power service, a change it
//! refuses said, the wired networks, the date and its time zone and clock
//! format, the machine's layouts, System and About, the pages that wait
//! for their service, and a service that is not there, or that its socket
//! starts for the page's call.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::translations;
use atomos_journal::Priority;
use atomos_system_settings::page::Page;
use atomos_system_settings::sources::Sources;
use atomos_system_settings::window::Window;
use atomos_system_settings_model::panel::{ALL, Panel};
use atomos_system_settings_model::power::PROFILE_ACTION;
use atomos_system_settings_model::text::Text;
use atomos_system_settings_model::view::{Group, Kind, Row, View};
use atomos_system_settings_model::{datetime, keyboard};
use atomos_varlink::message::Reply;

use super::services::reply;
use super::{
    Buses, MOMENT, NOW, Place, Service, act, descendants, drained, drawn_and_named,
    fresh_interface, fresh_settings, nowhere, scratch, texts, until, window_on,
};

/// The tests of this module.
pub(crate) fn pages_tests() -> Vec<Test> {
    vec![
        Test::new("the_power_page_shows_the_battery_and_the_modes", power),
        Test::new(
            "the_battery_is_written_as_the_top_bar_writes_it",
            battery_written,
        ),
        Test::new("a_chosen_power_mode_is_asked_of_the_service", power_chosen),
        Test::new("a_refused_power_mode_is_said_in_a_toast", power_refused),
        Test::new(
            "a_silent_service_is_said_and_its_unanswered_mode_refused",
            silent,
        ),
        Test::new("the_network_page_shows_the_wired_networks", network),
        Test::new(
            "a_network_on_a_card_without_a_carrier_says_its_cable_is_unplugged_in_the_person_s_language",
            network_unplugged,
        ),
        Test::new(
            "a_network_stream_of_another_lineage_is_subscribed_to_again",
            network_resubscribed,
        ),
        Test::new(
            "a_stream_that_asks_to_be_resynchronised_is_subscribed_to_again",
            network_resynchronised,
        ),
        Test::new("a_service_that_refuses_the_account_is_said_so", denied),
        Test::new(
            "a_refused_network_leads_the_first_window_on_to_a_panel_that_shows_the_machine",
            first_refused,
        ),
        Test::new(
            "an_answered_network_keeps_the_first_window_at_network",
            first_answered,
        ),
        Test::new(
            "the_date_and_time_page_shows_the_zone_and_the_format",
            datetime,
        ),
        Test::new(
            "a_closed_window_hears_no_more_of_the_clock_format",
            closed_clock,
        ),
        Test::new("the_keyboard_page_names_the_machine_s_layouts", keyboard),
        Test::new(
            "the_keyboard_page_names_the_layouts_in_the_person_s_language",
            keyboard_translated,
        ),
        Test::new(
            "the_clock_s_synchronisation_is_asked_of_timedated_each_minute",
            synchronisation,
        ),
        Test::new(
            "a_layout_list_that_cannot_be_read_leaves_the_codes",
            unread_layouts,
        ),
        Test::new("without_a_bus_the_bus_s_services_are_said_away", busless),
        Test::new(
            "system_leads_to_its_subpages_and_about_says_the_build",
            system,
        ),
        Test::new("a_panel_that_waits_says_it_is_not_available_yet", waiting),
        Test::new(
            "a_service_that_does_not_answer_is_said_and_then_followed",
            unreachable,
        ),
        Test::new("a_view_of_the_same_shape_keeps_its_rows", same_shape),
        Test::new("every_page_has_its_own_tag_and_title", tags),
    ]
}

/// A laptop's power state, in force `profile`.
fn power_state(profile: &str) -> Reply {
    reply(
        &format!(
            r#"{{"state": {{"defaults": false, "profile": "{profile}", "chosen": "{profile}",
            "profiles": ["power-saver", "balanced", "performance"], "holds": [],
            "lowBattery": false, "degraded": [], "mains": false,
            "battery": {{"percent": 57, "charging": false}}, "unmet": []}}}}"#
        ),
        true,
    )
}

/// A power service: its state in force `profile`, `SetProfile` answered
/// as `refusing` says.
fn power_service(profile: &'static str, refusing: bool) -> Service {
    Service::start(move |call| match call.method.as_str() {
        "de.ts13.atomos.Power.Subscribe" => vec![power_state(profile)],
        "de.ts13.atomos.Power.SetProfile" if refusing => vec![Reply::failed(
            "de.ts13.atomos.Power.ProfileNotOffered",
            atomos_json::Map::new(),
        )],
        _ => vec![reply("{}", false)],
    })
}

/// Sources with `power` and `network` where the services listen.
fn sources(power: Option<&Service>, network: Option<&Service>) -> (tempfile::TempDir, Sources) {
    let directory = scratch("sources-");
    let mut sources = nowhere(directory.path());
    if let Some(power) = power {
        sources.power = power.address();
    }
    if let Some(network) = network {
        sources.network = network.address();
    }
    (directory, sources)
}

/// The page of `panel` once its view has groups or a status.
pub(crate) fn fed(window: &Window, panel: Panel) -> Page {
    window.show_panel(panel);
    let page = window
        .page(panel)
        .unwrap_or_else(|| panic!("no page of {panel:?}"));
    until(&format!("the page of {panel:?} is fed"), || {
        let view = page.view();
        !view.groups.is_empty() || view.status.is_some()
    });
    page
}

/// The Power page: the battery's level and the three modes, balanced
/// chosen.
fn power() {
    Buses::get();
    let service = power_service("balanced", false);
    let (_directory, sources) = sources(Some(&service), None);
    let window = window_on(sources);
    let page = fed(&window, Panel::Power);
    assert_eq!(window.power_profile(), "balanced");
    let shown = texts(&page);
    for words in [
        "Battery",
        "Discharging",
        "57%",
        "Power Mode",
        "Performance",
        "Balanced",
        "Power Saver",
    ] {
        assert!(
            shown.iter().any(|text| text == words),
            "{words:?} not in {shown:?}"
        );
    }
    let checked: Vec<bool> = descendants(page.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::CheckButton>().ok())
        .map(|check| check.is_active())
        .collect();
    assert_eq!(checked, [false, true, false]);
    drawn_and_named(&window, "power");
    // The profile set to the one it is: nothing is told, and nothing asked.
    let told = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = told.clone();
    let handler = window.connect_power_profile_notify(move |_| counted.set(counted.get() + 1));
    window.set_power_profile("balanced");
    drained();
    assert_eq!(told.get(), 0);
    window.disconnect(handler);
    window.destroy();
}

/// The battery's level is written by the one writer of a share (§5d rule
/// 54), as the shell's top bar writes the same battery: "57%" in English
/// and "57 %" with a no-break space in German, its catalogue's percent
/// pattern.
fn battery_written() {
    Buses::get();
    let service = power_service("balanced", false);
    let level = |window: &Window| {
        let page = fed(window, Panel::Power);
        texts(&page)
            .into_iter()
            .find(|text| text.starts_with("57"))
            .unwrap_or_else(|| panic!("no level in {:?}", texts(&page)))
    };
    let shown = || {
        let (_directory, fed_by) = sources(Some(&service), None);
        let window = window_on(fed_by);
        let written = level(&window);
        window.destroy();
        written
    };
    assert_eq!(shown(), "57%");
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_system_settings::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    atomos_system_settings::application::PROGRAM.translate_from(compiled.path());
    let german = std::panic::catch_unwind(std::panic::AssertUnwindSafe(shown));
    atomos_system_settings::application::PROGRAM
        .translate_from(Path::new(atomos_desktop_kit::program::LOCALE_DIRECTORY));
    match german {
        Ok(german) => assert_eq!(german, "57\u{a0}%"),
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// A mode a person chooses is asked of the service, and nothing is asked
/// for the service's own word.
fn power_chosen() {
    let service = power_service("balanced", false);
    let (_directory, sources) = sources(Some(&service), None);
    let window = window_on(sources);
    fed(&window, Panel::Power);
    act(&window, PROFILE_ACTION, Some(&"performance".to_variant()));
    until("the mode is asked of the service", || {
        service
            .asked()
            .iter()
            .any(|(method, _)| method == "de.ts13.atomos.Power.SetProfile")
    });
    let asked = service.asked();
    assert_eq!(
        asked
            .iter()
            .filter(|(method, _)| method.ends_with("SetProfile"))
            .collect::<Vec<_>>(),
        [&(
            String::from("de.ts13.atomos.Power.SetProfile"),
            atomos_json::json!({"profile": "performance"})
        )]
    );
    window.destroy();
}

/// A mode the service refuses is said in a toast, and warned of in the
/// journal.
fn power_refused() {
    let service = power_service("balanced", true);
    let (_directory, sources) = sources(Some(&service), None);
    let window = window_on(sources);
    fed(&window, Panel::Power);
    act(&window, PROFILE_ACTION, Some(&"performance".to_variant()));
    until("the refusal is said", || {
        texts(&window)
            .iter()
            .any(|text| text == "The setting could not be changed")
    });
    let failure = journal::awaited(Sought::Failure("a setting could not be changed"));
    assert_eq!(failure.priority, Priority::Warning);
    until("the mode in force is chosen again", || {
        window.power_profile() == "balanced"
    });
    window.destroy();
}

/// The time the tests give a service to answer where it is to be silent.
pub(crate) const SHORT: Duration = Duration::from_millis(200);

/// A power service that leaves a call unanswered: its mode not answered
/// within the deadline is refused, warned of in the journal, and the mode
/// in force chosen again; a stream it never begins is said on the page and
/// noted in the journal.
fn silent() {
    let service = Service::start(|call| match call.method.as_str() {
        "de.ts13.atomos.Power.Subscribe" => vec![power_state("balanced")],
        _ => Vec::new(),
    });
    let (_directory, mut answered) = sources(Some(&service), None);
    answered.answer = SHORT;
    let window = window_on(answered);
    fed(&window, Panel::Power);
    act(&window, PROFILE_ACTION, Some(&"performance".to_variant()));
    until("the silence is said", || {
        texts(&window)
            .iter()
            .any(|text| text == "The setting could not be changed")
    });
    let failure = journal::awaited(Sought::Failure("a setting could not be changed"));
    assert_eq!(failure.priority, Priority::Warning);
    until("the mode in force is chosen again", || {
        window.power_profile() == "balanced"
    });
    window.destroy();
    let mute = Service::start(|_| Vec::new());
    let (_held, mut unanswered) = sources(Some(&mute), None);
    unanswered.answer = SHORT;
    let window = window_on(unanswered);
    let page = fed(&window, Panel::Power);
    assert!(
        texts(&page)
            .iter()
            .any(|text| text == "The service that owns this setting does not answer.")
    );
    let unfollowed = journal::awaited(Sought::Text(
        "the service of the page power could not be followed: the service could not be asked: \
         the service did not answer within 200ms",
    ));
    assert_eq!(unfollowed.priority, Priority::Notice);
    window.destroy();
}

/// A snapshot of two networks, `wan` configured.
const SNAPSHOT: &str = r#"{"generation": 7, "lineage": "aa", "snapshot": true, "objects": [
    {"kind": "network", "key": "wan", "generation": 3,
     "network": {"name": "wan", "link": "enp1s0", "configured": true,
                 "addresses": ["192.0.2.7/24", "2001:db8::7/64"]}},
    {"kind": "network", "key": "lab & test", "generation": 4,
     "network": {"name": "lab & test", "link": "enp2s0", "configured": false, "addresses": []}},
    {"kind": "link", "key": "enp2s0", "generation": 4,
     "link": {"name": "enp2s0", "kind": "ethernet", "up": false, "carrier": false,
              "state": "held"}}
]}"#;

/// The Network page: the wired networks by name, their status and
/// addresses, a name of markup's characters shown as it is.
fn network() {
    let service = Service::start(|call| {
        assert_eq!(
            call.parameters.get("kinds"),
            Some(&atomos_json::json!(["network", "link"]))
        );
        assert!(call.more);
        vec![reply(SNAPSHOT, true)]
    });
    let (_directory, sources) = sources(None, Some(&service));
    let window = window_on(sources);
    let page = fed(&window, Panel::Network);
    let shown = texts(&page);
    for words in [
        "Wired",
        "wan",
        "Connected",
        "192.0.2.7/24, 2001:db8::7/64",
        "lab & test",
        "Disabled",
    ] {
        assert!(
            shown.iter().any(|text| text == words),
            "{words:?} not in {shown:?}"
        );
    }
    drawn_and_named(&window, "network");
    window.destroy();
}

/// A network configured on a wired card the plan holds up, its cable out.
const UNPLUGGED: &str = r#"{"generation": 2, "lineage": "aa", "snapshot": true, "objects": [
    {"kind": "network", "key": "office", "generation": 2,
     "network": {"name": "office", "link": "enp3s0", "configured": true,
                 "addresses": ["192.0.2.9/24"]}},
    {"kind": "link", "key": "enp3s0", "generation": 2,
     "link": {"name": "enp3s0", "kind": "ethernet", "up": true, "carrier": false,
              "state": "held"}}
]}"#;

/// Verifies: M21.35. Technique: scenario. Oracle: specification.
///
/// The Network page in German: a network on a card without a carrier says
/// upstream's "Cable unplugged", connected or not, in the words upstream's
/// German catalogue has for it -- the catalogue's string, so its
/// translations apply (decision 0217).
fn network_unplugged() {
    let compiled = atomos_desktop_testkit::translations::compiled(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_system_settings::messages::DOMAIN,
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    atomos_system_settings::application::PROGRAM.translate_from(compiled.path());
    let service = Service::start(|_| vec![reply(UNPLUGGED, true)]);
    let (_directory, sources) = sources(None, Some(&service));
    let window = window_on(sources);
    let page = fed(&window, Panel::Network);
    until("the cable is said unplugged in German", || {
        texts(&page)
            .iter()
            .any(|text| text == "Kabel nicht angeschlossen")
    });
    assert!(texts(&page).iter().any(|text| text == "192.0.2.9/24"));
    window.destroy();
    atomos_system_settings::application::PROGRAM.translate_from(std::path::Path::new(
        atomos_desktop_kit::program::LOCALE_DIRECTORY,
    ));
}

/// An answer of another lineage than the one followed asks for the
/// stream again: the service is asked twice.
fn network_resubscribed() {
    let service = Service::start(|_| {
        vec![
            reply(SNAPSHOT, true),
            reply(
                r#"{"generation": 9, "lineage": "bb", "snapshot": false, "objects": []}"#,
                true,
            ),
        ]
    });
    let (_directory, sources) = sources(None, Some(&service));
    let window = window_on(sources);
    fed(&window, Panel::Network);
    until("the stream is subscribed to again", || {
        service.asked().len() >= 2
    });
    window.destroy();
}

/// A stream the Network Manager ends with `ResyncRequired` after it was
/// taken in is subscribed to again at once.
fn network_resynchronised() {
    let calls = AtomicUsize::new(0);
    let service = Service::start(move |_| {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            vec![
                reply(SNAPSHOT, true),
                Reply::failed(
                    "de.ts13.atomos.NetworkManager.ResyncRequired",
                    atomos_json::Map::from_iter([(
                        String::from("generation"),
                        atomos_json::json!(9),
                    )]),
                ),
            ]
        } else {
            vec![reply(SNAPSHOT, true)]
        }
    });
    let (_directory, sources) = sources(None, Some(&service));
    let window = window_on(sources);
    let page = fed(&window, Panel::Network);
    until("the stream is subscribed to again", || {
        service.asked().len() >= 2
    });
    until("the networks are shown again", || {
        texts(&page).iter().any(|text| text == "wan")
    });
    window.destroy();
}

/// A Network Manager that does not let the account follow its networks:
/// the page says so, not that the service is away, and the journal notes
/// it; the refusal ends the stream before it took a reply, which ends the
/// follow on the one call made (decision 0217 as amended 2026-12-24).
fn denied() {
    let service = Service::start(|_| {
        vec![Reply::failed(
            "org.varlink.service.PermissionDenied",
            atomos_json::Map::new(),
        )]
    });
    let (_directory, sources) = sources(None, Some(&service));
    let window = window_on(sources);
    let page = fed(&window, Panel::Network);
    assert!(texts(&page).iter().any(|text| {
        text == "The service that owns this setting does not let this account read it."
    }));
    let unfollowed = journal::awaited(Sought::Text(
        "the service of the page network could not be followed: the service could not be asked: \
         the service answered org.varlink.service.PermissionDenied",
    ));
    assert_eq!(unfollowed.priority, Priority::Notice);
    drawn_and_named(&window, "denied");
    drained();
    assert_eq!(service.asked().len(), 1);
    assert!(texts(&page).iter().any(|text| {
        text == "The service that owns this setting does not let this account read it."
    }));
    window.destroy();
}

/// The panel last shown, as the Settings' settings hold it.
fn last_panel() -> String {
    gio::Settings::new(atomos_system_settings::settings::SCHEMA.word())
        .string("last-panel")
        .to_string()
}

/// A window opened where no panel was shown before, the Network Manager
/// refusing the account and the power service not there: it goes on past
/// Network and Power to Keyboard, the first panel that shows the machine,
/// and remembers none of them; a person's choice then holds.
fn first_refused() {
    let _buses = Buses::get();
    let network = Service::start(|_| {
        vec![Reply::failed(
            "org.varlink.service.PermissionDenied",
            atomos_json::Map::new(),
        )]
    });
    let (_directory, sources) = sources(None, Some(&network));
    let window = window_on(sources);
    window.opened_at_first();
    until("the window goes on to Keyboard", || {
        window.shown() == Some(Panel::Keyboard)
    });
    assert_eq!(last_panel(), "");
    act(&window, "win.show-panel", Some(&"network".to_variant()));
    assert_eq!(window.shown(), Some(Panel::Network));
    // The refusal ended the follow on the one call made: the window stays
    // where the person is.
    drained();
    assert_eq!(network.asked().len(), 1);
    assert_eq!(window.shown(), Some(Panel::Network));
    assert_eq!(last_panel(), "network");
    fresh_settings();
    window.destroy();
}

/// A window opened where no panel was shown before, the Network Manager
/// answering: it stays at Network as the page fills, and goes nowhere as
/// the networks change.
fn first_answered() {
    let network = Service::start(|_| {
        vec![
            reply(SNAPSHOT, true),
            reply(
                r#"{"generation": 8, "lineage": "aa", "snapshot": false, "objects": [
                    {"kind": "network", "key": "wan", "generation": 8}]}"#,
                true,
            ),
        ]
    });
    let (_directory, sources) = sources(None, Some(&network));
    let window = window_on(sources);
    window.opened_at_first();
    let page = window
        .page(Panel::Network)
        .unwrap_or_else(|| panic!("no Network page"));
    until("the second answer is shown", || {
        let shown = texts(&page);
        shown.iter().any(|text| text == "lab & test") && !shown.iter().any(|text| text == "wan")
    });
    drained();
    assert_eq!(window.shown(), Some(Panel::Network));
    assert_eq!(last_panel(), "");
    window.destroy();
}

/// The Date & Time page: the machine's zone, and the clock format chosen
/// with the toggles, written where every clock of the desktop reads it,
/// and followed where it changes elsewhere.
fn datetime() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    let page = fed(&window, Panel::DateTime);
    assert!(texts(&page).iter().any(|text| text == "Europe/Berlin"));
    until("timedated's word is shown", || {
        texts(&page).iter().any(|text| text == "Synchronised")
    });
    let toggles: adw::ToggleGroup = descendants(page.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<adw::ToggleGroup>().ok())
        .unwrap_or_else(|| panic!("no time format"));
    assert_eq!(toggles.active_name().as_deref(), Some("24h"));
    assert!(
        texts(&page)
            .iter()
            .any(|text| text == "December 21 2026, 09\u{2236}30")
    );
    drawn_and_named(&window, "datetime");
    toggles.set_active_name(Some("12h"));
    assert_eq!(fresh_clock(), "12h");
    until("the format's change is shown", || {
        texts(&page)
            .iter()
            // The hour of the 12-hour clock unpadded.
            .any(|text| text == "December 21 2026, 9\u{2236}30 AM")
    });
    act(&window, "win.clock-format", Some(&"24h".to_variant()));
    until("the setting's change moves the toggle", || {
        toggles.active_name().as_deref() == Some("24h")
    });
    // The clock's next minute begins a second on: the page shows it.
    NOW.store(MOMENT + 1, Ordering::SeqCst);
    until("the next minute is shown", || {
        texts(&page)
            .iter()
            .any(|text| text == "December 21 2026, 09\u{2236}31")
    });
    NOW.store(MOMENT, Ordering::SeqCst);
    fresh_interface();
    window.destroy();
}

/// A window closed, its Date & Time page with it, and the desktop's
/// clock format changed afterwards: nothing of the window is told, its
/// action and its page's handler gone with it.
fn closed_clock() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    let page = fed(&window, Panel::DateTime);
    window.destroy();
    drop(window);
    drained();
    let interface = gio::Settings::new(atomos_system_settings::settings::DESKTOP_INTERFACE.word());
    interface
        .set_string("clock-format", "12h")
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    drained();
    let format = page
        .view()
        .row("time-format", "format")
        .map(|row| row.kind.clone());
    assert!(
        matches!(&format, Some(Kind::Toggles { active, .. }) if active == "24h"),
        "the closed window's page followed the change: {format:?}"
    );
    interface
        .set_string("clock-format", "24h")
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    drained();
    fresh_interface();
}

/// The clock format the desktop's settings hold.
fn fresh_clock() -> String {
    gio::Settings::new(atomos_system_settings::settings::DESKTOP_INTERFACE.word())
        .string("clock-format")
        .to_string()
}

/// The Keyboard page: localed's layouts by XKB's names, and their change.
fn keyboard() {
    let buses = Buses::get();
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    let page = fed(&window, Panel::Keyboard);
    until("the layouts are read", || {
        texts(&page)
            .iter()
            .any(|text| text == "German (no dead keys)")
    });
    assert!(texts(&page).iter().any(|text| text == "English (US)"));
    drawn_and_named(&window, "keyboard");
    buses.locale("X11Layout", "us");
    buses.locale("X11Variant", "intl");
    until("the layouts' change is read", || {
        texts(&page)
            .iter()
            .any(|text| text == "English (US, intl., with dead keys)")
    });
    buses.locale("X11Layout", "de,us");
    buses.locale("X11Variant", "nodeadkeys,");
    until("the layouts are read again", || {
        texts(&page)
            .iter()
            .any(|text| text == "German (no dead keys)")
    });
    // localed ends when idle: the layouts shown stay.
    buses.localed_exits();
    until("localed is gone", || !Buses::localed_owned());
    drained();
    assert!(
        texts(&page)
            .iter()
            .any(|text| text == "German (no dead keys)"),
        "{:?}",
        texts(&page)
    );
    // It starts again, with what the system configuration now says: the
    // page reads it whole.
    buses.held("X11Layout", "us");
    buses.held("X11Variant", "");
    buses.localed_returns();
    until("localed's layouts are read once it is back", || {
        let shown = texts(&page);
        shown.iter().any(|text| text == "English (US)")
            && !shown.iter().any(|text| text == "German (no dead keys)")
    });
    buses.locale("X11Layout", "de,us");
    buses.locale("X11Variant", "nodeadkeys,");
    window.destroy();
}

/// XKB's list missing, malformed or longer than is read: the page shows
/// localed's layouts by their codes.
fn unread_layouts() {
    let _buses = Buses::get();
    let directory = scratch("layouts-");
    let malformed = directory.path().join("malformed.lst");
    // A layout's line without its name.
    std::fs::write(&malformed, "! layout\n  de\n")
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    let overlong = directory.path().join("overlong.lst");
    std::fs::write(&overlong, vec![b' '; keyboard::BYTES + 1])
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    for list in [directory.path().join("absent.lst"), malformed, overlong] {
        let mut sources = nowhere(directory.path());
        sources.layouts = list;
        let window = window_on(sources);
        let page = fed(&window, Panel::Keyboard);
        let shown = texts(&page);
        assert!(
            shown.iter().any(|text| text == "de (nodeadkeys)")
                && shown.iter().any(|text| text == "us"),
            "{shown:?}"
        );
        window.destroy();
    }
}

/// The Keyboard page in German: localed's layouts named by a catalogue of
/// xkb-data's domain, bound as the program binds the machine's.
fn keyboard_translated() {
    let _buses = Buses::get();
    let directory = scratch("locale-");
    let messages = directory
        .path()
        .join(atomos_desktop_testkit::display::LOCALE)
        .join("LC_MESSAGES");
    std::fs::create_dir_all(&messages).unwrap_or_else(|error| panic!("{}", super::said(&error)));
    // A catalogue of the domain xkb-data's is, in the tests' locale's
    // place, of the two names of the XKB list the tests read, in the words
    // xkb-data's German catalogue has for them.
    let entry = |identifier: &str, translation: &str| atomos_gettext::Entry {
        identifier: identifier.to_owned(),
        translations: vec![translation.to_owned()],
        ..atomos_gettext::Entry::default()
    };
    let catalogue = atomos_gettext::Catalogue {
        entries: vec![
            entry("", "Content-Type: text/plain; charset=UTF-8\n"),
            entry("German (no dead keys)", "Deutsch (ohne Akzenttasten)"),
            entry("English (US)", "English (USA)"),
        ],
    };
    std::fs::write(messages.join("xkeyboard-config.mo"), catalogue.mo())
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    atomos_system_settings::application::layouts_from(directory.path());
    let sources = scratch("sources-");
    let window = window_on(nowhere(sources.path()));
    let page = fed(&window, Panel::Keyboard);
    until("the layouts are named in German", || {
        texts(&page)
            .iter()
            .any(|text| text == "Deutsch (ohne Akzenttasten)")
    });
    assert!(texts(&page).iter().any(|text| text == "English (USA)"));
    window.destroy();
    atomos_system_settings::application::layouts_from(std::path::Path::new(
        atomos_desktop_kit::program::LOCALE_DIRECTORY,
    ));
}

/// The Date & Time page asks timedated whether the clock is synchronised
/// as it opens and at each minute's start: a change is shown at the next,
/// and a refusal of this account is said in the row's line.
fn synchronisation() {
    let buses = Buses::get();
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    let page = fed(&window, Panel::DateTime);
    until("the clock is said synchronised", || {
        texts(&page).iter().any(|text| text == "Synchronised")
    });
    // A minute on, at its last second as before, so that the next minute's
    // start is a second away each time.
    buses.synchronised(false);
    NOW.store(MOMENT + 60, Ordering::SeqCst);
    until("the next minute says it is not", || {
        texts(&page).iter().any(|text| text == "Not synchronised")
    });
    buses.time_refusing(true);
    until(
        "the next minute says timedated refuses this account",
        || {
            synchronisation_said(&page)
                == Some((
                    Kind::Value(Some(Text::of(datetime::messages::UNKNOWN))),
                    Some(Text::of(atomos_system_settings_model::waiting::DENIED)),
                ))
        },
    );
    buses.time_refusing(false);
    NOW.store(MOMENT, Ordering::SeqCst);
    buses.synchronised(true);
    window.destroy();
}

/// What the Date & Time page's synchronisation row says, and its line.
fn synchronisation_said(page: &Page) -> Option<(Kind, Option<Text>)> {
    page.view()
        .row("date-time", "synchronisation")
        .map(|row| (row.kind.clone(), row.subtitle.clone()))
}

/// Without a bus: the Keyboard page says localed does not answer; the
/// Date & Time page, which needs no bus, shows the machine's zone, and
/// says timedated does not answer. The journal notes both.
fn busless() {
    let directory = scratch("sources-");
    let mut sources = nowhere(directory.path());
    // The starter bus, which no process of the tests' was started by.
    sources.bus = gio::BusType::Starter;
    let window = window_on(sources);
    let page = fed(&window, Panel::Keyboard);
    assert!(
        texts(&page)
            .iter()
            .any(|text| text == "The service that owns this setting does not answer.")
    );
    let localed = journal::awaited(Sought::Failure("localed could not be reached"));
    assert_eq!(localed.priority, Priority::Notice);
    let page = fed(&window, Panel::DateTime);
    drained();
    assert_eq!(
        page.view()
            .row("date-time", "zone")
            .map(|row| row.kind.clone()),
        Some(Kind::Value(Some(Text::verbatim("Europe/Berlin"))))
    );
    until("timedated is said not to answer", || {
        synchronisation_said(&page)
            == Some((
                Kind::Value(Some(Text::of(datetime::messages::UNKNOWN))),
                Some(Text::of(atomos_system_settings_model::waiting::UNREACHABLE)),
            ))
    });
    let timedated = journal::awaited(Sought::Failure("timedated could not be asked"));
    assert_eq!(timedated.priority, Priority::Notice);
    window.destroy();
}

/// System's rows lead to its subpages; About says the system and its
/// build.
fn system() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    fed(&window, Panel::System);
    drawn_and_named(&window, "system");
    act(&window, "win.show-panel", Some(&"about".to_variant()));
    assert_eq!(window.shown(), Some(Panel::About));
    let about = window
        .page(Panel::About)
        .unwrap_or_else(|| panic!("no About"));
    let shown = texts(&about);
    assert!(shown.iter().any(|text| text == "atomos"), "{shown:?}");
    assert!(shown.iter().any(|text| text == super::BUILD), "{shown:?}");
    drawn_and_named(&window, "about");
    // A word that names no panel shows none.
    act(&window, "win.show-panel", Some(&"wellbeing".to_variant()));
    assert_eq!(window.shown(), Some(Panel::About));
    window.destroy();
}

/// Each panel that waits for its service says so where GNOME has it.
fn waiting() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    for panel in [Panel::Wifi, Panel::Displays] {
        let page = fed(&window, panel);
        assert!(
            texts(&page)
                .iter()
                .any(|text| text == "This setting is not available yet."),
            "{panel:?}"
        );
    }
    window.show_panel(Panel::Displays);
    drawn_and_named(&window, "waiting");
    window.destroy();
}

/// A power service whose socket is not there: the page says the service
/// does not answer, and the journal notes it. One systemd has not started
/// yet, its socket listening (decision 0217 as amended 2026-12-24): the
/// page's call waits in the socket's queue, and the page shows the
/// service's state once the service starts and accepts it, the one call it
/// is asked.
fn unreachable() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    let page = fed(&window, Panel::Power);
    assert!(
        texts(&page)
            .iter()
            .any(|text| text == "The service that owns this setting does not answer.")
    );
    let unfollowed = journal::awaited(Sought::Failure(
        "the service of the page power could not be followed: the service could not be asked: \
         the service's socket failed",
    ));
    assert_eq!(unfollowed.priority, Priority::Notice);
    drawn_and_named(&window, "unreachable");
    window.destroy();
    let place = Place::bound();
    let mut sources = nowhere(directory.path());
    sources.power = place.address();
    let window = window_on(sources);
    window.show_panel(Panel::Power);
    until("the page's call waits in the socket's queue", || {
        place.called()
    });
    let service = Service::start_at(place, |call| match call.method.as_str() {
        "de.ts13.atomos.Power.Subscribe" => vec![power_state("power-saver")],
        _ => vec![reply("{}", false)],
    });
    let page = window
        .page(Panel::Power)
        .unwrap_or_else(|| panic!("no page of {:?}", Panel::Power));
    until("the service that started is followed", || {
        texts(&page).iter().any(|text| text == "Power Saver")
    });
    assert_eq!(
        service.asked(),
        [(
            String::from("de.ts13.atomos.Power.Subscribe"),
            atomos_json::json!({})
        )]
    );
    window.destroy();
}

/// A new view of the same shape changes the rows' values in place: the
/// widgets stay; a view of another shape builds them anew.
fn same_shape() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    let page = fed(&window, Panel::About);
    let rows = |page: &Page| -> Vec<adw::ActionRow> {
        descendants(page.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<adw::ActionRow>().ok())
            .collect()
    };
    let before = rows(&page);
    let mut view = page.view();
    view.groups[0].rows[1].kind = Kind::Value(Some(Text::verbatim("9.9.9")));
    page.show(view);
    drained();
    assert_eq!(rows(&page), before);
    assert!(texts(&page).iter().any(|text| text == "9.9.9"));
    page.show(View {
        groups: vec![Group {
            key: "other",
            title: None,
            description: None,
            header: Vec::new(),
            rows: vec![Row::new("one", Text::verbatim("One"), Kind::Notice)],
        }],
        status: None,
    });
    drained();
    assert_eq!(rows(&page).len(), 1);
    assert!(texts(&page).iter().any(|text| text == "One"));
    window.destroy();
}

/// Every page is a navigation page tagged with its panel's word and titled
/// with its name, made once.
fn tags() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    for panel in ALL {
        window.show_panel(panel);
        let page = window
            .page(panel)
            .unwrap_or_else(|| panic!("no page of {panel:?}"));
        assert_eq!(page.tag().as_deref(), Some(panel.word()));
        assert!(!page.title().is_empty());
        window.show_panel(panel);
        assert_eq!(window.page(panel), Some(page));
    }
    window.destroy();
}
