// SPDX-License-Identifier: GPL-3.0-or-later

//! The Bluetooth page as a person and a screen reader meet it, fed by the
//! settings daemon's `de.ts13.atomos.Bluetooth` played on a socket of the
//! test's own (decision 0226): the radio's switch, the devices and the
//! search held open while the page is, a device's row asking what it
//! offers, a refused switch said, and no adapter.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_journal::Priority;
use atomos_system_settings_model::panel::Panel;
use atomos_varlink::message::Reply;

use super::pages::fed;
use super::services::reply;
use super::{Service, act, descendants, drawn_and_named, nowhere, texts, until, window_on};

/// The tests of this module.
pub(crate) fn bluetooth_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_bluetooth_page_shows_the_radio_and_the_devices_and_searches",
            listed_with_their_states,
        ),
        Test::new(
            "the_switch_and_a_device_s_row_ask_the_settings_daemon",
            asked,
        ),
        Test::new("a_refused_switch_is_said_and_moved_back", refused),
        Test::new("without_an_adapter_the_page_says_so", without_adapter),
    ]
}

/// The machine's adapter.
const HCI0: &str = "/org/bluez/hci0";

/// A headset found by the search, not set up.
const HEADSET: &str = "/org/bluez/hci0/dev_00_1A_7D_DA_71_13";

/// A mouse paired and connected.
const MOUSE: &str = "/org/bluez/hci0/dev_00_1A_7D_DA_71_14";

/// What the daemon watches: the radio `powered`, searching while it is,
/// and the two devices.
fn state(powered: bool) -> Reply {
    reply(
        &format!(
            r#"{{"present": true,
            "adapters": [{{"object": "{HCI0}", "address": "00:1A:7D:DA:71:01", "name": "laptop",
              "powered": {powered}, "visible": false, "discovering": {powered}}}],
            "devices": [
              {{"object": "{HEADSET}", "adapter": "{HCI0}", "address": "00:1A:7D:DA:71:13",
               "label": "Headset", "icon": "audio-headset", "paired": false, "trusted": false,
               "blocked": false, "connected": false, "signal": -60, "battery": null}},
              {{"object": "{MOUSE}", "adapter": "{HCI0}", "address": "00:1A:7D:DA:71:14",
               "label": "Mouse", "icon": "input-mouse", "paired": true, "trusted": true,
               "blocked": false, "connected": true, "signal": null, "battery": 80}}],
            "question": null, "notice": null, "outcome": null}}"#
        ),
        true,
    )
}

/// The settings daemon's Bluetooth: its state `powered`, `SetPowered`
/// refused where `refusing` says, the search answered once and held open.
fn daemon(powered: bool, refusing: bool) -> Service {
    Service::start(move |call| match call.method.as_str() {
        "de.ts13.atomos.Bluetooth.Watch" => vec![state(powered)],
        "de.ts13.atomos.Bluetooth.Discover" => vec![reply("{}", true)],
        "de.ts13.atomos.Bluetooth.SetPowered" if refusing => vec![Reply::failed(
            "de.ts13.atomos.Bluetooth.Refused",
            atomos_json::Map::from_iter([(
                String::from("said"),
                atomos_json::Value::from("org.bluez.Error.Blocked"),
            )]),
        )],
        _ => vec![reply("{}", false)],
    })
}

/// Sources with the daemon's Bluetooth at `daemon`'s socket.
fn sources_of_bluetooth(
    daemon: &Service,
) -> (
    atomos_syscall_process::temporary::TemporaryDirectory,
    atomos_system_settings::sources::Sources,
) {
    let directory = atomos_testkit::directory!();
    let mut sources = nowhere(directory.path());
    sources.bluetooth = daemon.address();
    (directory, sources)
}

/// The page's one switch.
fn switch(page: &impl IsA<gtk::Widget>) -> gtk::Switch {
    let mut switches: Vec<gtk::Switch> = descendants(page.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Switch>().ok())
        .collect();
    assert_eq!(switches.len(), 1, "one switch");
    switches.remove(0)
}

/// The radio on: the switch on, the devices with their states, the search
/// said and asked on the adapter while the page is open.
fn listed_with_their_states() {
    let daemon = daemon(true, false);
    let (_directory, sources) = sources_of_bluetooth(&daemon);
    let window = window_on(sources);
    let page = fed(&window, Panel::Bluetooth);
    assert!(switch(&page).is_active());
    let shown = texts(&page);
    for words in [
        "Bluetooth",
        "laptop",
        "Devices",
        "Searching for devices…",
        "Headset",
        "Not Set Up",
        "Mouse",
        "Connected",
    ] {
        assert!(
            shown.iter().any(|text| text == words),
            "{words:?} not in {shown:?}"
        );
    }
    until("the search is asked", || {
        daemon.asked().contains(&(
            String::from("de.ts13.atomos.Bluetooth.Discover"),
            atomos_json::json!({"adapter": HCI0}),
        ))
    });
    drawn_and_named(&window, "bluetooth");
    window.destroy();
}

/// The switch switched off asks `SetPowered`; a device not set up asks
/// `Pair`, a connected one `Disconnect`.
fn asked() {
    let daemon = daemon(true, false);
    let (_directory, sources) = sources_of_bluetooth(&daemon);
    let window = window_on(sources);
    let page = fed(&window, Panel::Bluetooth);
    switch(&page).set_active(false);
    act(&page, "bluetooth.device", Some(&HEADSET.to_variant()));
    act(&page, "bluetooth.device", Some(&MOUSE.to_variant()));
    // A device or an adapter the daemon no longer holds asks nothing.
    act(
        &page,
        "bluetooth.device",
        Some(&"/org/bluez/hci0/dev_gone".to_variant()),
    );
    act(
        &page,
        "bluetooth.powered",
        Some(&("/org/bluez/hci9", true).to_variant()),
    );
    let expected = [
        (
            "de.ts13.atomos.Bluetooth.SetPowered",
            atomos_json::json!({"adapter": HCI0, "powered": false}),
        ),
        (
            "de.ts13.atomos.Bluetooth.Pair",
            atomos_json::json!({"device": HEADSET}),
        ),
        (
            "de.ts13.atomos.Bluetooth.Disconnect",
            atomos_json::json!({"device": MOUSE}),
        ),
    ];
    until("every change is asked", || {
        let asked = daemon.asked();
        expected
            .iter()
            .all(|(method, parameters)| asked.contains(&((*method).to_owned(), parameters.clone())))
    });
    assert!(!daemon.asked().iter().any(|(_, parameters)| {
        parameters["device"] == "/org/bluez/hci0/dev_gone"
            || parameters["adapter"] == "/org/bluez/hci9"
    }));
    window.destroy();
}

/// A switch the daemon refuses is said in a toast and warned of in the
/// journal, and stands where the daemon's state has it.
fn refused() {
    let daemon = daemon(false, true);
    let (_directory, sources) = sources_of_bluetooth(&daemon);
    let window = window_on(sources);
    let page = fed(&window, Panel::Bluetooth);
    assert!(!switch(&page).is_active());
    assert!(
        texts(&page)
            .iter()
            .any(|text| text == "Turn on to connect devices")
    );
    switch(&page).set_active(true);
    until("the refusal is said", || {
        texts(&window)
            .iter()
            .any(|text| text == "The setting could not be changed")
    });
    let failure = journal::awaited(Sought::Failure("a setting could not be changed"));
    assert_eq!(failure.priority, Priority::Warning);
    until("the switch stands where the daemon has it", || {
        !switch(&page).is_active()
    });
    window.destroy();
}

/// No adapter, or BlueZ not running: upstream's status.
fn without_adapter() {
    let daemon = Service::start(|call| match call.method.as_str() {
        "de.ts13.atomos.Bluetooth.Watch" => vec![reply(
            r#"{"present": false, "adapters": [], "devices": [], "question": null,
                "notice": null, "outcome": null}"#,
            true,
        )],
        _ => vec![reply("{}", false)],
    });
    let (_directory, sources) = sources_of_bluetooth(&daemon);
    let window = window_on(sources);
    let page = fed(&window, Panel::Bluetooth);
    assert!(texts(&page).iter().any(|text| text == "No Bluetooth Found"));
    window.destroy();
}
