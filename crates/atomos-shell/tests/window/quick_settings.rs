// SPDX-License-Identifier: GPL-3.0-or-later

//! The quick settings, as a person and a screen reader meet them, against
//! fakes of their owners on the test's bus: the settings daemon (served
//! from its own introspection, decision 0215), the notification daemon
//! (which, as the real one, answers the owner of `de.ts13.atomos.DesktopShell`
//! alone), and the session manager -- the testkit's, the one fake of
//! `org.gnome.SessionManager`, which the shell asks for suspending and the
//! session's end alike. Each fake records what it was asked.
//!
//! Requirements: roadmap M22.12 (the quick settings: brightness, Do Not
//! Disturb, the system row), decision 0215 (the settings daemon's
//! interface), decision 0217 (each setting through its one owner), M22.94
//! (the session's end through the session manager), M22.377 (suspending
//! through it too, an answer it could not give shown greyed with why),
//! decision 0238 (the Settings by D-Bus activation). The oracles are the interfaces'
//! documentation -- `interface.rs`'s, `de.ts13.atomos.Notifications1`'s,
//! gnome-session main's -- and gnome-shell main's
//! `quickSettings.js`, `status/system.js`, `status/brightness.js` and
//! `status/doNotDisturb.js`.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::activation::App;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::session::{Answer, Ending, Services};
use atomos_desktop_testkit::sound as sound_fixture;
use atomos_desktop_testkit::wait::waited;
use atomos_desktop_vocabulary::acts;
use atomos_device_presentation::sound;
use atomos_journal::message::shell::SHELL_BUS_NOT_REACHED;
use atomos_journal::{Priority, Recording};
use atomos_shell::application;
use atomos_shell::panel::Panel;
use atomos_shell::quick_menu_toggle::QuickMenuToggle;
use atomos_shell::quick_settings::{
    self, NOTIFICATIONS, NOTIFICATIONS_PATH, POWER_INTERFACE, POWER_PATH, QuickSettings,
    SESSION_MANAGER, SESSION_MANAGER_PATH, SETTINGS_DAEMON, SHELL, SOUND_INTERFACE, SOUND_PATH,
};
use atomos_shell::quick_settings_menu::{
    self, DO_NOT_DISTURB, INPUT_DEVICE, KEEP_AWAKE, LOG_OUT, OUTPUT_DEVICE, POWER_OFF,
    QuickSettingsMenu, RESTART, SETTINGS, SUSPEND,
};
use atomos_shell::role::Role;
use atomos_shell::state::State;
use atomos_shell_model::quick_settings::{COLUMNS, Direction, Item, Span, rows};
use atomos_testkit::timeout::Timeout;
use glib::translate::IntoGlib;

use crate::launching::bus;
use crate::panel::panel;
use crate::{descendants, drained, looks, registered, said, state, test, texts, until_undrained};

pub(crate) fn quick_settings_tests() -> Vec<Test> {
    let mut tests = vec![
        test(
            "quick_settings::the_fixture_is_shown_in_each_state_as_the_daemon_publishes_it",
            the_fixture_is_shown_in_each_state_as_the_daemon_publishes_it,
        ),
        test(
            "quick_settings::the_menu_shows_what_its_owners_say",
            the_menu_shows_what_its_owners_say,
        ),
        test(
            "quick_settings::a_desktop_without_battery_or_backlight",
            a_desktop_without_battery_or_backlight,
        ),
        test(
            "quick_settings::the_brightness_is_the_settings_daemon_s",
            the_brightness_is_the_settings_daemon_s,
        ),
        test(
            "quick_settings::a_drag_is_not_pulled_back_by_the_daemon_s_echoes",
            a_drag_is_not_pulled_back_by_the_daemon_s_echoes,
        ),
        test(
            "quick_settings::the_volume_is_the_settings_daemon_s",
            the_volume_is_the_settings_daemon_s,
        ),
        test(
            "quick_settings::a_scroll_over_the_top_bar_moves_the_volume",
            a_scroll_over_the_top_bar_moves_the_volume,
        ),
        test(
            "quick_settings::the_input_shows_while_an_app_records",
            the_input_shows_while_an_app_records,
        ),
        test(
            "quick_settings::a_slider_s_menu_chooses_its_device",
            a_slider_s_menu_chooses_its_device,
        ),
        test(
            "quick_settings::a_menu_of_devices_keeps_its_focus_as_devices_come_and_go",
            a_menu_of_devices_keeps_its_focus_as_devices_come_and_go,
        ),
        test(
            "quick_settings::do_not_disturb_is_the_notification_daemon_s",
            do_not_disturb_is_the_notification_daemon_s,
        ),
        test(
            "quick_settings::do_not_disturb_follows_the_shell_s_name",
            do_not_disturb_follows_the_shell_s_name,
        ),
        test(
            "quick_settings::the_notification_daemon_is_asked_as_its_name_gains_an_owner",
            the_notification_daemon_is_asked_as_its_name_gains_an_owner,
        ),
    ];
    tests.extend(power_menu_tests());
    tests.extend([
        test(
            "quick_settings::the_menu_by_keyboard_alone",
            the_menu_by_keyboard_alone,
        ),
        test(
            "quick_settings::a_menu_toggle_runs_its_setting_and_its_arrow_opens_its_menu",
            a_menu_toggle_runs_its_setting_and_its_arrow_opens_its_menu,
        ),
        test(
            "quick_settings::the_settings_start_by_activation",
            the_settings_start_by_activation,
        ),
        test(
            "quick_settings::without_its_buses_the_menu_shows_nothing_of_theirs",
            without_its_buses_the_menu_shows_nothing_of_theirs,
        ),
        test(
            "quick_settings::the_top_bar_starts_the_quick_settings",
            the_top_bar_starts_the_quick_settings,
        ),
        test(
            "quick_settings::a_toggle_is_shown_where_its_service_is_laid_and_alone_keeps_its_column",
            a_toggle_is_shown_where_its_service_is_laid_and_alone_keeps_its_column,
        ),
    ]);
    tests
}

/// The power menu's tests, in the order they run among the quick settings'.
fn power_menu_tests() -> Vec<Test> {
    vec![
        test(
            "quick_settings::the_power_menu_offers_what_its_owners_offer",
            the_power_menu_offers_what_its_owners_offer,
        ),
        test(
            "quick_settings::an_answer_the_session_manager_could_not_give_shows_its_entry_greyed_with_why",
            an_answer_the_session_manager_could_not_give_shows_its_entry_greyed_with_why,
        ),
        test(
            "quick_settings::a_session_manager_of_gnome_session_s_former_shape_serves_none_of_the_questions",
            a_session_manager_of_gnome_session_s_former_shape_serves_none_of_the_questions,
        ),
        test(
            "quick_settings::an_end_held_off_by_an_app_s_work_names_the_app_under_its_entry",
            an_end_held_off_by_an_app_s_work_names_the_app_under_its_entry,
        ),
        test(
            "quick_settings::an_end_refused_when_chosen_shows_why_under_its_entry",
            an_end_refused_when_chosen_shows_why_under_its_entry,
        ),
        test(
            "quick_settings::the_closed_menu_follows_what_holds_the_end",
            the_closed_menu_follows_what_holds_the_end,
        ),
        test(
            "quick_settings::an_end_refused_for_a_hold_the_shell_missed_shows_the_hold",
            an_end_refused_for_a_hold_the_shell_missed_shows_the_hold,
        ),
        test(
            "quick_settings::an_end_refused_by_a_session_manager_that_says_no_hold_shows_the_refusal",
            an_end_refused_by_a_session_manager_that_says_no_hold_shows_the_refusal,
        ),
    ]
}

fn a_toggle_is_shown_where_its_service_is_laid_and_alone_keeps_its_column() {
    // Technique: partition (a toggle whose service an image lays, one whose
    // service none lays; an odd count of toggles shown). Oracle: the
    // rulebook's R21.9 -- an item whose service no image lays is not shown
    // -- and quickSettings.js's grid, which keeps a toggle alone in its
    // row to its column, beside an empty half (ports/shell.md 3b, amended
    // 2026-12-28).
    let model = QuickSettings::new();
    for item in Item::ALL
        .into_iter()
        .filter(|item| item.span() == Span::Half)
    {
        assert_eq!(
            quick_settings_menu::shown(item, &model),
            item.laid(),
            "{item:?}"
        );
    }
    // No image lays the notification daemon yet: Do Not Disturb is not
    // shown, and keep awake, whose session manager every desktop lays, is
    // alone in its row.
    assert!(!Item::DoNotDisturb.laid() && Item::KeepAwake.laid());
    let (state, _) = state();
    let (window, menu) = quick_settings_window(&model, &state);
    assert_eq!(menu.laid(), [vec![Item::System], vec![Item::KeepAwake]]);
    let toggle = control_of(&menu, KEEP_AWAKE);
    let row =
        gtk::prelude::WidgetExt::parent(&toggle).unwrap_or_else(|| panic!("keep awake in no row"));
    assert!(row.has_css_class("quick-settings-row"));
    let held = held_by(&row);
    assert_eq!(
        held.len(),
        usize::from(COLUMNS),
        "the toggle and an empty half"
    );
    assert_eq!(held[0], toggle);
    let half = &held[1];
    assert!(half.first_child().is_none(), "the other half is empty");
    assert!(toggle.width() > 0 && half.width() > 0);
    assert!(
        toggle.width() * 2 < row.width(),
        "the toggle takes its column, not the row: {} of {}",
        toggle.width(),
        row.width()
    );
    window.destroy();
}

/// The widgets a row of the grid holds, in its order.
fn held_by(row: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut held = Vec::new();
    let mut child = row.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        held.push(widget);
    }
    held
}

/// What an owner answers a call: its reply's body, or the bus's error.
type Answered = Result<Option<glib::Variant>, &'static str>;

/// A call an owner was made: its sender, method and parameters.
pub(crate) type Call = (String, String, glib::Variant);

/// A fake owner of a name on the test's bus, serving its interfaces at
/// their objects on a connection of its own, recording each call.
pub(crate) struct Owner {
    /// Its connection, closed as it is dropped: its name and object go.
    connection: gio::DBusConnection,
    /// Each call it was made, in order.
    asked: Rc<RefCell<Vec<Call>>>,
}

impl Owner {
    /// The owner of `name`, serving `interface` of `xml` at `path`, each
    /// call answered by `answer` -- its sender, method and parameters --
    /// and each property read by `read`, written by `write`.
    fn served(
        name: &str,
        path: &str,
        (xml, interface): (&str, &str),
        answer: impl Fn(&gio::DBusConnection, &str, &str, &glib::Variant) -> Answered + 'static,
        read: impl Fn(&str) -> glib::Variant + 'static,
        write: impl Fn(&gio::DBusConnection, &str, glib::Variant) -> bool + 'static,
    ) -> Self {
        let owner = Self::connected();
        owner.serving(path, (xml, interface), answer, read, write);
        owner.named(name);
        owner
    }

    /// A connection of its own to the test's bus, serving nothing yet.
    fn connected() -> Self {
        let address =
            gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        let connection = gio::DBusConnection::for_address_sync(
            &address,
            gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
                | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
            None,
            gio::Cancellable::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        Self {
            connection,
            asked: Rc::default(),
        }
    }

    /// Serves `interface` of `xml` at `path` as [`Owner::served`] does,
    /// before the name is asked for: the name's owner serves every object
    /// as it gains the name.
    fn serving(
        &self,
        path: &str,
        (xml, interface): (&str, &str),
        answer: impl Fn(&gio::DBusConnection, &str, &str, &glib::Variant) -> Answered + 'static,
        read: impl Fn(&str) -> glib::Variant + 'static,
        write: impl Fn(&gio::DBusConnection, &str, glib::Variant) -> bool + 'static,
    ) {
        let node =
            gio::DBusNodeInfo::for_xml(xml).unwrap_or_else(|error| panic!("{}", said(&error)));
        let info = node
            .lookup_interface(interface)
            .unwrap_or_else(|| panic!("no {interface} in the fake's interface"));
        let recorded = self.asked.clone();
        let _registration = self
            .connection
            .register_object(path, &info)
            .method_call(
                move |connection, sender, _, _, method, parameters, invocation| {
                    let sender = sender.unwrap_or_default().to_owned();
                    recorded.borrow_mut().push((
                        sender.clone(),
                        method.to_owned(),
                        parameters.clone(),
                    ));
                    match answer(&connection, &sender, method, &parameters) {
                        Ok(body) => invocation.return_value(body.as_ref()),
                        Err(error) => invocation.return_dbus_error(error, "refused by the test"),
                    }
                },
            )
            .property(move |_, _, _, _, property| read(property))
            .set_property(move |connection, _, _, _, property, value| {
                write(&connection, property, value)
            })
            .build()
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }

    /// Asks the bus for `name`, which no other connection holds.
    fn named(&self, name: &str) {
        let owned = self
            .connection
            .call_sync(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "RequestName",
                Some(&(name, 4_u32).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(owned.get::<(u32,)>(), Some((1,)), "{name} is another's");
    }

    /// The methods it was asked, in order.
    pub(crate) fn methods(&self) -> Vec<String> {
        self.asked().into_iter().map(|(method, _)| method).collect()
    }

    /// The methods it was asked, with their parameters, in order.
    pub(crate) fn asked(&self) -> Vec<(String, glib::Variant)> {
        self.asked
            .borrow()
            .iter()
            .map(|(_, method, parameters)| (method.clone(), parameters.clone()))
            .collect()
    }

    /// The calls it was made, with their senders.
    pub(crate) fn calls(&self) -> Vec<Call> {
        self.asked.borrow().clone()
    }

    /// Forgets the calls made so far.
    pub(crate) fn forget(&self) {
        self.asked.borrow_mut().clear();
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        let _ = self.connection.close_sync(gio::Cancellable::NONE);
    }
}

/// The settings daemon's published state, as the fake holds it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Power {
    /// `Brightness`.
    pub(crate) brightness: i32,
    /// `Battery`.
    pub(crate) battery: i32,
    /// `Charging`.
    pub(crate) charging: bool,
}

/// A direction of the settings daemon's published sound, as the fake holds
/// it: the properties that begin with its word.
#[derive(Debug, Clone, Default)]
pub(crate) struct Side {
    /// `OutputVolume`, `InputVolume`.
    pub(crate) volume: i32,
    /// `OutputMuted`, `InputMuted`.
    pub(crate) muted: bool,
    /// `Output`, `Input`.
    pub(crate) device: String,
    /// `Outputs`, `Inputs`.
    pub(crate) devices: Vec<(String, String)>,
}

/// The settings daemon's published sound, as the fake holds it, and what
/// it was asked to write.
#[derive(Debug, Clone, Default)]
pub(crate) struct Sound {
    /// The output.
    pub(crate) output: Side,
    /// The input.
    pub(crate) input: Side,
    /// `Recording`.
    pub(crate) recording: bool,
    /// Every write it was asked, taken or refused, as `Property=value`.
    pub(crate) written: Vec<String>,
    /// Whether it refuses every write.
    pub(crate) refusing: bool,
}

/// The laptop's speakers as the daemon lists them, of the desktop's sound
/// fixture (`atomos_desktop_testkit::sound`): its key and its name, which
/// the daemon's own test holds its publishing to.
const SPEAKERS: (&str, &str) = (sound_fixture::SPEAKERS, sound_fixture::SPEAKERS_NAME);

/// The fixture's USB headset.
const HEADSET: (&str, &str) = (sound_fixture::HEADSET, sound_fixture::HEADSET_NAME);

/// The laptop's microphone.
const MICROPHONE: (&str, &str) = (sound_fixture::MICROPHONE, sound_fixture::MICROPHONE_NAME);

/// The headset's microphone.
const HEADSET_MICROPHONE: (&str, &str) = (
    sound_fixture::HEADSET_MICROPHONE,
    sound_fixture::HEADSET_MICROPHONE_NAME,
);

/// `device` as the daemon lists it.
fn listed((name, description): (&str, &str)) -> (String, String) {
    (name.to_owned(), description.to_owned())
}

impl Sound {
    /// No sound server: no device either way.
    pub(crate) fn none() -> Self {
        let none = Side {
            volume: -1,
            ..Side::default()
        };
        Self {
            output: none.clone(),
            input: none,
            ..Self::default()
        }
    }

    /// A laptop's: its speakers at half, its microphone at 70 %, nothing
    /// recording.
    pub(crate) fn laptop() -> Self {
        Self {
            output: Side {
                volume: 50,
                muted: false,
                device: SPEAKERS.0.to_owned(),
                devices: vec![listed(SPEAKERS)],
            },
            input: Side {
                volume: 70,
                muted: false,
                device: MICROPHONE.0.to_owned(),
                devices: vec![listed(MICROPHONE)],
            },
            ..Self::default()
        }
    }

    /// What the settings daemon publishes of the desktop's fixture in a
    /// state, `shown` (`atomos_desktop_testkit::sound::shown`), something
    /// recording so that the input is laid.
    pub(crate) fn of(shown: &sound_fixture::Shown) -> Self {
        let listed = |entries: &[(&str, &str)]| -> Vec<(String, String)> {
            entries.iter().copied().map(listed).collect()
        };
        Self {
            output: Side {
                volume: i32::from(shown.output_volume),
                muted: shown.output_muted,
                device: shown.output.to_owned(),
                devices: listed(&shown.outputs),
            },
            input: Side {
                volume: i32::from(shown.input_volume),
                muted: false,
                device: shown.input.to_owned(),
                devices: listed(&shown.inputs),
            },
            recording: true,
            ..Self::default()
        }
    }

    /// Its property `name`, as it publishes it.
    fn read(&self, name: &str) -> glib::Variant {
        match name {
            "OutputVolume" => self.output.volume.to_variant(),
            "OutputMuted" => self.output.muted.to_variant(),
            "Output" => self.output.device.to_variant(),
            "Outputs" => self.output.devices.to_variant(),
            "InputVolume" => self.input.volume.to_variant(),
            "InputMuted" => self.input.muted.to_variant(),
            "Input" => self.input.device.to_variant(),
            "Inputs" => self.input.devices.to_variant(),
            _ => self.recording.to_variant(),
        }
    }

    /// Writes `property` as `value`, as the daemon takes it (object.rs):
    /// a level of nought mutes the device and any other unmutes it, an
    /// unmuting raises a silent device to a quarter first, a device chosen
    /// must be one listed. The properties that changed, none where it is
    /// refused.
    fn write(&mut self, property: &str, value: &glib::Variant) -> Option<Vec<&'static str>> {
        self.written.push(format!("{property}={value}"));
        if self.refusing {
            return None;
        }
        let (side, [level_name, muted_name, device_name]) = if property.starts_with("Output") {
            (&mut self.output, ["OutputVolume", "OutputMuted", "Output"])
        } else {
            (&mut self.input, ["InputVolume", "InputMuted", "Input"])
        };
        if let Some(level) = value.get::<i32>() {
            side.volume = level.clamp(0, 100);
            side.muted = level == 0;
        } else if let Some(on) = value.get::<bool>() {
            if !on && side.volume == 0 {
                side.volume = 25;
            }
            side.muted = on;
        } else {
            let name = value.get::<String>().unwrap_or_default();
            side.devices.iter().find(|(listed, _)| *listed == name)?;
            side.device = name;
            return Some(vec![device_name]);
        }
        Some(vec![level_name, muted_name])
    }
}

/// `PropertiesChanged` of the settings daemon's interface of power,
/// `changed` its properties.
fn properties_changed(connection: &gio::DBusConnection, changed: &[(&str, glib::Variant)]) {
    announced(connection, (POWER_PATH, POWER_INTERFACE), changed);
}

/// `PropertiesChanged` of the settings daemon's interface of the sound,
/// `changed` its properties.
pub(crate) fn sound_changed(owner: &Owner, changed: &[(&str, glib::Variant)]) {
    announced(&owner.connection, (SOUND_PATH, SOUND_INTERFACE), changed);
}

/// `PropertiesChanged` of `interface` at `path`, `changed` its properties.
fn announced(
    connection: &gio::DBusConnection,
    (path, interface): (&str, atomos_namespace::ReverseDomainName),
    changed: &[(&str, glib::Variant)],
) {
    let dictionary = glib::VariantDict::new(None);
    for (name, value) in changed {
        dictionary.insert_value(name, value);
    }
    let body = glib::Variant::tuple_from_iter([
        interface.word().to_variant(),
        dictionary.end(),
        Vec::<String>::new().to_variant(),
    ]);
    connection
        .emit_signal(
            None,
            path,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            Some(&body),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The settings daemon's fake: its owner, its power and its sound.
pub(crate) type SettingsDaemon = (Owner, Rc<RefCell<Power>>, Rc<RefCell<Sound>>);

/// A fake settings daemon publishing `power` and `sound`, each object
/// served from the daemon's own introspection; its brightness moves by
/// twenty steps of five, and each write of the sound is announced before
/// it is answered, as the daemon's are.
pub(crate) fn settings_daemon(power: Power, sound: Sound) -> SettingsDaemon {
    let held = Rc::new(RefCell::new(power));
    let (stepped, read, written) = (held.clone(), held.clone(), held.clone());
    let owner = Owner::connected();
    let sound = Rc::new(RefCell::new(sound));
    let (heard, changed) = (sound.clone(), sound.clone());
    owner.serving(
        SOUND_PATH,
        (
            atomos_settingsd::sound::object::INTROSPECTION,
            SOUND_INTERFACE.word(),
        ),
        |_, _, _, _| Err("org.freedesktop.DBus.Error.UnknownMethod"),
        move |property| heard.borrow().read(property),
        move |connection, property, value| {
            let mut sound = changed.borrow_mut();
            let Some(names) = sound.write(property, &value) else {
                return false;
            };
            let values: Vec<(&str, glib::Variant)> =
                names.iter().map(|name| (*name, sound.read(name))).collect();
            drop(sound);
            announced(connection, (SOUND_PATH, SOUND_INTERFACE), &values);
            true
        },
    );
    owner.serving(
        POWER_PATH,
        (
            atomos_settingsd::interface::INTROSPECTION,
            POWER_INTERFACE.word(),
        ),
        move |connection, _, method, _| {
            let step = if method == "StepUp" { 5 } else { -5 };
            let reached = (stepped.borrow().brightness + step).clamp(0, 100);
            stepped.borrow_mut().brightness = reached;
            properties_changed(connection, &[("Brightness", reached.to_variant())]);
            Ok(Some((reached,).to_variant()))
        },
        move |property| {
            let power = *read.borrow();
            match property {
                "Brightness" => power.brightness.to_variant(),
                "Battery" => power.battery.to_variant(),
                "Charging" => power.charging.to_variant(),
                "OnBattery" => (!power.charging).to_variant(),
                "Display" => "on".to_variant(),
                _ => "none".to_variant(),
            }
        },
        move |connection, property, value| {
            let Some(brightness) = value.get::<i32>().filter(|_| property == "Brightness") else {
                return false;
            };
            written.borrow_mut().brightness = brightness;
            properties_changed(connection, &[("Brightness", brightness.to_variant())]);
            true
        },
    );
    owner.named(SETTINGS_DAEMON.word());
    (owner, held, sound)
}

/// The notification daemon's interface for the shell, the part the quick
/// settings use.
const NOTIFICATIONS_XML: &str = r#"<node>
  <interface name="de.ts13.atomos.Notifications1">
    <method name="State">
      <arg type="b" direction="out"/>
      <arg type="u" direction="out"/>
    </method>
    <method name="SetDoNotDisturb">
      <arg type="b" direction="in"/>
    </method>
    <signal name="StateChanged">
      <arg type="b"/>
      <arg type="u"/>
    </signal>
  </interface>
</node>"#;

/// A fake notification daemon with Do Not Disturb `on`, which answers the
/// owner of `de.ts13.atomos.DesktopShell` alone, as the real one, and refuses every
/// asking while `refusing` holds.
pub(crate) fn notification_daemon(on: bool) -> (Owner, Rc<RefCell<bool>>, Rc<RefCell<bool>>) {
    let state = Rc::new(RefCell::new(on));
    let refusing = Rc::new(RefCell::new(false));
    let (held, refused) = (state.clone(), refusing.clone());
    let owner = Owner::served(
        NOTIFICATIONS.word(),
        NOTIFICATIONS_PATH,
        (NOTIFICATIONS_XML, NOTIFICATIONS.word()),
        move |connection, sender, method, parameters| {
            let shell = connection
                .call_sync(
                    Some("org.freedesktop.DBus"),
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus",
                    "GetNameOwner",
                    Some(&(SHELL.word(),).to_variant()),
                    None,
                    gio::DBusCallFlags::NONE,
                    -1,
                    gio::Cancellable::NONE,
                )
                .ok()
                .and_then(|owner| owner.get::<(String,)>())
                .map(|(owner,)| owner);
            if shell.as_deref() != Some(sender) || *refused.borrow() {
                return Err("org.freedesktop.DBus.Error.AccessDenied");
            }
            if method == "SetDoNotDisturb" {
                let on = parameters.get::<(bool,)>().is_some_and(|(on,)| on);
                *held.borrow_mut() = on;
                connection
                    .emit_signal(
                        Some(sender),
                        NOTIFICATIONS_PATH,
                        NOTIFICATIONS.word(),
                        "StateChanged",
                        Some(&(on, 0_u32).to_variant()),
                    )
                    .unwrap_or_else(|error| panic!("{}", said(&error)));
                return Ok(None);
            }
            Ok(Some((*held.borrow(), 0_u32).to_variant()))
        },
        |_| false.to_variant(),
        |_, _, _| false,
    );
    (owner, state, refusing)
}

/// `StateChanged` of the notification daemon `owner`, `word` its state,
/// sent to the shell.
fn state_changed(owner: &Owner, word: &glib::Variant) {
    owner
        .connection
        .emit_signal(
            bus().unique_name().as_deref(),
            NOTIFICATIONS_PATH,
            NOTIFICATIONS.word(),
            "StateChanged",
            Some(word),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The testkit's session manager on the test's bus, answering the
/// session's end as `ending` says, what it was asked before forgotten.
pub(crate) fn session_manager(ending: Ending) -> Services {
    let services = Services::get().unwrap_or_else(|error| panic!("{}", said(&error)));
    services.forget();
    services.end(ending);
    services
        .come_back()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    services
}

/// What the session manager was asked of the session's end after its
/// first `from` askings.
fn asked_to_end(session: &Services, from: usize) -> Vec<String> {
    session.asked_to_end().into_iter().skip(from).collect()
}

/// What the session manager was asked to end the session by after its
/// first `from` askings: `Suspend`, `Reboot`, `Shutdown` and `Logout`,
/// without the questions whether it may (`CanSuspend`, `CanReboot`,
/// `CanShutdown`), which the menu
/// asks again as its owners come back and as it opens, and whose answers
/// a refresh still on its way may bring in at any point.
fn ended(session: &Services, from: usize) -> Vec<String> {
    asked_to_end(session, from)
        .into_iter()
        .filter(|asked| !asked.starts_with("Can"))
        .collect()
}

/// Every owner of a laptop's: a battery at 57 % not charging, a backlight
/// at half, its speakers at half and its microphone at 70 % with nothing
/// recording, Do Not Disturb off, suspending and the session's end offered
/// by the session manager.
pub(crate) struct Laptop {
    /// The settings daemon: its owner and its power.
    pub(crate) power: (Owner, Rc<RefCell<Power>>),
    /// The settings daemon's sound.
    pub(crate) sound: Rc<RefCell<Sound>>,
    /// The notification daemon.
    pub(crate) notifications: (Owner, Rc<RefCell<bool>>, Rc<RefCell<bool>>),
    /// The session manager.
    pub(crate) session: Services,
}

/// A laptop's owners on the test's bus.
pub(crate) fn laptop() -> Laptop {
    let (owner, power, sound) = settings_daemon(
        Power {
            brightness: 50,
            battery: 57,
            charging: false,
        },
        Sound::laptop(),
    );
    Laptop {
        power: (owner, power),
        sound,
        notifications: notification_daemon(false),
        session: session_manager(Ending::Served {
            suspend: 3,
            reboot: 3,
            shutdown: 3,
        }),
    }
}

/// `state`'s quick settings following the test's bus, until what the
/// laptop's owners said is shown.
pub(crate) fn followed(state: &State) -> QuickSettings {
    let model = state.quick_settings();
    quick_settings::own_shell_name(&bus());
    model.follow(&bus());
    until_undrained("the owners read", || {
        model.brightness() == 50
            && model.battery() == 57
            && model.output_volume() == 50
            && model.notifications_reached()
            && model.can_suspend()
            && model.can_power_off()
    });
    model
}

/// The quick settings menu of `panel`, made by its first opening.
pub(crate) fn quick_settings_opened(panel: &Panel) -> QuickSettingsMenu {
    atomos_desktop_testkit::picture::presented(panel)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let button = panel.quick_settings_button();
    button.popup();
    drained();
    button
        .popover()
        .and_then(|popover| popover.child())
        .and_downcast::<QuickSettingsMenu>()
        .unwrap_or_else(|| panic!("no quick settings menu"))
}

/// A menu of `model` and `state` in a window of its own, presented: the
/// reference pictures are drawn there, as the date menu's are.
pub(crate) fn quick_settings_window(
    model: &QuickSettings,
    state: &State,
) -> (gtk::Window, QuickSettingsMenu) {
    let menu = QuickSettingsMenu::new(model, state);
    let window = gtk::Window::builder()
        .decorated(false)
        .child(&menu)
        .css_classes(["quick-settings-window"])
        .build();
    window.present();
    atomos_desktop_testkit::picture::presented(&window)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    (window, menu)
}

/// Whether `connection` waits in the queue for the shell's name.
fn queued(connection: &gio::DBusConnection) -> bool {
    bus()
        .call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "ListQueuedOwners",
            Some(&(SHELL.word(),).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::Cancellable::NONE,
        )
        .ok()
        .and_then(|owners| owners.get::<(Vec<String>,)>())
        .is_some_and(|(owners,)| {
            owners
                .iter()
                .any(|owner| Some(owner.as_str()) == connection.unique_name().as_deref())
        })
}

/// The action `widget` runs, where it is a control that runs one.
fn action_of(widget: &gtk::Widget) -> Option<String> {
    widget
        .dynamic_cast_ref::<gtk::Actionable>()
        .and_then(gtk::prelude::ActionableExt::action_name)
        .map(String::from)
}

/// The control of `menu` that runs `action`.
fn control_of(menu: &QuickSettingsMenu, action: &str) -> gtk::Widget {
    descendants(menu.upcast_ref())
        .into_iter()
        .find(|widget| action_of(widget).as_deref() == Some(action))
        .unwrap_or_else(|| panic!("no control of the menu runs {action}"))
}

/// The button that opens `item`'s submenu in `menu`.
fn opener(menu: &QuickSettingsMenu, item: Item) -> gtk::ToggleButton {
    let (opener, _) = menu
        .submenu_of(item)
        .unwrap_or_else(|| panic!("{item:?} has no submenu"));
    opener
}

/// The power menu of `menu`, under its system row.
fn power_menu(menu: &QuickSettingsMenu) -> gtk::Revealer {
    let (_, power) = menu
        .submenu_of(Item::System)
        .unwrap_or_else(|| panic!("no power menu"));
    power
}

/// Presses the button that opens `item`'s submenu in `menu`, as a
/// person's click does.
fn pressed(menu: &QuickSettingsMenu, item: Item) {
    opener(menu, item).emit_clicked();
    drained();
}

/// Runs `action` of `menu`, as a person's click or key does.
pub(crate) fn activated(menu: &QuickSettingsMenu, action: &str) {
    menu.activate_action(action, None)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    drained();
}

/// Runs `action` of `menu` with the text `target`, as an item that runs
/// it with that target does.
fn activated_with(menu: &QuickSettingsMenu, action: &str, target: &str) {
    menu.activate_action(action, Some(&target.to_variant()))
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    drained();
}

fn the_menu_shows_what_its_owners_say() {
    // Technique: state transition (the owners told, the menu opened, a
    // submenu opened). Oracle: status/system.js -- the battery's icon and
    // charge, Settings and the power menu --, brightness.js and
    // doNotDisturb.js, and their goldens.
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (panel, _, _) = panel(&state);
    // Closed: the system area's button, the battery's icon in it.
    assert_eq!(model.power_icon(), "battery-level-50-symbolic");
    assert_eq!(model.percentage(), "57%");
    let menu = quick_settings_opened(&panel);
    assert_eq!(
        menu.laid(),
        [
            vec![Item::System],
            vec![Item::Output],
            vec![Item::Brightness],
            vec![Item::KeepAwake]
        ]
    );
    assert!(
        (menu.brightness_scale().value() - 50.0).abs() < f64::EPSILON,
        "the slider shows the daemon's brightness"
    );
    // The popover holds the same menu the reference picture draws.
    let (window, shown) = quick_settings_window(&model, &state);
    assert!(texts(&shown).contains(&"57%".to_owned()));
    looks(&window, "quick-settings");
    // The power menu opens in place, under the system row; its actions are
    // the four, the separator above Log Out, each the desktop's session act
    // as a command's label, with no ellipsis (oracle: the vocabulary's
    // table, clarity round 14).
    pressed(&shown, Item::System);
    assert_eq!(shown.open_submenu(), Some(Item::System));
    assert!(opener(&shown, Item::System).is_active());
    until_undrained("the power menu revealed", || {
        power_menu(&shown).is_child_revealed()
    });
    let offered: Vec<String> = texts(&power_menu(&shown));
    let acts = [acts::SUSPEND, acts::RESTART, acts::POWER_OFF, acts::LOG_OUT];
    assert_eq!(offered, ALL_OFFERED);
    for (shown, act) in offered.iter().skip(1).zip(acts) {
        assert_eq!(shown, act.command.identifier);
    }
    looks(&window, "quick-settings-power");
    // Opening the popover asks again what the power menu may offer.
    let before = owners.session.asked_to_end().len();
    panel.quick_settings_button().popdown();
    panel.quick_settings_button().popup();
    until_undrained("the owners asked again", || {
        let again = asked_to_end(&owners.session, before);
        again.contains(&"CanSuspend()".to_owned())
            && again.contains(&"CanReboot()".to_owned())
            && again.contains(&"CanShutdown()".to_owned())
    });
    // The popover closing closes its power menu.
    pressed(&menu, Item::System);
    assert_eq!(menu.open_submenu(), Some(Item::System));
    panel.quick_settings_button().popdown();
    drained();
    assert_eq!(menu.open_submenu(), None);
    assert!(!opener(&menu, Item::System).is_active());
    window.destroy();
    panel.destroy();
    drop(owners);
}

fn a_desktop_without_battery_or_backlight() {
    // Technique: partition (no battery, no backlight; Do Not Disturb on).
    // Oracle: system.js's desktop row -- Settings and the power menu
    // apart, the power icon in the system area --, brightness.js's slider
    // hidden where there is no backlight, doNotDisturb.js's indicator.
    let power = settings_daemon(
        Power {
            brightness: -1,
            battery: -1,
            charging: false,
        },
        Sound::none(),
    );
    let _notifications = notification_daemon(true);
    session_manager(Ending::Unserved)
        .leave()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let (state, _) = state();
    let model = state.quick_settings();
    model.set_show_percentage(true);
    quick_settings::own_shell_name(&bus());
    model.follow(&bus());
    until_undrained("the owners read", || model.do_not_disturb());
    assert_eq!(model.brightness(), -1);
    // No backlight: a brightness asked is written nowhere.
    model.ask_brightness(30);
    drained();
    assert_eq!(model.brightness(), -1);
    assert_eq!(power.1.borrow().brightness, -1);
    // No sound server: neither slider, nothing written or asked.
    assert!(!model.output_shown() && !model.input_shown() && !model.volume_shown());
    model.ask_volume(Direction::Output, 30);
    model.toggle_muted(Direction::Input);
    model.scroll_volume(-1.0);
    drained();
    assert_eq!(power.2.borrow().written, Vec::<String>::new());
    assert_eq!(model.output_volume(), -1);
    assert_eq!(model.power_icon(), "system-shutdown-symbolic");
    assert!(!model.percentage_shown(), "no charge without a battery");
    assert!(!model.power_menu_shown(), "nothing to offer: no power menu");
    let (panel, _, _) = panel(&state);
    looks(&panel.quick_settings_button(), "panel-quick-settings");
    let (window, menu) = quick_settings_window(&model, &state);
    assert_eq!(menu.laid(), [vec![Item::System], vec![Item::KeepAwake]]);
    looks(&window, "quick-settings-desktop");
    window.destroy();
    panel.destroy();
}

fn the_brightness_is_the_settings_daemon_s() {
    // Technique: state transition (drag, key step, the daemon's own
    // change, the daemon leaving). Oracle: interface.rs -- Brightness
    // written, StepUp and StepDown answering the brightness reached, every
    // change announced --, brightness.js's slider following its scale.
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (window, menu) = quick_settings_window(&model, &state);
    let scale = menu.brightness_scale();
    let holder = gtk::prelude::WidgetExt::parent(&menu.brightness_scale());
    // A key steps by the daemon's step, the slider moved as the daemon
    // announces it; the slider keeps its place in the grid and its focus.
    model.ask_brightness(30);
    until_undrained("written", || owners.power.1.borrow().brightness == 30);
    drained();
    owners.power.0.forget();
    assert!(scale.grab_focus());
    scale.emit_by_name::<()>("move-slider", &[&gtk::ScrollType::StepRight]);
    until_undrained("stepped up", || model.brightness() == 35);
    scale.emit_by_name::<()>("move-slider", &[&gtk::ScrollType::PageDown]);
    until_undrained("stepped down", || model.brightness() == 30);
    assert!((scale.value() - 30.0).abs() < f64::EPSILON);
    assert!(scale.is_focus(), "the slider keeps the focus as it moves");
    assert_eq!(
        gtk::prelude::WidgetExt::parent(&menu.brightness_scale()),
        holder,
        "the slider never taken out of the grid as it moves"
    );
    assert_eq!(owners.power.0.methods(), ["StepUp", "StepDown"]);
    // A signal of another shape publishes nothing; one naming the battery
    // alone keeps the brightness.
    owners
        .power
        .0
        .connection
        .emit_signal(
            None,
            POWER_PATH,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            Some(&(POWER_INTERFACE.word(),).to_variant()),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    properties_changed(
        &owners.power.0.connection,
        &[("Battery", 56_i32.to_variant())],
    );
    until_undrained("the battery followed", || model.battery() == 56);
    assert_eq!(model.brightness(), 30);
    // The daemon's own change -- a brightness key -- moves the slider.
    properties_changed(
        &owners.power.0.connection,
        &[
            ("Brightness", 80_i32.to_variant()),
            ("Charging", true.to_variant()),
        ],
    );
    until_undrained("the change followed", || model.brightness() == 80);
    assert!(model.charging());
    assert_eq!(model.power_icon(), "battery-level-50-charging-symbolic");
    // A value outside 0 to 100 is none.
    properties_changed(
        &owners.power.0.connection,
        &[("Brightness", 101_i32.to_variant())],
    );
    until_undrained("no brightness", || model.brightness() == -1);
    assert_eq!(
        menu.laid(),
        rows(&[Item::System, Item::Output, Item::KeepAwake])
    );
    // The daemon gone: neither brightness nor battery.
    properties_changed(
        &owners.power.0.connection,
        &[("Brightness", 40_i32.to_variant())],
    );
    until_undrained("a brightness again", || model.brightness() == 40);
    assert_eq!(
        menu.laid(),
        rows(&[
            Item::System,
            Item::Output,
            Item::Brightness,
            Item::KeepAwake
        ])
    );
    // The daemon gone while a write runs: the write refused, neither
    // brightness nor battery.
    let Laptop {
        power,
        sound: _,
        notifications,
        session,
    } = owners;
    model.ask_brightness(20);
    drop(power);
    until_undrained("the daemon gone", || {
        model.brightness() == -1 && model.battery() == -1
    });
    drained();
    assert_eq!(model.brightness(), -1, "the refused write shows nothing");
    assert!(!model.charging());
    assert!(!quick_settings_menu::shown(Item::Brightness, &model));
    window.destroy();
    drop((notifications, session));
}

fn a_drag_is_not_pulled_back_by_the_daemon_s_echoes() {
    // Technique: state transition (writes running, an echo of an earlier
    // value, the write answered). Oracle: interface.rs -- Brightness
    // written, every change announced --, the slider following the
    // person's drag (brightness.js), the daemon's word shown once no write
    // runs (decision 0217).
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (window, menu) = quick_settings_window(&model, &state);
    let scale = menu.brightness_scale();
    // A drag writes the percent reached, shown at once.
    let _: bool = scale.emit_by_name("change-value", &[&gtk::ScrollType::Jump, &30.4_f64]);
    assert_eq!(model.brightness(), 30, "shown as dragged");
    until_undrained("written", || owners.power.1.borrow().brightness == 30);
    // The daemon's word on an earlier value while a write runs -- the echo
    // of an earlier write -- does not pull the slider back; the write
    // answered, the daemon's last word is shown.
    let seen: Rc<RefCell<Vec<i32>>> = Rc::default();
    let shown = seen.clone();
    let watch = model.connect_brightness_notify(move |model| {
        shown.borrow_mut().push(model.brightness());
    });
    model.ask_brightness(60);
    properties_changed(
        &owners.power.0.connection,
        &[("Brightness", 80_i32.to_variant())],
    );
    until_undrained("the write answered", || {
        owners.power.1.borrow().brightness == 60
    });
    drained();
    assert_eq!(model.brightness(), 60);
    assert_eq!(*seen.borrow(), [60], "never pulled back to the echo");
    model.disconnect(watch);
    window.destroy();
    drop(owners);
}

/// The scroll controller of the top bar's volume in `panel`.
fn volume_scroll(panel: &Panel) -> gtk::EventControllerScroll {
    panel
        .volume()
        .observe_controllers()
        .iter::<glib::Object>()
        .filter_map(Result::ok)
        .find_map(|controller| controller.downcast::<gtk::EventControllerScroll>().ok())
        .unwrap_or_else(|| panic!("no scroll over the volume"))
}

/// Whether the value `scale` shows is `level`.
fn at(scale: &gtk::Scale, level: f64) -> bool {
    (scale.value() - level).abs() < f64::EPSILON
}

fn the_volume_is_the_settings_daemon_s() {
    // Technique: state transition (told, dragged, echoed, stepped, muted,
    // unmuted). Oracle: the Sound interface's documentation (object.rs) --
    // OutputVolume written, nought muting and any other level unmuting,
    // OutputMuted written, a silent device unmuted at a quarter, every
    // change announced before the write is answered --, volume.js's
    // StreamSlider -- the slider at nought while muted, named Mute or
    // Unmute, its icon the desktop's one icon of a volume, the Sound
    // page's (clarity round 3, root D1) -- and OutputIndicator -- the
    // level's icon in the top bar --, and the goldens.
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (panel, _, _) = panel(&state);
    let (window, menu) = quick_settings_window(&model, &state);
    let scale = menu.volume_scale(Direction::Output);
    let volume = panel.volume();
    // Shown as the daemon says: the slider at its level, the level's icon
    // on its button and in the top bar; the input hidden, no app
    // recording.
    assert!(at(&scale, 50.0), "the slider shows the daemon's level");
    assert_eq!(
        model.output_icon(),
        sound::icon(sound::Direction::Output, 50, false)
    );
    assert!(volume.is_visible());
    assert_eq!(
        volume.icon_name().as_deref(),
        Some("audio-volume-medium-symbolic")
    );
    assert!(!model.input_shown());
    looks(
        &panel.quick_settings_button(),
        "panel-quick-settings-volume",
    );
    // A drag writes the level reached, shown at once.
    let _: bool = scale.emit_by_name("change-value", &[&gtk::ScrollType::Jump, &80.4_f64]);
    assert_eq!(model.output_volume(), 80, "shown as dragged");
    until_undrained("written", || owners.sound.borrow().output.volume == 80);
    until_undrained("the top bar follows", || {
        volume.icon_name().as_deref() == Some("audio-volume-high-symbolic")
    });
    // The daemon's word on another level while a write runs does not pull
    // the slider back; the write answered, the daemon's last word shows.
    let seen: Rc<RefCell<Vec<i32>>> = Rc::default();
    let shown = seen.clone();
    let watch = model.connect_output_volume_notify(move |model| {
        shown.borrow_mut().push(model.output_volume());
    });
    model.ask_volume(Direction::Output, 20);
    sound_changed(&owners.power.0, &[("OutputVolume", 90_i32.to_variant())]);
    until_undrained("the write answered", || {
        owners.sound.borrow().output.volume == 20
    });
    drained();
    assert_eq!(model.output_volume(), 20);
    assert_eq!(*seen.borrow(), [20], "never pulled back to the echo");
    model.disconnect(watch);
    // A key steps by the slider's own step, ten percent, written as a
    // drag is.
    assert!(scale.grab_focus());
    scale.emit_by_name::<()>("move-slider", &[&gtk::ScrollType::StepRight]);
    until_undrained("stepped up", || owners.sound.borrow().output.volume == 30);
    // The icon mutes: the slider at nought, the muted icon in the top bar,
    // the icon named for unmuting.
    let mute = menu.mute_button(Direction::Output);
    mute.emit_clicked();
    until_undrained("muted", || owners.sound.borrow().output.muted);
    until_undrained("shown muted", || {
        model.output_muted() && model.output_volume() == 0 && at(&scale, 0.0)
    });
    assert_eq!(
        volume.icon_name().as_deref(),
        Some("audio-volume-muted-symbolic")
    );
    assert_eq!(
        owners.sound.borrow().written.last().map(String::as_str),
        Some("OutputMuted=true")
    );
    looks(&window, "quick-settings-muted");
    // Pressed again, it unmutes to the level before.
    mute.emit_clicked();
    until_undrained("unmuted", || {
        !model.output_muted() && model.output_volume() == 30
    });
    // A drag to nought mutes, the daemon's; the icon then raises the silent
    // device to a quarter.
    let _: bool = scale.emit_by_name("change-value", &[&gtk::ScrollType::Jump, &0.0_f64]);
    until_undrained("muted by nought", || owners.sound.borrow().output.muted);
    until_undrained("shown muted", || model.output_muted());
    mute.emit_clicked();
    until_undrained("raised to a quarter", || {
        model.output_volume() == 25 && !model.output_muted()
    });
    window.destroy();
    panel.destroy();
    drop(owners);
}

fn a_scroll_over_the_top_bar_moves_the_volume() {
    // Technique: state transition (scrolled up and down, at the top,
    // refused, a word of another shape, gone) and boundary values. Oracle:
    // volume.js's OutputIndicator -- a scroll over the volume of
    // SLIDER_SCROLL_STEP a step, within the range --, the slider's icon
    // the level's at the top, the Sound interface's writes refused as
    // errors, and the module's
    // documentation: a refusal said and the daemon's word shown again.
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (panel, _, _) = panel(&state);
    let volume = panel.volume();
    let scroll = volume_scroll(&panel);
    let _: bool = scroll.emit_by_name("scroll", &[&0.0_f64, &-1.0_f64]);
    until_undrained("scrolled up", || owners.sound.borrow().output.volume == 52);
    let _: bool = scroll.emit_by_name("scroll", &[&0.0_f64, &2.0_f64]);
    until_undrained("scrolled down", || {
        owners.sound.borrow().output.volume == 48
    });
    // At the top, a scroll up writes nothing.
    model.ask_volume(Direction::Output, 100);
    until_undrained("at the top", || owners.sound.borrow().output.volume == 100);
    drained();
    let writes = owners.sound.borrow().written.len();
    let _: bool = scroll.emit_by_name("scroll", &[&0.0_f64, &-1.0_f64]);
    drained();
    assert_eq!(owners.sound.borrow().written.len(), writes);
    // At the top, the slider's icon is the level's high one.
    until_undrained("the high level's icon", || {
        model.output_icon() == "audio-volume-high-symbolic"
    });
    // A refusal is said, and the daemon's word shows again.
    owners.sound.borrow_mut().refusing = true;
    model.toggle_muted(Direction::Output);
    assert!(model.output_muted(), "shown as asked");
    until_undrained("the muting refused", || !model.output_muted());
    model.ask_volume(Direction::Output, 60);
    assert_eq!(model.output_volume(), 60, "shown as asked");
    until_undrained("the volume refused", || model.output_volume() == 100);
    owners.sound.borrow_mut().refusing = false;
    // A word of another shape publishes nothing.
    sound_changed(
        &owners.power.0,
        &[
            ("OutputVolume", "loud".to_variant()),
            ("Recording", 1_i32.to_variant()),
        ],
    );
    drained();
    assert_eq!(model.output_volume(), 100);
    let (window, menu) = quick_settings_window(&model, &state);
    // The daemon gone: no slider, no volume in the top bar, and a scroll
    // writes nothing.
    let Laptop {
        power,
        sound,
        notifications,
        session,
    } = owners;
    drop(power);
    until_undrained("the daemon gone", || {
        !model.output_shown() && !volume.is_visible()
    });
    assert_eq!(model.output_volume(), -1);
    assert_eq!(menu.laid(), [vec![Item::System], vec![Item::KeepAwake]]);
    model.scroll_volume(-1.0);
    window.destroy();
    panel.destroy();
    drop((sound, notifications, session));
}

fn the_input_shows_while_an_app_records() {
    // Technique: state transition (recording, muted, dragged, no longer
    // recording with its menu open). Oracle: volume.js's InputStreamSlider
    // -- shown only while an app records (_maybeShowInput), named
    // Microphone, its icon the microphone's --, the Sound interface's
    // InputVolume and InputMuted, and the golden; the input has no icon in
    // the top bar (the privacy indicator's, decision 0274).
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (panel, _, _) = panel(&state);
    let (window, menu) = quick_settings_window(&model, &state);
    let scale = menu.volume_scale(Direction::Input);
    assert!(!model.input_shown());
    sound_changed(&owners.power.0, &[("Recording", true.to_variant())]);
    until_undrained("recording", || model.input_shown());
    assert_eq!(
        menu.laid(),
        [
            vec![Item::System],
            vec![Item::Output],
            vec![Item::Input],
            vec![Item::Brightness],
            vec![Item::KeepAwake]
        ]
    );
    assert!(at(&scale, 70.0));
    assert_eq!(
        model.input_icon(),
        sound::icon(sound::Direction::Input, 70, false)
    );
    let microphones = descendants(panel.quick_settings_button().upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Image>().ok())
        .filter(|image| {
            image
                .icon_name()
                .is_some_and(|name| name.starts_with("microphone-"))
        })
        .count();
    assert_eq!(microphones, 0, "no microphone in the top bar");
    looks(&window, "quick-settings-recording");
    // Its icon mutes it, a drag writes its level.
    menu.mute_button(Direction::Input).emit_clicked();
    until_undrained("muted", || owners.sound.borrow().input.muted);
    until_undrained("shown at nought", || at(&scale, 0.0));
    let _: bool = scale.emit_by_name("change-value", &[&gtk::ScrollType::Jump, &40.0_f64]);
    until_undrained("written", || {
        let sound = owners.sound.borrow();
        sound.input.volume == 40 && !sound.input.muted
    });
    // Its menu of devices open as the app stops: the slider hidden, its
    // menu closed.
    devices_listed(&owners, Direction::Input, &[MICROPHONE, HEADSET_MICROPHONE]);
    until_undrained("two inputs", || model.input_menu_enabled());
    menu.set_submenu(Item::Input, true);
    assert_eq!(menu.open_submenu(), Some(Item::Input));
    sound_changed(&owners.power.0, &[("Recording", false.to_variant())]);
    until_undrained("no longer recording", || !model.input_shown());
    assert_eq!(menu.open_submenu(), None);
    assert!(!menu.laid().concat().contains(&Item::Input));
    window.destroy();
    panel.destroy();
    drop(owners);
}

/// The laptop's settings daemon lists `devices` of `direction`, and
/// announces them.
fn devices_listed(owners: &Laptop, direction: Direction, devices: &[(&str, &str)]) {
    let devices: Vec<(String, String)> = devices.iter().copied().map(listed).collect();
    let mut sound = owners.sound.borrow_mut();
    let (side, name) = match direction {
        Direction::Output => (&mut sound.output, "Outputs"),
        Direction::Input => (&mut sound.input, "Inputs"),
    };
    side.devices.clone_from(&devices);
    drop(sound);
    sound_changed(&owners.power.0, &[(name, devices.to_variant())]);
}

/// The items of `item`'s menu of devices in `menu` that run `action`, each
/// with its description and whether it is checked, read whether the menu
/// is drawn or not.
fn device_items(menu: &QuickSettingsMenu, item: Item, action: &str) -> Vec<(String, bool)> {
    let (_, devices) = menu
        .submenu_of(item)
        .unwrap_or_else(|| panic!("{item:?} has no menu"));
    descendants(devices.upcast_ref())
        .into_iter()
        .filter(|widget| action_of(widget).as_deref() == Some(action))
        .map(|widget| {
            let parts = descendants(&widget);
            let description: String = parts
                .iter()
                .filter_map(|part| part.downcast_ref::<gtk::Label>())
                .map(|label| label.label().to_string())
                .collect();
            let checked = parts
                .iter()
                .filter_map(|part| part.downcast_ref::<gtk::Image>())
                .any(gtk::prelude::WidgetExt::is_visible);
            (description, checked)
        })
        .collect()
}

fn a_menu_of_devices_keeps_its_focus_as_devices_come_and_go() {
    // Requirement: R11.4, everything reachable by keyboard -- the menu made
    // again under a person in it. Technique: state transition (a device
    // come, the focused one gone). Oracle: the window's focus, on the item
    // of the device that had it, or the first where it is gone.
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (window, menu) = quick_settings_window(&model, &state);
    let (arrow, _) = menu
        .submenu_of(Item::Output)
        .unwrap_or_else(|| panic!("no menu of outputs"));
    devices_listed(&owners, Direction::Output, &[SPEAKERS, HEADSET]);
    until_undrained("two outputs", || arrow.is_visible());
    assert!(arrow.grab_focus());
    arrow.emit_clicked();
    assert_eq!(menu.open_submenu(), Some(Item::Output));
    let focus = || {
        gtk::prelude::GtkWindowExt::focus(&window)
            .and_then(|widget| widget.ancestor(gtk::Button::static_type()))
            .map(|item| texts(&item).concat())
    };
    assert_eq!(focus().as_deref(), Some(SPEAKERS.1));
    let hdmi = ("alsa_output.hdmi-stereo", "HDMI Audio");
    devices_listed(&owners, Direction::Output, &[HEADSET, SPEAKERS, hdmi]);
    until_undrained("three outputs", || {
        device_items(&menu, Item::Output, OUTPUT_DEVICE).len() == 3
    });
    assert_eq!(focus().as_deref(), Some(SPEAKERS.1));
    devices_listed(&owners, Direction::Output, &[hdmi, HEADSET]);
    until_undrained("the built-in gone", || {
        device_items(&menu, Item::Output, OUTPUT_DEVICE).len() == 2
    });
    assert_eq!(focus().as_deref(), Some("HDMI Audio"));
    assert_eq!(menu.open_submenu(), Some(Item::Output));
}

/// The desktop's sound fixture in each of its three states -- at half,
/// muted, silent and not muted --, as the settings daemon publishes it over
/// the bus (its own test, `the_daemon_publishes_the_desktop_s_fixture_as_
/// every_reader_shows_it`, holds it to the same oracle), shown by the
/// quick settings: each entry by the name the Settings' Sound page gives it
/// (its window test of the same states), the one in use checked, and the
/// slider's button by the desktop's one icon of a volume -- the lowest
/// level's, not the muted one, at an unmuted nought (clarity round 3,
/// root D1; the soundnames review, finding 6).
fn the_fixture_is_shown_in_each_state_as_the_daemon_publishes_it() {
    // Technique: equivalence over the three states. Oracle:
    // `atomos_desktop_testkit::sound::shown`, written out by hand.
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (window, menu) = quick_settings_window(&model, &state);
    for fixture in sound_fixture::State::ALL {
        let shown = sound_fixture::shown(fixture);
        let faked = Sound::of(&shown);
        let changed: Vec<(&str, glib::Variant)> = [
            "OutputVolume",
            "OutputMuted",
            "Output",
            "Outputs",
            "InputVolume",
            "InputMuted",
            "Input",
            "Inputs",
            "Recording",
        ]
        .into_iter()
        .map(|name| (name, faked.read(name)))
        .collect();
        *owners.sound.borrow_mut() = faked;
        sound_changed(&owners.power.0, &changed);
        until_undrained("the state shown", || {
            model.output_icon() == shown.output_icon && model.input_shown()
        });
        let named = |listed: &[(&str, &str)], used: &str| -> Vec<(String, bool)> {
            listed
                .iter()
                .map(|(key, name)| ((*name).to_owned(), *key == used))
                .collect()
        };
        assert_eq!(
            device_items(&menu, Item::Output, OUTPUT_DEVICE),
            named(&shown.outputs, shown.output),
            "{fixture:?}"
        );
        assert_eq!(
            device_items(&menu, Item::Input, INPUT_DEVICE),
            named(&shown.inputs, shown.input),
            "{fixture:?}"
        );
        assert_eq!(model.output_icon(), shown.output_icon, "{fixture:?}");
    }
    window.destroy();
    drop(owners);
}

fn a_slider_s_menu_chooses_its_device() {
    // Technique: state transition (one device, two, opened, chosen,
    // refused, back to one while open). Oracle: volume.js's StreamSlider
    // -- the menu enabled with more than one device (menuEnabled), its
    // header the headphones and the desktop's noun "Output Device", where
    // upstream says "Sound Output", an item an entry by its name as the
    // Settings name it, the default one checked (Ornament.CHECK), choosing one
    // making it the default --, quickSettings.js's one submenu open at a
    // time, the Sound interface's Output, and the golden.
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (window, menu) = quick_settings_window(&model, &state);
    let (arrow, devices) = menu
        .submenu_of(Item::Output)
        .unwrap_or_else(|| panic!("no menu of outputs"));
    assert!(!arrow.is_visible(), "one device: nothing to choose");
    devices_listed(&owners, Direction::Output, &[SPEAKERS, HEADSET]);
    until_undrained("two outputs", || arrow.is_visible());
    // The arrow opens the menu in place, the focus on its first device.
    assert!(arrow.grab_focus());
    arrow.emit_clicked();
    assert_eq!(menu.open_submenu(), Some(Item::Output));
    until_undrained("the menu revealed", || devices.is_child_revealed());
    assert_eq!(texts(&devices), ["Output Device", SPEAKERS.1, HEADSET.1]);
    assert_eq!(
        device_items(&menu, Item::Output, OUTPUT_DEVICE),
        [(SPEAKERS.1.to_owned(), true), (HEADSET.1.to_owned(), false)]
    );
    let focused = gtk::prelude::GtkWindowExt::focus(&window)
        .and_then(|widget| widget.ancestor(gtk::Button::static_type()))
        .unwrap_or_else(|| panic!("nothing focused"));
    assert_eq!(texts(&focused).concat(), SPEAKERS.1);
    looks(&window, "quick-settings-output");
    // The power menu opened closes it: one at a time.
    pressed(&menu, Item::System);
    assert_eq!(menu.open_submenu(), Some(Item::System));
    assert!(!arrow.is_active());
    // Chosen, the headset is the default, checked, and the menu closes.
    arrow.emit_clicked();
    assert_eq!(menu.open_submenu(), Some(Item::Output));
    let headset = descendants(devices.upcast_ref())
        .into_iter()
        .find(|widget| texts(widget).concat() == HEADSET.1 && action_of(widget).is_some())
        .unwrap_or_else(|| panic!("no headset"));
    assert!(headset.activate());
    until_undrained("chosen", || {
        owners.sound.borrow().output.device == HEADSET.0
    });
    assert_eq!(menu.open_submenu(), None);
    assert!(!arrow.is_active());
    until_undrained("checked", || {
        device_items(&menu, Item::Output, OUTPUT_DEVICE)
            == [(SPEAKERS.1.to_owned(), false), (HEADSET.1.to_owned(), true)]
    });
    // A device the daemon does not know is refused, and said.
    activated_with(&menu, OUTPUT_DEVICE, "gone");
    until_undrained("refused", || {
        owners
            .sound
            .borrow()
            .written
            .contains(&"Output='gone'".to_owned())
    });
    assert_eq!(owners.sound.borrow().output.device, HEADSET.0);
    // Back to one device while its menu is open: the menu closes, the
    // arrow hides.
    arrow.emit_clicked();
    assert_eq!(menu.open_submenu(), Some(Item::Output));
    devices_listed(&owners, Direction::Output, &[HEADSET]);
    until_undrained("one output", || !arrow.is_visible());
    assert_eq!(menu.open_submenu(), None);
    // An input chosen likewise.
    activated_with(&menu, INPUT_DEVICE, MICROPHONE.0);
    until_undrained("the input chosen", || {
        owners
            .sound
            .borrow()
            .written
            .contains(&format!("Input='{}'", MICROPHONE.0))
    });
    window.destroy();
    drop(owners);
}

fn do_not_disturb_is_the_notification_daemon_s() {
    // Technique: state transition (asked, answered, refused, told, gone).
    // Oracle: de.ts13.atomos.Notifications1 -- State and SetDoNotDisturb
    // answered to the owner of de.ts13.atomos.DesktopShell alone, StateChanged
    // sent to it --, doNotDisturb.js's indicator while it is on.
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (panel, _, _) = panel(&state);
    let indicator = descendants(panel.quick_settings_button().upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Image>().ok())
        .find(|image| image.icon_name().as_deref() == Some("notifications-disabled-symbolic"))
        .unwrap_or_else(|| panic!("no Do Not Disturb indicator"));
    assert!(!indicator.is_visible());
    let (window, menu) = quick_settings_window(&model, &state);
    activated(&menu, DO_NOT_DISTURB);
    until_undrained("Do Not Disturb on", || *owners.notifications.1.borrow());
    until_undrained("shown on", || {
        model.do_not_disturb() && indicator.is_visible()
    });
    // It was the shell that asked: the owner of its name.
    let shell = owners
        .notifications
        .0
        .calls()
        .into_iter()
        .find(|(_, method, _)| method == "SetDoNotDisturb")
        .map(|(sender, _, _)| sender);
    assert_eq!(shell.as_deref(), bus().unique_name().as_deref());
    // A refusal shows it as the daemon has it.
    *owners.notifications.2.borrow_mut() = true;
    activated(&menu, DO_NOT_DISTURB);
    until_undrained("shown on again", || model.do_not_disturb());
    assert!(*owners.notifications.1.borrow());
    *owners.notifications.2.borrow_mut() = false;
    // The daemon's own change, from another part of the shell.
    state_changed(&owners.notifications.0, &(false, 2_u32).to_variant());
    until_undrained("told off", || {
        !model.do_not_disturb() && !indicator.is_visible()
    });
    // The daemon gone: nothing known, and an asking goes nowhere.
    let Laptop {
        power,
        sound: _,
        notifications,
        session,
    } = owners;
    drop(notifications);
    until_undrained("nothing known", || !model.notifications_reached());
    model.set_do_not_disturb(true);
    until_undrained("the asking unanswered", || !model.do_not_disturb());
    window.destroy();
    panel.destroy();
    drop((power, session));
}

fn do_not_disturb_follows_the_shell_s_name() {
    // Technique: state transition (the name lost, handed back; a word of
    // another shape; another connection queued, a closed one refused).
    // Oracle: de.ts13.atomos.Notifications1 -- answering the owner of
    // de.ts13.atomos.DesktopShell alone, its state a `(bu)` --, the bus's
    // RequestName and ReleaseName.
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (window, _) = quick_settings_window(&model, &state);
    // The shell's name lost, nothing is known; handed back by the bus, the
    // daemon is asked again.
    bus()
        .call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "ReleaseName",
            Some(&(SHELL.word(),).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::Cancellable::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the name lost", || !model.notifications_reached());
    quick_settings::own_shell_name(&bus());
    until_undrained("the name back", || model.notifications_reached());
    // A word of another shape: Do Not Disturb not known until the
    // daemon's next word.
    state_changed(&owners.notifications.0, &(true,).to_variant());
    until_undrained("not known", || !model.notifications_reached());
    assert!(!model.do_not_disturb());
    state_changed(&owners.notifications.0, &(false, 0_u32).to_variant());
    until_undrained("known again", || model.notifications_reached());
    // Another connection asking for the name waits behind the shell's; a
    // closed one is refused. Both are said.
    let address = gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let other = gio::DBusConnection::for_address_sync(
        &address,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    quick_settings::own_shell_name(&other);
    until_undrained("queued", || queued(&other));
    other
        .close_sync(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    quick_settings::own_shell_name(&other);
    drained();
    window.destroy();
    drop(owners);
}

fn the_notification_daemon_is_asked_as_its_name_gains_an_owner() {
    // Technique: state transition (the shell's name handed over while the
    // daemon's has no owner, then the daemon come). Oracle: the bus's
    // `NameOwnerChanged` and `NameAcquired` (the D-Bus specification,
    // "Message Bus Messages"), de.ts13.atomos.Notifications1 -- its `State`
    // a `(bu)` answered to the shell's name's owner alone. A start of the
    // desktop where the shell is first said nothing of a daemon not yet
    // there (roadmap M22.420, realuse-r3).
    let Laptop {
        power,
        sound,
        notifications,
        session,
    } = laptop();
    drop(notifications);
    until_undrained("the daemon's name let go", || {
        name_owner(NOTIFICATIONS.word()).is_none()
    });
    let (state, _) = state();
    let model = state.quick_settings();
    quick_settings::own_shell_name(&bus());
    model.follow(&bus());
    until_undrained("the other owners read", || {
        model.brightness() == 50 && model.can_suspend()
    });
    pinged();
    let before = atomos_desktop_testkit::journal::recorded().entries.len();
    // The shell's name handed over again while the daemon is away: the
    // bus's `NameAcquired`, at which nothing is asked of a name with no
    // owner, so that nothing is said of it.
    bus()
        .call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "ReleaseName",
            Some(&(SHELL.word(),).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::Cancellable::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    quick_settings::own_shell_name(&bus());
    until_undrained("the name back", || {
        name_owner(SHELL.word()).as_deref() == bus().unique_name().as_deref()
    });
    // Twice: `NameAcquired` may be handled while the first ping is under
    // way, and a call made then is answered before the second.
    pinged();
    pinged();
    // What the step said: the name's loss, by each model that follows the
    // bus -- this test's and those earlier tests left --, and no asking
    // left unanswered.
    let said = atomos_desktop_testkit::journal::recorded().entries;
    let said: Vec<&str> = said
        .get(before..)
        .unwrap_or_default()
        .iter()
        .filter(|entry| entry.priority <= Priority::Warning)
        .map(|entry| entry.text.as_str())
        .collect();
    assert!(!said.is_empty(), "the name's loss was said");
    assert!(
        said.iter().all(|text| *text
            == "the shell lost de.ts13.atomos.DesktopShell: Do Not Disturb is not known"),
        "the shell's name handed over beside no notification daemon: {said:?}"
    );
    assert!(!model.notifications_reached());
    // The daemon comes: its name's owner is asked its state -- by each
    // model that follows the bus, earlier tests' among them -- and the
    // state shown.
    let (daemon, _, _) = notification_daemon(true);
    until_undrained("the daemon's state", || {
        model.notifications_reached() && model.do_not_disturb()
    });
    let asked = daemon.methods();
    assert!(
        !asked.is_empty() && asked.iter().all(|method| method == "State"),
        "{asked:?}"
    );
    drop((daemon, power, sound, session));
}

/// The connection that owns `name` on the test's bus, where one does.
fn name_owner(name: &str) -> Option<String> {
    bus()
        .call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetNameOwner",
            Some(&(name,).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::Cancellable::NONE,
        )
        .ok()
        .and_then(|owner| owner.get::<(String,)>())
        .map(|(owner,)| owner)
}

/// The bus pinged through the main loop, and the loop drained: a call the
/// shell made before has its answer in, as the bus answers a connection in
/// order.
fn pinged() {
    atomos_desktop_testkit::wait::completed(
        "the bus's answer to a ping",
        bus().call_future(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus.Peer",
            "Ping",
            None,
            None,
            gio::DBusCallFlags::NONE,
            -1,
        ),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
}

fn the_power_menu_offers_what_its_owners_offer() {
    // Technique: combinatorial (the session manager there or not, each
    // answer). Oracle: systemActions.js -- Suspend, Restart and Power Off
    // by the session manager's CanSuspend, CanReboot and CanShutdown, each
    // asked of it --, gnome-session main's Suspend, Logout, Reboot and
    // Shutdown; the session's end offered on an answered CanShutdown, never
    // on the name alone.
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (window, menu) = quick_settings_window(&model, &state);
    let before = owners.session.asked_to_end().len();
    for action in [SUSPEND, RESTART, POWER_OFF, LOG_OUT] {
        activated(&menu, action);
    }
    // Log Out in gnome-session's `no confirmation` mode: the person is
    // asked only where an app's work holds the end off (the owner,
    // 2026-12-27 15:26, D-20261227-1526-19).
    until_undrained("every action asked", || {
        asked_to_end(&owners.session, before).contains(&"Logout(uint32 1,)".to_owned())
    });
    assert_eq!(
        ended(&owners.session, before),
        ["Suspend()", "Reboot()", "Shutdown()", "Logout(uint32 1,)"],
        "{:?}",
        owners.session.asked_to_end()
    );
    // Without the session manager nothing is offered -- suspending is its
    // too --, and the actions ask nothing.
    owners
        .session
        .leave()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the session manager gone", || !model.can_log_out());
    assert!(!model.can_suspend() && !model.can_restart() && !model.can_power_off());
    assert!(!model.power_menu_shown(), "nothing to offer: no power menu");
    let gone = owners.session.asked_to_end().len();
    // An owner of the name that serves the inhibitions alone: asked, it
    // refuses each question as unknown, and nothing is offered -- nor
    // shown greyed: it is no answer it could not give.
    owners.session.end(Ending::Unserved);
    owners
        .session
        .come_back()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the session manager asked", || {
        let asked = asked_to_end(&owners.session, gone);
        asked.contains(&"CanShutdown()".to_owned()) && asked.contains(&"CanSuspend()".to_owned())
    });
    drained();
    assert!(!model.can_log_out() && !model.can_restart() && !model.can_power_off());
    assert!(!model.can_suspend() && !model.suspend_shown());
    assert!(!model.power_menu_shown());
    // An action gnome-session calls blocked (1) is offered still, as
    // gnome-shell offers it.
    owners.session.end(Ending::Served {
        suspend: 0,
        reboot: 1,
        shutdown: 0,
    });
    model.refresh();
    until_undrained("the blocked session manager read", || model.can_restart());
    assert!(model.can_log_out() && !model.can_power_off() && !model.can_suspend());
    let blocked = owners.session.asked_to_end().len();
    model.act(atomos_shell_model::quick_settings::Action::LogOut);
    // Missed, the wait says every call the stand-in received, in order,
    // and what the menu offered as it ended.
    if let Err(missed) = waited(Timeout::Answer, || {
        ended(&owners.session, blocked) == ["Logout(uint32 1,)"]
    }) {
        panic!(
            "Log Out asked {}: the session manager was asked {:?}, the {blocked} first before \
             Log Out was taken; the menu offered log out {}, restart {}, power off {}, and was \
             shown {}",
            said(&missed),
            owners.session.asked_to_end(),
            model.can_log_out(),
            model.can_restart(),
            model.can_power_off(),
            model.power_menu_shown(),
        );
    }
    window.destroy();
    drop(owners);
}

/// The power menu's texts with every entry offered: its title, then the
/// desktop's four session acts' commands.
const ALL_OFFERED: [&str; 5] = ["Power", "_Suspend", "_Restart", "_Power Off", "_Log Out"];

/// The button of `menu`'s power menu whose name is `name`.
fn power_entry(menu: &QuickSettingsMenu, name: &str) -> gtk::Button {
    descendants(power_menu(menu).upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| texts(button).first().is_some_and(|first| first == name))
        .unwrap_or_else(|| panic!("no entry {name}"))
}

fn an_answer_the_session_manager_could_not_give_shows_its_entry_greyed_with_why() {
    // Requirement: M22.377 -- an answer the panel cannot get shows the
    // entry greyed with a reason a person understands, never an entry
    // that fails and never one hidden as if the machine could not.
    // Technique: state transition (refused, then offered again). Oracle:
    // logind's refusal of a caller without an authority's answer
    // (AccessDenied, as on today's image), which the session manager
    // passes on; the menu's golden.
    let owners = laptop();
    owners.session.end(Ending::Refused);
    let (state, _) = state();
    let model = state.quick_settings();
    quick_settings::own_shell_name(&bus());
    model.follow(&bus());
    until_undrained("the refusals read", || {
        model.suspend_hindrance() == "Not allowed on this computer"
            && model.power_off_hindrance() == "Not allowed on this computer"
            && model.restart_hindrance() == "Not allowed on this computer"
    });
    assert!(!model.can_suspend() && !model.can_restart() && !model.can_power_off());
    assert!(model.suspend_shown() && model.restart_shown() && model.power_off_shown());
    assert!(
        model.can_log_out(),
        "a refusal is the session manager's answer: it serves the end"
    );
    assert!(model.power_menu_shown());
    // The shell's style, which its application loads as it registers, as
    // the golden draws it: so the test is whole alone, not only after
    // another test registered it.
    registered();
    let (window, menu) = quick_settings_window(&model, &state);
    pressed(&menu, Item::System);
    until_undrained("the power menu revealed", || {
        power_menu(&menu).is_child_revealed()
    });
    assert_eq!(
        texts(&power_menu(&menu)),
        [
            "Power",
            "_Suspend",
            "Not allowed on this computer",
            "_Restart",
            "Not allowed on this computer",
            "_Power Off",
            "Not allowed on this computer",
            "_Log Out"
        ]
    );
    // What the panel says to the journal, read of these widgets: each
    // greyed -- insensitive -- with its reason, Log Out sensitive.
    assert_eq!(
        menu.power_entries(),
        "Suspend greyed (Not allowed on this computer), Restart greyed (Not allowed on this \
         computer), Power Off greyed (Not allowed on this computer), Log Out offered"
    );
    looks(&window, "quick-settings-power-refused");
    // Opened by its key, the power menu gives the focus to the first entry
    // that can be chosen: a greyed one takes none.
    menu.close_submenu();
    assert!(opener(&menu, Item::System).activate());
    until_undrained("the power menu opened by its key", || {
        menu.open_submenu() == Some(Item::System)
    });
    let focused = gtk::prelude::GtkWindowExt::focus(&window)
        .and_then(|widget| widget.ancestor(gtk::Button::static_type()));
    assert_eq!(
        focused,
        Some(power_entry(&menu, "_Log Out").upcast::<gtk::Widget>())
    );
    // Chosen all the same, nothing is asked.
    let refused = owners.session.asked_to_end().len();
    for action in [
        atomos_shell_model::quick_settings::Action::Suspend,
        atomos_shell_model::quick_settings::Action::Restart,
        atomos_shell_model::quick_settings::Action::PowerOff,
    ] {
        model.act(action);
    }
    drained();
    assert_eq!(ended(&owners.session, refused), Vec::<String>::new());
    // Answered again, offered and chosen: the reason gone with it.
    owners.session.end(Ending::Served {
        suspend: 3,
        reboot: 3,
        shutdown: 3,
    });
    model.refresh();
    until_undrained("offered again", || {
        model.can_suspend() && model.can_restart() && model.can_power_off()
    });
    assert_eq!(model.suspend_hindrance(), "");
    assert_eq!(texts(&power_menu(&menu)), ALL_OFFERED);
    assert_eq!(
        menu.power_entries(),
        "Suspend offered, Restart offered, Power Off offered, Log Out offered"
    );
    let answered = owners.session.asked_to_end().len();
    activated(&menu, SUSPEND);
    until_undrained("suspended", || {
        ended(&owners.session, answered) == ["Suspend()"]
    });
    // Refused between its answer and the choice -- logind's word on the
    // suspend itself, passed on --: said where it was asked, under the
    // entry, which is offered still until the menu asks again.
    owners.session.end(Ending::Refused);
    let offered = owners.session.asked_to_end().len();
    model.act(atomos_shell_model::quick_settings::Action::Suspend);
    until_undrained("suspended and refused", || {
        ended(&owners.session, offered) == ["Suspend()"]
            && model.suspend_hindrance() == "Not allowed on this computer"
    });
    assert!(model.can_suspend());
    window.destroy();
    drop(owners);
}

fn a_session_manager_of_gnome_session_s_former_shape_serves_none_of_the_questions() {
    // Requirement: M22.377. Technique: error guessing (a session manager
    // of another shape). Oracle: gnome-session's former interface, a
    // boolean for each question, which serves none of them as the menu
    // asks them -- hidden, the session's end with them --; a question it
    // fails of its own says the computer did not answer.
    let owners = laptop();
    owners
        .session
        .leave()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let former = Owner::served(
        SESSION_MANAGER,
        SESSION_MANAGER_PATH,
        (FORMER_SESSION_MANAGER_XML, SESSION_MANAGER),
        |_, _, method, _| match method {
            "CanSuspend" => Err("org.gnome.SessionManager.GeneralError"),
            _ => Ok(Some((true,).to_variant())),
        },
        |_| false.to_variant(),
        |_, _, _| false,
    );
    let (state, _) = state();
    let model = state.quick_settings();
    quick_settings::own_shell_name(&bus());
    model.follow(&bus());
    until_undrained("the former shape read", || {
        model.suspend_hindrance() == "The computer did not answer" && model.suspend_shown()
    });
    assert!(!model.can_suspend() && !model.can_log_out());
    assert!(!model.restart_shown() && !model.power_off_shown());
    let (window, menu) = quick_settings_window(&model, &state);
    pressed(&menu, Item::System);
    until_undrained("the power menu revealed", || {
        power_menu(&menu).is_child_revealed()
    });
    assert_eq!(
        texts(&power_menu(&menu)),
        ["Power", "_Suspend", "The computer did not answer"]
    );
    assert_eq!(
        menu.power_entries(),
        "Suspend greyed (The computer did not answer), Restart hidden, Power Off hidden, Log Out \
         hidden"
    );
    window.destroy();
    drop((owners, former));
}

/// An inhibition the testkit's session manager holds, asked as GTK asks
/// it, and given back as it is dropped -- a failed test's too, so that no
/// later test finds the session's end held.
pub(crate) struct Held(u32);

impl Held {
    /// The inhibition of `application`, saying `why` and holding `flags`
    /// off.
    pub(crate) fn by(application: &str, why: &str, flags: u32) -> Self {
        let reply = bus()
            .call_sync(
                Some(SESSION_MANAGER),
                SESSION_MANAGER_PATH,
                SESSION_MANAGER,
                "Inhibit",
                Some(&(application, 0_u32, why, flags).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        Self(reply.get::<(u32,)>().map_or(0, |(cookie,)| cookie))
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // Given back as GTK gives it back; a session manager gone holds
        // nothing to give back.
        let _given = bus().call_sync(
            Some(SESSION_MANAGER),
            SESSION_MANAGER_PATH,
            SESSION_MANAGER,
            "Uninhibit",
            Some(&(self.0,).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::Cancellable::NONE,
        );
    }
}

/// What the power menu says under an end that Files's running work holds
/// off: the app by its entry's name, its own reason, and what to do next.
const FILES_HOLD: &str = "Files: Operations are running\nFinish its work, or close it first.";

fn an_end_held_off_by_an_app_s_work_names_the_app_under_its_entry() {
    // Requirement: the owner, 2026-12-27 15:26 (D-20261227-1526-19): an end
    // with nothing held comes at once, one an app's work holds off is
    // asked -- and no dialog asks yet, so it is not offered; the entry
    // says why, the apps by the names the dock shows (the brief's Do 1 and
    // Do 3). Technique: state transition -- nothing held, an app's running
    // work held, a second app's, a hold of the sleep alone, each let go.
    // Oracle: the session manager's InhibitedActions and inhibitors, as
    // GNOME Shell's end-session dialog reads them; the desktop entries'
    // names; the menu's golden.
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    registered();
    let (window, menu) = quick_settings_window(&model, &state);
    pressed(&menu, Item::System);
    until_undrained("the power menu revealed", || {
        power_menu(&menu).is_child_revealed()
    });
    assert!(model.can_log_out() && model.log_out_hindrance().is_empty());
    let files = Held::by("test.atomos.Files", "Operations are running", 1 | 4);
    until_undrained("Files's work read", || {
        model.log_out_hindrance() == FILES_HOLD
    });
    assert!(!model.can_restart() && !model.can_power_off() && !model.can_log_out());
    assert!(model.can_suspend(), "suspending is no end of the session");
    assert_eq!(model.restart_hindrance(), FILES_HOLD);
    assert_eq!(model.power_off_hindrance(), FILES_HOLD);
    assert!(model.log_out_shown() && model.restart_shown() && model.power_off_shown());
    let line = "Files: Operations are running Finish its work, or close it first.";
    assert_eq!(
        menu.power_entries(),
        format!(
            "Suspend offered, Restart greyed ({line}), Power Off greyed \
             ({line}), Log Out greyed ({line})"
        )
    );
    looks(&window, "quick-settings-power-held");
    // Chosen all the same, nothing is asked.
    let before = owners.session.asked_to_end().len();
    for action in [
        atomos_shell_model::quick_settings::Action::Restart,
        atomos_shell_model::quick_settings::Action::PowerOff,
        atomos_shell_model::quick_settings::Action::LogOut,
    ] {
        model.act(action);
    }
    drained();
    assert_eq!(ended(&owners.session, before), Vec::<String>::new());
    // A second app, of no desktop entry: named by its identifier, the next
    // step said of both. A hold of the sleep alone holds no end.
    let gone = Held::by("test.atomos.Gone", "There are unsaved documents", 1);
    let music = Held::by("test.atomos.Music", "Playing", 4 | 8);
    until_undrained("both apps read", || {
        model.log_out_hindrance()
            == "Files: Operations are running\ntest.atomos.Gone: There are unsaved \
                documents\nFinish their work, or close them first."
    });
    // Files done: the other holds the end still.
    drop(files);
    until_undrained("Files let go", || {
        model.log_out_hindrance()
            == "test.atomos.Gone: There are unsaved documents\nFinish its work, or close it first."
    });
    // Nothing of the end held: offered again, the reason gone.
    drop(gone);
    until_undrained("the end offered again", || {
        model.can_log_out() && model.can_restart() && model.can_power_off()
    });
    assert!(model.log_out_hindrance().is_empty() && model.restart_hindrance().is_empty());
    assert_eq!(
        menu.power_entries(),
        "Suspend offered, Restart offered, Power Off offered, Log Out \
         offered"
    );
    model.act(atomos_shell_model::quick_settings::Action::LogOut);
    until_undrained("logged out", || {
        ended(&owners.session, before) == ["Logout(uint32 1,)"]
    });
    drop(music);
    // The session manager gone, nothing of what it held is known; come
    // back holding an app's work, it is read as it comes.
    let held = Held::by("test.atomos.Files", "Operations are running", 1);
    owners
        .session
        .leave()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the session manager gone", || {
        !model.log_out_shown() && model.log_out_hindrance().is_empty()
    });
    owners
        .session
        .come_back()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the hold read as it came", || {
        model.log_out_hindrance() == FILES_HOLD
    });
    drop(held);
    until_undrained("let go", || model.can_log_out());
    window.destroy();
    drop(owners);
}

fn the_closed_menu_follows_what_holds_the_end() {
    // Requirement: the entries follow a hold and its end while the quick
    // settings are closed, and the journal's line of them says what they
    // show, not whether the closed popover is: as on the image, where
    // logind answers none of the questions without an authority
    // (01-authority). Technique: state transition -- opened, held, closed,
    // let go. Oracle: the session manager's InhibitedActions; the desktop's
    // QEMU claim `a_desktop_app_s_unsaved_work_holds_the_session_s_end`,
    // which read every entry hidden here while the popover was closed.
    let owners = laptop();
    owners.session.end(Ending::Refused);
    let (state, _) = state();
    let model = state.quick_settings();
    quick_settings::own_shell_name(&bus());
    model.follow(&bus());
    until_undrained("the questions refused", || {
        model.suspend_hindrance() == "Not allowed on this computer"
            && model.power_off_hindrance() == "Not allowed on this computer"
            && model.can_log_out()
    });
    let (panel, _, _) = panel(&state);
    let menu = quick_settings_opened(&panel);
    let held = Held::by("test.atomos.Files", "Operations are running", 1);
    until_undrained("held", || !model.can_log_out());
    panel.quick_settings_button().popdown();
    drained();
    drop(held);
    until_undrained("let go", || model.can_log_out());
    drained();
    assert_eq!(
        menu.power_entries(),
        "Suspend greyed (Not allowed on this computer), Restart greyed (Not allowed \
         on this computer), Power Off greyed (Not allowed on this computer), Log \
         Out offered"
    );
    panel.destroy();
    drop(owners);
}

fn an_end_refused_when_chosen_shows_why_under_its_entry() {
    // Requirement: a refused end is said where it was asked (the brief's
    // Do 3). Technique: state transition -- offered, chosen and refused,
    // chosen again and taken. Oracle: logind's refusal of an act its
    // authority does not grant, passed on by the session manager under
    // logind's own name (AccessDenied).
    let owners = laptop();
    owners.session.end(Ending::Ungranted);
    let (state, _) = state();
    let model = followed(&state);
    let (window, menu) = quick_settings_window(&model, &state);
    let before = owners.session.asked_to_end().len();
    model.act(atomos_shell_model::quick_settings::Action::PowerOff);
    model.act(atomos_shell_model::quick_settings::Action::LogOut);
    until_undrained("both refused", || {
        model.power_off_hindrance() == "Not allowed on this computer"
            && model.log_out_hindrance() == "Not allowed on this computer"
    });
    assert_eq!(
        ended(&owners.session, before),
        ["Shutdown()", "Logout(uint32 1,)"]
    );
    // Offered still: the person may choose it again.
    assert!(model.can_power_off() && model.can_log_out() && model.can_restart());
    assert_eq!(model.restart_hindrance(), "");
    assert_eq!(
        menu.power_entries(),
        "Suspend offered, Restart offered, Power Off offered (Not allowed on \
         this computer), Log Out offered (Not allowed on this computer)"
    );
    // Chosen again where it is granted: the reason goes as it is chosen.
    owners.session.end(Ending::Served {
        suspend: 3,
        reboot: 3,
        shutdown: 3,
    });
    model.act(atomos_shell_model::quick_settings::Action::PowerOff);
    assert_eq!(model.power_off_hindrance(), "");
    until_undrained("powered off", || {
        ended(&owners.session, before) == ["Shutdown()", "Logout(uint32 1,)", "Shutdown()"]
    });
    drained();
    assert_eq!(model.power_off_hindrance(), "");
    assert_eq!(model.log_out_hindrance(), "Not allowed on this computer");
    window.destroy();
    drop(owners);
}

fn an_end_refused_for_a_hold_the_shell_missed_shows_the_hold() {
    // Requirement: a refused end is said where it was asked, in what
    // refused it (the brief's Do 3): the session manager refuses an end
    // that apps' work holds off with its general error, which alone reads
    // "The computer did not answer". Technique: error guessing -- a hold
    // the shell never heard of, as one made before it listened, then the
    // end chosen. Oracle: the session manager's InhibitedActions and
    // inhibitors, read again on the refusal.
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (window, menu) = quick_settings_window(&model, &state);
    owners.session.answer(Answer::Unannounced);
    let files = Held::by("test.atomos.Files", "Operations are running", 1);
    drained();
    assert!(model.can_log_out(), "the hold unheard");
    let before = owners.session.asked_to_end().len();
    model.act(atomos_shell_model::quick_settings::Action::LogOut);
    until_undrained("the hold said", || model.log_out_hindrance() == FILES_HOLD);
    assert_eq!(ended(&owners.session, before), ["Logout(uint32 1,)"]);
    let line = "Files: Operations are running Finish its work, or close it first.";
    assert_eq!(
        menu.power_entries(),
        format!(
            "Suspend offered, Restart greyed ({line}), Power Off greyed \
             ({line}), Log Out greyed ({line})"
        )
    );
    // Let go, the end is offered again, no refusal kept.
    drop(files);
    until_undrained("let go", || {
        model.can_log_out() && model.log_out_hindrance().is_empty()
    });
    window.destroy();
    drop(owners);
}

fn an_end_refused_by_a_session_manager_that_says_no_hold_shows_the_refusal() {
    // Requirement: a refused end is said where it was asked (the brief's
    // Do 3), and no hold is made up where none can be read. Technique:
    // error guessing -- a session manager that serves the session's end
    // but says nothing of what holds it off, and refuses the end. Oracle:
    // the D-Bus Specification's errors for a property and a method an
    // object does not serve, and the refusal's own word.
    let owners = laptop();
    owners
        .session
        .leave()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let unsaying = Owner::served(
        SESSION_MANAGER,
        SESSION_MANAGER_PATH,
        (UNSAYING_SESSION_MANAGER_XML, SESSION_MANAGER),
        |_, _, method, _| match method {
            "Logout" => Err("org.gnome.SessionManager.GeneralError"),
            _ => Ok(Some((3_u32,).to_variant())),
        },
        |_| 0_u32.to_variant(),
        |_, _, _| false,
    );
    let (state, _) = state();
    let model = state.quick_settings();
    quick_settings::own_shell_name(&bus());
    model.follow(&bus());
    until_undrained("the session's end offered", || model.can_log_out());
    model.act(atomos_shell_model::quick_settings::Action::LogOut);
    until_undrained("the refusal said", || {
        model.log_out_hindrance() == "The computer did not answer"
    });
    assert!(model.can_log_out(), "offered still, to be chosen again");
    drop((owners, unsaying));
}

/// A session manager that serves the session's end and nothing of what
/// holds it off: no `InhibitedActions`, no `GetInhibitors`.
const UNSAYING_SESSION_MANAGER_XML: &str = r#"<node>
  <interface name="org.gnome.SessionManager">
    <method name="CanSuspend">
      <arg type="u" direction="out"/>
    </method>
    <method name="CanReboot">
      <arg type="u" direction="out"/>
    </method>
    <method name="CanShutdown">
      <arg type="u" direction="out"/>
    </method>
    <method name="Logout">
      <arg type="u" direction="in"/>
    </method>
  </interface>
</node>"#;

/// gnome-session's `org.gnome.SessionManager` before main: each question
/// whether an action may be taken answered with a boolean.
const FORMER_SESSION_MANAGER_XML: &str = r#"<node>
  <interface name="org.gnome.SessionManager">
    <method name="CanSuspend">
      <arg type="b" direction="out"/>
    </method>
    <method name="CanReboot">
      <arg type="b" direction="out"/>
    </method>
    <method name="CanShutdown">
      <arg type="b" direction="out"/>
    </method>
  </interface>
</node>"#;

fn the_menu_by_keyboard_alone() {
    // Technique: state transition by keys alone. Oracle: quickSettings.js's
    // menus -- Tab moves through the controls in the grid's order, a
    // submenu opened takes the focus to its first item, Enter runs it,
    // Escape closes the submenu and gives the focus back to its toggle --,
    // and every control named for a screen reader.
    let owners = laptop();
    let (state, _) = state();
    let model = followed(&state);
    let (window, menu) = quick_settings_window(&model, &state);
    let focused = || gtk::prelude::GtkWindowExt::focus(&window);
    // Tab walks the battery, the Settings, the power menu's toggle, the
    // output's icon and slider, the brightness slider and keep awake, in
    // that order; the spacers, the closed menus, the output's arrow, hidden
    // with one device, Do Not Disturb, whose daemon no image lays, and the
    // empty half beside keep awake take nothing.
    let controls = descendants(menu.upcast_ref());
    let settings_buttons: Vec<gtk::Widget> = controls
        .iter()
        .filter(|widget| action_of(widget).as_deref() == Some(SETTINGS))
        .cloned()
        .collect();
    let opener = self::opener(&menu, Item::System);
    let keep_awake = control_of(&menu, KEEP_AWAKE);
    let chain = [
        settings_buttons[0].clone(),
        settings_buttons[1].clone(),
        opener.clone().upcast(),
        menu.mute_button(Direction::Output).upcast(),
        menu.volume_scale(Direction::Output).upcast(),
        menu.brightness_scale().upcast(),
        keep_awake,
    ];
    assert!(chain[0].grab_focus());
    for next in &chain[1..] {
        assert!(menu.child_focus(gtk::DirectionType::TabForward));
        assert_eq!(focused().as_ref(), Some(next), "the focus moves in order");
    }
    // The arrow keys move between the rows: down from the power menu's
    // toggle to the output's row.
    assert!(opener.grab_focus());
    assert!(menu.child_focus(gtk::DirectionType::Down));
    let row = gtk::prelude::WidgetExt::parent(&menu.volume_scale(Direction::Output))
        .unwrap_or_else(|| panic!("the output's slider in no row"));
    assert!(
        focused().is_some_and(|widget| widget.is_ancestor(&row)),
        "down to the next row: {:?}",
        focused()
    );
    // The power menu's toggle opens it by its key, the focus on its first
    // action.
    assert!(opener.grab_focus());
    assert!(opener.activate());
    until_undrained("the power menu open", || {
        menu.open_submenu() == Some(Item::System)
    });
    let first = focused()
        .and_then(|widget| widget.ancestor(gtk::Button::static_type()))
        .unwrap_or_else(|| panic!("nothing focused"));
    assert_eq!(
        texts(&first).concat(),
        "_Suspend",
        "the first action takes the focus"
    );
    let keys = menu
        .observe_controllers()
        .iter::<glib::Object>()
        .filter_map(Result::ok)
        .find_map(|controller| controller.downcast::<gtk::EventControllerKey>().ok())
        .unwrap_or_else(|| panic!("no key controller"));
    let key = |key: gtk::gdk::Key, code: u32| -> bool {
        keys.emit_by_name(
            "key-pressed",
            &[&key.into_glib(), &code, &gtk::gdk::ModifierType::empty()],
        )
    };
    assert!(key(gtk::gdk::Key::Escape, 9));
    assert_eq!(menu.open_submenu(), None);
    assert!(
        opener.is_focus(),
        "the focus back on the power menu's toggle"
    );
    // Escape with no submenu open is the popover's: it closes the menu.
    assert!(!key(gtk::gdk::Key::Escape, 9));
    assert!(!key(gtk::gdk::Key::Tab, 23));
    // Opened again, its first action runs by Enter, and the menu closes.
    assert!(opener.activate());
    until_undrained("the power menu open again", || {
        menu.open_submenu() == Some(Item::System)
    });
    let before = owners.session.asked_to_end().len();
    let suspend = focused()
        .and_then(|widget| widget.ancestor(gtk::Button::static_type()))
        .unwrap_or_else(|| panic!("nothing focused"));
    assert!(suspend.activate());
    until_undrained("suspended by Enter", || {
        ended(&owners.session, before) == ["Suspend()"]
    });
    until_undrained("the power menu closed", || menu.open_submenu().is_none());
    // Closing the power menu without the focus in the menu leaves the
    // focus where it is.
    menu.set_submenu(Item::System, true);
    gtk::prelude::GtkWindowExt::set_focus(&window, None::<&gtk::Widget>);
    menu.close_submenu();
    assert!(!opener.is_focus());
    window.destroy();
    drop(owners);
}

fn a_menu_toggle_runs_its_setting_and_its_arrow_opens_its_menu() {
    // Technique: state transition (the toggle pressed, the arrow pressed,
    // the menu closed from outside). Oracle: quickSettings.js's
    // QuickMenuToggle -- the toggle runs its setting, the arrow beside it
    // opens the menu, each named for a screen reader; whether a menu is
    // open is the quick settings menu's alone to say (review finding 6 of
    // the volume's fix round: the toggle kept a second state of it).
    let setting = gio::SimpleAction::new_stateful("setting", None, &false.to_variant());
    let actions = gio::SimpleActionGroup::new();
    actions.add_action(&setting);
    let toggle = QuickMenuToggle::new(Some("test.setting"));
    toggle.set_icon_name("network-wireless-symbolic");
    toggle.set_title("Wi-Fi");
    toggle.set_menu_button_accessible_name("Open Wi-Fi menu");
    assert_eq!(toggle.icon_name(), "network-wireless-symbolic");
    assert_eq!(
        (toggle.title(), toggle.menu_button_accessible_name()),
        ("Wi-Fi".to_owned(), "Open Wi-Fi menu".to_owned())
    );
    assert_eq!(toggle.toggle_action().as_deref(), Some("test.setting"));
    let window = gtk::Window::builder().child(&toggle).build();
    window.insert_action_group("test", Some(&actions));
    window.present();
    let opener = toggle.opener();
    assert_ne!(opener, toggle.toggle(), "the arrow opens the menu");
    assert!(opener.is_visible());
    // The toggle runs its setting and opens nothing.
    toggle.toggle().emit_clicked();
    drained();
    assert_eq!(setting.state(), Some(true.to_variant()));
    assert!(!opener.is_active());
    // The arrow pressed is the menu asked open; the toggle keeps no state
    // of its own of it.
    opener.emit_clicked();
    assert!(opener.is_active());
    assert!(
        toggle.find_property("menu-open").is_none(),
        "a second state of whether the menu is open"
    );
    // Without an action, the toggle opens the menu itself, no arrow shown.
    let item = QuickMenuToggle::new(None);
    assert_eq!(item.opener(), item.toggle());
    item.toggle().emit_clicked();
    assert!(item.opener().is_active());
    window.destroy();
}

fn the_settings_start_by_activation() {
    // Technique: state transition. Oracle: decision 0238 -- the Settings
    // activated on the bus with the activation token --, system.js's
    // SettingsItem named and drawn as the app.
    let owners = laptop();
    let settings = App::served("de.ts13.atomos.SystemSettings")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let (state, _) = state();
    let model = followed(&state);
    let entry = model
        .settings()
        .unwrap_or_else(|| panic!("no Settings entry"));
    assert_eq!(entry.id().as_deref(), Some(quick_settings::SETTINGS));
    let (panel, _, _) = panel(&state);
    let menu = quick_settings_opened(&panel);
    activated(&menu, SETTINGS);
    until_undrained("the Settings activated", || settings.activated().len() == 1);
    until_undrained("the menu closed", || {
        panel
            .quick_settings_button()
            .popover()
            .is_some_and(|popover| !popover.is_visible())
    });
    // Refused: said, and nothing else happens.
    settings.refuse(true);
    activated(&menu, SETTINGS);
    until_undrained("asked again", || settings.activated().len() == 2);
    // An icon that is no themed one is drawn as it is.
    let file = gio::FileIcon::new(&gio::File::for_path("/nonexistent/icon.svg"));
    assert_eq!(
        quick_settings_menu::symbolic(file.upcast_ref()),
        file.clone().upcast::<gio::Icon>()
    );
    panel.destroy();
    drop((owners, settings));
}

fn without_its_buses_the_menu_shows_nothing_of_theirs() {
    // Technique: partition (no bus, a menu of a model never followed).
    // Oracle: the module's documentation -- without the session bus
    // nothing of the owners shown, and nothing asked; said to the
    // journal.
    let (alone, _) = state();
    let refused = || {
        Err(glib::Error::new(
            gio::IOErrorEnum::NotFound,
            "no bus in the test",
        ))
    };
    let mut journal = Recording::default();
    application::quick_settings_on(&alone, refused(), &mut journal);
    // The session bus not reached said, with why.
    assert_eq!(journal.said(), ["shell-bus-not-reached"]);
    let unreached = journal.of(&SHELL_BUS_NOT_REACHED);
    assert_eq!(unreached[0].priority, Priority::Warning);
    // GLib's text withheld, its code said (REQ-SEC-250).
    assert_eq!(
        unreached[0].text,
        "the session bus could not be reached for the quick settings: G_IO_ERROR_NOT_FOUND \
         (its text withheld)"
    );
    let model = alone.quick_settings();
    assert!(model.session().is_none());
    let (window, menu) = quick_settings_window(&model, &alone);
    for action in [SUSPEND, DO_NOT_DISTURB, SETTINGS] {
        activated(&menu, action);
    }
    // Opened with nothing to offer, the power menu gives the focus to
    // nothing of its own; an item without a submenu opens none.
    menu.set_submenu(Item::System, true);
    assert_eq!(menu.open_submenu(), Some(Item::System));
    menu.set_submenu(Item::DoNotDisturb, true);
    assert_eq!(menu.open_submenu(), Some(Item::System));
    menu.set_submenu(Item::DoNotDisturb, false);
    assert_eq!(menu.open_submenu(), Some(Item::System));
    // Every item that has a submenu names one, and no other does.
    for item in Item::ALL {
        assert_eq!(menu.submenu_of(item).is_some(), item.has_submenu());
    }
    model.ask_brightness(30);
    model.step_brightness(true);
    model.refresh();
    model.ask_volume(Direction::Output, 30);
    model.toggle_muted(Direction::Output);
    model.choose_device(Direction::Input, "a microphone");
    drained();
    assert!(!model.do_not_disturb(), "an asking with no bus is no state");
    assert_eq!(model.output_volume(), -1, "a volume with no bus is none");
    assert_eq!(menu.laid(), [vec![Item::System], vec![Item::KeepAwake]]);
    window.destroy();
    // The session bus without the session manager on it: no Suspend.
    session_manager(Ending::Unserved)
        .leave()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let (state, _) = state();
    let mut journal = Recording::default();
    application::quick_settings_on(&state, Ok(bus()), &mut journal);
    assert_eq!(journal.said(), Vec::<&str>::new());
    let model = state.quick_settings();
    assert!(model.session().is_some());
    model.act(atomos_shell_model::quick_settings::Action::Suspend);
    drained();
    assert!(!model.can_suspend());
    the_settings_button_follows_their_entry(&state);
}

/// The system row's Settings button on `state`: none on a machine without
/// the Settings, and shown without an icon where their entry names none.
fn the_settings_button_follows_their_entry(state: &State) {
    // A machine without the Settings: the system row has no button for
    // them.
    let bare = QuickSettings::with_settings(None);
    let (window, menu) = quick_settings_window(&bare, state);
    // The Settings' button holds their icon alone; the battery's, which
    // opens them too, its icon and its charge.
    let settings = descendants(menu.upcast_ref())
        .into_iter()
        .find(|widget| {
            action_of(widget).as_deref() == Some(SETTINGS)
                && widget
                    .first_child()
                    .is_some_and(|child| child.is::<gtk::Image>())
        })
        .unwrap_or_else(|| panic!("no Settings button"));
    assert!(!settings.is_visible());
    window.destroy();
    // Settings whose entry names no icon: their button shown, no icon
    // drawn in it.
    let entry = glib::KeyFile::new();
    entry
        .load_from_data(
            "[Desktop Entry]\nType=Application\nName=Settings\nExec=true\n",
            glib::KeyFileFlags::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let iconless = gio_unix::DesktopAppInfo::from_keyfile(&entry)
        .unwrap_or_else(|| panic!("the entry not read"));
    let plain = QuickSettings::with_settings(Some(iconless.upcast_ref()));
    let (window, menu) = quick_settings_window(&plain, state);
    let button = descendants(menu.upcast_ref())
        .into_iter()
        .find(|widget| {
            action_of(widget).as_deref() == Some(SETTINGS)
                && widget
                    .first_child()
                    .is_some_and(|child| child.is::<gtk::Image>())
        })
        .unwrap_or_else(|| panic!("no Settings button"));
    assert!(button.is_visible());
    let icon = button
        .first_child()
        .and_downcast::<gtk::Image>()
        .unwrap_or_else(|| panic!("no Settings icon"));
    assert_eq!(icon.storage_type(), gtk::ImageType::Empty);
    window.destroy();
}

fn the_top_bar_starts_the_quick_settings() {
    // Technique: state transition (the component started as the program
    // starts it). Oracle: the module's documentation -- the top bar follows
    // the owners on its buses and shows the charge as the desktop's
    // interface settings say.
    let owners = laptop();
    let application = registered();
    for window in application.windows() {
        window.destroy();
    }
    let state = application::start(
        &application,
        Role::Panel,
        None,
        &crate::fixture("data"),
        atomos_shell::handed::Handed::HERS,
    );
    let model = state.quick_settings();
    until_undrained("the owners read", || model.battery() == 57);
    let interface = gio::Settings::new("org.gnome.desktop.interface");
    interface
        .set_boolean("show-battery-percentage", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the charge shown", || model.percentage_shown());
    interface.reset("show-battery-percentage");
    until_undrained("the charge hidden", || !model.percentage_shown());
    for window in application.windows() {
        window.destroy();
    }
    drop(owners);
}
