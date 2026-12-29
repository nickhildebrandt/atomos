// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-control-center`: `panels/power/cc-power-panel.c`,
//! `panels/power/cc-battery-row.c`, `panels/power/cc-power-profile-row.c`; ported to Rust,
//! made of the atomos power service's state in place of `UPower`'s and
//! power-profiles-daemon's.
//!
//! The Power page: GNOME Settings' power panel (`panels/power/`), its
//! battery level and its power modes, made of the state the atomos power
//! service reports on `de.ts13.atomos.Power` (decision 0202) in place of `UPower`
//! and power-profiles-daemon.
//!
//! - **Battery Level**: one row for the machine's batteries taken
//!   together, as the service reports them -- `CcBatteryRow`'s level bar,
//!   percentage and state. The row says the state alone, as upstream does
//!   without a time (`get_details_string` with a time of zero): the time
//!   left the service reports (`toEmpty`, `toFull`, roadmap M22.704) is
//!   not shown yet.
//! - **Power Mode**: a radio row per profile the hardware offers, in
//!   upstream's order -- Performance, Balanced, Power Saver -- the one in
//!   force chosen (`ActiveProfile`'s); choosing one asks the service
//!   (`SetProfile`), and the next state it reports moves the radio.
//! - Under them, upstream's notices: why performance is held back
//!   (`PerformanceDegraded`), a program's hold of a profile, and the power
//!   saver the low battery placed.
//!
//! Brightness and the delays of the screen's dimming and blanking are the
//! settings daemon's (decision 0215); GNOME Settings shows the brightness
//! in the shell's quick settings, not here, and the delays wait for the
//! daemon to take them from settings (roadmap M22.19).

use atomos_gettext::Message;
use serde::Deserialize;

use crate::text::Text;
use crate::view::{Group, Kind, Row, View};

/// The window's stateful action a profile's row stands for, the name the
/// window installs it by.
pub const PROFILE_ACTION: &str = "win.power-profile";

/// The profiles, in upstream's order, by the words the service names them.
pub(crate) const PROFILES: [&str; 3] = ["performance", "balanced", "power-saver"];

/// The page's messages, upstream's.
pub mod messages {
    use atomos_gettext::Message;

    /// The battery group's title.
    pub(crate) const BATTERY_LEVEL: Message = Message::new("Battery Level");
    /// The battery's row: `kind_to_description`'s battery.
    pub(crate) const BATTERY: Message = Message::new("Battery");
    /// A percentage.
    pub const PERCENTAGE: Message = Message::new("%d %%");
    /// Being charged.
    pub(crate) const CHARGING: Message = Message::new("Charging");
    /// Discharging, on battery.
    pub(crate) const DISCHARGING: Message = Message::new("Discharging");
    /// Full, on mains.
    pub(crate) const FULLY_CHARGED: Message = Message::new("Fully charged");
    /// On mains, not full and not being charged.
    pub(crate) const NOT_CHARGING: Message = Message::new("Not charging");
    /// The power modes' group.
    pub(crate) const POWER_MODE: Message = Message::new("Power Mode");
    /// Performance.
    pub(crate) const PERFORMANCE: Message = Message::in_context("Power profile", "P_erformance");
    /// Performance's line.
    pub(crate) const PERFORMANCE_LINE: Message = Message::new("High performance and power usage");
    /// Balanced.
    pub(crate) const BALANCED: Message = Message::in_context("Power profile", "Ba_lanced");
    /// Balanced's line.
    pub(crate) const BALANCED_LINE: Message = Message::new("Standard performance and power usage");
    /// Power Saver.
    pub(crate) const POWER_SAVER: Message = Message::in_context("Power profile", "P_ower Saver");
    /// Power Saver's line.
    pub(crate) const POWER_SAVER_LINE: Message =
        Message::new("Reduced performance and power usage");
    /// Performance held back by heat.
    pub(crate) const DEGRADED_TEMPERATURE: Message =
        Message::new("Performance mode temporarily disabled due to high operating temperature");
    /// Performance held back on a lap.
    pub(crate) const DEGRADED_LAP: Message = Message::new(
        "Lap detected: performance mode temporarily unavailable. Move the device to a stable surface to restore.",
    );
    /// Performance held back for another reason.
    pub(crate) const DEGRADED: Message = Message::new("Performance mode temporarily disabled");
    /// The low battery's power saver.
    pub(crate) const LOW_BATTERY: Message = Message::new(
        "Power saver enabled due to low battery. Previous mode will be restored when battery is charged.",
    );
    /// A program's hold of the power saver.
    pub const HELD_POWER_SAVER: Message = Message::new("Power Saver mode activated by “%s”");
    /// A program's hold of performance.
    pub const HELD_PERFORMANCE: Message = Message::new("Performance mode activated by “%s”");
}

/// Why a state could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The reply's parameters are not the interface's `State`.
    #[error("the power service's reply is not its state")]
    Malformed(#[source] atomos_json::Error),
}

/// A program's hold of a profile.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Hold {
    /// The profile held.
    pub profile: String,
    /// The program that holds it, as it named itself.
    pub application: String,
    /// Why, as it said.
    pub reason: String,
}

/// The machine's batteries, taken together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Battery {
    /// How full, in percent, where they say.
    pub percent: Option<i64>,
    /// Whether one is being charged.
    pub charging: bool,
}

/// The machine's power, as `de.ts13.atomos.Power` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    /// Whether nothing is kept or held: the kernel's and firmware's
    /// settings stand.
    pub defaults: bool,
    /// The profile in force.
    pub profile: String,
    /// The profile the person chose.
    pub chosen: String,
    /// The profiles the hardware offers.
    pub profiles: Vec<String>,
    /// The programs' holds.
    pub holds: Vec<Hold>,
    /// Whether the low battery holds the power saver.
    pub low_battery: bool,
    /// What holds performance back.
    pub degraded: Vec<String>,
    /// Whether the machine runs on mains.
    pub mains: bool,
    /// Its batteries, where it has any.
    pub battery: Option<Battery>,
}

/// A reply's parameters: `GetState`'s and `Subscribe`'s.
#[derive(Deserialize)]
struct Parameters {
    /// The state.
    state: State,
}

/// The state a reply's parameters, a JSON object, carry.
///
/// # Errors
///
/// [`Error::Malformed`] where they carry no state of the interface's form.
pub fn read(input: &[u8]) -> Result<State, Error> {
    atomos_json::from_slice::<Parameters>(input)
        .map(|parameters| parameters.state)
        .map_err(Error::Malformed)
}

/// What the page shows of `state`.
#[must_use]
pub fn view(state: &State) -> View {
    let mut groups = Vec::new();
    if let Some(battery) = state.battery {
        groups.push(Group {
            key: "battery",
            title: Some(Text::of(messages::BATTERY_LEVEL)),
            description: None,
            header: Vec::new(),
            rows: vec![battery_row(battery, state.mains)],
        });
    }
    let offered: Vec<&str> = PROFILES
        .into_iter()
        .filter(|profile| state.profiles.iter().any(|offered| offered == profile))
        .collect();
    if !offered.is_empty() {
        groups.push(Group {
            key: "power-mode",
            title: Some(Text::of(messages::POWER_MODE)),
            description: None,
            header: Vec::new(),
            rows: offered.into_iter().map(profile_row).collect(),
        });
        let notices = notices(state);
        if !notices.is_empty() {
            groups.push(Group {
                key: "power-mode-notices",
                title: None,
                description: None,
                header: Vec::new(),
                rows: notices,
            });
        }
    }
    View {
        groups,
        status: None,
    }
}

/// The battery's row: its state under its name, and its level, with its
/// percentage, where the batteries say how full they are.
fn battery_row(battery: Battery, mains: bool) -> Row {
    let percent = battery
        .percent
        .map(|percent| u8::try_from(percent.clamp(0, 100)).unwrap_or(100));
    let state = if battery.charging {
        messages::CHARGING
    } else if !mains {
        messages::DISCHARGING
    } else if percent == Some(100) {
        messages::FULLY_CHARGED
    } else {
        messages::NOT_CHARGING
    };
    let kind = percent.map_or(Kind::Value(None), |level| Kind::Level {
        level,
        text: Text::with(messages::PERCENTAGE, &[&level.to_string()]),
    });
    Row::new("battery", Text::of(messages::BATTERY), kind)
        .under(Text::of(state))
        .with_icon(battery_icon(percent.unwrap_or(0), battery.charging))
}

/// The battery icon of the Adwaita theme for `level` percent: its ten
/// steps, as GNOME Shell picks them.
fn battery_icon(level: u8, charging: bool) -> &'static str {
    const ICONS: [[&str; 2]; 11] = [
        [
            "battery-level-0-symbolic",
            "battery-level-0-charging-symbolic",
        ],
        [
            "battery-level-10-symbolic",
            "battery-level-10-charging-symbolic",
        ],
        [
            "battery-level-20-symbolic",
            "battery-level-20-charging-symbolic",
        ],
        [
            "battery-level-30-symbolic",
            "battery-level-30-charging-symbolic",
        ],
        [
            "battery-level-40-symbolic",
            "battery-level-40-charging-symbolic",
        ],
        [
            "battery-level-50-symbolic",
            "battery-level-50-charging-symbolic",
        ],
        [
            "battery-level-60-symbolic",
            "battery-level-60-charging-symbolic",
        ],
        [
            "battery-level-70-symbolic",
            "battery-level-70-charging-symbolic",
        ],
        [
            "battery-level-80-symbolic",
            "battery-level-80-charging-symbolic",
        ],
        [
            "battery-level-90-symbolic",
            "battery-level-90-charging-symbolic",
        ],
        [
            "battery-level-100-symbolic",
            "battery-level-100-charged-symbolic",
        ],
    ];
    let step = usize::from(level.min(100).saturating_add(5) / 10);
    ICONS[step.min(10)][usize::from(charging)]
}

/// A profile's radio row.
fn profile_row(profile: &str) -> Row {
    let (title, line) = match profile {
        "performance" => (messages::PERFORMANCE, messages::PERFORMANCE_LINE),
        "balanced" => (messages::BALANCED, messages::BALANCED_LINE),
        _ => (messages::POWER_SAVER, messages::POWER_SAVER_LINE),
    };
    Row::new(
        profile,
        Text::of(title),
        Kind::Choice {
            action: PROFILE_ACTION,
            target: profile.to_owned(),
        },
    )
    .under(Text::of(line))
}

/// The notices under the power modes, in upstream's order: what holds
/// performance back, then the holds -- one of the profile in force first.
fn notices(state: &State) -> Vec<Row> {
    let mut rows = Vec::new();
    if let Some(degraded) = state.degraded.first() {
        let message = match degraded.as_str() {
            "high-operating-temperature" => messages::DEGRADED_TEMPERATURE,
            "lap-detected" => messages::DEGRADED_LAP,
            _ => messages::DEGRADED,
        };
        rows.push(notice("degraded", Text::of(message)));
    }
    if state.low_battery {
        rows.push(notice("low-battery", Text::of(messages::LOW_BATTERY)));
    }
    let (in_force, others): (Vec<&Hold>, Vec<&Hold>) = state
        .holds
        .iter()
        .filter(|hold| hold.profile == "power-saver" || hold.profile == "performance")
        .partition(|hold| hold.profile == state.profile);
    for (index, hold) in in_force.into_iter().chain(others).enumerate() {
        let message: Message = if hold.profile == "performance" {
            messages::HELD_PERFORMANCE
        } else {
            messages::HELD_POWER_SAVER
        };
        rows.push(notice(
            &format!("hold-{index}"),
            Text::with(message, &[&hold.application]),
        ));
    }
    rows
}

/// A notice's row.
fn notice(key: &str, text: Text) -> Row {
    Row::new(key, text, Kind::Notice)
}

/// Every message the page can show.
#[must_use]
pub(crate) fn all() -> Vec<Message> {
    vec![
        messages::BATTERY_LEVEL,
        messages::BATTERY,
        messages::PERCENTAGE,
        messages::CHARGING,
        messages::DISCHARGING,
        messages::FULLY_CHARGED,
        messages::NOT_CHARGING,
        messages::POWER_MODE,
        messages::PERFORMANCE,
        messages::PERFORMANCE_LINE,
        messages::BALANCED,
        messages::BALANCED_LINE,
        messages::POWER_SAVER,
        messages::POWER_SAVER_LINE,
        messages::DEGRADED_TEMPERATURE,
        messages::DEGRADED_LAP,
        messages::DEGRADED,
        messages::LOW_BATTERY,
        messages::HELD_POWER_SAVER,
        messages::HELD_PERFORMANCE,
    ]
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{PROFILE_ACTION, State, all, messages, read, view};
    use crate::text::Text;
    use crate::view::Kind;

    fn state(json: &str) -> State {
        read(json.as_bytes()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    const LAPTOP: &str = r#"{"state": {"defaults": false, "profile": "balanced",
        "chosen": "balanced", "profiles": ["power-saver", "balanced", "performance"],
        "holds": [], "lowBattery": false, "degraded": [], "mains": false,
        "battery": {"percent": 57, "charging": false}, "unmet": []}}"#;

    #[test]
    fn a_laptop_shows_its_battery_and_three_modes_in_upstream_s_order() {
        let shown = view(&state(LAPTOP));
        let keys: Vec<&str> = shown.groups.iter().map(|group| group.key).collect();
        assert_eq!(keys, ["battery", "power-mode"]);
        let battery = shown
            .row("battery", "battery")
            .unwrap_or_else(|| panic!("no battery"));
        assert_eq!(battery.subtitle, Some(Text::of(messages::DISCHARGING)));
        assert_eq!(battery.icon, Some("battery-level-60-symbolic"));
        assert_eq!(
            battery.kind,
            Kind::Level {
                level: 57,
                text: Text::with(messages::PERCENTAGE, &["57"])
            }
        );
        let modes: Vec<String> = shown.groups[1]
            .rows
            .iter()
            .map(|row| row.key.clone())
            .collect();
        assert_eq!(modes, ["performance", "balanced", "power-saver"]);
        assert_eq!(
            shown.groups[1].rows[2].kind,
            Kind::Choice {
                action: PROFILE_ACTION,
                target: String::from("power-saver")
            }
        );
        assert_eq!(shown.groups[1].rows[0].title.to_string(), "P_erformance");
        assert_eq!(
            shown.groups[1].rows[1]
                .subtitle
                .as_ref()
                .map(ToString::to_string),
            Some(String::from("Standard performance and power usage"))
        );
    }

    #[test]
    fn a_desktop_on_mains_without_profiles_shows_nothing() {
        let shown = view(&state(
            r#"{"state": {"defaults": true, "profile": "balanced", "chosen": "balanced",
            "profiles": [], "holds": [], "lowBattery": false, "degraded": [],
            "mains": true, "battery": null, "unmet": []}}"#,
        ));
        assert_eq!(shown.groups, []);
    }

    #[test]
    fn the_battery_s_state_follows_mains_and_charging() {
        let cases = [
            (
                true,
                true,
                Some(40),
                messages::CHARGING,
                "battery-level-40-charging-symbolic",
            ),
            (
                true,
                false,
                Some(100),
                messages::FULLY_CHARGED,
                "battery-level-100-symbolic",
            ),
            (
                true,
                false,
                Some(80),
                messages::NOT_CHARGING,
                "battery-level-80-symbolic",
            ),
            (
                false,
                false,
                Some(3),
                messages::DISCHARGING,
                "battery-level-0-symbolic",
            ),
            (
                true,
                true,
                Some(100),
                messages::CHARGING,
                "battery-level-100-charged-symbolic",
            ),
            (
                false,
                false,
                Some(250),
                messages::DISCHARGING,
                "battery-level-100-symbolic",
            ),
        ];
        for (mains, charging, percent, said, icon) in cases {
            let mut machine = state(LAPTOP);
            machine.mains = mains;
            machine.battery = Some(super::Battery { percent, charging });
            let shown = view(&machine);
            let row = shown
                .row("battery", "battery")
                .unwrap_or_else(|| panic!("no battery"));
            assert_eq!(
                row.subtitle,
                Some(Text::of(said)),
                "{mains} {charging} {percent:?}"
            );
            assert_eq!(row.icon, Some(icon), "{mains} {charging} {percent:?}");
        }
    }

    #[test]
    fn a_battery_that_does_not_say_its_level_shows_its_state_alone() {
        let mut machine = state(LAPTOP);
        machine.battery = Some(super::Battery {
            percent: None,
            charging: true,
        });
        let shown = view(&machine);
        let row = shown
            .row("battery", "battery")
            .unwrap_or_else(|| panic!("no battery"));
        assert_eq!(row.kind, Kind::Value(None));
        assert_eq!(row.subtitle, Some(Text::of(messages::CHARGING)));
    }

    #[test]
    fn notices_say_what_holds_performance_back_and_who_holds_a_mode() {
        for (degraded, said) in [
            ("high-operating-temperature", messages::DEGRADED_TEMPERATURE),
            ("lap-detected", messages::DEGRADED_LAP),
            ("something-new", messages::DEGRADED),
        ] {
            let mut machine = state(LAPTOP);
            machine.degraded = vec![degraded.to_owned()];
            let shown = view(&machine);
            assert_eq!(
                shown
                    .row("power-mode-notices", "degraded")
                    .map(|row| row.title.clone()),
                Some(Text::of(said))
            );
        }
        let mut machine = state(LAPTOP);
        machine.profile = String::from("power-saver");
        machine.low_battery = true;
        machine.holds = vec![
            super::Hold {
                profile: String::from("performance"),
                application: String::from("Builder"),
                reason: String::from("compiling"),
            },
            super::Hold {
                profile: String::from("power-saver"),
                application: String::from("Videos"),
                reason: String::from("playing"),
            },
            super::Hold {
                profile: String::from("balanced"),
                application: String::from("Odd"),
                reason: String::new(),
            },
        ];
        let shown = view(&machine);
        let notices: Vec<String> = shown.groups[2]
            .rows
            .iter()
            .map(|row| row.title.to_string())
            .collect();
        assert_eq!(
            notices,
            [
                "Power saver enabled due to low battery. Previous mode will be restored when battery is charged.",
                "Power Saver mode activated by “Videos”",
                "Performance mode activated by “Builder”",
            ]
        );
        assert!(
            shown.groups[2]
                .rows
                .iter()
                .all(|row| row.kind == Kind::Notice)
        );
    }

    #[test]
    fn a_reply_without_the_state_is_refused() {
        for json in [
            "",
            "{}",
            r#"{"state": 1}"#,
            r#"{"state": {"profile": "balanced"}}"#,
        ] {
            assert!(read(json.as_bytes()).is_err(), "{json}");
        }
    }

    #[test]
    fn every_message_the_page_shows_is_listed() {
        let listed = all();
        for message in [
            messages::PERCENTAGE,
            messages::HELD_PERFORMANCE,
            messages::POWER_SAVER,
        ] {
            assert!(listed.contains(&message));
        }
        assert_eq!(listed.len(), 20);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn no_input_panics(input in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = read(&input).map(|state| view(&state));
        }

        #[test]
        fn every_level_is_a_percentage(percent in any::<i64>(), mains in any::<bool>(), charging in any::<bool>()) {
            let mut machine = state(LAPTOP);
            machine.mains = mains;
            machine.battery = Some(super::Battery { percent: Some(percent), charging });
            let shown = view(&machine);
            let row = shown.row("battery", "battery");
            let level = match row.map(|row| &row.kind) {
                Some(Kind::Level { level, .. }) => Some(*level),
                _ => None,
            };
            prop_assert!(level.is_some_and(|level| level <= 100), "{:?}", level);
        }
    }
}
