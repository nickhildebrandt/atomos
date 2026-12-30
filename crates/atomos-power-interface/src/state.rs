// SPDX-License-Identifier: Apache-2.0

//! The machine's power as `de.ts13.atomos.Power` carries it, the reply of
//! `GetState` and of every turn of `Subscribe` (the description's `type
//! State`): written by the service ([`State::reply`]) and read by every
//! reader ([`State::read`]), one definition for both.
//!
//! A reader takes every field the description gives the state, each of its
//! type, and refuses a state without one ([`Unread::Field`]); a field the
//! description does not give is passed over, as Varlink lets an interface
//! grow. The example in `data/examples/state.json` is the form both sides
//! are held to.

use atomos_json::{Map, Value, json};
use atomos_varlink::message::Reply;

use crate::profile::Profile;

/// A held-back performance and why, as freedesktop's power-profiles-daemon
/// words it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Degraded {
    /// The machine lies on a lap and its firmware holds it cool.
    Lap,
    /// The firmware switched the turbo off, for heat.
    Heat,
}

impl Degraded {
    /// Both, in the order the description names them.
    pub const ALL: [Self; 2] = [Self::Lap, Self::Heat];

    /// The word the interface writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Lap => "lap-detected",
            Self::Heat => "high-operating-temperature",
        }
    }

    /// The one named by `word`, none where it names none.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|degraded| degraded.word() == word)
    }
}

/// A program's hold of a profile, as long as its call lasts; its holder's
/// user is not told, as anyone may read the state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    /// The profile held.
    pub profile: Profile,
    /// The program, as it names itself.
    pub application: String,
    /// Why, for the person.
    pub reason: String,
}

/// The machine's batteries, taken together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Battery {
    /// How full they are, in percent; none where none says.
    pub percent: Option<u8>,
    /// Whether one of them is being charged.
    pub charging: bool,
    /// Whether they are held at their charge limit: the charger present,
    /// their charging stopped there as the firmware was told.
    pub held: bool,
    /// The limit their charging stops at, in percent, where it is below a
    /// hundred.
    pub limit: Option<u8>,
    /// The seconds until they are empty, while they discharge and their
    /// rate is trusted.
    pub to_empty: Option<i64>,
    /// The seconds until they are full, or at their limit, while they
    /// charge and their rate is trusted.
    pub to_full: Option<i64>,
}

/// A setting of the profile in force that did not read back as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unmet {
    /// The file under sysfs.
    pub place: String,
    /// The value written.
    pub wanted: String,
    /// The value read; none where it could not be written or read.
    pub read: Option<String>,
}

/// The machine's power: the description's `type State`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the description's type State carries five booleans, each its own fact on the wire"
)]
pub struct State {
    /// The machine is on mains and nothing is kept or held: the settings
    /// the kernel and the firmware chose stand, as found.
    pub defaults: bool,
    /// The profile in force.
    pub profile: Profile,
    /// The profile the person chose.
    pub chosen: Profile,
    /// The profiles the hardware offers.
    pub profiles: Vec<Profile>,
    /// The programs' holds.
    pub holds: Vec<Hold>,
    /// A low battery holds `power-saver`.
    pub low_battery: bool,
    /// The empty battery's power-off is under way.
    pub powering_off: bool,
    /// What holds performance back.
    pub degraded: Vec<Degraded>,
    /// The machine is on mains: no battery of its discharges, unless a
    /// supply from outside is online and the firmware discharges the
    /// battery down to its charge limit.
    pub mains: bool,
    /// A supply from outside the machine is online, whether or not it
    /// powers the machine: where it is not on mains, too weak for the load.
    pub outside: bool,
    /// The batteries, where the machine has one.
    pub battery: Option<Battery>,
    /// Every setting of the profile in force that did not read back as
    /// written.
    pub unmet: Vec<Unmet>,
}

/// Why a reply holds no state.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// The service answered with an error.
    #[error("the power service answered with the error {0}")]
    Refused(String),
    /// A field of the state is not there, or not of its type.
    #[error("the power service's state holds no {0} of its type")]
    Field(&'static str),
}

impl State {
    /// The state as the interface carries it.
    #[must_use]
    pub fn value(&self) -> Value {
        let mut state = json!({
            "defaults": self.defaults,
            "profile": self.profile.word(),
            "chosen": self.chosen.word(),
            "profiles": self.profiles.iter().map(|profile| profile.word()).collect::<Vec<_>>(),
            "holds": self.holds.iter().map(|hold| json!({
                "profile": hold.profile.word(),
                "application": hold.application,
                "reason": hold.reason,
            })).collect::<Vec<_>>(),
            "lowBattery": self.low_battery,
            "poweringOff": self.powering_off,
            "degraded": self.degraded.iter().map(|degraded| degraded.word()).collect::<Vec<_>>(),
            "mains": self.mains,
            "outside": self.outside,
            "unmet": self.unmet.iter().map(|unmet| json!({
                "place": unmet.place,
                "wanted": unmet.wanted,
                "read": unmet.read,
            })).collect::<Vec<_>>(),
        });
        if let (Some(battery), Value::Object(fields)) = (self.battery, &mut state) {
            let mut written = Map::new();
            if let Some(percent) = battery.percent {
                written.insert("percent".to_owned(), json!(percent));
            }
            written.insert("charging".to_owned(), json!(battery.charging));
            written.insert("held".to_owned(), json!(battery.held));
            if let Some(limit) = battery.limit {
                written.insert("limit".to_owned(), json!(limit));
            }
            for (name, time) in [("toEmpty", battery.to_empty), ("toFull", battery.to_full)] {
                if let Some(time) = time {
                    written.insert(name.to_owned(), json!(time));
                }
            }
            fields.insert("battery".to_owned(), Value::Object(written));
        }
        state
    }

    /// The state as the reply of `GetState` and `Subscribe` carries it.
    #[must_use]
    pub fn reply(&self) -> Reply {
        let mut parameters = Map::new();
        parameters.insert("state".to_owned(), self.value());
        Reply::new(parameters)
    }

    /// The state a reply of `GetState` or `Subscribe` holds.
    ///
    /// # Errors
    ///
    /// [`Unread::Refused`] for a reply that is an error,
    /// [`Unread::Field`] for one whose state lacks a field or holds one of
    /// another type.
    pub fn read(reply: &Reply) -> Result<Self, Unread> {
        if let Some(error) = &reply.error {
            return Err(Unread::Refused(error.clone()));
        }
        let state = reply
            .parameters
            .get("state")
            .and_then(Value::as_object)
            .ok_or(Unread::Field("state"))?;
        Self::of(state)
    }

    /// The state the interface's object `fields` says.
    ///
    /// # Errors
    ///
    /// [`Unread::Field`] for a field that is not there or of another type.
    pub fn of(fields: &Map<String, Value>) -> Result<Self, Unread> {
        Ok(Self {
            defaults: flag(fields, "defaults")?,
            profile: profile(fields.get("profile")).ok_or(Unread::Field("profile"))?,
            chosen: profile(fields.get("chosen")).ok_or(Unread::Field("chosen"))?,
            profiles: each(fields, "profiles", |item| profile(Some(item)))?,
            holds: each(fields, "holds", hold)?,
            low_battery: flag(fields, "lowBattery")?,
            powering_off: flag(fields, "poweringOff")?,
            degraded: each(fields, "degraded", |item| {
                item.as_str().and_then(Degraded::named)
            })?,
            mains: flag(fields, "mains")?,
            outside: flag(fields, "outside")?,
            battery: match fields.get("battery") {
                None | Some(Value::Null) => None,
                Some(value) => Some(battery(value).ok_or(Unread::Field("battery"))?),
            },
            unmet: each(fields, "unmet", unmet)?,
        })
    }
}

/// The boolean `name` of `fields`.
fn flag(fields: &Map<String, Value>, name: &'static str) -> Result<bool, Unread> {
    fields
        .get(name)
        .and_then(Value::as_bool)
        .ok_or(Unread::Field(name))
}

/// The profile `value` names.
fn profile(value: Option<&Value>) -> Option<Profile> {
    value?.as_str()?.parse().ok()
}

/// The list `name` of `fields`, each item read by `item`.
fn each<T>(
    fields: &Map<String, Value>,
    name: &'static str,
    item: impl Fn(&Value) -> Option<T>,
) -> Result<Vec<T>, Unread> {
    fields
        .get(name)
        .and_then(Value::as_array)
        .and_then(|items| items.iter().map(item).collect())
        .ok_or(Unread::Field(name))
}

/// The text `name` of the object `value`.
fn text(value: &Value, name: &str) -> Option<String> {
    value.get(name)?.as_str().map(str::to_owned)
}

/// A hold as the description's `type Hold` carries it.
fn hold(value: &Value) -> Option<Hold> {
    Some(Hold {
        profile: profile(value.get("profile"))?,
        application: text(value, "application")?,
        reason: text(value, "reason")?,
    })
}

/// The batteries as the description's `type Battery` carries them.
fn battery(value: &Value) -> Option<Battery> {
    Some(Battery {
        percent: match value.get("percent") {
            None | Some(Value::Null) => None,
            Some(percent) => Some(u8::try_from(percent.as_u64()?).ok()?),
        },
        charging: value.get("charging")?.as_bool()?,
        held: value.get("held")?.as_bool()?,
        limit: match value.get("limit") {
            None | Some(Value::Null) => None,
            Some(limit) => Some(
                u8::try_from(limit.as_u64()?)
                    .ok()
                    .filter(|limit| *limit <= 100)?,
            ),
        },
        to_empty: seconds(value.get("toEmpty")).ok()?,
        to_full: seconds(value.get("toFull")).ok()?,
    })
}

/// A time of the description's `type Battery`, in seconds, none where it
/// is not given; refused where it is no count of seconds.
fn seconds(value: Option<&Value>) -> Result<Option<i64>, NoCount> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(seconds) => seconds
            .as_i64()
            .filter(|seconds| *seconds >= 0)
            .map(Some)
            .ok_or(NoCount),
    }
}

/// A time given that is no count of seconds.
struct NoCount;

/// A setting as the description's `type Unmet` carries it.
fn unmet(value: &Value) -> Option<Unmet> {
    Some(Unmet {
        place: text(value, "place")?,
        wanted: text(value, "wanted")?,
        read: match value.get("read") {
            None | Some(Value::Null) => None,
            Some(read) => Some(read.as_str()?.to_owned()),
        },
    })
}

#[cfg(test)]
mod tests {
    use atomos_json::{Value, json};
    use atomos_varlink::message::Reply;
    use proptest::prelude::*;

    use super::{Battery, Degraded, Hold, State, Unmet, Unread};
    use crate::profile::Profile;

    /// The example both sides are held to, as the interface carries it.
    fn example() -> Value {
        atomos_json::from_slice(include_bytes!("../data/examples/state.json"))
            .expect("the example reads")
    }

    /// The example's state, typed: on mains, `balanced` chosen and in
    /// force, a battery of unknown charge, performance held back by the
    /// lap and the heat, and the empty battery's power-off under way.
    fn typed() -> State {
        State {
            defaults: true,
            profile: Profile::Balanced,
            chosen: Profile::Balanced,
            profiles: Vec::new(),
            holds: Vec::new(),
            low_battery: false,
            powering_off: true,
            degraded: vec![Degraded::Lap, Degraded::Heat],
            mains: true,
            outside: true,
            battery: Some(Battery {
                percent: None,
                charging: false,
                held: false,
                limit: None,
                to_empty: None,
                to_full: None,
            }),
            unmet: Vec::new(),
        }
    }

    /// A reply holding `state`.
    fn reply(state: Value) -> Reply {
        let mut parameters = atomos_json::Map::new();
        parameters.insert("state".to_owned(), state);
        Reply::new(parameters)
    }

    /// Verifies: REQ-ENV-39. Technique: example -- the interface's own
    /// vector. Oracle: specification, the description's `type State`.
    #[test]
    fn the_example_is_read_as_its_state_and_written_back_as_itself() {
        let read = State::read(&reply(example())).expect("read");
        assert_eq!(read, typed());
        assert_eq!(read.value(), example());
        let written = read.reply();
        assert_eq!(written.parameters["state"], example());
        assert!(!written.continues);
    }

    /// Technique: partition -- every field the description gives the
    /// state, taken away and of another type; an error; a reply without a
    /// state. Oracle: specification, the description's `type State`.
    #[test]
    fn a_state_without_a_field_of_its_type_is_refused_by_the_field() {
        let Value::Object(whole) = example() else {
            panic!("an object");
        };
        for name in [
            "defaults",
            "profile",
            "chosen",
            "profiles",
            "holds",
            "lowBattery",
            "poweringOff",
            "degraded",
            "mains",
            "outside",
            "unmet",
        ] {
            let mut without = whole.clone();
            without.remove(name);
            assert_eq!(
                State::read(&reply(Value::Object(without))),
                Err(Unread::Field(name))
            );
            let mut other = whole.clone();
            other.insert(name.to_owned(), json!({"x": 3}));
            assert_eq!(
                State::read(&reply(Value::Object(other))),
                Err(Unread::Field(name))
            );
        }
        for (field, wrong) in [
            ("battery", json!({"percent": 300, "charging": true})),
            ("battery", json!({"charging": "yes", "held": false})),
            ("battery", json!({"charging": true})),
            (
                "battery",
                json!({"charging": true, "held": false, "limit": 101}),
            ),
            (
                "battery",
                json!({"charging": false, "held": false, "toEmpty": -1}),
            ),
            (
                "battery",
                json!({"charging": true, "held": false, "toFull": "soon"}),
            ),
            (
                "holds",
                json!([{"profile": "turbo", "application": "a", "reason": "b"}]),
            ),
            (
                "holds",
                json!([{"profile": "performance", "application": "a"}]),
            ),
            ("degraded", json!(["melting"])),
            ("profiles", json!(["balanced", "turbo"])),
            ("unmet", json!([{"place": "p", "wanted": "w", "read": 3}])),
            ("unmet", json!([{"place": "p"}])),
        ] {
            let mut other = whole.clone();
            other.insert(field.to_owned(), wrong);
            assert_eq!(
                State::read(&reply(Value::Object(other))),
                Err(Unread::Field(field))
            );
        }
        assert_eq!(
            State::read(&reply(json!("balanced"))),
            Err(Unread::Field("state"))
        );
        let refused = Reply::failed(
            "org.varlink.service.MethodNotFound",
            atomos_json::Map::new(),
        );
        let unread = State::read(&refused).expect_err("an error");
        assert_eq!(
            unread,
            Unread::Refused("org.varlink.service.MethodNotFound".to_owned())
        );
        assert_eq!(
            atomos_error::said(&unread),
            "the power service answered with the error org.varlink.service.MethodNotFound"
        );
        assert_eq!(
            atomos_error::said(&Unread::Field("mains")),
            "the power service's state holds no mains of its type"
        );
    }

    /// Technique: example -- what a machine without a battery and a
    /// reader of a later service pass. Oracle: specification, the
    /// description's `battery: ?Battery` and Varlink's growing interface.
    #[test]
    fn a_machine_without_a_battery_and_a_field_not_described_are_read() {
        let Value::Object(mut fields) = example() else {
            panic!("an object");
        };
        fields.remove("battery");
        fields.insert("later".to_owned(), json!(1));
        let read = State::read(&reply(Value::Object(fields))).expect("read");
        assert_eq!(read.battery, None);
        let mut nulled = example();
        nulled["battery"] = Value::Null;
        assert_eq!(State::read(&reply(nulled)).expect("read").battery, None);
    }

    /// Technique: example. Oracle: specification, power-profiles-daemon's
    /// words of a held-back performance.
    #[test]
    fn each_held_back_performance_is_named_by_its_word() {
        assert_eq!(Degraded::Lap.word(), "lap-detected");
        assert_eq!(Degraded::Heat.word(), "high-operating-temperature");
        for degraded in Degraded::ALL {
            assert_eq!(Degraded::named(degraded.word()), Some(degraded));
        }
        assert_eq!(Degraded::named("cold"), None);
    }

    /// A profile of the three.
    fn any_profile() -> impl Strategy<Value = Profile> {
        prop::sample::select(Profile::ALL.to_vec())
    }

    /// A state of any fields within their types.
    fn any_state() -> impl Strategy<Value = State> {
        let holds = prop::collection::vec(
            (any_profile(), "[a-z.]{1,20}", "\\PC{1,30}").prop_map(
                |(profile, application, reason)| Hold {
                    profile,
                    application,
                    reason,
                },
            ),
            0..3,
        );
        let unmet = prop::collection::vec(
            (
                "[a-z/_]{1,30}",
                "[a-z0-9]{1,10}",
                prop::option::of("[a-z0-9]{0,10}"),
            )
                .prop_map(|(place, wanted, read)| Unmet {
                    place,
                    wanted,
                    read,
                }),
            0..3,
        );
        let battery = prop::option::of(
            (
                prop::option::of(0..=100_u8),
                any::<[bool; 2]>(),
                prop::option::of(0..=100_u8),
                prop::option::of(0..=i64::MAX),
                prop::option::of(0..=i64::MAX),
            )
                .prop_map(|(percent, [charging, held], limit, to_empty, to_full)| {
                    Battery {
                        percent,
                        charging,
                        held,
                        limit,
                        to_empty,
                        to_full,
                    }
                }),
        );
        (
            (any::<[bool; 5]>(), any_profile(), any_profile()),
            prop::collection::vec(any_profile(), 0..4),
            holds,
            prop::collection::vec(prop::sample::select(Degraded::ALL.to_vec()), 0..3),
            battery,
            unmet,
        )
            .prop_map(
                |(
                    ([defaults, low_battery, powering_off, mains, outside], profile, chosen),
                    profiles,
                    holds,
                    degraded,
                    battery,
                    unmet,
                )| State {
                    defaults,
                    profile,
                    chosen,
                    profiles,
                    holds,
                    low_battery,
                    powering_off,
                    degraded,
                    mains,
                    outside,
                    battery,
                    unmet,
                },
            )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Technique: property -- any state the service can write. Oracle:
        /// round trip, the one reader reads back what the one writer
        /// wrote, through the wire's bytes.
        #[test]
        fn every_state_written_is_read_back_as_itself(state in any_state()) {
            let bytes = state.reply().json();
            let wired = match atomos_varlink::message::read(&bytes) {
                Ok(atomos_varlink::message::Message::Reply(reply)) => reply,
                other => panic!("{other:?}"),
            };
            prop_assert_eq!(State::read(&wired), Ok(state));
        }
    }
}
