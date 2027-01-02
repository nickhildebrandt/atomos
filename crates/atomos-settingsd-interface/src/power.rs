// SPDX-License-Identifier: Apache-2.0

//! `de.ts13.atomos.SettingsDaemon.Power` at
//! `/de/ts13/atomos/SettingsDaemon/Power` ([`DESCRIBED`]), for the shell's
//! quick settings, the brightness keys and Settings (decision 0215):
//!
//! - **`Brightness`** (`i`, read and write): the panel's brightness in
//!   percent of the way from its floor to its top, as a person sees it;
//!   -1 where the machine has no backlight, as GNOME says it. Written, the
//!   panel goes there; a machine without a backlight refuses with
//!   [`NO_BACKLIGHT`], one whose backlight logind would not set with
//!   [`FAILED`].
//! - **`StepUp`**, **`StepDown`** (`() -> i`): one of twenty steps, the
//!   brightness keys' and the slider's; they answer the brightness reached.
//! - **`Display`** (`s`, read): what the idle policy has made of the
//!   display ([`Display`]), which the compositor follows to turn its
//!   outputs off (roadmap M22.71).
//! - **`Battery`** (`i`, read): the batteries' charge in percent, as the
//!   power service says it; -1 where no battery says one, or the power
//!   service is not there.
//! - **`Charging`** (`b`, read): whether a battery is being charged.
//! - **`OnBattery`** (`b`, read): whether the machine runs on its battery
//!   (decision 0448).
//! - **`Warning`** (`s`, read): how low the battery is, at `UPower`'s
//!   levels ([`Warning`]).
//!
//! Every change is announced by `PropertiesChanged` with the new value.
//! The methods are not privileged (rulebook R22.35): they do nothing the
//! person cannot do with logind directly, and the session bus is the
//! person's alone.

use atomos_dbus::description::{Access, Argument, Interface, Method, Property};
use atomos_dbus::message::{self, Message};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::ReverseDomainName;

use crate::{Malformed, called, dictionary, get_all_of, percent, published, set_of, values};

/// The object.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("SettingsDaemon", "Power");

/// Its interface.
pub const INTERFACE: ReverseDomainName = atomos_namespace::name!("SettingsDaemon", "Power");

/// The error a brightness logind refused is answered with.
pub const FAILED: ReverseDomainName = atomos_namespace::name!("SettingsDaemon", "Error", "Failed");

/// The error a brightness asked of a machine without a backlight is
/// answered with.
pub const NO_BACKLIGHT: ReverseDomainName =
    atomos_namespace::name!("SettingsDaemon", "Error", "NoBacklight");

/// `Brightness`.
pub const BRIGHTNESS: Property = Property::new("Brightness", "i", Access::ReadWrite);

/// `Display`.
pub const DISPLAY: Property = Property::new("Display", "s", Access::Read);

/// `Battery`.
pub const BATTERY: Property = Property::new("Battery", "i", Access::Read);

/// `Charging`.
pub const CHARGING: Property = Property::new("Charging", "b", Access::Read);

/// `OnBattery`.
pub const ON_BATTERY: Property = Property::new("OnBattery", "b", Access::Read);

/// `Warning`.
pub const WARNING: Property = Property::new("Warning", "s", Access::Read);

/// Every property, in the description's order.
pub const PROPERTIES: [&Property; 6] = [
    &BRIGHTNESS,
    &DISPLAY,
    &BATTERY,
    &CHARGING,
    &ON_BATTERY,
    &WARNING,
];

/// What a step answers: the brightness reached.
const REACHED: [Argument; 1] = [Argument::new("brightness", "i")];

/// `StepUp`.
pub const STEP_UP: Method = Method::new("StepUp", &[], &REACHED);

/// `StepDown`.
pub const STEP_DOWN: Method = Method::new("StepDown", &[], &REACHED);

/// The interface, as the daemon serves it.
pub const DESCRIBED: Interface = Interface::new(
    INTERFACE,
    &[STEP_UP, STEP_DOWN],
    &[],
    &[BRIGHTNESS, DISPLAY, BATTERY, CHARGING, ON_BATTERY, WARNING],
);

/// What the idle policy has made of the display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Display {
    /// On, at the person's brightness.
    #[default]
    On,
    /// On, dimmed.
    Dimmed,
    /// Off.
    Off,
}

impl Display {
    /// Every one, in the order of their words.
    pub const ALL: [Self; 3] = [Self::On, Self::Dimmed, Self::Off];

    /// The word the interface publishes it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Dimmed => "dimmed",
            Self::Off => "off",
        }
    }

    /// The one `word` says, where it says one.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|display| display.word() == word)
    }
}

/// How low the battery is, at `UPower`'s levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Warning {
    /// Not low, or not on battery.
    #[default]
    None,
    /// Low.
    Low,
    /// Critically low.
    Critical,
    /// Empty: the power service powers the machine off.
    Action,
}

impl Warning {
    /// Every one, from the least to the most.
    pub const ALL: [Self; 4] = [Self::None, Self::Low, Self::Critical, Self::Action];

    /// The word the journal and the interface say it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Critical => "critical",
            Self::Action => "action",
        }
    }

    /// The one `word` says, where it says one.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|warning| warning.word() == word)
    }
}

/// What the object publishes: its properties' values, as one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Power {
    /// The brightness in percent, where there is a backlight.
    pub brightness: Option<u8>,
    /// What the display shows.
    pub display: Display,
    /// The batteries' charge in percent, where one says it.
    pub battery: Option<u8>,
    /// Whether a battery is being charged.
    pub charging: bool,
    /// Whether the machine runs on its battery.
    pub on_battery: bool,
    /// How low the battery is.
    pub warning: Warning,
}

impl Power {
    /// Each property with its value, in the description's order.
    #[must_use]
    pub fn values(&self) -> [(&'static Property, Value); 6] {
        [
            (&BRIGHTNESS, published(self.brightness).into()),
            (&DISPLAY, self.display.word().into()),
            (&BATTERY, published(self.battery).into()),
            (&CHARGING, self.charging.into()),
            (&ON_BATTERY, self.on_battery.into()),
            (&WARNING, self.warning.word().into()),
        ]
    }

    /// The value of `property`, where it is one of the interface's.
    #[must_use]
    pub fn value(&self, property: &Property) -> Option<Value> {
        self.values()
            .into_iter()
            .find_map(|(described, value)| (described == property).then_some(value))
    }

    /// Every value, as `GetAll` answers them (`a{sv}`).
    #[must_use]
    pub fn all(&self) -> Array {
        dictionary(self.values())
    }

    /// Each property whose value differs from `before`'s, with its value
    /// now, in the description's order: what a `PropertiesChanged`
    /// announces.
    #[must_use]
    pub fn changed_from(&self, before: &Self) -> Vec<(&'static Property, Value)> {
        self.values()
            .into_iter()
            .zip(before.values())
            .filter(|((_, now), (_, was))| now != was)
            .map(|(now, _)| now)
            .collect()
    }

    /// What `dictionary` (`a{sv}`) says, over `self`: each property it
    /// names taken from it, the rest kept -- a `GetAll`'s answer read over
    /// the default, a `PropertiesChanged`'s over what was known.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a value of another type than its property's, or a
    /// word the interface does not say.
    pub fn with(mut self, dictionary: &Array) -> Result<Self, Malformed> {
        let [brightness, display, battery, charging, on_battery, warning] =
            values(dictionary, &PROPERTIES)?;
        if let Some(value) = brightness.and_then(Value::int32) {
            self.brightness = percent(value);
        }
        if let Some(word) = display.and_then(Value::string) {
            self.display = Display::of_word(word).ok_or(Malformed::Word(DISPLAY.name()))?;
        }
        if let Some(value) = battery.and_then(Value::int32) {
            self.battery = percent(value);
        }
        if let Some(value) = charging.and_then(Value::boolean) {
            self.charging = value;
        }
        if let Some(value) = on_battery.and_then(Value::boolean) {
            self.on_battery = value;
        }
        if let Some(word) = warning.and_then(Value::string) {
            self.warning = Warning::of_word(word).ok_or(Malformed::Word(WARNING.name()))?;
        }
        Ok(self)
    }

    /// What the daemon published, as its answer to [`get_all`] says.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a refusal, a body of another signature than
    /// `a{sv}`, or a value [`Power::with`] refuses.
    pub fn read(answer: &Message) -> Result<Self, Malformed> {
        // The signature holds one dictionary.
        answer
            .returned("a{sv}")?
            .iter()
            .filter_map(Value::array)
            .try_fold(Self::default(), Self::with)
    }
}

/// The brightness asked one step up or down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Up: [`STEP_UP`].
    Up,
    /// Down: [`STEP_DOWN`].
    Down,
}

impl Step {
    /// Its method.
    #[must_use]
    pub const fn method(self) -> &'static Method {
        match self {
            Self::Up => &STEP_UP,
            Self::Down => &STEP_DOWN,
        }
    }
}

/// The call that asks for every value of the object.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn get_all() -> Result<Message, message::Error> {
    get_all_of(PATH, &DESCRIBED)
}

/// The call that asks the brightness one `step` up or down.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn step(step: Step) -> Result<Message, message::Error> {
    called(PATH, &DESCRIBED, step.method().name())
}

/// The brightness a step reached, as the daemon's answer says: `None`
/// where the machine has no backlight.
///
/// # Errors
///
/// [`Malformed`] for a refusal or a body of another signature than `i`.
pub fn stepped(answer: &Message) -> Result<Option<u8>, Malformed> {
    // The signature holds one int32.
    Ok(answer
        .returned("i")?
        .iter()
        .find_map(Value::int32)
        .and_then(percent))
}

/// The call that sets the brightness to `percent`.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn set_brightness(percent: u8) -> Result<Message, message::Error> {
    set_of(PATH, &DESCRIBED, &BRIGHTNESS, i32::from(percent).into())
}

/// The brightness a set of [`BRIGHTNESS`] to `value` asks for: `None`
/// for a value outside 0 to 100.
#[must_use]
pub fn asked_brightness(value: &Value) -> Option<u8> {
    value
        .int32()
        .and_then(|asked| u8::try_from(asked).ok())
        .filter(|asked| *asked <= 100)
}

#[cfg(test)]
mod tests {
    //! The object's values written and read back, and its calls as the
    //! daemon reads them.

    use std::num::NonZeroU32;

    use atomos_dbus::description::Object;
    use atomos_dbus::message::{Message, Unreturned};
    use atomos_dbus::value::{Array, Value};
    use proptest::prelude::*;

    use super::{
        BRIGHTNESS, DESCRIBED, Display, Power, Step, Warning, asked_brightness, get_all,
        set_brightness, step, stepped,
    };
    use crate::Malformed;

    fn power() -> impl Strategy<Value = Power> {
        (
            proptest::option::of(0_u8..=100),
            proptest::sample::select(Display::ALL.to_vec()),
            proptest::option::of(0_u8..=100),
            any::<bool>(),
            any::<bool>(),
            proptest::sample::select(Warning::ALL.to_vec()),
        )
            .prop_map(
                |(brightness, display, battery, charging, on_battery, warning)| Power {
                    brightness,
                    display,
                    battery,
                    charging,
                    on_battery,
                    warning,
                },
            )
    }

    /// The answer of `body` to `call`, sent as the bus hands it on.
    fn answered(call: &Message, body: Vec<Value>) -> Message {
        call.encode(NonZeroU32::MIN)
            .and_then(|bytes| Message::read(&bytes))
            .and_then(|sent| Message::method_return(&sent))
            .and_then(|answer| answer.with_body(body))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn the_description_is_the_daemon_s_object() {
        // Technique: example. Oracle: the D-Bus Specification's grammars,
        // held by atomos-dbus's description, and decision 0215's
        // interface.
        let object = Object::new(&[&DESCRIBED])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let document = object.document();
        for written in [
            "<interface name=\"de.ts13.atomos.SettingsDaemon.Power\">",
            "<property name=\"Brightness\" type=\"i\" access=\"readwrite\"/>",
            "<property name=\"Warning\" type=\"s\" access=\"read\"/>",
            "<method name=\"StepUp\">",
        ] {
            assert!(document.contains(written), "{document}");
        }
    }

    #[test]
    fn each_word_is_read_as_it_is_written() {
        // Technique: round trip. Oracle: the words decision 0215 names.
        for display in Display::ALL {
            assert_eq!(Display::of_word(display.word()), Some(display));
        }
        for warning in Warning::ALL {
            assert_eq!(Warning::of_word(warning.word()), Some(warning));
        }
        assert_eq!(Display::of_word("dim"), None);
        assert_eq!(Warning::of_word("empty"), None);
    }

    #[test]
    fn the_calls_name_the_daemon_and_a_step_reads_its_answer() {
        // Technique: example. Oracle: the description.
        let up = step(Step::Up).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            up.member().map(ToString::to_string).as_deref(),
            Some("StepUp")
        );
        assert_eq!(
            up.destination().map(ToString::to_string).as_deref(),
            Some("de.ts13.atomos.SettingsDaemon")
        );
        assert_eq!(
            stepped(&answered(&up, vec![Value::Int32(45)])),
            Ok(Some(45))
        );
        assert_eq!(stepped(&answered(&up, vec![Value::Int32(-1)])), Ok(None));
        assert_eq!(
            stepped(&answered(&up, vec![true.into()])),
            Err(Malformed::Answer(Unreturned::Body {
                expected: "i".to_owned()
            }))
        );
        let set =
            set_brightness(30).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let body = set.body().unwrap_or_default();
        assert_eq!(body.get(1).and_then(Value::string), Some(BRIGHTNESS.name()));
        assert_eq!(
            body.get(2)
                .and_then(Value::variant)
                .and_then(asked_brightness),
            Some(30)
        );
        assert_eq!(asked_brightness(&Value::Int32(101)), None);
        assert_eq!(asked_brightness(&Value::Int32(-1)), None);
    }

    #[test]
    fn a_word_the_interface_does_not_say_is_malformed() {
        // Technique: breaker. Oracle: the words of decision 0215.
        let asked = get_all().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let all = Array::variant_dictionary([("Display".to_owned(), "dim".into())]);
        assert_eq!(
            Power::read(&answered(&asked, vec![all.into()])),
            Err(Malformed::Word("Display"))
        );
        let mistyped = Array::variant_dictionary([("Charging".to_owned(), "yes".into())]);
        assert_eq!(
            Power::read(&answered(&asked, vec![mistyped.into()])),
            Err(Malformed::Property("Charging"))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: decision 0215. Technique: property. Oracle: invariant.
        ///
        /// Anything the daemon publishes is read as it was published,
        /// whole by `GetAll` and changed by `PropertiesChanged`'s values
        /// over what was known before.
        #[test]
        fn anything_published_is_read_as_it_was_published(before in power(), now in power()) {
            let asked = get_all().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            prop_assert_eq!(Power::read(&answered(&asked, vec![now.all().into()])), Ok(now));
            let changed = Array::variant_dictionary(
                now.changed_from(&before)
                    .into_iter()
                    .map(|(property, value)| (property.name().to_owned(), value)),
            );
            prop_assert_eq!(before.with(&changed), Ok(now));
            prop_assert_eq!(now.changed_from(&now), Vec::new());
            for (property, value) in now.values() {
                prop_assert_eq!(now.value(property), Some(value));
            }
        }
    }
}
