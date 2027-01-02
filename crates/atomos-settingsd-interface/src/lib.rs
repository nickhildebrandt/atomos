// SPDX-License-Identifier: Apache-2.0

//! What the settings daemon and those who read and write it speak on the
//! session bus (decision 0215): its name, [`NAME`], and its two objects,
//! each described once ([`atomos_dbus::description`]) -- the daemon serves
//! them from these descriptions, and the shell's quick settings, the
//! brightness keys and Settings read and write them by them, never by a
//! copy of their names (CONTRIBUTING §5d rule 4):
//!
//! - [`power`]: `de.ts13.atomos.SettingsDaemon.Power`, the panel's
//!   brightness, what the idle policy made of the display, and the
//!   batteries' charge;
//! - [`sound`]: `de.ts13.atomos.SettingsDaemon.Sound`, each direction's
//!   level, muting, default device and the devices to choose from.
//!
//! Each object's values are written and read as one record
//! ([`power::Power`], [`sound::Sound`]), so that what the daemon publishes
//! and what a reader takes of it are one type; the calls that set and step
//! them are made here, for any transport that carries atomos-dbus's
//! messages.
//!
//! ```
//! use atomos_settingsd_interface::power::Power;
//!
//! let published = Power {
//!     brightness: Some(40),
//!     ..Power::default()
//! };
//! // What a reader takes of every value the daemon answers `GetAll` with.
//! assert_eq!(Power::default().with(&published.all())?, published);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod power;
pub mod sound;

use atomos_dbus::description::{Interface, Property};
use atomos_dbus::message::{self, Message, Unreturned};
use atomos_dbus::signature::Signature;
use atomos_dbus::specified::PROPERTIES;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::ReverseDomainName;

/// The daemon's name on the session bus, in atomos's namespace (decision
/// 0319).
pub const NAME: ReverseDomainName = atomos_namespace::name!("SettingsDaemon");

/// Why an answer, or a value in it, is not what the interface says.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// The answer is a refusal, no answer, or not of its signature.
    #[error(transparent)]
    Answer(#[from] Unreturned),
    /// A property is of another type than its description's.
    #[error("the property {0} is of another type than its description's")]
    Property(&'static str),
    /// A property's word is none the interface says.
    #[error("the property {0} says a word the interface does not")]
    Word(&'static str),
}

/// `Properties.GetAll` of `interface` at `path`, to the daemon.
fn get_all_of(path: &str, interface: &Interface) -> Result<Message, message::Error> {
    Message::method_call(path, "GetAll")?
        .with_interface(PROPERTIES)?
        .with_destination(NAME.word())?
        .with_body(vec![interface.name().word().into()])
}

/// `Properties.Set` of `property` of `interface` at `path` to `value`, to
/// the daemon.
fn set_of(
    path: &str,
    interface: &Interface,
    property: &Property,
    value: Value,
) -> Result<Message, message::Error> {
    Message::method_call(path, "Set")?
        .with_interface(PROPERTIES)?
        .with_destination(NAME.word())?
        .with_body(vec![
            interface.name().word().into(),
            property.name().into(),
            Value::Variant(Box::new(value)),
        ])
}

/// A call of `interface`'s own method `method` at `path`, taking nothing,
/// to the daemon.
fn called(path: &str, interface: &Interface, method: &str) -> Result<Message, message::Error> {
    Message::method_call(path, method)?
        .with_interface(interface.name())?
        .with_destination(NAME.word())
}

/// The values of `properties` a dictionary of properties (`a{sv}`), as a
/// `GetAll` answers it or a `PropertiesChanged` carries it, gives: each
/// unwrapped of its variant and of its description's type, `None` for one
/// it does not name; a value of another type is malformed. A name the
/// dictionary has beside them is passed over, as a reader of an
/// interface that grew passes it over.
///
/// # Errors
///
/// [`Malformed::Property`] for a value of another type than its
/// property's.
pub fn values<'a, const N: usize>(
    dictionary: &'a Array,
    properties: &[&'static Property; N],
) -> Result<[Option<&'a Value>; N], Malformed> {
    let mut found = [None; N];
    for (slot, property) in found.iter_mut().zip(properties) {
        let Some(value) = dictionary.entry(property.name()).and_then(Value::variant) else {
            continue;
        };
        let typed =
            Signature::single(property.signature()).is_ok_and(|wanted| wanted == value.type_of());
        if !typed {
            return Err(Malformed::Property(property.name()));
        }
        *slot = Some(value);
    }
    Ok(found)
}

/// The dictionary of every value of `entries`, each in a variant, as
/// `GetAll` answers it.
fn dictionary<'a>(entries: impl IntoIterator<Item = (&'a Property, Value)>) -> Array {
    Array::variant_dictionary(
        entries
            .into_iter()
            .map(|(property, value)| (property.name().to_owned(), value)),
    )
}

/// The percent of the published `value` (`Brightness`, `Battery`,
/// `OutputVolume`, `InputVolume`): the value where it is one from 0 to
/// 100, `None` for the -1 the daemon publishes where there is none -- no
/// backlight, no battery, no device -- as GNOME says it, and for any other
/// value, which no daemon of the interface's publishes and a reader shows
/// as none.
#[must_use]
pub fn percent(value: i32) -> Option<u8> {
    u8::try_from(value).ok().filter(|percent| *percent <= 100)
}

/// The value `percent` is published as: -1 for none.
#[must_use]
pub fn published(percent: Option<u8>) -> i32 {
    percent.map_or(-1, i32::from)
}

#[cfg(test)]
mod tests {
    //! The percent as the daemon publishes it and its readers read it.

    use proptest::prelude::*;

    use super::{percent, published};

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: decision 0215. Technique: property. Oracle: GNOME's -1
        /// for a brightness without a backlight.
        ///
        /// Any percent and none is read as it was published, and a value
        /// no daemon publishes is read as none.
        #[test]
        fn any_percent_is_read_as_it_was_published(
            shown in proptest::option::of(0_u8..=100),
            other in any::<i32>(),
        ) {
            prop_assert_eq!(percent(published(shown)), shown);
            let read = percent(other);
            prop_assert_eq!(read.is_some(), (0..=100).contains(&other));
            prop_assert_eq!(read.map(i32::from), (0..=100).contains(&other).then_some(other));
        }
    }
}
