// SPDX-License-Identifier: Apache-2.0

//! `wpa_supplicant`'s properties, as its `a{sv}` maps carry them -- a
//! property's whole set (`BSSAdded`, `GetAll`) or what changed of it
//! (`PropertiesChanged`) -- read into typed records: [`Interface::read`]
//! and [`Bss::read`], the readers the fuzz target
//! `read_supplicant_properties` feeds.
//!
//! **Typed, bounded, and strict about what is read.** A property atomos
//! reads is held to the type the D-Bus API documents (hostap 2.10,
//! `doc/dbus.doxygen`) and refused as a whole map where it is of another;
//! one it does not read is passed over, as a newer `wpa_supplicant` adds
//! some. An SSID is 32 bytes at most, a BSSID six, the information
//! elements [`LONGEST_ELEMENTS`] bytes, a list of BSSs [`MOST_BSSS`]
//! paths: what anyone in radio range shapes is bounded before it is kept.
//! An object path of `/` is `wpa_supplicant`'s "none".

use atomos_dbus::value::{Array, Value};

use crate::supplicant::elements::LONGEST_SSID;

/// The longest information elements a BSS is read with: a beacon's body is
/// 2,304 bytes at most (IEEE 802.11-2020, section 9.2.4.7), and
/// `wpa_supplicant` joins a probe response's elements to a beacon's.
pub const LONGEST_ELEMENTS: usize = 8 * 1024;

/// The most BSSs a list is read with: `wpa_supplicant` keeps 200 by default
/// (`bss_max_count`); a list longer than this many is no list it sends.
pub const MOST_BSSS: usize = 1024;

/// The longest text a property is read with.
pub const LONGEST_TEXT: usize = 256;

atomos_error::error! {
    /// Why a map was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// What should be a map of properties is not one.
        #[error("the properties are not a map of names to variants (a{{sv}})")]
        NotAMap,
        /// A property atomos reads is of another type than its API's.
        #[error("the property {key} is not {expected}")]
        Type {
            /// The property.
            key: &'static str,
            /// What it should be.
            expected: &'static str,
        },
        /// A property atomos reads holds a value outside its bounds.
        #[error("the property {key} is out of its bounds: {why}")]
        Bounds {
            /// The property.
            key: &'static str,
            /// What bound it breaks.
            why: &'static str,
        },
    }
}

/// An interface's state (`wpa_supplicant`'s `enum wpa_states`, lowercase on
/// the bus).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// Not associated, nor trying.
    Disconnected,
    /// No network enabled to try.
    Inactive,
    /// The interface is disabled: rfkill, or the card went.
    InterfaceDisabled,
    /// Looking for a network.
    Scanning,
    /// Authenticating with an access point: SAE's exchange happens here.
    Authenticating,
    /// Associating with an access point.
    Associating,
    /// Associated, keys not yet agreed.
    Associated,
    /// The four-way handshake: a pre-shared key is proved here.
    FourWayHandshake,
    /// The group key handshake.
    GroupHandshake,
    /// Joined: keys agreed, traffic may flow.
    Completed,
    /// A state `wpa_supplicant` has no name for.
    Unknown,
}

impl State {
    /// Every state.
    pub const ALL: [Self; 11] = [
        Self::Disconnected,
        Self::Inactive,
        Self::InterfaceDisabled,
        Self::Scanning,
        Self::Authenticating,
        Self::Associating,
        Self::Associated,
        Self::FourWayHandshake,
        Self::GroupHandshake,
        Self::Completed,
        Self::Unknown,
    ];

    /// The word `wpa_supplicant` says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Inactive => "inactive",
            Self::InterfaceDisabled => "interface_disabled",
            Self::Scanning => "scanning",
            Self::Authenticating => "authenticating",
            Self::Associating => "associating",
            Self::Associated => "associated",
            Self::FourWayHandshake => "4way_handshake",
            Self::GroupHandshake => "group_handshake",
            Self::Completed => "completed",
            Self::Unknown => "unknown",
        }
    }

    /// Whether the interface is trying to join or holds a network.
    #[must_use]
    pub const fn is_joining(self) -> bool {
        matches!(
            self,
            Self::Authenticating
                | Self::Associating
                | Self::Associated
                | Self::FourWayHandshake
                | Self::GroupHandshake
        )
    }
}

/// What a map says of an interface (`fi.w1.wpa_supplicant1.Interface`):
/// each property the map carries, and none of those it does not.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Interface {
    /// `State`.
    pub state: Option<State>,
    /// `CurrentBSS`: the BSS joined, `None` inside for none.
    pub current_bss: Option<Option<String>>,
    /// `CurrentAuthMode`: how the network joined authenticates, as
    /// `wpa_supplicant` names it (`SAE`, `WPA2-PSK`, `OWE`, `NONE`, ...).
    pub current_auth_mode: Option<String>,
    /// `DisconnectReason`: the IEEE 802.11 reason of the last
    /// disconnection, negative where this station chose it.
    pub disconnect_reason: Option<i32>,
    /// `AuthStatusCode`: the status of the last authentication refused.
    pub auth_status_code: Option<i32>,
    /// `BSSs`: the BSSs it knows.
    pub bsss: Option<Vec<String>>,
}

impl Interface {
    /// What `map` says of an interface.
    ///
    /// # Errors
    ///
    /// [`Error`] where `map` is no map, or a property atomos reads is of
    /// another type or out of its bounds.
    pub fn read(map: &Value) -> Result<Self, Error> {
        let mut interface = Self::default();
        for (key, value) in entries(map)? {
            match key {
                "State" => {
                    let word = text(value, "State")?;
                    interface.state = Some(
                        State::ALL
                            .into_iter()
                            .find(|state| state.word() == word)
                            .unwrap_or(State::Unknown),
                    );
                }
                "CurrentBSS" => interface.current_bss = Some(path(value, "CurrentBSS")?),
                "CurrentAuthMode" => {
                    interface.current_auth_mode = Some(text(value, "CurrentAuthMode")?.to_owned());
                }
                "DisconnectReason" => {
                    interface.disconnect_reason = Some(int32(value, "DisconnectReason")?);
                }
                "AuthStatusCode" => {
                    interface.auth_status_code = Some(int32(value, "AuthStatusCode")?);
                }
                "BSSs" => interface.bsss = Some(paths(value, "BSSs")?),
                _ => {}
            }
        }
        Ok(interface)
    }
}

/// What a map says of a BSS (`fi.w1.wpa_supplicant1.BSS`): each property
/// the map carries, and none of those it does not.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bss {
    /// `BSSID`.
    pub bssid: Option<[u8; 6]>,
    /// `SSID`, 32 bytes at most.
    pub ssid: Option<Vec<u8>>,
    /// `IEs`: its information elements, [`crate::supplicant::elements`]'s
    /// to read.
    pub elements: Option<Vec<u8>>,
    /// `Privacy`: whether it encrypts.
    pub privacy: Option<bool>,
    /// `Mode`: `infrastructure`, `ad-hoc` or `mesh`.
    pub mode: Option<String>,
    /// `Frequency`, in MHz.
    pub frequency: Option<u16>,
    /// `Signal`, in dBm.
    pub signal: Option<i16>,
}

impl Bss {
    /// What `map` says of a BSS.
    ///
    /// # Errors
    ///
    /// [`Error`] where `map` is no map, or a property atomos reads is of
    /// another type or out of its bounds.
    pub fn read(map: &Value) -> Result<Self, Error> {
        let mut bss = Self::default();
        for (key, value) in entries(map)? {
            match key {
                "BSSID" => {
                    let bytes = bytes(value, "BSSID")?;
                    bss.bssid = Some(bytes.try_into().map_err(|_| Error::Bounds {
                        key: "BSSID",
                        why: "a BSSID is six bytes",
                    })?);
                }
                "SSID" => {
                    let ssid = bytes(value, "SSID")?;
                    if ssid.len() > LONGEST_SSID {
                        return Err(Error::Bounds {
                            key: "SSID",
                            why: "an SSID is 32 bytes at most",
                        });
                    }
                    bss.ssid = Some(ssid);
                }
                "IEs" => {
                    let elements = bytes(value, "IEs")?;
                    if elements.len() > LONGEST_ELEMENTS {
                        return Err(Error::Bounds {
                            key: "IEs",
                            why: "longer than any beacon's elements",
                        });
                    }
                    bss.elements = Some(elements);
                }
                "Privacy" => bss.privacy = Some(truth(value, "Privacy")?),
                "Mode" => bss.mode = Some(text(value, "Mode")?.to_owned()),
                "Frequency" => match value {
                    Value::Uint16(frequency) => bss.frequency = Some(*frequency),
                    _ => {
                        return Err(Error::Type {
                            key: "Frequency",
                            expected: "a q",
                        });
                    }
                },
                "Signal" => match value {
                    Value::Int16(signal) => bss.signal = Some(*signal),
                    _ => {
                        return Err(Error::Type {
                            key: "Signal",
                            expected: "an n",
                        });
                    }
                },
                _ => {}
            }
        }
        Ok(bss)
    }
}

/// The entries of an `a{sv}`, each key with the value inside its variant.
fn entries(map: &Value) -> Result<Vec<(&str, &Value)>, Error> {
    let array = map.array().ok_or(Error::NotAMap)?;
    array
        .items()
        .iter()
        .map(|item| match item {
            Value::DictEntry(entry) => match (&entry.0, &entry.1) {
                (Value::String(key), Value::Variant(value)) => Ok((key.as_str(), &**value)),
                _ => Err(Error::NotAMap),
            },
            _ => Err(Error::NotAMap),
        })
        .collect()
}

/// A `s`, within [`LONGEST_TEXT`].
fn text<'a>(value: &'a Value, key: &'static str) -> Result<&'a str, Error> {
    let text = value.string().ok_or(Error::Type {
        key,
        expected: "an s",
    })?;
    if text.len() > LONGEST_TEXT {
        return Err(Error::Bounds {
            key,
            why: "longer than any word wpa_supplicant says",
        });
    }
    Ok(text)
}

/// A `b`.
fn truth(value: &Value, key: &'static str) -> Result<bool, Error> {
    value.boolean().ok_or(Error::Type {
        key,
        expected: "a b",
    })
}

/// An `i`.
fn int32(value: &Value, key: &'static str) -> Result<i32, Error> {
    match value {
        Value::Int32(number) => Ok(*number),
        _ => Err(Error::Type {
            key,
            expected: "an i",
        }),
    }
}

/// An `o`: `None` for `/`, `wpa_supplicant`'s none.
fn path(value: &Value, key: &'static str) -> Result<Option<String>, Error> {
    let path = value.object_path().ok_or(Error::Type {
        key,
        expected: "an o",
    })?;
    Ok((&**path != "/").then(|| path.to_string()))
}

/// An `ao`, [`MOST_BSSS`] paths at most.
fn paths(value: &Value, key: &'static str) -> Result<Vec<String>, Error> {
    let expected = Error::Type {
        key,
        expected: "an ao",
    };
    let items = value
        .array()
        .map(Array::items)
        .ok_or_else(|| expected.clone())?;
    if items.len() > MOST_BSSS {
        return Err(Error::Bounds {
            key,
            why: "longer than any list wpa_supplicant sends",
        });
    }
    items
        .iter()
        .map(|item| {
            item.object_path()
                .map(ToString::to_string)
                .ok_or_else(|| expected.clone())
        })
        .collect()
}

/// An `ay`.
fn bytes(value: &Value, key: &'static str) -> Result<Vec<u8>, Error> {
    let expected = Error::Type {
        key,
        expected: "an ay",
    };
    value
        .array()
        .ok_or_else(|| expected.clone())?
        .items()
        .iter()
        .map(|item| match item {
            Value::Byte(byte) => Ok(*byte),
            _ => Err(expected.clone()),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};

    use super::{Bss, Error, Interface, MOST_BSSS, State};

    /// An `a{sv}` of `entries`.
    fn map(entries: Vec<(&str, Value)>) -> Value {
        Value::Array(
            Array::dictionary(
                Type::String,
                Type::Variant,
                entries
                    .into_iter()
                    .map(|(key, value)| (key.into(), Value::Variant(Box::new(value))))
                    .collect(),
            )
            .unwrap(),
        )
    }

    fn bytes(bytes: &[u8]) -> Value {
        Value::Array(
            Array::new(Type::Byte, bytes.iter().copied().map(Value::Byte).collect()).unwrap(),
        )
    }

    fn path(path: &str) -> Value {
        Value::ObjectPath(ObjectPath::read(path).unwrap())
    }

    #[test]
    fn every_state_is_read_by_its_word_and_a_new_one_as_unknown() {
        for state in State::ALL {
            let read = Interface::read(&map(vec![("State", state.word().into())])).unwrap();
            assert_eq!(read.state, Some(state));
        }
        let read = Interface::read(&map(vec![("State", "dancing".into())])).unwrap();
        assert_eq!(read.state, Some(State::Unknown));
        let joining: Vec<State> = State::ALL
            .into_iter()
            .filter(|state| state.is_joining())
            .collect();
        assert_eq!(
            joining,
            [
                State::Authenticating,
                State::Associating,
                State::Associated,
                State::FourWayHandshake,
                State::GroupHandshake
            ]
        );
    }

    #[test]
    fn an_interface_s_properties_are_read_and_others_passed_over() {
        let read = Interface::read(&map(vec![
            ("Scanning", true.into()),
            (
                "CurrentBSS",
                path("/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/3"),
            ),
            ("CurrentNetwork", path("/")),
            ("CurrentAuthMode", "SAE".into()),
            ("DisconnectReason", Value::Int32(-15)),
            ("AuthStatusCode", Value::Int32(15)),
            ("AssocStatusCode", Value::Int32(30)),
            (
                "BSSs",
                Value::Array(Array::new(Type::ObjectPath, vec![path("/a"), path("/b")]).unwrap()),
            ),
            ("Ifname", "wlan0".into()),
        ]))
        .unwrap();
        assert_eq!(
            read,
            Interface {
                state: None,
                current_bss: Some(Some(
                    "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/3".to_owned()
                )),
                current_auth_mode: Some("SAE".to_owned()),
                disconnect_reason: Some(-15),
                auth_status_code: Some(15),
                bsss: Some(vec!["/a".to_owned(), "/b".to_owned()]),
            }
        );
    }

    #[test]
    fn a_bss_s_properties_are_read() {
        let read = Bss::read(&map(vec![
            ("BSSID", bytes(&[2, 0, 0, 0, 1, 0])),
            ("SSID", bytes(b"home")),
            ("IEs", bytes(&[0, 4, b'h', b'o', b'm', b'e'])),
            ("Privacy", true.into()),
            ("Mode", "infrastructure".into()),
            ("Frequency", Value::Uint16(2412)),
            ("Signal", Value::Int16(-40)),
            (
                "Rates",
                Value::Array(Array::new(Type::Uint32, vec![]).unwrap()),
            ),
        ]))
        .unwrap();
        assert_eq!(
            read,
            Bss {
                bssid: Some([2, 0, 0, 0, 1, 0]),
                ssid: Some(b"home".to_vec()),
                elements: Some(vec![0, 4, b'h', b'o', b'm', b'e']),
                privacy: Some(true),
                mode: Some("infrastructure".to_owned()),
                frequency: Some(2412),
                signal: Some(-40),
            }
        );
    }

    #[test]
    fn a_property_of_another_type_refuses_the_map_naming_it() {
        let cases = [
            (
                map(vec![("State", true.into())]),
                "the property State is not an s",
            ),
            (
                map(vec![("CurrentBSS", "/".into())]),
                "the property CurrentBSS is not an o",
            ),
            (
                map(vec![("CurrentAuthMode", Value::Int32(1))]),
                "the property CurrentAuthMode is not an s",
            ),
            (
                map(vec![("DisconnectReason", Value::Uint32(1))]),
                "the property DisconnectReason is not an i",
            ),
            (
                map(vec![("AuthStatusCode", Value::Uint32(1))]),
                "the property AuthStatusCode is not an i",
            ),
            (
                map(vec![("BSSs", "/".into())]),
                "the property BSSs is not an ao",
            ),
            (
                map(vec![(
                    "BSSs",
                    Value::Array(Array::new(Type::String, vec!["/".into()]).unwrap()),
                )]),
                "the property BSSs is not an ao",
            ),
        ];
        for (input, said) in cases {
            assert_eq!(Interface::read(&input).unwrap_err().to_string(), said);
        }
        let cases = [
            (
                map(vec![("BSSID", "x".into())]),
                "the property BSSID is not an ay",
            ),
            (
                map(vec![("SSID", bytes(&[1; 33]))]),
                "the property SSID is out of its bounds: an SSID is 32 bytes at most",
            ),
            (
                map(vec![("BSSID", bytes(&[1; 5]))]),
                "the property BSSID is out of its bounds: a BSSID is six bytes",
            ),
            (
                map(vec![("IEs", bytes(&vec![0; super::LONGEST_ELEMENTS + 1]))]),
                "the property IEs is out of its bounds: longer than any beacon's elements",
            ),
            (
                map(vec![(
                    "IEs",
                    Value::Array(Array::new(Type::Uint32, vec![Value::Uint32(1)]).unwrap()),
                )]),
                "the property IEs is not an ay",
            ),
            (
                map(vec![("Privacy", Value::Byte(1))]),
                "the property Privacy is not a b",
            ),
            (
                map(vec![("Mode", Value::Byte(1))]),
                "the property Mode is not an s",
            ),
            (
                map(vec![("Mode", "x".repeat(257).into())]),
                "the property Mode is out of its bounds: longer than any word wpa_supplicant says",
            ),
            (
                map(vec![("Frequency", Value::Uint32(2412))]),
                "the property Frequency is not a q",
            ),
            (
                map(vec![("Signal", Value::Int32(-40))]),
                "the property Signal is not an n",
            ),
        ];
        for (input, said) in cases {
            assert_eq!(Bss::read(&input).unwrap_err().to_string(), said);
        }
    }

    #[test]
    fn what_is_no_map_is_refused() {
        assert_eq!(Interface::read(&Value::Boolean(true)), Err(Error::NotAMap));
        let strings = Value::Array(Array::new(Type::String, vec!["a".into()]).unwrap());
        assert_eq!(Bss::read(&strings), Err(Error::NotAMap));
        let unvaried = Value::Array(
            Array::dictionary(
                Type::String,
                Type::Boolean,
                vec![("State".into(), true.into())],
            )
            .unwrap(),
        );
        assert_eq!(Interface::read(&unvaried), Err(Error::NotAMap));
    }

    #[test]
    fn lists_longer_than_wpa_supplicant_sends_are_refused() {
        let many =
            Value::Array(Array::new(Type::ObjectPath, vec![path("/a"); MOST_BSSS + 1]).unwrap());
        assert_eq!(
            Interface::read(&map(vec![("BSSs", many)]))
                .unwrap_err()
                .to_string(),
            "the property BSSs is out of its bounds: longer than any list wpa_supplicant sends"
        );
    }
}
