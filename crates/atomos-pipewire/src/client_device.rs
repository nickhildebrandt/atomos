// SPDX-License-Identifier: Apache-2.0

//! The exported device (`Spa:Pointer:Interface:Device`, SPA's version 0): a
//! device the client implements and exports to the daemon through its
//! `client-device` factory, as libpipewire's `pw_core_export` exports a
//! device of SPA's (`module-client-device/proxy-device.c`) -- the way a
//! session manager shows the daemon a device it keeps itself. The daemon
//! calls its methods ([`SpaDeviceMethod`], read as
//! [`crate::protocol::Event::DeviceCall`]) for every client that
//! enumerates or sets its parameters, and the client answers by its events
//! ([`SpaDeviceEvent`]) -- its information and its results.
//!
//! Both are read and written as `protocol-native.c` of the client device
//! module lays them out. The daemon registers the device at its first
//! information alone, and shows it as a
//! [`crate::protocol::Interface::Device`] whose global names the factory
//! and the client.

use crate::message::Message;
use crate::pod::{Object, Value};
use crate::properties::Properties;
use crate::protocol::{Error, Fields, ParamInfo, count, integer, message};

/// The version of the device the client exports, `SPA_VERSION_DEVICE`, as
/// libpipewire asks the factory for it.
pub const VERSION: i32 = 0;

/// The factory a device is exported through (`module-client-device.c`).
pub const FACTORY: &str = "client-device";

/// What the daemon calls of a device the client exports
/// (`spa_device_methods`), for a client that enumerates or sets its
/// parameters, or for itself. The daemon never sends `AddListener` (opcode
/// 0): it adds its listener on its side alone.
#[derive(Debug, Clone, PartialEq)]
pub enum SpaDeviceMethod {
    /// `Sync`: answered by [`SpaDeviceEvent::Done`] of `sequence` once
    /// every call before it is answered -- what the asking client waits
    /// for, its messages unread until then.
    Sync {
        /// What the answer names: the daemon's own message's sequence with
        /// SPA's asynchronous bit (`SPA_RESULT_RETURN_ASYNC`).
        sequence: i32,
    },
    /// `EnumParams`: the values of the parameter `id`, at most `count`
    /// (none: all) from `index` on, those `filter` leaves where one is
    /// given, each answered as a [`SpaDeviceEvent::Param`] of `sequence`.
    EnumParams {
        /// What each answer names.
        sequence: i32,
        /// The parameter (`enum spa_param_type`).
        id: u32,
        /// The first value.
        index: u32,
        /// How many at most: `u32::MAX` all, as the daemon hands on a
        /// client's count of none (`impl-device.c`).
        count: u32,
        /// A POD the values are filtered by, as the asking client gave it,
        /// or none.
        filter: Option<Value>,
    },
    /// `SetParam`: the parameter `id` set to `param`, as the asking client
    /// gave it.
    SetParam {
        /// The parameter (`enum spa_param_type`).
        id: u32,
        /// Its flags (`SPA_NODE_PARAM_FLAG_*`), none mostly.
        flags: u32,
        /// The value, an object of the parameter's type where the asking
        /// client kept the protocol.
        param: Value,
    },
}

/// The name of the method `opcode` the daemon calls of an exported device,
/// where it is one the daemon sends.
pub(crate) const fn method_name(opcode: u8) -> Option<&'static str> {
    Some(match opcode {
        1 => "Sync",
        2 => "EnumParams",
        3 => "SetParam",
        _ => return None,
    })
}

impl SpaDeviceMethod {
    /// The method of `opcode` read from `fields`, as `device_marshal_sync`,
    /// `device_marshal_enum_params` and `device_marshal_set_param` lay them
    /// out -- 1, 2 or 3, which [`method_name`] has let through alone.
    pub(crate) fn of(opcode: u8, fields: &mut Fields<'_>) -> Result<Self, Error> {
        Ok(match opcode {
            1 => Self::Sync {
                sequence: fields.int()?,
            },
            2 => Self::EnumParams {
                sequence: fields.int()?,
                id: fields.id()?,
                index: fields.word()?,
                count: fields.word()?,
                filter: match fields.value()? {
                    Value::None => None,
                    filter => Some(filter),
                },
            },
            // 3, the last of `spa_device_methods`.
            _ => Self::SetParam {
                id: fields.id()?,
                flags: fields.word()?,
                param: fields.value()?,
            },
        })
    }
}

/// A device's information the client exports (`struct spa_device_info`):
/// each part where it changed, as SPA's change mask says it. Its first
/// registers the device in the daemon, which shows its properties beside
/// those it was made with.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpaDeviceInfo {
    /// Its properties (`SPA_DEVICE_CHANGE_MASK_PROPS`), a key of no value
    /// written with an empty one, as SPA's builder writes a null string --
    /// the daemon refuses a dictionary's value that is none.
    pub properties: Option<Properties>,
    /// Its parameters and what may be done with each
    /// (`SPA_DEVICE_CHANGE_MASK_PARAMS`): a parameter whose flags changed
    /// -- SPA's devices turn `SPA_PARAM_INFO_SERIAL` -- is enumerated anew by
    /// every client that follows it.
    pub params: Option<Vec<ParamInfo>>,
}

/// What a device the client exports tells the daemon
/// (`spa_device_events`). The daemon reads nothing of a device's `Event`
/// and makes nothing of its `ObjectInfo` -- the protocol carries no
/// factory to make an object with (`impl-device.c`, `device_add_object`)
/// --, so neither is written.
#[derive(Debug, Clone, PartialEq)]
pub enum SpaDeviceEvent {
    /// `Info`.
    Info(SpaDeviceInfo),
    /// `Result` of no type: the call of `sequence` done -- a
    /// [`SpaDeviceMethod::Sync`]'s answer, which ends the asking client's
    /// wait.
    Done {
        /// The sync's sequence.
        sequence: i32,
    },
    /// `Result` of `SPA_RESULT_TYPE_DEVICE_PARAMS`: one value of the
    /// parameter `id` a [`SpaDeviceMethod::EnumParams`] of `sequence` asked
    /// for, which the daemon hands that client as its `Param`.
    Param {
        /// The enumeration's sequence.
        sequence: i32,
        /// The parameter (`enum spa_param_type`).
        id: u32,
        /// The value's index.
        index: u32,
        /// The index of the next value.
        next: u32,
        /// The value: an object, the one form the daemon reads.
        param: Object,
    },
}

/// `SPA_RESULT_TYPE_DEVICE_PARAMS`: a result that is a parameter's value.
const RESULT_PARAMS: u32 = 1;

/// `SPA_DEVICE_CHANGE_MASK_PROPS`.
const PROPERTIES_CHANGED: u64 = 1 << 1;

/// `SPA_DEVICE_CHANGE_MASK_PARAMS`.
const PARAMS_CHANGED: u64 = 1 << 2;

impl SpaDeviceEvent {
    /// The event as the message to the daemon's object `id` -- the
    /// device's proxy -- with `sequence`, laid out as `protocol-native.c`
    /// writes it: the information a struct within the payload's, its
    /// properties and parameters each a count and its pairs inline; a
    /// result its sequence, the outcome 0 a device of SPA's gives an
    /// answer, and its type, then what that type carries.
    #[must_use]
    pub fn message(&self, id: u32, sequence: u32) -> Message {
        let (opcode, fields) = match self {
            Self::Info(info) => (0, vec![information(info)]),
            Self::Done { sequence } => {
                (1, vec![Value::Int(*sequence), Value::Int(0), Value::Id(0)])
            }
            Self::Param {
                sequence,
                id,
                index,
                next,
                param,
            } => (
                1,
                vec![
                    Value::Int(*sequence),
                    Value::Int(0),
                    Value::Id(RESULT_PARAMS),
                    Value::Id(*id),
                    integer(*index),
                    integer(*next),
                    Value::Object(param.clone()),
                ],
            ),
        };
        message(id, opcode, sequence, fields)
    }
}

/// `info` as `device_marshal_info` lays it out: a struct of the change
/// mask, the flags (SPA defines none), the properties' count and each key
/// and value, then the parameters' count and each one's `Id` and `Int`
/// flags -- a part that did not change counted as none.
fn information(info: &SpaDeviceInfo) -> Value {
    let mut mask = 0;
    let mut fields = vec![Value::Long(0), Value::Long(0)];
    match &info.properties {
        Some(properties) => {
            mask |= PROPERTIES_CHANGED;
            fields.push(count(properties.len()));
            for (key, value) in properties.iter() {
                fields.push(Value::String(key.clone()));
                fields.push(Value::String(value.cloned().unwrap_or_default()));
            }
        }
        None => fields.push(Value::Int(0)),
    }
    match &info.params {
        Some(params) => {
            mask |= PARAMS_CHANGED;
            fields.push(count(params.len()));
            for param in params {
                fields.push(Value::Id(param.id));
                fields.push(integer(param.flags));
            }
        }
        None => fields.push(Value::Int(0)),
    }
    fields[0] = Value::Long(mask.cast_signed());
    Value::Struct(fields)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{FACTORY, SpaDeviceEvent, SpaDeviceInfo, SpaDeviceMethod, VERSION};
    use crate::message::{Footer, Message};
    use crate::pod::{Object, Property, Text, Value};
    use crate::properties::Properties;
    use crate::protocol::{CoreMethod, Error, Event, Interface, ParamInfo};

    /// The daemon's call `opcode` of `fields` to the exported device, its
    /// proxy 4, which the daemon shows as the global 40.
    fn called(opcode: u8, fields: Vec<Value>) -> Result<Event, Error> {
        let message = Message {
            id: 4,
            opcode,
            sequence: 0,
            descriptors: 0,
            payload: Value::Struct(fields),
            footer: Footer::default(),
        };
        Event::of(Interface::SpaDevice, 40, &message)
    }

    /// `word` as a `Text`.
    fn spelt(word: &str) -> Text {
        Text::new(word).expect("no NUL")
    }

    /// `word` as a `String`.
    fn string_of(word: &str) -> Value {
        Value::String(spelt(word))
    }

    /// An object of `SPA_TYPE_OBJECT_ParamProfile` for the parameter `id`,
    /// of the index `index`.
    fn profile(id: u32, index: i32) -> Object {
        Object {
            kind: 0x4_0007,
            id,
            properties: vec![Property {
                key: 1,
                flags: 0,
                value: Value::Int(index),
            }],
        }
    }

    /// The daemon's calls as `device_marshal_sync`, `_enum_params` and
    /// `_set_param` write them -- a sequence with SPA's asynchronous bit --
    /// and what each is read as.
    fn marshalled() -> Vec<(u8, Vec<Value>, SpaDeviceMethod)> {
        vec![
            (
                1,
                vec![Value::Int(0x4000_0011)],
                SpaDeviceMethod::Sync {
                    sequence: 0x4000_0011,
                },
            ),
            (
                2,
                vec![
                    Value::Int(0x4000_0010),
                    Value::Id(8),
                    Value::Int(0),
                    Value::Int(-1),
                    Value::None,
                ],
                SpaDeviceMethod::EnumParams {
                    sequence: 0x4000_0010,
                    id: 8,
                    index: 0,
                    count: u32::MAX,
                    filter: None,
                },
            ),
            (
                3,
                vec![Value::Id(9), Value::Int(0), Value::Object(profile(9, 2))],
                SpaDeviceMethod::SetParam {
                    id: 9,
                    flags: 0,
                    param: Value::Object(profile(9, 2)),
                },
            ),
        ]
    }

    /// Verifies: REQ-PIPEWIRE-20. Technique: partition. Oracle: specification.
    #[test]
    fn every_call_of_an_exported_device_reads_as_its_module_writes_it() {
        for (opcode, mut fields, method) in marshalled() {
            let expected = Event::DeviceCall { device: 40, method };
            assert_eq!(called(opcode, fields.clone()), Ok(expected.clone()));
            // Fields after those a call defines are passed over.
            fields.push(Value::Int(1));
            assert_eq!(called(opcode, fields), Ok(expected));
        }
    }

    /// Verifies: REQ-PIPEWIRE-20. Technique: partition. Oracle: specification.
    #[test]
    fn a_call_missing_its_last_field_or_with_one_of_another_type_is_refused() {
        for (opcode, fields, _) in marshalled() {
            let name = super::method_name(opcode).expect("a call");
            let refused = Err(Error::Shape {
                interface: "Spa:Pointer:Interface:Device",
                event: name,
            });
            let mut short = fields.clone();
            short.pop();
            assert_eq!(called(opcode, short), refused, "{name}");
            // A filter and a value are any POD.
            let any = match opcode {
                1 => None,
                2 => Some(4),
                _ => Some(2),
            };
            for at in (0..fields.len()).filter(|at| Some(*at) != any) {
                let mut wrong = fields.clone();
                wrong[at] = Value::Bitmap(Vec::new());
                assert_eq!(called(opcode, wrong), refused, "{name} field {at}");
            }
        }
    }

    /// Verifies: REQ-PIPEWIRE-20. Technique: exhaustive. Oracle: specification.
    #[test]
    fn a_call_the_daemon_never_sends_is_refused() {
        // `AddListener` (0), which the daemon adds on its side alone, and
        // every opcode past `SetParam`.
        for opcode in [0, 4, u8::MAX] {
            assert_eq!(
                called(opcode, vec![Value::Int(0)]),
                Err(Error::Opcode {
                    interface: "Spa:Pointer:Interface:Device",
                    opcode
                })
            );
        }
    }

    /// Verifies: REQ-PIPEWIRE-20. Technique: partition. Oracle: specification.
    #[test]
    fn an_enumeration_of_an_exported_device_carries_the_asking_client_s_filter() {
        let filter = Value::Object(profile(8, 1));
        assert_eq!(
            called(
                2,
                vec![
                    Value::Int(0x4000_0002),
                    Value::Id(8),
                    Value::Int(3),
                    Value::Int(1),
                    filter.clone(),
                ],
            ),
            Ok(Event::DeviceCall {
                device: 40,
                method: SpaDeviceMethod::EnumParams {
                    sequence: 0x4000_0002,
                    id: 8,
                    index: 3,
                    count: 1,
                    filter: Some(filter),
                },
            })
        );
    }

    /// The fields of `message`'s payload.
    fn carried(message: &Message) -> Vec<Value> {
        match &message.payload {
            Value::Struct(fields) => fields.clone(),
            other => panic!("{other:?}"),
        }
    }

    /// Verifies: REQ-PIPEWIRE-20. Technique: partition. Oracle: specification.
    #[test]
    fn a_device_is_exported_as_pw_core_export_asks_the_client_device_factory_for_it() {
        assert_eq!(Interface::SpaDevice.version(), VERSION);
        assert_eq!(VERSION, 0, "SPA_VERSION_DEVICE");
        for interface in Interface::ALL
            .into_iter()
            .filter(|interface| *interface != Interface::SpaDevice)
        {
            assert_eq!(interface.version(), 3, "{interface:?}");
        }
        let made = CoreMethod::CreateObject {
            factory: spelt(FACTORY),
            interface: Interface::SpaDevice,
            properties: Properties::default(),
            new_id: 4,
        }
        .message(2);
        assert_eq!((made.id, made.opcode), (0, 6));
        assert_eq!(
            carried(&made),
            vec![
                string_of("client-device"),
                string_of("Spa:Pointer:Interface:Device"),
                Value::Int(0),
                Value::Struct(vec![Value::Int(0)]),
                Value::Int(4)
            ]
        );
    }

    /// The opcode and fields `event` is written with to the proxy 4, with
    /// the sequence 7.
    fn answered(event: &SpaDeviceEvent) -> (u8, Vec<Value>) {
        let message = event.message(4, 7);
        assert_eq!((message.id, message.sequence), (4, 7));
        (message.opcode, carried(&message))
    }

    /// Verifies: REQ-PIPEWIRE-20. Technique: partition. Oracle: specification.
    #[test]
    fn an_exported_device_s_information_is_written_as_its_module_writes_it() {
        // Two properties and two parameters.
        let info = SpaDeviceInfo {
            properties: Some(
                Properties::default()
                    .with(spelt("device.name"), spelt("alsa_card.0"))
                    .with(spelt("device.nick"), spelt("HDA")),
            ),
            params: Some(vec![
                ParamInfo { id: 8, flags: 2 },
                ParamInfo { id: 9, flags: 7 },
            ]),
        };
        assert_eq!(
            answered(&SpaDeviceEvent::Info(info)),
            (
                0,
                vec![Value::Struct(vec![
                    Value::Long(0b110),
                    Value::Long(0),
                    Value::Int(2),
                    string_of("device.name"),
                    string_of("alsa_card.0"),
                    string_of("device.nick"),
                    string_of("HDA"),
                    Value::Int(2),
                    Value::Id(8),
                    Value::Int(2),
                    Value::Id(9),
                    Value::Int(7),
                ])]
            )
        );
        // A key of no value, written empty as SPA's builder writes a null
        // string.
        let unvalued = Properties::try_from(&Value::Struct(vec![
            Value::Int(1),
            string_of("device.bus"),
            Value::None,
        ]))
        .expect("a dictionary");
        assert_eq!(
            answered(&SpaDeviceEvent::Info(SpaDeviceInfo {
                properties: Some(unvalued),
                params: None,
            })),
            (
                0,
                vec![Value::Struct(vec![
                    Value::Long(0b010),
                    Value::Long(0),
                    Value::Int(1),
                    string_of("device.bus"),
                    string_of(""),
                    Value::Int(0),
                ])]
            )
        );
        assert_eq!(
            answered(&SpaDeviceEvent::Info(SpaDeviceInfo::default())),
            (
                0,
                vec![Value::Struct(vec![
                    Value::Long(0),
                    Value::Long(0),
                    Value::Int(0),
                    Value::Int(0),
                ])]
            )
        );
    }

    /// Verifies: REQ-PIPEWIRE-20. Technique: partition. Oracle: specification.
    #[test]
    fn an_exported_device_s_results_are_written_as_its_module_writes_them() {
        assert_eq!(
            answered(&SpaDeviceEvent::Done {
                sequence: 0x4000_0011
            }),
            (
                1,
                vec![Value::Int(0x4000_0011), Value::Int(0), Value::Id(0)]
            )
        );
        assert_eq!(
            answered(&SpaDeviceEvent::Param {
                sequence: 0x4000_0010,
                id: 8,
                index: 1,
                next: 2,
                param: profile(8, 1),
            }),
            (
                1,
                vec![
                    Value::Int(0x4000_0010),
                    Value::Int(0),
                    Value::Id(1),
                    Value::Id(8),
                    Value::Int(1),
                    Value::Int(2),
                    Value::Object(profile(8, 1)),
                ]
            )
        );
    }

    /// What the daemon reads of a device's information: its change mask,
    /// kept to the parts SPA defines, its properties and its parameters.
    type Read = (u64, Vec<(Text, Text)>, Vec<(u32, i32)>);

    /// A device's information as the daemon reads it
    /// (`device_demarshal_info`, `protocol-native.c` of the client device
    /// module, transcribed): its change mask; its properties' count and
    /// each key and value, both strings; its parameters' count and each
    /// `Id` and `Int`.
    fn daemon_reads(payload: &Value) -> Option<Read> {
        let Value::Struct(outer) = payload else {
            return None;
        };
        let [Value::Struct(fields)] = outer.as_slice() else {
            return None;
        };
        let mut rest = fields.iter();
        let (Some(Value::Long(mask)), Some(Value::Long(_flags)), Some(Value::Int(items))) =
            (rest.next(), rest.next(), rest.next())
        else {
            return None;
        };
        let mut properties = Vec::new();
        for _ in 0..*items {
            match (rest.next(), rest.next()) {
                (Some(Value::String(key)), Some(Value::String(value))) => {
                    properties.push((key.clone(), value.clone()));
                }
                _ => return None,
            }
        }
        let Some(Value::Int(params)) = rest.next() else {
            return None;
        };
        let mut infos = Vec::new();
        for _ in 0..*params {
            match (rest.next(), rest.next()) {
                (Some(Value::Id(id)), Some(Value::Int(flags))) => infos.push((*id, *flags)),
                _ => return None,
            }
        }
        Some((mask.cast_unsigned() & 0b111, properties, infos))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PIPEWIRE-20. Technique: property. Oracle: relation.
        #[test]
        fn any_exported_information_is_what_the_daemon_reads_of_it(
            items in proptest::option::of(proptest::collection::vec(
                ("[a-z.]{1,12}", proptest::option::of("[ -~]{0,12}")),
                0..6,
            )),
            params in proptest::option::of(proptest::collection::vec(
                (any::<u32>(), any::<u32>()),
                0..6,
            )),
        ) {
            let properties = items.as_ref().map(|items| {
                let mut fields = vec![Value::Int(i32::try_from(items.len()).expect("few"))];
                for (key, value) in items {
                    fields.push(string_of(key));
                    fields.push(value.as_deref().map_or(Value::None, string_of));
                }
                Properties::try_from(&Value::Struct(fields)).expect("a dictionary")
            });
            let params = params.map(|params| {
                params
                    .into_iter()
                    .map(|(id, flags)| ParamInfo { id, flags })
                    .collect::<Vec<_>>()
            });
            let info = SpaDeviceInfo { properties, params };
            let message = SpaDeviceEvent::Info(info.clone()).message(4, 0);
            let bytes = message.encode().expect("short");
            let again = crate::message::read(&bytes).expect("read");
            let (mask, read_properties, read_params) =
                daemon_reads(&again.payload).expect("the daemon reads it");
            prop_assert_eq!(mask & 0b010 != 0, info.properties.is_some());
            prop_assert_eq!(mask & 0b100 != 0, info.params.is_some());
            let expected_properties: Vec<(Text, Text)> = info
                .properties
                .iter()
                .flat_map(Properties::iter)
                .map(|(key, value)| (key.clone(), value.cloned().unwrap_or_default()))
                .collect();
            prop_assert_eq!(read_properties, expected_properties);
            let expected_params: Vec<(u32, i32)> = info
                .params
                .iter()
                .flatten()
                .map(|param| (param.id, param.flags.cast_signed()))
                .collect();
            prop_assert_eq!(read_params, expected_params);
        }
    }
}
