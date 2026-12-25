// SPDX-License-Identifier: Apache-2.0

//! The model held to any machine BlueZ may describe, and to any message:
//! what is written as BlueZ's API writes it is read back as it was, in
//! whatever order the objects and their properties come, and no message
//! makes the reader panic.

mod common;

use std::collections::BTreeMap;

use atomos_bluetooth::model::{ADAPTER, BATTERY, DEVICE, Device, Objects, shown};
use atomos_dbus::message::Message;
use atomos_dbus::specified::OBJECT_MANAGER;
use atomos_dbus::value::Value;
use proptest::prelude::*;

use common::values::{interfaces, managed, path, properties};

/// A device of an adapter, as BlueZ may hold it.
fn device(index: usize) -> impl Strategy<Value = Device> {
    (
        proptest::option::of("[ -~]{0,30}"),
        "[ -~]{0,30}",
        proptest::option::of("[a-z-]{1,20}"),
        proptest::array::uniform5(any::<bool>()),
        proptest::option::of(any::<i16>()),
        proptest::option::of(0_u8..=100),
    )
        .prop_map(move |(name, alias, icon, flags, rssi, battery)| Device {
            path: path(&format!("/org/bluez/hci0/dev_00_00_00_00_00_{index:02X}")),
            adapter: path("/org/bluez/hci0"),
            address: format!("00:00:00:00:00:{index:02X}"),
            name,
            alias,
            icon,
            paired: flags[0],
            bonded: flags[1],
            trusted: flags[2],
            blocked: flags[3],
            connected: flags[4],
            rssi,
            battery,
        })
}

/// The interfaces BlueZ writes of `device`, the charge first where
/// `charge_first`.
fn written(device: &Device, charge_first: bool) -> Value {
    let mut of = vec![
        (
            "Adapter".to_owned(),
            Value::ObjectPath(device.adapter.clone()),
        ),
        ("Address".to_owned(), Value::from(device.address.as_str())),
        ("Alias".to_owned(), Value::from(device.alias.as_str())),
        ("Paired".to_owned(), Value::from(device.paired)),
        ("Bonded".to_owned(), Value::from(device.bonded)),
        ("Trusted".to_owned(), Value::from(device.trusted)),
        ("Blocked".to_owned(), Value::from(device.blocked)),
        ("Connected".to_owned(), Value::from(device.connected)),
    ];
    of.extend(
        device
            .name
            .as_deref()
            .map(|name| ("Name".to_owned(), Value::from(name))),
    );
    of.extend(
        device
            .icon
            .as_deref()
            .map(|icon| ("Icon".to_owned(), Value::from(icon))),
    );
    of.extend(
        device
            .rssi
            .map(|rssi| ("RSSI".to_owned(), Value::Int16(rssi))),
    );
    let mut held = vec![(DEVICE.word().to_owned(), properties(of))];
    if let Some(battery) = device.battery {
        let charge = (
            BATTERY.word().to_owned(),
            properties(vec![("Percentage".to_owned(), Value::Byte(battery))]),
        );
        if charge_first {
            held.insert(0, charge);
        } else {
            held.push(charge);
        }
    }
    interfaces(held)
}

fn answer(body: Value) -> Message {
    Message::signal("/", OBJECT_MANAGER, "Answer")
        .and_then(|message| message.with_body(vec![body]))
        .expect("a message")
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn what_bluez_writes_is_read_back_whatever_its_order(
        devices in proptest::collection::vec(0_usize..64, 0..8)
            .prop_flat_map(|indices| {
                let unique: std::collections::BTreeSet<usize> = indices.into_iter().collect();
                unique.into_iter().map(device).collect::<Vec<_>>()
            }),
        charge_first in any::<bool>(),
        reversed in any::<bool>(),
    ) {
        let adapter = interfaces(vec![(
            ADAPTER.word().to_owned(),
            properties(vec![
                ("Address".to_owned(), Value::from("00:00:00:00:00:FF")),
                ("Powered".to_owned(), Value::from(true)),
            ]),
        )]);
        let mut objects = vec![(path("/org/bluez/hci0"), adapter)];
        objects.extend(
            devices
                .iter()
                .map(|device| (device.path.clone(), written(device, charge_first))),
        );
        if reversed {
            objects.reverse();
        }
        let read = Objects::of(&answer(managed(objects))).expect("read");
        let expected: BTreeMap<_, _> = devices
            .iter()
            .map(|device| (device.path.clone(), device.clone()))
            .collect();
        prop_assert_eq!(read.devices, expected);
        prop_assert_eq!(read.adapters.len(), 1);
    }

    #[test]
    fn no_message_makes_the_reader_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(message) = Message::read(&bytes) {
            let _ = Objects::of(&message);
            let _ = Objects::default().changed(&message);
        }
    }

    #[test]
    fn a_label_is_never_longer_than_a_name_and_carries_no_control(characters in proptest::collection::vec(any::<char>(), 0..300)) {
        let mut device = Device {
            path: path("/org/bluez/hci0/dev_00_00_00_00_00_00"),
            adapter: path("/org/bluez/hci0"),
            address: "00:00:00:00:00:00".to_owned(),
            name: None,
            alias: characters.into_iter().collect(),
            icon: None,
            paired: false,
            bonded: false,
            trusted: false,
            blocked: false,
            connected: false,
            rssi: None,
            battery: None,
        };
        for hidden in ['\u{202E}', '\u{200B}', '\u{2028}', '\u{FEFF}', '\u{E0041}'] {
            device.alias.push(hidden);
        }
        let label = device.label();
        prop_assert!(label.len() <= 248);
        let hiding = |character: char| {
            character.is_control()
                || matches!(character, '\u{202E}' | '\u{200B}' | '\u{2028}' | '\u{FEFF}' | '\u{E0041}')
        };
        let hidden = label.chars().any(hiding);
        prop_assert!(!hidden, "a control, format or separator character in {:?}", label);
        prop_assert!(label.chars().all(shown), "a character the label leaves out in {:?}", label);
    }
}
