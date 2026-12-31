// SPDX-License-Identifier: MIT OR Apache-2.0

//! The reader held to the kernel's rule over any bytes (§7): a name it
//! takes is one the kernel names a card by as it is, said back unchanged;
//! a refusal names what refused it.

use atomos_interface_name::{Error, FIELD, InterfaceName};
use proptest::prelude::{any, prop_assert, prop_assert_eq, prop_oneof, proptest};
use proptest::strategy::Strategy as _;

#[path = "common/kernel.rs"]
mod kernel;

/// Any bytes; printable text, where most names are; numbers; and the
/// words the kernel reserves, with their neighbours.
fn bytes() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..=18),
        "[ -~]{0,17}".prop_map(String::into_bytes),
        "[0-9a-fA-FxXoObB+-]{1,6}".prop_map(String::into_bytes),
        proptest::sample::select(vec![
            ".", "..", "...", "all", "ALL", "all0", "default", "defaults"
        ])
        .prop_map(|word| word.as_bytes().to_vec()),
    ]
}

/// Whether a name may hold `byte` (systemd.link(5)).
fn admitted(byte: u8) -> bool {
    (b'!'..=b'~').contains(&byte) && !b"/:%".contains(&byte)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NET-868, REQ-NET-869. Technique: property over any
    /// bytes. Oracle: the kernel's rule (`tests/common/kernel.rs`, held to
    /// the kernel by `tests/kernel.rs`).
    #[test]
    fn a_name_taken_is_one_the_kernel_takes_said_back_as_it_was_given(bytes in bytes()) {
        let Ok(name) = InterfaceName::read(&bytes) else {
            return Ok(());
        };
        prop_assert!(kernel::takes(&bytes), "{bytes:?}");
        prop_assert_eq!(name.as_bytes(), &bytes[..]);
        prop_assert_eq!(name.to_string().into_bytes(), bytes.clone());
        prop_assert_eq!(name.as_str().parse::<InterfaceName>(), Ok(name.clone()));
        let field = name.field();
        prop_assert_eq!(&field[..bytes.len()], &bytes[..]);
        prop_assert!(field[bytes.len()..].iter().all(|&byte| byte == 0));
        prop_assert!(bytes.len() < FIELD);
    }

    /// Verifies: REQ-NET-868. Technique: property over any bytes. Oracle:
    /// specification (each refusal's meaning).
    #[test]
    fn a_refusal_names_what_refused_it(bytes in bytes()) {
        let Err(refusal) = InterfaceName::read(&bytes) else {
            return Ok(());
        };
        match refusal {
            Error::Empty => prop_assert!(bytes.is_empty()),
            Error::Long { length } => {
                prop_assert_eq!(length, bytes.len());
                prop_assert!(length > InterfaceName::LONGEST);
            }
            Error::Byte { byte, offset } => {
                prop_assert!((1..=InterfaceName::LONGEST).contains(&bytes.len()));
                prop_assert_eq!(bytes.get(offset), Some(&byte));
                prop_assert!(!admitted(byte));
                prop_assert!(bytes[..offset].iter().all(|&before| admitted(before)));
            }
            Error::Reserved { word } => prop_assert_eq!(word.as_bytes(), &bytes[..]),
            Error::Number => {
                prop_assert!(bytes.iter().all(|&byte| admitted(byte)));
                prop_assert!(bytes.iter().any(u8::is_ascii_digit));
                prop_assert!(
                    bytes
                        .iter()
                        .all(|&byte| byte.is_ascii_hexdigit() || b"+-xXoObB".contains(&byte))
                );
            }
        }
    }

    /// Verifies: REQ-NET-868. Technique: metamorphic: a letter put before a
    /// number. Oracle: specification (a number is digits behind a sign or a
    /// base's prefix, which no letter begins).
    #[test]
    fn a_number_with_a_letter_before_it_is_a_name(bytes in "[0-9a-fA-FxXoObB+-]{1,6}") {
        if InterfaceName::read(bytes.as_bytes()) == Err(Error::Number) {
            let named = format!("n{bytes}");
            prop_assert_eq!(
                InterfaceName::read(named.as_bytes()).map(|name| name.to_string()),
                Ok(named.clone())
            );
        }
    }
}
