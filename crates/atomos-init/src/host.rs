// SPDX-License-Identifier: Apache-2.0

//! What a machine is called, from its machine ID, before systemd starts --
//! the same at every boot, as the ID is kept on the ESP:
//!
//! - a class's device's host name (Q-273): the class's name with a `?` for
//!   each digit the device fills from its machine ID, as the build writes it;
//! - its host ID (decision 0054): the four bytes of `/etc/hostid`, which
//!   OpenZFS writes into every pool it imports and holds the next import to,
//!   so that a pool another machine has in use is not taken from it. A root
//!   in memory would otherwise have none, or another at every boot, and its
//!   own pools would look like another machine's.

/// Whether the host name the build wrote is a class's, with digits for each
/// device to fill: a single machine's is its own already.
#[must_use]
pub fn to_fill(written: &str) -> bool {
    written.contains('?')
}

/// The host name the build wrote, `template`, with each `?` filled with the
/// next digit of the machine ID `id`: none where it is not [`to_fill`].
#[must_use]
pub fn filled(template: &str, id: &str) -> Option<String> {
    if !to_fill(template) {
        return None;
    }
    let mut digits = id.chars();
    Some(
        template
            .chars()
            .map(|written| match written {
                // An ID is thirty-two digits, and a template eight: one too
                // short to fill it is no ID `machine-id(5)` takes.
                '?' => digits.next().unwrap_or('0'),
                kept => kept,
            })
            .collect(),
    )
}

/// The machine's host ID, out of its machine ID `id`: the last eight of its
/// thirty-two digits, or of the four groups of eight the last that is not
/// all noughts -- a host ID of nought is none to OpenZFS. The last, because
/// in an ID made as systemd makes one, a version 4 UUID, those are random
/// throughout, and none of them is among the first digits a class's host name
/// shows ([`filled`]). None where `id` is not an ID `machine-id(5)` takes.
#[must_use]
pub fn hostid(id: &str) -> Option<u32> {
    let valid = id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !valid {
        return None;
    }
    id.as_bytes()
        .rchunks(8)
        .filter_map(|group| std::str::from_utf8(group).ok())
        .filter_map(|group| u32::from_str_radix(group, 16).ok())
        .find(|group| *group != 0)
}

/// `/etc/hostid` holding `hostid`: four bytes in the machine's own order, as
/// `sethostid(3)` writes it and `gethostid(3)` and OpenZFS read it.
#[must_use]
pub fn hostid_file(hostid: u32) -> [u8; 4] {
    hostid.to_ne_bytes()
}

#[cfg(test)]
mod tests {
    use proptest::strategy::Strategy as _;

    use super::{filled, hostid, hostid_file};

    const ID: &str = "4f1c2a9be07d4c56a1b2c3d4e5f60718";

    /// Verifies: REQ-BOOT-78. Technique: partition. Oracle: specification.
    #[test]
    fn a_class_s_name_is_filled_with_the_first_digits_of_the_machine_s_id() {
        assert_eq!(
            filled("kiosk-????????", ID).as_deref(),
            Some("kiosk-4f1c2a9b")
        );
        // Wherever the marks are, in order.
        assert_eq!(filled("?-hall-??", ID).as_deref(), Some("4-hall-f1"));
    }

    /// Verifies: REQ-BOOT-78. Technique: partition. Oracle: specification.
    #[test]
    fn a_single_machine_s_name_is_its_own() {
        assert!(!super::to_fill("gw01"));
        assert_eq!(filled("gw01", ID), None);
    }

    #[test]
    fn an_id_too_short_to_fill_the_name_fills_the_rest_with_noughts() {
        assert_eq!(filled("kiosk-????", "ab").as_deref(), Some("kiosk-ab00"));
    }

    /// Verifies: REQ-BOOT-79. Technique: partition. Oracle: specification.
    #[test]
    fn the_host_id_is_the_last_eight_digits_of_the_machine_s_id() {
        assert_eq!(hostid(ID), Some(0xe5f6_0718));
        // Written as gethostid(3) reads it, in the machine's own order.
        assert_eq!(hostid_file(0xe5f6_0718), 0xe5f6_0718_u32.to_ne_bytes());
    }

    /// Verifies: REQ-BOOT-79. Technique: partition. Oracle: specification.
    #[test]
    fn a_host_id_of_nought_is_never_given_and_the_group_before_is_taken() {
        assert_eq!(
            hostid("4f1c2a9be07d4c56a1b2c3d400000000"),
            Some(0xa1b2_c3d4)
        );
        assert_eq!(hostid("00000001000000000000000000000000"), Some(1));
        // All noughts is no machine ID, and gives no host ID.
        assert_eq!(hostid("00000000000000000000000000000000"), None);
    }

    /// Verifies: REQ-BOOT-75, REQ-BOOT-79. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn what_is_no_machine_id_gives_no_host_id() {
        for id in [
            "",
            "4f1c2a9be07d4c56a1b2c3d4e5f6071",
            "4f1c2a9be07d4c56a1b2c3d4e5f607189",
            "4F1C2A9BE07D4C56A1B2C3D4E5F60718",
            "4f1c2a9be07d4c56a1b2c3d4e5f6071g",
            "4f1c2a9b-e07d-4c56-a1b2-c3d4e5f6",
        ] {
            assert_eq!(hostid(id), None, "{id:?}");
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BOOT-79. Technique: property. Oracle: invariant.
        ///
        /// Every machine ID gives one host ID, never nought, the same each
        /// time -- and the file says it back.
        #[test]
        fn every_machine_id_gives_one_host_id_that_is_never_nought(
            id in "[0-9a-f]{32}".prop_filter("not all noughts", |id| id.bytes().any(|byte| byte != b'0'))
        ) {
            let given = hostid(&id).expect("a host ID");
            proptest::prop_assert_ne!(given, 0);
            proptest::prop_assert_eq!(hostid(&id), Some(given));
            proptest::prop_assert_eq!(u32::from_ne_bytes(hostid_file(given)), given);
            let digits = format!("{given:08x}");
            proptest::prop_assert!(id.contains(&digits));
        }
    }
}
