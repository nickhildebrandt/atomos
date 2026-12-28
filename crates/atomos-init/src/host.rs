// SPDX-License-Identifier: Apache-2.0

//! What a machine is called, from its machine ID, before systemd starts --
//! the same at every boot, as the ID is kept on the ESP: a class's device's
//! host name (Q-273), the class's name with a `?` for each digit the device
//! fills from its machine ID, as the build writes it.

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

#[cfg(test)]
mod tests {
    use super::filled;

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
}
