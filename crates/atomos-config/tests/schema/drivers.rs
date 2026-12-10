// SPDX-License-Identifier: Apache-2.0

//! Which hardware a machine is said to have.

use atomos_config::read;

use super::expect_invalid_body;

#[test]
fn every_hardware_category_is_accepted_and_settled_into_one_order() {
    use atomos_config::schema::Driver;
    use atomos_config::schema::drivers::chosen;

    let config = read(
        "gw.yaml",
        "name: gw\ndrivers: [wifi, audio, nvidia_graphics, intel_graphics, amd_graphics]\n",
    )
    .expect("all five are categories");

    // Sorted, not as written: two files that name the same hardware in a
    // different order are the same build (§13).
    assert_eq!(
        chosen(&config.drivers),
        vec![
            Driver::AmdGraphics,
            Driver::IntelGraphics,
            Driver::NvidiaGraphics,
            Driver::Audio,
            Driver::Wifi,
        ]
    );
    assert!(chosen(&[]).is_empty(), "and a file that names none says so");
}

#[test]
fn a_hardware_category_named_twice_is_refused() {
    let error = expect_invalid_body("drivers: [audio, audio]\n");
    assert_eq!(error.field, "drivers");
    assert!(error.found.contains("audio"), "{}", error.found);
    assert!(
        error.remedy.contains("merged"),
        "and why it is worth saying rather than ignoring: {}",
        error.remedy
    );
}

#[test]
fn something_that_is_not_a_hardware_category_is_not_silently_ignored() {
    // The categories are deliberately coarse, so a chipset name is the mistake
    // somebody will make. It has to be a refusal: a list with an unknown word in
    // it that installed the rest would be a machine missing exactly the driver
    // its operator was thinking about.
    let error =
        read("gw.yaml", "name: gw\ndrivers: [radeon]\n").expect_err("a chipset is not a category");
    let said = error.to_string();
    assert!(
        said.contains("drivers") || said.contains("radeon"),
        "{said}"
    );
}

#[test]
fn the_three_graphics_vendors_and_nothing_else_need_a_graphics_stack() {
    use atomos_config::schema::Driver;
    for (driver, graphics) in [
        (Driver::AmdGraphics, true),
        (Driver::IntelGraphics, true),
        (Driver::NvidiaGraphics, true),
        (Driver::Audio, false),
        (Driver::Wifi, false),
    ] {
        assert_eq!(driver.is_graphics(), graphics, "{driver:?}");
    }
}
