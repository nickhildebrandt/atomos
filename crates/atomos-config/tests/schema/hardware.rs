// SPDX-License-Identifier: Apache-2.0

//! Which hardware a machine is said to have.

use crate::common::projects::{alone, on};
use crate::common::refusals::expect_invalid;

#[test]
fn every_hardware_category_is_accepted_and_settled_into_one_order() {
    use atomos_config::schema::hardware::{Hardware, chosen};

    let config = on(
        "sites:\n  - name: here\n    timezone: Europe/Vienna\n",
        "hardware: [wifi, audio, intel_graphics, amd_graphics]\n",
    )
    .expect("all four are categories");

    // Sorted, not as written: two files that name the same hardware in a
    // different order are the same build (§13).
    assert_eq!(
        chosen(&config.hardware),
        vec![
            Hardware::AmdGraphics,
            Hardware::IntelGraphics,
            Hardware::Audio,
            Hardware::Wifi,
        ]
    );
    assert!(chosen(&[]).is_empty(), "and a file that names none says so");
}

#[test]
fn a_hardware_category_named_twice_is_refused() {
    let error = expect_invalid("hardware: [audio, audio]\n");
    assert_eq!(error.field, "hardware");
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
    let error = alone("hardware: [radeon]\n").expect_err("a chipset is not a category");
    // Said at its place, with the categories there are; the word is a
    // value, and not repeated (decision 0126).
    let said = error.to_string();
    assert!(
        said.contains(":1:12:")
            && said.contains("amd_graphics, intel_graphics, audio, wifi")
            && !said.contains("radeon"),
        "{said}"
    );
}

#[test]
fn the_two_graphics_vendors_and_nothing_else_need_a_graphics_stack() {
    use atomos_config::schema::hardware::Hardware;
    for (driver, graphics) in [
        (Hardware::AmdGraphics, true),
        (Hardware::IntelGraphics, true),
        (Hardware::Audio, false),
        (Hardware::Wifi, false),
    ] {
        assert_eq!(driver.is_graphics(), graphics, "{driver:?}");
    }
}

#[test]
fn nvidia_graphics_is_refused_at_its_word_naming_the_decision() {
    // atomos 1.0 supports no NVIDIA graphics (decision 0407): the word is
    // no category, refused where it is written with why, and nothing is
    // read in its place.
    let error =
        alone("hardware: [audio, nvidia_graphics]\n").expect_err("NVIDIA graphics are no category");
    let said = error.to_string();
    assert!(
        said.contains(":1:19:")
            && said.contains("atomos 1.0 supports no NVIDIA graphics (decision 0407)")
            && said.contains("`intel_graphics` or `amd_graphics`"),
        "{said}"
    );
}

#[test]
fn bluetooth_is_refused_at_its_word_naming_the_decision() {
    // atomos 1.0 has no Bluetooth (decision 0406): the word is no
    // category, refused where it is written with why, and nothing is read
    // in its place.
    let error = alone("hardware: [audio, bluetooth]\n").expect_err("Bluetooth is no category");
    let said = error.to_string();
    assert!(
        said.contains(":1:19:")
            && said.contains("atomos 1.0 has no Bluetooth (decision 0406)")
            && said.contains("keeps its Wi-Fi under `wifi`"),
        "{said}"
    );
}

#[test]
fn every_category_reads_back_from_its_word_in_its_order() {
    use atomos_config::schema::hardware::Hardware;
    let mut sorted = Hardware::ALL;
    sorted.sort();
    assert_eq!(
        sorted,
        Hardware::ALL,
        "the order declared is the order of all"
    );
    for hardware in Hardware::ALL {
        let config = on(
            "sites:\n  - name: here\n    timezone: Europe/Vienna\n",
            &format!("hardware: [{}]\n", hardware.word()),
        )
        .unwrap_or_else(|error| panic!("{}: {}", hardware.word(), atomos_error::said(&error)));
        assert_eq!(
            atomos_config::schema::hardware::chosen(&config.hardware),
            [hardware]
        );
    }
}
