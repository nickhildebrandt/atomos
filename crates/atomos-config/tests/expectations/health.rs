// SPDX-License-Identifier: Apache-2.0

//! The hardware's health: a sensor past its marks.

use atomos_config::expectations::{Check, derive};

use super::{check_of, config};

#[test]
fn a_sensor_past_a_critical_mark_breaks_the_claim_and_one_past_a_high_mark_does_not() {
    // The claim's own script, over a tree laid out as the kernel's `hwmon`:
    // a memory module's latched high-mark alarm is the journal's warning and
    // holds; a fan's alarm, or a temperature at its critical mark, does not.
    let Check::CommandSucceeds { argv } = check_of(
        &derive(&config("name: plain\n")),
        "health:sensors_within_limits",
    ) else {
        panic!("a script");
    };
    let held = |tree: &[(&str, &str)]| {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-claim-hwmon-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the call's own");
        let root = temporary.path().join("hwmon");
        for (path, value) in tree {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
            std::fs::write(&file, format!("{value}\n")).expect("written");
        }
        let script = argv[2].replace("/sys/class/hwmon", &root.display().to_string());
        let status = std::process::Command::new(&argv[0])
            .args([&argv[1], &script])
            .status()
            .expect("sh runs");
        status.success()
    };
    assert!(held(&[]), "no sensors, nothing past");
    assert!(held(&[
        ("hwmon0/temp1_input", "34750"),
        ("hwmon0/temp1_crit", "85000"),
        ("hwmon0/temp1_max_alarm", "1"),
    ]));
    assert!(!held(&[("hwmon1/fan1_alarm", "1")]));
    assert!(!held(&[
        ("hwmon2/temp1_input", "95000"),
        ("hwmon2/temp1_crit", "90000"),
    ]));
}
