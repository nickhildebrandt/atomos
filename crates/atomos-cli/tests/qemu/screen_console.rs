// SPDX-License-Identifier: Apache-2.0

//! A machine whose console is its screen, booted again and again
//! (measurement 0349): when systemd starts and reaches `sysinit.target`
//! and `multi-user.target`, read over SSH once the machine answers -- the
//! time the kernel's and systemd's lines on a screen cost a boot -- and two
//! such runs, each an arm of the measurement, compared.
//!
//! The arms differ by what a test image's command line ends with
//! (`crates/atomos-engine/src/deliver.rs`, `TEST_FITTING`) and by the
//! screen's size, which no configuration sets (decision 0102): each arm is
//! a tree of its own, as the record says, run with this test, its boots
//! written where `ATOMOS_MEASUREMENT_ROWS` names; the comparison reads two
//! such files.

use std::time::Duration;

use atomos_qemu::machine::Display;
use atomos_testkit::contention::{Contention, percent};
use atomos_testkit::qemu::{self, Machine, Machines, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance;
use crate::acceptance::boot_phases::{
    ScreenBoot, screen_boot_row, screen_boots_of, screens_compared,
};
use crate::acceptance::building::started_from;
use crate::acceptance::desktop::its_hardware;
use crate::acceptance::pooled::as_root;
use crate::desktop_session::QUIET_PRESSURE;

/// Where the boots of a run are written, a row each
/// ([`screen_boot_row`]), where it is set.
const ROWS: &str = "ATOMOS_MEASUREMENT_ROWS";

/// The rows of the arm compared against, and of the arm compared.
const BASE: &str = "ATOMOS_MEASUREMENT_BASE";
const OTHER: &str = "ATOMOS_MEASUREMENT_OTHER";

/// How many machines each run starts, each the first time and again.
const MACHINES: usize = 36;

/// What a machine is asked once it answers: to wait for
/// `multi-user.target`, then systemd's start and the two targets' times.
const STAMPS: &str = "systemd-run --wait --quiet -p After=multi-user.target true; \
     systemctl show --property=UserspaceTimestampMonotonic; \
     systemctl show --property=ActiveEnterTimestampMonotonic sysinit.target | sed s/^/sysinit/; \
     systemctl show --property=ActiveEnterTimestampMonotonic multi-user.target | sed s/^/multiuser/; \
     cat /sys/class/graphics/fb0/virtual_size; cat /proc/cmdline";

/// Technique: scenario. Oracle: observation.
#[test]
#[ignore = "a measurement: run it with --ignored when what a screen's console costs a boot is in question, once for each arm of measurement 0349 in a tree of its own, on a build VM reserved for it, never the release lane's"]
fn the_boot_s_time_on_a_screen_console() {
    // Measurement 0349: the bounded fixture without a session, on a virtio
    // GPU, booted on MACHINES machines the first time and again; each
    // boot's points said as they are read, and written where ROWS names.
    // One at a time, each powered off before the next starts: the desktop's
    // hardware on a virtio GPU.
    let _machines = qemu::declared(Machines::of(
        1,
        acceptance::desktop::MEMORY,
        Display::VirtioVga,
    ));
    let at = workspace();
    let key = at.join("key");
    let made = atomos_testkit::run::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "screen@test", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen starts");
    assert!(made.success(), "ssh-keygen made the key");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let configuration = acceptance::vm::changed_in_its_project(
        &at,
        acceptance::login::BOUNDED_CONFIGURATION,
        |fixture| {
            crate::common::fixtures::edited(&fixture, acceptance::login::EXAMPLE_KEY, public.trim())
        },
    );
    acceptance::building::signing_keys(&at.join("keys"));
    acceptance::building::built(&at, &configuration.display().to_string(), true, None);
    acceptance::building::its_raw_disk(&at);
    let root = at.join("keys/ssh-root");
    let mut rows = String::new();
    for number in 1..=MACHINES {
        let one = at.join(format!("machine-{number}"));
        std::fs::create_dir(&one).expect("the machine's directory");
        std::fs::copy(started_from(&at), started_from(&one)).expect("its disk copied");
        for first in [true, false] {
            let (mut machine, port) = acceptance::kept::with_ssh_forwarded(|network| {
                Machine::start(
                    &acceptance::building::enrolled_firmware(&at.join("keys"), &one),
                    &one,
                    &atomos_qemu::machine::Machine {
                        disks: vec![atomos_testkit::qemu::booted_from(&started_from(&one))],
                        ports: vec![atomos_testkit::qemu::asked(&one)],
                        display: Display::OF_A_MACHINE,
                        ..its_hardware(&one, network)
                    },
                )
            });
            let _keys = acceptance::kept::host_keys_at(
                &machine,
                port,
                "ssh-ed25519",
                Timeout::Boot.duration(),
            );
            let met = Contention::now();
            let said = as_root(port, &root, STAMPS);
            let stamp = |name: &str| {
                said.lines()
                    .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
                    .and_then(|micros| micros.trim().parse::<u64>().ok())
                    .map_or_else(
                        || panic!("no {name} in what the machine said:\n{said}"),
                        Duration::from_micros,
                    )
            };
            let boot = ScreenBoot {
                first,
                pressure: met
                    .processors
                    .map_or(f64::NAN, |processors| percent(processors.avg10)),
                points: [
                    stamp("UserspaceTimestampMonotonic"),
                    stamp("sysinitActiveEnterTimestampMonotonic"),
                    stamp("multiuserActiveEnterTimestampMonotonic"),
                ],
            };
            let row = screen_boot_row(&boot);
            println!("machine {number}: {row}; the load it met: {met}\n{said}");
            rows.push_str(&row);
            rows.push('\n');
            machine
                .power_off(Timeout::Boot.duration())
                .unwrap_or_else(|why| panic!("{why}"));
        }
        std::fs::remove_dir_all(&one).expect("the machine's directory removed");
    }
    if let Some(path) = std::env::var_os(ROWS) {
        std::fs::write(&path, &rows).expect("the rows written where ATOMOS_MEASUREMENT_ROWS names");
    }
    let boots = screen_boots_of(&rows);
    assert_eq!(boots.len(), 2 * MACHINES, "every boot a row");
}

/// Technique: scenario. Oracle: observation.
#[test]
#[ignore = "a measurement: run it with --ignored when two arms of measurement 0349's screen console have run, ATOMOS_MEASUREMENT_BASE and ATOMOS_MEASUREMENT_OTHER naming their rows"]
fn two_arms_of_the_boot_on_a_screen_console_compared() {
    // Measurement 0349: the other arm's boots against the base's, every
    // point, start and host, by the difference of their medians and its
    // interval (`acceptance::boot_phases::shift_of_medians`).
    let read = |variable: &str| {
        let path = std::env::var_os(variable)
            .unwrap_or_else(|| panic!("{variable} names no file of an arm's rows"));
        screen_boots_of(&std::fs::read_to_string(&path).expect("the arm's rows"))
    };
    let (base, other) = (read(BASE), read(OTHER));
    assert!(!base.is_empty() && !other.is_empty(), "each arm has boots");
    println!(
        "{} boots of the other arm against {} of the base, on a quiet host its processors \
         wanted less than {QUIET_PRESSURE} % of the last 10 s:\n{}",
        other.len(),
        base.len(),
        screens_compared(&base, &other, QUIET_PRESSURE)
    );
}
