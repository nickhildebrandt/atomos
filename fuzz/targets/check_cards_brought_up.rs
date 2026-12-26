// SPDX-License-Identifier: Apache-2.0

//! What brings a network card up in a finished image, as the audit reads it
//! (§7: every parser boundary): a package's udev rules, its units and the
//! files of a bus's system services are read for what they start and run
//! (`atomos_engine::audit::every_card_waits_for_the_firewall`).
//! Whatever a package wrote there, the audit ends in a verdict -- never in a
//! panic, and never in a loop over links that point at each other.

use atomos_modulekit::rootfs::{Entry, Rootfs};

/// Where each part of the input is laid: a file of udev's rules, a unit
/// the image's links start, a file of a bus's system services, and a
/// template an instance of which the links start.
const PLACES: [&str; 4] = [
    "/usr/lib/udev/rules.d/80-cards.rules",
    "/usr/lib/systemd/system/cards.service",
    "/usr/share/dbus-1/system-services/org.example.Cards.service",
    "/usr/lib/systemd/system/cards@.service",
];

/// One run: the input split at its noughts into the four files of
/// [`PLACES`] -- where it has fewer parts, the last given for the rest --
/// laid in an image whose links start the unit and an instance of the
/// template, beside two aliases that point at each other and a file of
/// rules that is a link, and the audit asked: an instance's command that
/// names instances of its own without end ends too.
fn exercise(data: &[u8]) {
    let parts: Vec<&[u8]> = data.split(|byte| *byte == 0).collect();
    let mut image = Rootfs::new();
    for (at, place) in PLACES.iter().enumerate() {
        let part = parts
            .get(at)
            .or_else(|| parts.last())
            .copied()
            .unwrap_or_default();
        if image.put(place, Entry::file(part, 0o644)).is_err() {
            return;
        }
    }
    let linked = [
        (
            "/etc/systemd/system/multi-user.target.wants/cards.service",
            "/usr/lib/systemd/system/cards.service",
        ),
        (
            "/etc/systemd/system/multi-user.target.wants/cards@a.service",
            "/usr/lib/systemd/system/cards@.service",
        ),
        ("/etc/systemd/system/first.service", "second.service"),
        ("/etc/systemd/system/second.service", "first.service"),
        (
            "/etc/udev/rules.d/81-cards.rules",
            "../../../usr/lib/udev/rules.d/80-cards.rules",
        ),
    ];
    for (link, target) in linked {
        if image.link(link, target).is_err() {
            return;
        }
    }
    let _ = atomos_engine::audit::every_card_waits_for_the_firewall(&image);
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("check_cards_brought_up: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
