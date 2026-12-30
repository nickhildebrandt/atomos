// SPDX-License-Identifier: GPL-3.0-or-later

//! The monitors the tests plug in: a laptop's panel and monitors on a desk,
//! each with its identity and what the compositor knows of it.

#![allow(
    dead_code,
    reason = "each test file uses a part of what is shared, and some all of it"
)]

use std::sync::LazyLock;

use atomos_display_scale::Scale;
use atomos_monitor::arrangement::Rectangle;
use atomos_monitor::layout::{Facts, Known, Layouts};
use atomos_monitor::set::{Recognised, Set, recognise};
use atomos_monitor::{Candidate, Identity};
use proptest::prelude::{Strategy, prop};

/// A monitor as the device shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plugged {
    /// Who it is.
    pub(crate) identity: Identity,
    /// What the compositor knows of it.
    pub(crate) facts: Facts,
}

/// A progressive mode of `width` by `height` at `hertz`.
pub(crate) fn mode(width: u16, height: u16, hertz: u32, preferred: bool) -> Candidate {
    Candidate {
        size: (width, height),
        refresh_millihertz: hertz * 1000,
        preferred,
        interlaced: false,
    }
}

/// The laptop's own 14-inch panel, 1920x1200, on `eDP-1`.
pub(crate) fn panel() -> Plugged {
    Plugged {
        identity: Identity {
            connector: String::from("eDP-1"),
            manufacturer: Some(String::from("BOE")),
            product: Some(0x0a3e),
            serial: None,
        },
        facts: Facts {
            connector: String::from("eDP-1"),
            built_in: true,
            modes: vec![mode(1920, 1200, 60, true), mode(1280, 800, 60, false)],
            preferred: None,
            size_millimetres: Some((302, 189)),
        },
    }
}

/// A 27-inch monitor of `product` on `connector`, 2560x1440, serial
/// `serial` where it gives one.
pub(crate) fn desk(connector: &str, product: u16, serial: Option<&str>) -> Plugged {
    Plugged {
        identity: Identity {
            connector: connector.to_owned(),
            manufacturer: Some(String::from("DEL")),
            product: Some(product),
            serial: serial.map(str::to_owned),
        },
        facts: Facts {
            connector: connector.to_owned(),
            built_in: false,
            modes: vec![
                mode(2560, 1440, 60, true),
                mode(1920, 1080, 60, false),
                mode(1280, 720, 60, false),
            ],
            preferred: None,
            size_millimetres: Some((597, 336)),
        },
    }
}

/// A television on `connector` that offers 1920x1080 interlaced alone,
/// at 60 Hz.
pub(crate) fn television(connector: &str) -> Plugged {
    Plugged {
        identity: Identity {
            connector: connector.to_owned(),
            manufacturer: Some(String::from("SAM")),
            product: Some(0x0c4d),
            serial: None,
        },
        facts: Facts {
            connector: connector.to_owned(),
            built_in: false,
            modes: vec![Candidate {
                interlaced: true,
                ..mode(1920, 1080, 60, true)
            }],
            preferred: None,
            size_millimetres: Some((1210, 680)),
        },
    }
}

/// The set `plugged` make, and the facts of each of its monitors in the
/// set's order.
pub(crate) fn recognised(plugged: &[Plugged]) -> (Recognised, Vec<Facts>) {
    let identities: Vec<Identity> = plugged.iter().map(|one| one.identity.clone()).collect();
    let recognised = recognise(&identities).expect("connectors apart");
    let mut facts = vec![panel().facts; recognised.set.len()];
    for (key, one) in recognised.keys.iter().zip(plugged) {
        if let Some(place) = recognised.set.position(key) {
            facts[place] = one.facts.clone();
        }
    }
    (recognised, facts)
}

/// The place in its set of the monitor on `connector` among `plugged`, as
/// `recognised` recognised them.
pub(crate) fn place_of(recognised: &Recognised, plugged: &[Plugged], connector: &str) -> usize {
    plugged
        .iter()
        .position(|one| one.identity.connector == connector)
        .and_then(|index| recognised.set.position(&recognised.keys[index]))
        .expect("a monitor plugged on the connector")
}

/// Holds `written` to the golden file `tests/golden/<name>`, by the one
/// compare-or-bless (section 5d rule 32).
pub(crate) fn held_to_golden(written: &[u8], name: &str) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    atomos_testkit::golden::held(path, written);
}

/// The layouts of a machine that remembers nothing.
static NOTHING: LazyLock<Layouts> = LazyLock::new(Layouts::default);

/// What is known where a person whose layouts are `layouts` is in front of
/// a machine that remembers nothing.
pub(crate) fn own(layouts: &Layouts) -> Known<'_> {
    Known {
        person: layouts,
        machine: &NOTHING,
    }
}

/// The scale of `hundred_twentieths`, one the crate allows.
pub(crate) fn scale(hundred_twentieths: u32) -> Scale {
    Scale::from_120ths(hundred_twentieths).expect("a scale")
}

/// The rectangle at `x`, `y` of `width` by `height`.
pub(crate) const fn area(x: i32, y: i32, width: u32, height: u32) -> Rectangle {
    Rectangle {
        x,
        y,
        width,
        height,
    }
}

/// Any set of one to four monitors on `DP-<n>`: makers, products and
/// serials from a few, or none, so that twins and monitors without EDID
/// come up, every text one the EDID could give.
pub(crate) fn any_set() -> impl Strategy<Value = Set> {
    let monitor = (
        prop::option::of("[A-Z]{3}"),
        prop::option::of(0_u16..3),
        prop::option::of("[ -~]{1,8}"),
    );
    prop::collection::vec(monitor, 1..=4).prop_map(|monitors| {
        let identities: Vec<Identity> = monitors
            .into_iter()
            .enumerate()
            .map(|(place, (manufacturer, product, serial))| Identity {
                connector: format!("DP-{place}"),
                manufacturer,
                product,
                serial,
            })
            .collect();
        recognise(&identities).expect("connectors apart").set
    })
}
