// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-COMPOSITOR-19. Technique: property. Oracle: invariant.
//! The group `atomos-tablet-group` gives an input device, which udev
//! starts as root for every event device with a `phys` above it
//! (`atomos_drawing_tablets::group`, roadmap M22.705): the device's `phys`
//! and its kernel `PRODUCT` taken from the input -- the first byte the
//! length of the `PRODUCT`, its bytes next, the `phys` the rest -- and a
//! Wacom tablet beside it with the same `phys`, for an Express Key Remote
//! to be grouped with. `phys` is what a device's driver, or a program
//! writing a `uhid` or `uinput` device, chooses. What is checked:
//!
//! - a device with a `phys` is grouped, never a panic;
//! - the group is 1,023 bytes at most and holds no control byte and no
//!   DEL, so that it is one value of one line;
//! - what the program prints is `LIBINPUT_DEVICE_GROUP=`, the group and
//!   one line feed, its last byte.
//!
//! Checksums: none.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_drawing_tablets::database;
use atomos_drawing_tablets::group::{self, Devices};

/// The input's devices: the input device at `/d/a/input1`, its event device
/// beneath it, and a Wacom tablet at `/d/b/input2`.
struct Planted {
    /// The `phys` both input devices give.
    phys: Vec<u8>,
    /// The input device's `PRODUCT`.
    product: String,
}

/// The input device's path.
const INPUT: &str = "/d/a/input1";

/// The tablet's path.
const TABLET: &str = "/d/b/input2";

impl Devices for Planted {
    fn attribute(&self, device: &Path, name: &str) -> Option<Vec<u8>> {
        let holds = device == Path::new(INPUT) || device == Path::new(TABLET);
        (holds && name == "phys").then(|| self.phys.clone())
    }

    fn parent(&self, device: &Path) -> Option<PathBuf> {
        device
            .parent()
            .filter(|parent| parent.as_os_str().len() > 1)
            .map(Path::to_owned)
    }

    fn property(&self, device: &Path, name: &str) -> Option<String> {
        let properties: BTreeMap<&str, &str> = if device == Path::new(INPUT) {
            BTreeMap::from([("PRODUCT", self.product.as_str())])
        } else if device == Path::new(TABLET) {
            BTreeMap::from([("ID_VENDOR_ID", "056a"), ("ID_MODEL_ID", "00f4")])
        } else {
            BTreeMap::new()
        };
        properties.get(name).map(|value| (*value).to_owned())
    }

    fn inputs(&self) -> Vec<PathBuf> {
        vec![PathBuf::from(INPUT), PathBuf::from(TABLET)]
    }
}

/// One run: the first byte the `PRODUCT`'s length, then the `PRODUCT`,
/// then the `phys`.
fn exercise(data: &[u8]) {
    let Some((length, rest)) = data.split_first() else {
        return;
    };
    let (product, phys) = rest.split_at(usize::from(*length).min(rest.len()));
    let devices = Planted {
        phys: phys.to_owned(),
        product: String::from_utf8_lossy(product).into_owned(),
    };
    let event = Path::new(INPUT).join("event1");
    let found = group::group(&devices, database::carried(), &event)
        .expect("a device with a phys is grouped");
    assert!(found.len() <= 1023, "a group is 1,023 bytes at most");
    assert!(
        !found.iter().any(|byte| *byte < 0x20 || *byte == 0x7f),
        "a group holds no control byte"
    );
    let told = group::told(&found);
    assert!(
        told.starts_with(b"LIBINPUT_DEVICE_GROUP="),
        "the program prints udev's property"
    );
    assert_eq!(
        told.iter().position(|byte| *byte == b'\n'),
        Some(told.len() - 1),
        "on one line"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
