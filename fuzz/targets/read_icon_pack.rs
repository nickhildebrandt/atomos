// SPDX-License-Identifier: GPL-3.0-or-later AND LGPL-3.0-only

//! An icon pack read by `atomos-icon-pack` (decision 0393; CONTRIBUTING.md
//! §7: every parser boundary): its names, its outlines and its pictures.
//! The pack an application reads is compiled into it, yet its reader is
//! bounded as a reader of bytes from anyone is. What is checked, and
//! nothing more:
//!
//! - the bytes are a pack or refused, never a panic;
//! - a pack read holds no more icons, layers, segments or pictures than
//!   its bounds, its names in their order;
//! - every name the pack holds is found by its lookup: as itself, or as
//!   its variant for the direction asked for, which GTK takes first;
//! - a pack whose pictures inflate is written again, and read back as
//!   itself.
//!
//! Checksums: none.

use atomos_icon_pack::{
    Direction, Found, Icon, MOST_ICONS, MOST_LAYERS, MOST_PICTURES, MOST_SEGMENTS, Request,
    UNSCALED, read, write,
};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(pack) = read(data) else {
        return;
    };
    assert!(pack.len() <= MOST_ICONS);
    let names: Vec<&str> = pack.names().collect();
    assert!(names.windows(2).all(|pair| pair[0] < pair[1]));
    for name in &names {
        let request = Request {
            name,
            size: 16,
            scale: UNSCALED,
            direction: Direction::LeftToRight,
        };
        let found = pack.lookup(&request).expect("a name the pack holds");
        assert!(
            found.name() == *name || found.name() == format!("{name}-ltr"),
            "{name} found as {}",
            found.name()
        );
        if let Found::Symbolic { icon, .. } = found {
            for layer in icon.layers() {
                assert!(layer.segments.count() <= MOST_SEGMENTS);
            }
        }
    }
    let Ok(owned) = pack.owned() else {
        return;
    };
    for icon in owned.icons.values() {
        match icon {
            Icon::Symbolic(symbolic) => assert!(symbolic.layers.len() <= MOST_LAYERS),
            Icon::Colour(pictures) => assert!(pictures.len() <= MOST_PICTURES),
        }
    }
    let written = write(&owned).expect("a pack read is written");
    let again = read(&written).expect("a pack written is read");
    assert_eq!(again.owned().expect("its pictures inflate"), owned);
}

fn main() {
    atomos_fuzz::run(exercise);
}
