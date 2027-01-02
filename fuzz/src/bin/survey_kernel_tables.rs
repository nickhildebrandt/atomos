// SPDX-License-Identifier: Apache-2.0

//! The kernel's tables the hardware harness's `attack-surface` and idle
//! claims read (§7: every parser boundary; decision 0263, measurement
//! 0337), the first byte picking the reader: `/proc/net/{tcp,udp}` (the
//! sockets in a state, by whether they answer the loopback), `/proc/net/
//! unix` (the sockets accepting), and the DRM core's atomic state in
//! debugfs (each CRTC's `active=`).
//!
//! Each reads any bytes without a panic and the same each time; no table
//! yields more sockets than it has lines, and no state more CRTCs than it
//! has `active=` lines.
//!
//! Checksums: none.

use atomos_hardware_harness::claims::{idle, surface};

/// One run: read the input, and hold what reads to what it says.
fn exercise(data: &[u8]) {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let lines = text.lines().count();
    match pick % 3 {
        0 => {
            for state in ["0A", "07"] {
                let found = surface::sockets(text, state);
                assert!(found.len() <= lines);
                assert_eq!(found, surface::sockets(text, state));
            }
        }
        1 => {
            let accepting = surface::accepting(text);
            assert!(accepting <= lines);
        }
        _ => {
            let active = idle::crtcs_active(text);
            assert!(active.len() <= text.matches("active=").count());
            assert_eq!(active, idle::crtcs_active(text));
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
