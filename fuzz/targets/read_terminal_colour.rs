// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-TERMINAL-2, REQ-TERMINAL-4. Technique: fuzz. Oracle:
//! round trip and invariant. The colours a program names in OSC 4, 5 and
//! 10 to 19 and in a terminal property (`atomos_terminal_emulator::colour`,
//! VTE 0.80.1's colour parser translated): read or refused, never a panic;
//! a colour read is reported as `rgb:` and reads back as itself; a colour
//! of the CSS and X11 forms holds components from 0 to 1, and its
//! hexadecimal form reads back as itself. Its seeds are VTE's color-test's
//! cases: `#` and its lengths, `rgb:` and `rgba:`, CSS's functions, and
//! the names of rgb.txt.
//!
//! Checksums: none.

use atomos_terminal_emulator::colour::{Rgb, parse_any, parse_css_like, parse_x11_like};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(rgb) = text.parse::<Rgb>() {
        assert_eq!(rgb.report().parse::<Rgb>(), Ok(rgb));
    }
    for colour in [parse_css_like(text), parse_x11_like(text), parse_any(text)]
        .into_iter()
        .flatten()
    {
        for component in [colour.red, colour.green, colour.blue, colour.alpha] {
            assert!((0.0..=1.0).contains(&component));
        }
        let hex = colour.hex(true);
        assert_eq!(parse_css_like(&hex).map(|again| again.hex(true)), Some(hex));
    }
}

fn main() {
    atomos_fuzz::run(exercise);
}
