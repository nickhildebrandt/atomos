// SPDX-License-Identifier: Apache-2.0

//! What a PPPoE server -- the provider's, or anybody on the segment -- sends
//! a machine that dials out (§7: every parser boundary; M0.17): an Ethernet
//! frame, a discovery packet and its tags, a PPP control packet and its
//! options, a PAP request. Each reading ends in what it read or in nothing.

use atomos_pppoe::frame;

/// One run: every reader, on the same bytes, and each on what the one
/// outside it read.
fn exercise(data: &[u8]) {
    if let Some((_, _, payload)) = frame::ethernet(data) {
        let _ = frame::pppoe(payload);
        if let Some((_, _, ppp)) = frame::header(payload) {
            if let Some((_, _, _, body)) = frame::control(ppp) {
                let _ = frame::options(body);
                let _ = frame::pap(body);
            }
        }
    }
    let _ = frame::pppoe(data);
    let _ = frame::control(data);
    let _ = frame::options(data);
    let _ = frame::pap(data);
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
        eprintln!("read_pppoe_frame: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
