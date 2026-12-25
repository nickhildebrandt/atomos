// SPDX-License-Identifier: Apache-2.0

//! A SPIFFE ID as atomos-pki reads one (§7: every parser boundary; decision
//! 0346): a workload's X.509-SVID names it, and a verification holds a leaf
//! to it. What reads is said back byte for byte -- an ID is compared so
//! (SPIFFE ID, 2.4) -- its trust domain and path are the text's own halves,
//! and it reads again as itself.

use atomos_pki::spiffe::SpiffeId;

/// One run: the bytes as the text of a URI.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(id) = SpiffeId::read(text) {
        assert_eq!(id.as_str(), text);
        assert_eq!(format!("spiffe://{}{}", id.trust_domain(), id.path()), text);
        assert_eq!(SpiffeId::read(&id.to_string()).as_ref(), Ok(&id));
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_spiffe_id: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
