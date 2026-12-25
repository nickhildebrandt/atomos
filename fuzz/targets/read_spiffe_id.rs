// SPDX-License-Identifier: Apache-2.0

//! A SPIFFE ID as atomos-pki reads one (§7: every parser boundary; decision
//! 0346): a workload's X.509-SVID names it, and a verification holds a leaf
//! to it. What reads is said back byte for byte -- an ID is compared so
//! (SPIFFE ID, 2.4) -- its trust domain and path are the text's own halves,
//! and it reads again as itself.
//!
//! Checksums: none.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
