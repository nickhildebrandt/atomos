// SPDX-License-Identifier: Apache-2.0

//! A back-channel logout token, as a client reads `logout_token` (OpenID
//! Connect Back-Channel Logout section 2.4) (§7: every parser boundary;
//! decision 0280 section 3): any bytes are read or refused, never a panic;
//! and what is read, written again, reads as itself.
//!
//! Verifies: REQ-IDENTITY-339. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none: its layer is the JWS signature, a code under a key, no
//! checksum, checked only once it is read.

use atomos_oauth::logout::LogoutToken;

/// One run.
fn exercise(data: &[u8]) {
    if let Ok(token) = LogoutToken::read(data) {
        assert_eq!(
            LogoutToken::read(token.compact().as_bytes()).as_ref(),
            Ok(&token)
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
