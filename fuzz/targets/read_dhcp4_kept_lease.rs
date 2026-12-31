// SPDX-License-Identifier: Apache-2.0

//! What a DHCPv4 server reads back of its kept place (§7: every parser
//! boundary; M21.41, decision 0292): a record of a lease, or of an address
//! held or declined. The place is the server's own, but a disk that lost a
//! write, or anyone who reached the place, hands it what they hand it; each
//! reading ends in a record or an error.
//!
//! A record read is written again as the same bytes: the form has one way
//! to write each record.
//!
//! Its seeds are a lease and a hold. Its input comes from: a disk that lost
//! a write, or anyone who reached the server's kept place.
//!
//! Checksums: none.

use atomos_dhcp::server::kept;

/// One run: the bytes as a record, and the record as its bytes.
fn exercise(data: &[u8]) {
    if let Ok(record) = kept::read(data) {
        assert_eq!(record.bytes(), data);
        assert_eq!(kept::fold([record.clone()]), [record]);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
