// SPDX-License-Identifier: Apache-2.0

//! A client's certificate as a machine's receiver judges it in the
//! handshake (decision 0098, §7: every parser boundary): read as DER,
//! issued by an administrator the machine admits and signed by that key,
//! valid now and for an hour at most, a leaf and nothing else, its one
//! principal one of the machine's. Whatever it is, it is refused, or it
//! admits the one administrator for one of the machine's principals. Its
//! seed is a certificate that administrator issued, valid at the target's
//! fixed now, so that a byte changed in it reaches every check.
//!
//! Checksums: none.

use atomos_cryptography::tls::admission::{Admitted, judged};

/// The moment it is judged at, in seconds since 1970: the seed's.
const NOW: i64 = 1_800_000_000;

/// The public half of the administrator's Ed25519 key, whose seed is
/// 32 bytes of 7.
const ADMINISTRATOR: [u8; 32] = [
    0xea, 0x4a, 0x6c, 0x63, 0xe2, 0x9c, 0x52, 0x0a, 0xbe, 0xf5, 0x50, 0x7b, 0x13, 0x2e, 0xc5, 0xf9,
    0x95, 0x47, 0x76, 0xae, 0xbe, 0xbe, 0x7b, 0x92, 0x42, 0x1e, 0xea, 0x69, 0x14, 0x46, 0xd2, 0x2c,
];

/// One run: judge the input as a certificate, and hold an admission to
/// whom and what the machine admits.
fn exercise(data: &[u8]) {
    let admitted = [Admitted {
        name: "ada".to_owned(),
        key: ADMINISTRATOR,
        until: NOW + 365 * 86_400,
    }];
    let principals = ["update:gw".to_owned(), "report:gw".to_owned()];
    if let Ok(admission) = judged(data, &admitted, &principals, NOW) {
        assert_eq!(admission.administrator, "ada");
        assert!(principals.contains(&admission.principal));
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
        eprintln!("judge_admission: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
