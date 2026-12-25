// SPDX-License-Identifier: Apache-2.0

//! What a DHCPv4 client reads of a server's message (§7: every parser
//! boundary; M21.8): BOOTP's fixed fields, the magic cookie, the options
//! and the fields an overload lends them, long options joined (RFC 3396);
//! then every option a lease is made of, as its reader reads it. Anybody on
//! the segment may send one; each reading ends in what it read or in an
//! error.
//!
//! A message read is written again and reads back as itself.
//!
//! Checksums: none.

use atomos_dhcp::message::{self, MINIMUM_LENGTH};
use atomos_dhcp::{option, search};

/// One run: the bytes as a message, and its options each as what it says.
fn exercise(data: &[u8]) {
    let Ok(read) = message::read(data) else {
        return;
    };
    let written = read.bytes();
    assert!(written.len() >= MINIMUM_LENGTH);
    assert_eq!(message::read(&written).as_ref(), Ok(&read));
    let options = &read.options;
    let _ = options.server_identifier();
    let _ = options.requested_address();
    let _ = options.client_identifier();
    let _ = options.rapid_commit();
    for code in options.codes() {
        if let Some(value) = options.get(code) {
            read_option(code, value);
        }
    }
}

/// Option `code`'s `value`, as the reader a lease reads it with does; what
/// can be written again written, and read back as itself.
fn read_option(code: u8, value: &[u8]) {
    match code {
        option::SUBNET_MASK => {
            if let Ok(length) = option::prefix_length(value) {
                assert_eq!(option::mask(length)[..], value[..]);
            }
        }
        option::ROUTER | option::DOMAIN_NAME_SERVER | option::NTP_SERVERS => {
            let _ = option::addresses(value);
        }
        option::LEASE_TIME | option::RENEWAL_TIME | option::REBINDING_TIME => {
            let _ = option::seconds(value);
        }
        option::INTERFACE_MTU => {
            let _ = option::short(value);
        }
        option::DOMAIN_NAME => {
            let _ = option::domain_name(value);
        }
        option::CLASSLESS_STATIC_ROUTE => {
            if let Ok(routes) = option::classless_routes(value) {
                let written = option::classless_routes_bytes(&routes);
                assert_eq!(option::classless_routes(&written), Ok(routes));
            }
        }
        option::CAPTIVE_PORTAL => {
            let _ = option::captive_portal(value);
        }
        option::VENDOR_SPECIFIC => {
            let _ = option::metered(value);
        }
        option::DOMAIN_SEARCH => {
            let _ = search::read(value);
        }
        option::MESSAGE => {
            let _ = option::text(value);
        }
        _ => {
            let _ = option::address(value);
        }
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
        eprintln!("read_dhcp4_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
