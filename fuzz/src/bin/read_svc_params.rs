// SPDX-License-Identifier: Apache-2.0

//! A service binding's parameters as atomos-dns reads them (§7: every
//! parser boundary; decision 0271; RFC 9460 section 2.2): keys strictly
//! increasing, each value within the input and of its key's form --
//! `mandatory`, `alpn`, `no-default-alpn`, `port`, the address hints, `ech`
//! and `dohpath` -- and every key `mandatory` lists there. DHCP's and
//! IPv6's encrypted resolvers hand the machine them from anybody on the
//! link. What is read is its input's bytes again, and made again from its
//! parameters, is the same.
//!
//! Its seeds are RFC 9460's parameters bound by `mandatory`, a DNS over
//! HTTPS server's and a key of no name. Its input comes from: anybody on
//! the link, through DHCP's and IPv6's encrypted resolvers (RFC 9463), and
//! an SVCB record's server.
//!
//! Checksums: none.

use atomos_dns::svcb::{self, Params};

/// One run: the bytes as service parameters.
fn exercise(data: &[u8]) {
    let Ok(read) = svcb::read(data) else {
        return;
    };
    assert_eq!(read.wire(), data);
    let again = Params::new(read.iter().cloned()).expect("parameters read are made again");
    assert_eq!(again, read);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
