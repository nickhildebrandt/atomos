// SPDX-License-Identifier: Apache-2.0

//! What the tests of atomos-dhcp share: randomness they choose, the
//! messages a server answers with, and what the server's own tests share
//! ([`server`]).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod server;

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_dhcp::Randomness;
use atomos_dhcp::message::{Kind, Message};
use atomos_dhcp::option;
use atomos_hardware_address::HardwareAddress;

/// Randomness a test chooses: the same byte, over and over.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Constant(pub u8);

impl Randomness for Constant {
    fn fill(&mut self, bytes: &mut [u8]) {
        bytes.fill(self.0);
    }
}

/// Randomness that counts: each byte one more than the last, from a start
/// the test chooses.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Counting(pub u8);

impl Randomness for Counting {
    fn fill(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
    }
}

/// The client's card in the tests.
pub(crate) const CARD: HardwareAddress = HardwareAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

/// The server in the tests, its network 192.0.2.0/24 (RFC 5737).
pub(crate) const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// The address the server hands out.
pub(crate) const OFFERED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 100);

/// A server's reply of `kind` to the transaction `transaction` of `CARD`,
/// handing `OFFERED` out for an hour on a /24 with `SERVER` as its router
/// and name server, its other options `extra` after those.
pub(crate) fn reply(kind: Kind, transaction: u32, extra: &[(u8, &[u8])]) -> Message {
    let mut message = Message::new(kind, transaction, CARD);
    if kind != Kind::Nak {
        message.your_address = OFFERED;
        message
            .options
            .insert(option::SUBNET_MASK, vec![255, 255, 255, 0]);
        message
            .options
            .insert(option::ROUTER, SERVER.octets().to_vec());
        message
            .options
            .insert(option::DOMAIN_NAME_SERVER, SERVER.octets().to_vec());
        message
            .options
            .insert(option::LEASE_TIME, 3600u32.to_be_bytes().to_vec());
    }
    message
        .options
        .insert(option::SERVER_IDENTIFIER, SERVER.octets().to_vec());
    for (code, value) in extra {
        message.options.insert(*code, value.to_vec());
    }
    message
}

/// Seconds, as the client's clock counts them.
pub(crate) fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}

/// Milliseconds, the same.
pub(crate) fn milliseconds(count: u64) -> Duration {
    Duration::from_millis(count)
}
