// SPDX-License-Identifier: Apache-2.0

//! atomos's own intrusion detection engine (roadmap M5.256, the owner's
//! D-20261227-0958): its packet path, the part every rule stands on.
//!
//! A copy of each served network's traffic is read from packet sockets the
//! Network Manager's reconciler opens and hands the engine (roadmap M21.6's
//! form): the engine holds no capability and opens no socket, and confines
//! itself before it reads its first frame, so that it can only listen.
//! Frames are read many to a call (`recvmmsg`), never through a ring
//! mapped with the kernel, which would be an eighth exception of
//! CONTRIBUTING section 3.
//!
//! - [`capture`]: the sockets handed and the frames read from them, with
//!   the kernel's counts of what it handed and lost.
//! - [`decode`]: a frame from Ethernet to its transport, every length
//!   checked and every anomaly a typed [`event::DecodeEvent`].
//! - [`defragment`]: IPv4's and IPv6's fragments joined as the target
//!   joins them ([`policy`]), within a memory and a time bound.
//! - [`flow`]: one table of flows for every network, keyed by the network
//!   and the five-tuple, each idle flow expired by its state's timeout,
//!   the table held to its memory bound and every flow it gives up
//!   counted.
//! - [`network`]: the networks watched, each with its own `HOME_NET`.
//! - [`servers`]: the servers of each network's link that are not this
//!   machine -- a `DHCPv4` server, an IPv6 router -- as the findings
//!   `rogue-dhcp-server` and `rogue-ipv6-router`, cleared by their own
//!   lifetimes ([`decode::link`] reads them off a frame).
//! - [`engine`]: the path whole: a frame decoded, joined and followed.
//!
//! A household's frame of UDP followed into its flow:
//!
//! ```
//! use atomos_budget::{Budget, Limits as BudgetLimits};
//! use atomos_intrusion_detection::Moment;
//! use atomos_intrusion_detection::decode::Transport;
//! use atomos_intrusion_detection::engine::{Engine, Limits};
//! use atomos_intrusion_detection::network::{Network, Networks};
//!
//! let mut networks = Networks::new();
//! let home = vec!["192.168.1.0/24".parse()?];
//! let household = networks.add(Network::new("household", home))?;
//! let budget = Budget::new(BudgetLimits::UNLIMITED);
//! let mut engine = Engine::new(networks, Limits::within(8 << 20), &budget)?;
//!
//! // Ethernet, IPv4 from 192.168.1.10 to 198.51.100.7, UDP from 5353 to 53.
//! let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
//! let mut header = vec![0x45, 0, 0, 32, 0, 1, 0, 0, 64, 17, 0, 0];
//! header.extend_from_slice(&[192, 168, 1, 10, 198, 51, 100, 7]);
//! let checksum = atomos_packet::checksum::checksum(&header);
//! header[10..12].copy_from_slice(&checksum.to_be_bytes());
//! frame.extend_from_slice(&header);
//! frame.extend_from_slice(&[0x14, 0xe9, 0, 53, 0, 12, 0, 0, b'p', b'i', b'n', b'g']);
//!
//! let mut ports = None;
//! engine.observe(household, &frame, None, Moment(0), |observed| {
//!     if let Transport::Udp(udp) = observed.packet.transport {
//!         ports = Some((udp.source_port, udp.destination_port));
//!     }
//! });
//! assert_eq!(ports, Some((5353, 53)));
//! assert_eq!(engine.flows().len(), 1);
//! assert_eq!(engine.counters().udp, 1);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! What a frame is then inspected for -- the stream, the application
//! protocols, the rules -- are the blocks that follow (roadmap M5.257,
//! M5.258, M5.259).

#![forbid(unsafe_code)]

pub mod capture;
pub mod decode;
pub mod defragment;
pub mod engine;
pub mod event;
pub mod flow;
mod journal;
pub mod network;
pub mod policy;
pub mod servers;

/// A moment of the engine's clock: nanoseconds of the machine's monotonic
/// clock, read once for each batch of frames. Every timeout of the packet
/// path is measured on it, so that a test drives time by its numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Moment(pub u64);

impl Moment {
    /// The moment `nanoseconds` after this one, at most the clock's last.
    #[must_use]
    pub const fn after(self, nanoseconds: u64) -> Self {
        Self(self.0.saturating_add(nanoseconds))
    }

    /// The nanoseconds from `earlier` to this moment; nought where
    /// `earlier` is later.
    #[must_use]
    pub const fn since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}

/// Nanoseconds in a second, the unit timeouts are configured in.
pub const SECOND: u64 = 1_000_000_000;
