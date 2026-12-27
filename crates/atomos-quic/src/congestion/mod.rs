// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/congestion.rs), under the MIT licence or the
// Apache License 2.0; its notice is in this crate's ATTRIBUTION.md. Adopted
// and changed for atomos as decision 0382 records.

//! Congestion control (RFC 9002 section 7): the interface every controller
//! answers through, and the one a connection runs, CUBIC (RFC 9438). BBR
//! version 1 is not among them (05-quicbbr).

mod cubic;

use std::sync::Arc;

use crate::Instant;
use crate::connection::RttEstimator;

pub use cubic::{Cubic, CubicConfig};

/// The interface of a congestion controller: told of each packet sent,
/// acknowledged and lost, it answers how many bytes may be in flight.
pub trait Controller: Send + Sync {
    /// One or more packets were just sent.
    #[expect(
        unused_variables,
        reason = "the default ignores what a controller may count by"
    )]
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {}

    /// Packet deliveries were confirmed.
    ///
    /// `app_limited` says whether the connection was waiting for the
    /// application's data before these acknowledgements came.
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    );

    /// A batch of acknowledgements, all with the same `now`, has ended.
    #[expect(
        unused_variables,
        reason = "the default ignores what a controller may count by"
    )]
    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
    }

    /// Packets were declared lost or marked as having met congestion.
    ///
    /// `is_persistent_congestion` says whether every packet sent within the
    /// persistent congestion period that ends with this batch's latest was
    /// lost (RFC 9002 section 7.6). `lost_bytes` is the number of bytes
    /// lost, 0 for an ECN congestion mark.
    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    );

    /// The path's known MTU has changed.
    fn on_mtu_update(&mut self, new_mtu: u16);

    /// The number of ack-eliciting bytes that may be in flight.
    fn window(&self) -> u64;

    /// A copy of the controller, its state included.
    fn clone_box(&self) -> Box<dyn Controller>;

    /// The congestion window the controller starts with.
    fn initial_window(&self) -> u64;
}

/// What builds a fresh controller for each path.
pub trait ControllerFactory {
    /// A fresh controller, at `now`, for a path of `current_mtu`.
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller>;
}

/// The maximum datagram size RFC 9002 section 7.2 counts the initial window
/// in, before the path's MTU is known.
const BASE_DATAGRAM_SIZE: u64 = 1200;
