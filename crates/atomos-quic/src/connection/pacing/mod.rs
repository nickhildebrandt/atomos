// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/pacing.rs), under the MIT licence
// or the Apache License 2.0; its notice is in this crate's ATTRIBUTION.md.
// Adopted and changed for atomos as decision 0382 records.

//! The pacing of a path's packets (RFC 9002 section 7.7): a token bucket
//! that spreads a congestion window over a round trip in short bursts.

use crate::{Duration, Instant};

/// A token bucket that paces a path's packets.
///
/// Its capacity is the part of the congestion window that may leave in one
/// burst interval. Once the bucket is empty, sending waits. The bucket
/// refills a little faster than one congestion window per round trip, by
/// the factor N = 1.25 RFC 9002 section 7.7 suggests.
pub(super) struct Pacer {
    capacity: u64,
    last_window: u64,
    last_mtu: u16,
    tokens: u64,
    prev: Instant,
}

impl Pacer {
    /// A full bucket for a path of `smoothed_rtt`, `window` and `mtu`,
    /// filled at `now`.
    pub(super) fn new(smoothed_rtt: Duration, window: u64, mtu: u16, now: Instant) -> Self {
        let capacity = optimal_capacity(smoothed_rtt, window, mtu);
        Self {
            capacity,
            last_window: window,
            last_mtu: mtu,
            tokens: capacity,
            prev: now,
        }
    }

    /// Takes a sent packet's bytes out of the bucket.
    pub(super) fn on_transmit(&mut self, packet_length: u16) {
        self.tokens = self.tokens.saturating_sub(packet_length.into());
    }

    /// When `bytes_to_send` may be sent, if not now.
    ///
    /// `None` where they may leave at once, otherwise the time to ask
    /// again: when the bucket holds enough. A window of none -- which no
    /// controller has -- or of more than `u32::MAX` bytes is not paced.
    pub(super) fn delay(
        &mut self,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        window: u64,
        now: Instant,
    ) -> Option<Instant> {
        if window != self.last_window || mtu != self.last_mtu {
            self.capacity = optimal_capacity(smoothed_rtt, window, mtu);

            // The bucket holds no more than its new capacity.
            self.tokens = self.capacity.min(self.tokens);
            self.last_window = window;
            self.last_mtu = mtu;
        }

        // Enough for a packet now: no delay.
        if self.tokens >= bytes_to_send {
            return None;
        }

        let Ok(window) = u32::try_from(window) else {
            return None;
        };
        if window == 0 {
            return None;
        }

        // A time before the last refill adds nothing.
        let time_elapsed = now.saturating_duration_since(self.prev);

        if smoothed_rtt.is_zero() {
            return None;
        }

        let elapsed_rtts = time_elapsed.as_secs_f64() / smoothed_rtt.as_secs_f64();
        let new_tokens = f64::from(window) * 1.25 * elapsed_rtts;
        self.tokens = self
            .tokens
            .saturating_add(whole_tokens(new_tokens))
            .min(self.capacity);

        self.prev = now;

        // Enough for a packet now: no delay.
        if self.tokens >= bytes_to_send {
            return None;
        }

        let missing = bytes_to_send.max(self.capacity) - self.tokens;
        let unscaled_delay = u32::try_from(missing)
            .ok()
            .and_then(|missing| smoothed_rtt.checked_mul(missing))
            .unwrap_or(Duration::MAX)
            / window;

        // The division comes before the multiplication, so that nothing
        // overflows: the time at which the bucket has refilled. A time
        // beyond what an Instant holds paces nothing.
        self.prev.checked_add((unscaled_delay / 5) * 4)
    }
}

/// A bucket's capacity for a path of `smoothed_rtt`, `window` and `mtu`.
///
/// A burst of `capacity` bytes leaves in each interval, a compromise
/// between datagrams spread evenly over time and a connection woken over
/// and over to make more. An interval too short is never met, as a timer in
/// user space is not precise enough: an interval missed by more than 25 %
/// loses that part of the window, as the bucket keeps no tokens for the
/// time beyond. An interval too long paces less.
fn optimal_capacity(smoothed_rtt: Duration, window: u64, mtu: u16) -> u64 {
    let rtt = smoothed_rtt.as_nanos().max(1);

    let capacity =
        u64::try_from(u128::from(window) * BURST_INTERVAL_NANOS / rtt).unwrap_or(u64::MAX);

    // Small bursts are less efficient (no segmentation offload), can add
    // latency and use the channel's buffer poorly; large ones can block the
    // connection on sending.
    let mtu = u64::from(mtu);
    capacity.clamp(MIN_BURST_SIZE * mtu, MAX_BURST_SIZE * mtu)
}

/// The tokens of a refill, its fraction dropped.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a float's `as` to an integer saturates -- below 0 and NaN to 0, beyond \
              u64::MAX to u64::MAX -- and the bucket's capacity bounds the sum anyway"
)]
fn whole_tokens(tokens: f64) -> u64 {
    tokens as u64
}

/// The burst interval, 2 ms, as timers of a framework may be precise to
/// 1 ms; the bucket refills in four fifths of it. Pacing in the kernel
/// would suit a longer one.
const BURST_INTERVAL_NANOS: u128 = 2_000_000;

/// The smallest burst, in datagrams: some use of segmentation offload, and
/// no slower handshake.
const MIN_BURST_SIZE: u64 = 10;

/// The largest burst, in datagrams: making 256 packets took 1 ms in a
/// benchmark, so larger bursts gain nothing.
const MAX_BURST_SIZE: u64 = 256;

#[cfg(test)]
mod tests;
