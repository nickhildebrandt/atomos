// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/pacing.rs), under the MIT licence
// or the Apache License 2.0; its notice is in this crate's ATTRIBUTION.md.
// Adopted and changed for atomos as decision 0382 records: the rate and the
// burst are the congestion controller's (05-quicbbr), no longer derived
// here from its window.

//! The pacing of a path's packets (RFC 9002 section 7.7): a token bucket
//! that lets packets leave at the rate the congestion controller sets, in
//! bursts of at most its quantum.

use crate::congestion::{NANOS_PER_SECOND, Pacing};
use crate::{Duration, Instant};

/// A token bucket that paces a path's packets.
///
/// Its capacity is the controller's burst. Once the bucket is empty,
/// sending waits until it holds a burst again; it refills at the
/// controller's rate.
pub(super) struct Pacer {
    tokens: u64,
    prev: Instant,
}

impl Pacer {
    /// A bucket holding one burst of `pacing`, filled at `now`; an empty one
    /// where the path is not paced.
    pub(super) fn new(pacing: Option<Pacing>, now: Instant) -> Self {
        Self {
            tokens: pacing.map_or(0, |pacing| pacing.quantum),
            prev: now,
        }
    }

    /// Takes a sent packet's bytes out of the bucket.
    pub(super) fn on_transmit(&mut self, packet_length: u16) {
        self.tokens = self.tokens.saturating_sub(packet_length.into());
    }

    /// When `bytes_to_send` may be sent under `pacing`, if not now.
    ///
    /// `None` where they may leave at once, or the path is not paced;
    /// otherwise the time to ask again: when the bucket holds a burst, or
    /// `bytes_to_send` where they are more. A time beyond what an
    /// `Instant` holds paces nothing.
    pub(super) fn delay(
        &mut self,
        pacing: Option<Pacing>,
        bytes_to_send: u64,
        now: Instant,
    ) -> Option<Instant> {
        let pacing = pacing?;
        let rate = u128::from(pacing.rate.get());

        // The bucket holds no more than a burst, or the packet where it is
        // larger: a burst smaller than a packet would never let it leave.
        let capacity = pacing.quantum.max(bytes_to_send);

        // The refill comes first, always: the time the bucket stood full
        // adds nothing, so that no more than one burst leaves at once. A
        // time before the last refill adds nothing either.
        let elapsed = now.saturating_duration_since(self.prev).as_nanos();
        let refill = rate * elapsed / NANOS_PER_SECOND;
        let room = capacity.saturating_sub(self.tokens);
        match u64::try_from(refill) {
            Ok(refill) if refill < room => {
                // The whole bytes the time gave; the time of the fraction
                // of a byte left over counts towards the next refill.
                self.tokens += refill;
                let spent = u128::from(refill) * NANOS_PER_SECOND / rate;
                self.prev += Duration::from_nanos(u64::try_from(spent).unwrap_or(u64::MAX));
            }
            _ => {
                self.tokens = capacity;
                self.prev = self.prev.max(now);
            }
        }

        // Enough for a packet now: no delay.
        if self.tokens >= bytes_to_send {
            return None;
        }

        // The time the bucket takes to fill, rounded up so that it holds
        // the burst when asked again.
        let missing = capacity - self.tokens;
        let nanos = (u128::from(missing) * NANOS_PER_SECOND).div_ceil(rate);
        self.prev.checked_add(Duration::from_nanos(
            u64::try_from(nanos).unwrap_or(u64::MAX),
        ))
    }
}

#[cfg(test)]
mod tests;
