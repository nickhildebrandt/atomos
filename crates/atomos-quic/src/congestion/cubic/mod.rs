// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/congestion/cubic.rs), under the MIT licence
// or the Apache License 2.0; its notice is in this crate's ATTRIBUTION.md.
// Adopted and changed for atomos as decision 0382 records.

//! CUBIC, the congestion controller of RFC 9438: the window grows as a
//! cubic function of the time since the last congestion event, with a
//! region where it grows as Reno would, and shrinks by 0.7 on a loss.

use std::cmp;
use std::sync::Arc;

use super::{BASE_DATAGRAM_SIZE, Controller, ControllerFactory};
use crate::connection::RttEstimator;
use crate::{Duration, Instant};

/// The multiplicative decrease factor, `beta_cubic` (RFC 9438 section 4.6).
const BETA_CUBIC: f64 = 0.7;

/// The constant `C` that sets how aggressive the growth is (RFC 9438
/// section 5).
const C: f64 = 0.4;

/// The variables of RFC 9438 a controller keeps across the connection.
///
/// The window is counted in bytes, not in segments; a time is in seconds.
#[derive(Debug, Clone, Default)]
pub(super) struct State {
    /// `K`: the time the cubic function takes to grow back to `w_max`.
    k: f64,
    /// `W_max`: the window just before the latest reduction, in bytes.
    w_max: f64,
    /// The window's growth during congestion avoidance not yet applied.
    cwnd_inc: u64,
}

impl State {
    /// `K = cbrt(W_max * (1 - beta_cubic) / C)` (RFC 8312, equation 2).
    fn cubic_k(&self, max_datagram_size: u64) -> f64 {
        let w_max = self.w_max / float(max_datagram_size);
        (w_max * (1.0 - BETA_CUBIC) / C).cbrt()
    }

    /// `W_cubic(t) = C * (t - K)^3 + W_max` (RFC 8312, equation 1), in
    /// bytes.
    fn w_cubic(&self, t: Duration, max_datagram_size: u64) -> f64 {
        let w_max = self.w_max / float(max_datagram_size);

        (C * (t.as_secs_f64() - self.k).powi(3) + w_max) * float(max_datagram_size)
    }

    /// `W_est(t) = W_max * beta_cubic + 3 * (1 - beta_cubic) / (1 +
    /// beta_cubic) * t / RTT` (RFC 8312, equation 4), in bytes.
    fn w_est(&self, t: Duration, rtt: Duration, max_datagram_size: u64) -> f64 {
        let w_max = self.w_max / float(max_datagram_size);
        (w_max * BETA_CUBIC
            + 3.0 * (1.0 - BETA_CUBIC) / (1.0 + BETA_CUBIC) * t.as_secs_f64() / rtt.as_secs_f64())
            * float(max_datagram_size)
    }
}

/// The congestion controller of RFC 9438, as TCP widely runs it.
#[derive(Debug, Clone)]
pub struct Cubic {
    config: Arc<CubicConfig>,
    /// The number of bytes that may be in flight.
    window: u64,
    /// The slow start threshold in bytes: below it the controller is in slow
    /// start, and the window grows by every byte acknowledged.
    ssthresh: u64,
    /// When the latest loss was found and recovery began; recovery ends
    /// when a packet sent after it is acknowledged.
    recovery_start_time: Option<Instant>,
    state: State,
    current_mtu: u64,
}

impl Cubic {
    /// A controller of `config` for a path of `current_mtu`.
    #[must_use]
    pub fn new(config: Arc<CubicConfig>, _now: Instant, current_mtu: u16) -> Self {
        Self {
            window: config.initial_window,
            ssthresh: u64::MAX,
            recovery_start_time: None,
            config,
            state: State::default(),
            current_mtu: u64::from(current_mtu),
        }
    }

    fn minimum_window(&self) -> u64 {
        2 * self.current_mtu
    }

    /// Whether a packet sent at `sent` was sent before the current recovery
    /// began.
    fn sent_before_recovery(&self, sent: Instant) -> bool {
        self.recovery_start_time
            .is_some_and(|recovery_start_time| sent <= recovery_start_time)
    }
}

impl Controller for Cubic {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        if app_limited || self.sent_before_recovery(sent) {
            return;
        }

        if self.window < self.ssthresh {
            // Slow start.
            self.window = self.window.saturating_add(bytes);
            return;
        }

        // Congestion avoidance.
        let ca_start_time = if let Some(recovery_start_time) = self.recovery_start_time {
            recovery_start_time
        } else {
            // No congestion event came yet: the time, `W_max` and `K` start
            // here.
            self.recovery_start_time = Some(now);
            self.state.w_max = float(self.window);
            self.state.k = 0.0;
            now
        };

        let t = now.saturating_duration_since(ca_start_time);

        // W_cubic(t + RTT)
        let w_cubic = self.state.w_cubic(t + rtt.get(), self.current_mtu);

        // W_est(t)
        let w_est = self.state.w_est(t, rtt.get(), self.current_mtu);

        let mut cubic_cwnd = self.window;

        if w_cubic < w_est {
            // The Reno-friendly region.
            cubic_cwnd = cmp::max(cubic_cwnd, bytes_of(w_est));
        } else if cubic_cwnd < bytes_of(w_cubic) {
            // The concave and the convex region grow alike.
            let cubic_inc =
                (w_cubic - float(cubic_cwnd)) / float(cubic_cwnd) * float(self.current_mtu);

            // W_cubic grows with the cube of the time since the last
            // congestion event, and can pass u64::MAX after a long period
            // without loss.
            cubic_cwnd = cubic_cwnd.saturating_add(bytes_of(cubic_inc));
        }

        // The growth is saved up, and the window grows by one datagram once
        // it reaches one: it may be more late in the search for W_max, but
        // RFC 9002 section 7.3.3 grows the window by at most one datagram
        // per window acknowledged.
        self.state.cwnd_inc = self.state.cwnd_inc.saturating_add(cubic_cwnd - self.window);
        if self.state.cwnd_inc >= self.current_mtu {
            self.window = self.window.saturating_add(self.current_mtu);
            self.state.cwnd_inc = 0;
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
        if self.sent_before_recovery(sent) {
            return;
        }

        self.recovery_start_time = Some(now);
        let window = float(self.window);

        // Fast convergence lowers W_max first; the reduction by beta_cubic
        // still applies to the old window, not to the W_max already lowered
        // (RFC 9438 sections 4.6 and 4.7).
        if window < self.state.w_max {
            self.state.w_max = window * (1.0 + BETA_CUBIC) / 2.0;
        } else {
            self.state.w_max = window;
        }

        self.ssthresh = cmp::max(bytes_of(window * BETA_CUBIC), self.minimum_window());
        self.window = self.ssthresh;
        self.state.k = self.state.cubic_k(self.current_mtu);

        self.state.cwnd_inc = bytes_of(float(self.state.cwnd_inc) * BETA_CUBIC);

        if is_persistent_congestion {
            // ssthresh holds the one reduction by beta_cubic of the window
            // before the event, as RFC 9438 section 4.8 has a timeout set
            // it as section 4.6 does; only the window falls further, to its
            // minimum (quinn 2a9f45e4, after 0.11.19).
            self.recovery_start_time = None;
            self.state.w_max = float(self.window);
            self.state.cwnd_inc = 0;

            self.window = self.minimum_window();
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu);
        self.window = self.window.max(self.minimum_window());
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_window
    }
}

/// A count of bytes as a float, for the cubic function.
#[expect(
    clippy::cast_precision_loss,
    reason = "a window or a datagram size is far below 2^53 bytes, exact as an f64"
)]
fn float(bytes: u64) -> f64 {
    bytes as f64
}

/// A float count of bytes back as an integer, its fraction dropped.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a float's `as` to an integer saturates -- below 0 and NaN to 0, beyond \
              u64::MAX to u64::MAX -- the bound every window computed here wants"
)]
fn bytes_of(value: f64) -> u64 {
    value as u64
}

/// The configuration of the [`Cubic`] congestion controller.
#[derive(Debug, Clone)]
pub struct CubicConfig {
    /// The number of bytes that may be in flight at the start: RFC 9002
    /// section 7.2's `min(10 * max_datagram_size, max(2 *
    /// max_datagram_size, 14720))`.
    initial_window: u64,
}

impl Default for CubicConfig {
    fn default() -> Self {
        Self {
            initial_window: 14720.clamp(2 * BASE_DATAGRAM_SIZE, 10 * BASE_DATAGRAM_SIZE),
        }
    }
}

impl ControllerFactory for CubicConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Cubic::new(self, now, current_mtu))
    }
}

#[cfg(test)]
mod tests;
