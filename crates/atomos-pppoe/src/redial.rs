// SPDX-License-Identifier: Apache-2.0

//! How long a host waits before it dials a provider's line again after the
//! provider refused it -- the one rule after a refusal, which both ends of
//! a line know: a provider may lock an account, or a card, that keeps
//! trying (quirk Q-11).
//!
//! Numbers alone, as the rest of the crate is pure: the waits are the one
//! doubling backoff's (`atomos_serving::Backoff`), made of these by each
//! that waits. The PPPoE client of atomos's network manager waits by them,
//! the keyring paces NetworkManager's dials by them until that client
//! replaces NetworkManager ([decision
//! 0032](../../../docs/decisions/0032-networkmanager-asks-the-keyring.md),
//! amended 2026-12-27), and the tests that stand a provider in front of a
//! machine count the machine's tries by them.

use std::time::Duration;

/// How far either way a wait before dialling again is spread, in percent:
/// the jitter that keeps the hosts behind one concentrator from dialling it
/// in step after the same outage.
pub const SPREAD: u32 = 20;

/// The wait after the concentrator first refused the session, the method
/// or the password (quirk Q-11): half a minute, doubled after each further
/// refusal in a row up to [`REFUSED_LONGEST`].
pub const REFUSED_FIRST: Duration = Duration::from_secs(30);

/// The longest wait after refusals in a row (quirk Q-11): five minutes,
/// however many came before.
pub const REFUSED_LONGEST: Duration = Duration::from_mins(5);

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{REFUSED_FIRST, REFUSED_LONGEST, SPREAD};

    /// Verifies: REQ-PPPOE-12. Technique: boundary. Oracle: specification.
    /// A refusal is dialled again only after waits that double from half a
    /// minute to five minutes, each spread by a fifth either way (quirk
    /// Q-11): the first, the last doubling's ceiling and the spread.
    #[test]
    fn the_waits_after_refusals_double_from_half_a_minute_to_five_minutes() {
        assert_eq!(REFUSED_FIRST, Duration::from_secs(30));
        assert_eq!(REFUSED_LONGEST, Duration::from_secs(300));
        assert_eq!(SPREAD, 20);
        // Four doublings reach the longest: 30, 60, 120, 240, then 300.
        assert!(REFUSED_FIRST * 8 < REFUSED_LONGEST && REFUSED_FIRST * 16 > REFUSED_LONGEST);
    }
}
