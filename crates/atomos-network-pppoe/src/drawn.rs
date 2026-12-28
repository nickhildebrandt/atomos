// SPDX-License-Identifier: Apache-2.0

//! The values a client draws where it chooses them, from the randomness
//! the step was handed: a magic number (RFC 1661 section 6.4), a Host-Uniq
//! (RFC 2516 appendix A), the spread of a wait. Each is drawn afresh, so
//! that none comes round again however long a negotiation or a discovery
//! runs.

use std::time::Duration;

use atomos_monotonic::Spread;

use crate::Randomness;

/// Eight bytes drawn, as a number.
pub(crate) fn number(random: &mut dyn Randomness) -> u64 {
    let mut bytes = [0; 8];
    random.fill(&mut bytes);
    u64::from_be_bytes(bytes)
}

/// A fresh magic number: never nought, which RFC 1661 forbids.
pub(crate) fn magic(random: &mut dyn Randomness) -> u32 {
    let mut bytes = [0; 4];
    random.fill(&mut bytes);
    u32::from_be_bytes(bytes).max(1)
}

/// `drawn`, made other than `ours` and never nought: what is suggested to
/// a peer whose magic number is ours.
pub(crate) fn other_than(drawn: u32, ours: u32) -> u32 {
    if drawn == ours {
        drawn.wrapping_add(1).max(1)
    } else {
        drawn.max(1)
    }
}

/// Eight fresh bytes: a discovery's Host-Uniq, which a concentrator's
/// answers must echo.
pub(crate) fn host_uniq(random: &mut dyn Randomness) -> [u8; 8] {
    number(random).to_be_bytes()
}

/// `around`, spread by up to `percent` either way, by the one backoff's
/// [`Spread`]: the jitter that keeps the hosts behind one concentrator from
/// asking it in step.
pub(crate) fn spread(random: &mut dyn Randomness, around: Duration, percent: u32) -> Duration {
    Spread::new(
        100_u32.saturating_sub(percent),
        100_u32.saturating_add(percent),
    )
    .of(around, number(random))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{host_uniq, magic, other_than, spread};
    use crate::Randomness;

    /// Randomness that hands out `bytes`, then noughts.
    struct Given(Vec<u8>);

    impl Randomness for Given {
        fn fill(&mut self, bytes: &mut [u8]) {
            for byte in bytes {
                *byte = if self.0.is_empty() {
                    0
                } else {
                    self.0.remove(0)
                };
            }
        }
    }

    #[test]
    fn a_magic_number_is_drawn_never_nought_and_one_for_a_peer_never_ours() {
        let mut random = Given(vec![0x12, 0x34, 0x56, 0x78]);
        assert_eq!(magic(&mut random), 0x1234_5678);
        assert_eq!(magic(&mut random), 1, "nought drawn is one");
        assert_eq!(other_than(5, 5), 6);
        assert_eq!(other_than(7, 5), 7);
        assert_eq!(other_than(u32::MAX, u32::MAX), 1);
        assert_eq!(other_than(0, 5), 1);
    }

    #[test]
    fn each_host_uniq_is_eight_bytes_drawn_and_a_spread_stays_in_its_bounds() {
        let mut random = Given((1..=8).chain(9..=16).collect());
        assert_eq!(host_uniq(&mut random), [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(host_uniq(&mut random), [9, 10, 11, 12, 13, 14, 15, 16]);
        let around = Duration::from_secs(10);
        assert_eq!(spread(&mut random, around, 20), Duration::from_secs(8));
        let mut random = Given(vec![0, 0, 0, 0, 0, 0, 0, 40]);
        assert_eq!(spread(&mut random, around, 20), Duration::from_secs(12));
    }
}
