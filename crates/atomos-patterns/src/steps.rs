// SPDX-License-Identifier: Apache-2.0

//! The work a search may do, granted by its caller: an inspector's budget
//! for a packet, a request or a flow, which its other work draws on too, or
//! a count of the search's own. A runner asks for every step before it
//! takes it, and stops where a step is refused, so that no search does
//! more than its caller granted, whatever the pattern and the text.

/// The steps a search may take, granted by its caller.
pub trait Steps {
    /// Takes `count` steps; whether they were granted. Once a step is
    /// refused, no step is granted again.
    fn take(&mut self, count: u64) -> bool;
}

/// A count of steps left: no step granted past it, and a refusal spends
/// what was left, so that no step is granted after it.
impl Steps for u64 {
    fn take(&mut self, count: u64) -> bool {
        if count > *self {
            *self = 0;
            return false;
        }
        *self -= count;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::Steps;

    /// Verifies: REQ-PATTERN-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_count_grants_steps_until_it_is_spent() {
        let mut left = 5_u64;
        assert!(left.take(3));
        assert!(left.take(2));
        assert_eq!(left, 0);
        assert!(!left.take(1));
        assert!(left.take(0));
    }

    /// Verifies: REQ-PATTERN-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_refusal_spends_what_was_left() {
        let mut left = 5_u64;
        assert!(!left.take(6));
        assert_eq!(left, 0);
        assert!(!left.take(1));
    }
}
