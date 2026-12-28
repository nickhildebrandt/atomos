// SPDX-License-Identifier: Apache-2.0
//
// Follows statime-ntp 2.0.0's src/cookiestash.rs (ntp-proto 1.9.0's, before
// its upstream, ntpd-rs, was renamed Statime), by the ntpd-rs and Statime
// contributors (Trifecta Tech Foundation, Tweede Golf), under Apache-2.0 OR
// MIT (ATTRIBUTION.md).

//! The cookies a source holds for its server (RFC 8915 section 5.7): each
//! handed out once, the oldest first, and the newest kept where more come
//! than there is room for.

/// How many cookies a source keeps: RFC 8915's eight, which the key
/// exchange hands over and each answer tops up.
pub(crate) const COOKIES: usize = 8;

/// The cookies a source holds.
#[derive(PartialEq, Eq, Default)]
pub(crate) struct CookieStash {
    /// The cookies, a ring.
    cookies: [Vec<u8>; COOKIES],
    /// Where the oldest is.
    read: usize,
    /// How many there are.
    valid: usize,
}

impl std::fmt::Debug for CookieStash {
    /// How many there are, and nothing of them: a cookie opens the
    /// session's keys to whoever holds the server's.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CookieStash")
            .field("valid", &self.valid)
            .finish_non_exhaustive()
    }
}

impl CookieStash {
    /// `cookie` kept, the oldest given up where there is no room.
    pub(crate) fn store(&mut self, cookie: Vec<u8>) {
        let write = (self.read + self.valid) % COOKIES;
        self.cookies[write] = cookie;
        if self.valid < COOKIES {
            self.valid += 1;
        } else {
            self.read = (self.read + 1) % COOKIES;
        }
    }

    /// The oldest cookie, handed out once.
    pub(crate) fn get(&mut self) -> Option<Vec<u8>> {
        if self.valid == 0 {
            return None;
        }
        let cookie = std::mem::take(&mut self.cookies[self.read]);
        self.read = (self.read + 1) % COOKIES;
        self.valid -= 1;
        Some(cookie)
    }

    /// How many are missing.
    pub(crate) fn gap(&self) -> usize {
        COOKIES - self.valid
    }

    /// How many there are.
    pub(crate) fn len(&self) -> usize {
        self.valid
    }
}

#[cfg(test)]
mod tests {
    use super::{COOKIES, CookieStash};

    /// Verifies: REQ-TIME-147. Technique: state-transition. Oracle: specification.
    #[test]
    fn cookies_come_out_oldest_first_and_once() {
        let mut stash = CookieStash::default();
        assert_eq!(stash.get(), None);
        stash.store(vec![1]);
        stash.store(vec![2]);
        assert_eq!((stash.len(), stash.gap()), (2, COOKIES - 2));
        assert_eq!(stash.get(), Some(vec![1]));
        assert_eq!(stash.get(), Some(vec![2]));
        assert_eq!(stash.get(), None);
    }

    /// Verifies: REQ-TIME-147, REQ-TIME-212. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_full_stash_keeps_the_newest() {
        let mut stash = CookieStash::default();
        for cookie in 0..10u8 {
            stash.store(vec![cookie]);
        }
        assert_eq!(stash.len(), COOKIES);
        assert_eq!(stash.gap(), 0);
        assert_eq!(stash.get(), Some(vec![2]));
        assert_eq!(format!("{stash:?}"), "CookieStash { valid: 7, .. }");
    }
}
