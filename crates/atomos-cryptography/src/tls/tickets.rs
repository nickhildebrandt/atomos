// SPDX-License-Identifier: Apache-2.0

//! The keys a server of the edge seals its TLS 1.3 session tickets under
//! (decision 0261, amended 2026-12-25): what lets a client that comes back
//! resume its session -- one round trip and no signature fewer -- without
//! the server keeping any state of it but these keys.
//!
//! A ticket is resumed as TLS 1.3's `psk_dhe_ke` alone, a new key agreed
//! at each resumption, so that a ticket's key opens no session's traffic
//! by itself (RFC 8446 section 4.2.9); never with early data, which a
//! server of atomos's accepts none of (`SSL_CTX_set_max_early_data` is
//! left at 0). Each ticket is opened once: a second offer of it is passed
//! over for a full handshake, and the resumed session is issued a new one
//! (RFC 8446 appendix C.4). A ticket lives as long as the [`Tickets`] say,
//! at most [`LONGEST`]; the keys live in memory alone, are rotated by the
//! caller, and a key older than [`LONGEST`] neither seals nor opens a
//! ticket, rotated or not.
//!
//! Only [`super::nonblocking::Acceptor`] takes them, and an acceptor asks
//! no client for a certificate: a resumed session shows no certificate
//! again, so that a server that decides anything by a client's would pass
//! over a revocation. [`super::Server`], which may ask for one, takes none.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_openssl::ssl::{TICKET_IV_LENGTH, TICKET_NAME_LENGTH, TicketAsk, TicketKey};

use super::nonblocking::Error;
use crate::Refused;

/// The longest a ticket may be resumed by, and the longest a key seals or
/// opens one: a day.
pub const LONGEST: Duration = Duration::from_hours(24);

/// How many tickets opened within their lifetime are remembered, so that
/// none is opened twice: at most about 15 MiB of them. A ticket offered
/// while as many are remembered is passed over for a full handshake.
const REMEMBERED: usize = 1 << 18;

/// The keys of a server's session tickets, shared by every connection of
/// the server and every clone: made by [`Tickets::new`], rotated by
/// [`Tickets::rotate`], and handed to [`super::nonblocking::Acceptor`].
#[derive(Clone)]
pub struct Tickets {
    lifetime: Duration,
    keys: Arc<Mutex<Keys>>,
}

impl fmt::Debug for Tickets {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tickets")
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

/// The keys, and the tickets opened.
struct Keys {
    /// The key new tickets are sealed under.
    current: Kept,
    /// The key before it, which still opens the tickets it sealed.
    previous: Option<Kept>,
    /// The IVs of the tickets opened, unique to each ticket.
    opened: HashSet<[u8; TICKET_IV_LENGTH]>,
    /// The same, in the order they were opened, each with the moment past
    /// which its ticket is no longer resumed and it is forgotten.
    order: VecDeque<(Instant, [u8; TICKET_IV_LENGTH])>,
    /// How many are remembered at most.
    remembered: usize,
}

/// A key, and when it was made.
struct Kept {
    key: TicketKey,
    made: Instant,
}

impl Kept {
    /// A new key, made `now`.
    fn new(now: Instant) -> Result<Self, Error> {
        let key = TicketKey::generate().map_err(|why| Error::Unmade { why: why.into() })?;
        Ok(Self { key, made: now })
    }

    /// Whether it may still seal or open a ticket `now`.
    fn live(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.made) < LONGEST
    }
}

impl Tickets {
    /// Keys of tickets resumed for `lifetime`, from a second to
    /// [`LONGEST`], the first key made now.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where `lifetime` is shorter or longer, or the
    /// machine produced no randomness for the key.
    pub fn new(lifetime: Duration) -> Result<Self, Error> {
        if !(Duration::from_secs(1)..=LONGEST).contains(&lifetime) {
            let why = Refused::policy("a session ticket lives from a second to a day");
            return Err(Error::Unmade { why });
        }
        let keys = Keys {
            current: Kept::new(Instant::now())?,
            previous: None,
            opened: HashSet::new(),
            order: VecDeque::new(),
            remembered: REMEMBERED,
        };
        Ok(Self {
            lifetime,
            keys: Arc::new(Mutex::new(keys)),
        })
    }

    /// How long a ticket is resumed by.
    #[must_use]
    pub const fn lifetime(&self) -> Duration {
        self.lifetime
    }

    /// A new key to seal tickets under, made now; the one it replaces
    /// opens the tickets it sealed until the next rotation, and the one
    /// before is dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where the machine produced no randomness for the
    /// key: the keys are as they were.
    pub fn rotate(&self) -> Result<(), Error> {
        self.rotated(Instant::now())
    }

    /// [`Tickets::rotate`], `now`.
    fn rotated(&self, now: Instant) -> Result<(), Error> {
        let made = Kept::new(now)?;
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        keys.previous = Some(std::mem::replace(&mut keys.current, made));
        Ok(())
    }

    /// What OpenSSL `asked` for `now`: the key to seal a new ticket under,
    /// or the key of a ticket a client offered -- none where the key is
    /// past its day, is no longer kept, or the ticket was opened before.
    pub(super) fn answer(&self, asked: TicketAsk<'_>, now: Instant) -> Option<TicketKey> {
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        match asked {
            TicketAsk::Seal => keys.current.live(now).then(|| keys.current.key.clone()),
            TicketAsk::Open { name, iv } => keys.open(name, iv, now, self.lifetime),
        }
    }
}

impl Keys {
    /// The key named `name` for the ticket of `iv`, opened `now`, where it
    /// is kept and live and the ticket was not opened before: the ticket
    /// remembered as opened for `lifetime`.
    fn open(
        &mut self,
        name: &[u8; TICKET_NAME_LENGTH],
        iv: &[u8; TICKET_IV_LENGTH],
        now: Instant,
        lifetime: Duration,
    ) -> Option<TicketKey> {
        // Forgotten once their tickets can no longer be resumed.
        while let Some(&(_, gone)) = self.order.front().filter(|(until, _)| *until <= now) {
            self.opened.remove(&gone);
            self.order.pop_front();
        }
        let kept = [Some(&self.current), self.previous.as_ref()];
        let found = kept
            .into_iter()
            .flatten()
            .find(|kept| kept.key.name() == name);
        let key = found.filter(|kept| kept.live(now))?.key.clone();
        let room = self.order.len() < self.remembered;
        (room && self.opened.insert(*iv)).then_some(())?;
        self.order.push_back((now + lifetime, *iv));
        Some(key)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_openssl::ssl::TicketAsk;

    use super::{Error, LONGEST, Tickets};

    /// Tickets of an hour.
    fn hourly() -> Tickets {
        Tickets::new(LONGEST / 24).expect("tickets")
    }

    /// The ticket of the key named `name` and of `iv`, offered.
    fn offered<'a>(name: &'a [u8; 16], iv: &'a [u8; 16]) -> TicketAsk<'a> {
        TicketAsk::Open { name, iv }
    }

    #[test]
    fn a_ticket_lives_from_a_second_to_a_day_and_says_how_long() {
        for refused in [Duration::ZERO, Duration::from_millis(999), LONGEST * 2] {
            assert!(
                matches!(Tickets::new(refused), Err(Error::Unmade { .. })),
                "{refused:?}"
            );
        }
        let longest = Tickets::new(LONGEST).expect("a day's");
        assert_eq!(longest.lifetime(), LONGEST);
        assert_eq!(
            format!("{longest:?}"),
            format!("Tickets {{ lifetime: {LONGEST:?}, .. }}")
        );
    }

    #[test]
    fn a_key_seals_and_opens_tickets_for_a_day_from_its_making_and_no_longer() {
        let tickets = hourly();
        let now = Instant::now();
        let key = tickets.answer(TicketAsk::Seal, now).expect("a key");
        let opened = tickets.answer(offered(key.name(), &[1; 16]), now);
        assert_eq!(opened.expect("opened").name(), key.name());
        // Past its day: neither a ticket sealed under it nor a new one.
        let past = now + LONGEST;
        assert!(tickets.answer(TicketAsk::Seal, past).is_none());
        assert!(
            tickets
                .answer(offered(key.name(), &[2; 16]), past)
                .is_none()
        );
        // A ticket of a key never kept is passed over.
        assert!(tickets.answer(offered(&[0; 16], &[3; 16]), now).is_none());
    }

    #[test]
    fn a_rotated_key_opens_what_it_sealed_until_the_next_rotation() {
        let tickets = hourly();
        let now = Instant::now();
        let first = tickets.answer(TicketAsk::Seal, now).expect("a key");
        tickets.rotated(now).expect("rotated");
        let second = tickets.answer(TicketAsk::Seal, now).expect("a key");
        assert_ne!(first.name(), second.name());
        assert!(
            tickets
                .answer(offered(first.name(), &[1; 16]), now)
                .is_some()
        );
        tickets.rotate().expect("rotated");
        assert!(
            tickets
                .answer(offered(first.name(), &[2; 16]), now)
                .is_none()
        );
        assert!(
            tickets
                .answer(offered(second.name(), &[3; 16]), now)
                .is_some()
        );
    }

    #[test]
    fn a_ticket_is_opened_once_and_forgotten_once_it_can_no_longer_be_resumed() {
        let tickets = hourly();
        let now = Instant::now();
        let key = tickets.answer(TicketAsk::Seal, now).expect("a key");
        let name = key.name();
        assert!(tickets.answer(offered(name, &[1; 16]), now).is_some());
        assert!(tickets.answer(offered(name, &[1; 16]), now).is_none());
        assert!(tickets.answer(offered(name, &[2; 16]), now).is_some());
        let remembered = |tickets: &Tickets| {
            let keys = tickets.keys.lock().expect("the keys");
            (keys.opened.len(), keys.order.len())
        };
        assert_eq!(remembered(&tickets), (2, 2));
        // An hour on, both are past their lifetime and forgotten as the
        // next is opened.
        let later = now + tickets.lifetime();
        assert!(tickets.answer(offered(name, &[3; 16]), later).is_some());
        assert_eq!(remembered(&tickets), (1, 1));
        // As many remembered as may be: the next is passed over.
        tickets.keys.lock().expect("the keys").remembered = 1;
        assert!(tickets.answer(offered(name, &[4; 16]), later).is_none());
    }
}
