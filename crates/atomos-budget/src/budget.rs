// SPDX-License-Identifier: Apache-2.0

//! A document's account of bytes and work units.
//!
//! A [`Budget`] is a handle on an account with two limits ([`Limits`]):
//! bytes, which a [`Reservation`] holds and gives back when it is dropped,
//! and work units, which are spent for good (the fuel of a decoder or an
//! interpreter). A child account ([`Budget::child`]) has limits of its own
//! and draws on every ancestor as well, so a stream's decode can be held to
//! a tenth of the document while the document is held to its whole.
//!
//! Every draw is one compare-and-swap on the account's counter, in
//! sequentially consistent order, from the child up to the root; a draw an
//! ancestor refuses is taken back from the accounts below it before the
//! refusal is returned. So the bytes drawn from any account never exceed
//! its limit, whatever threads reserve at once, and a refused reservation
//! leaves every account as it found it.
//!
//! An account may name a [`Relief`]: something that holds reservations it
//! can give up, the [`Store`](crate::Store) of a document. Its reservations
//! hold bytes of that account and of every ancestor, so a refusal by any of
//! them asks it: the refusing account asks each relief named on it or on an
//! account below it, in the order they were named, for the shortfall, and
//! tries again after each, as `MuPDF`'s allocator scavenges its store. A
//! relief named on an ancestor only is never asked by a child's own
//! refusal: its reservations hold none of the child's bytes, and evicting
//! them would give the child nothing.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use crate::Stop;
use crate::cancel::Ticket;

/// The two limits of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The bytes its reservations may hold at once.
    pub bytes: u64,
    /// The work units it may spend in all.
    pub work: u64,
}

impl Limits {
    /// No limit of the account's own: a child with these limits is held by
    /// its ancestors' alone.
    pub const UNLIMITED: Self = Self {
        bytes: u64::MAX,
        work: u64::MAX,
    };
}

/// What an account counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Resource {
    /// Bytes held by reservations.
    Bytes,
    /// Work units spent.
    Work,
}

impl std::fmt::Display for Resource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Bytes => "bytes",
            Self::Work => "work units",
        })
    }
}

atomos_error::error! {
    /// A budget's refusal: what was asked of which resource, and what the
    /// account that refused had left.
    #[error("the budget refused {asked} {resource}: {available} left")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Exhausted {
        /// The resource asked for.
        pub resource: Resource,
        /// How much was asked.
        pub asked: u64,
        /// How much the refusing account had left when it refused.
        pub available: u64,
    }
}

/// Something holding reservations of an account that it can give up when
/// the account runs short: a cache.
pub trait Relief: Send + Sync {
    /// Gives back at least `bytes` if it can, and returns how many bytes it
    /// gave back.
    fn relieve(&self, bytes: u64) -> u64;
}

#[derive(Debug, Default)]
struct Counters {
    bytes: AtomicU64,
    work: AtomicU64,
    /// The most bytes the account's reservations have held at once.
    most_bytes: AtomicU64,
}

struct Account {
    limits: Limits,
    drawn: Counters,
    parent: Option<Arc<Account>>,
    /// The reliefs named on this account or on any account below it, in
    /// the order named: each holds reservations that hold bytes of this
    /// account too.
    reliefs: Mutex<Vec<Weak<dyn Relief>>>,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("limits", &self.limits)
            .field("drawn", &self.drawn)
            .field("parent", &self.parent)
            .finish_non_exhaustive()
    }
}

impl Account {
    /// The least that this account or any ancestor has left of
    /// `resource`.
    fn available(self: &Arc<Self>, resource: Resource) -> u64 {
        let mut least = u64::MAX;
        let mut account = Some(self);
        while let Some(current) = account {
            let (counter, limit) = current.counter(resource);
            least = least.min(limit.saturating_sub(counter.load(Ordering::SeqCst)));
            account = current.parent.as_ref();
        }
        least
    }

    fn new(limits: Limits, parent: Option<Arc<Self>>) -> Self {
        Self {
            limits,
            drawn: Counters::default(),
            parent,
            reliefs: Mutex::new(Vec::new()),
        }
    }

    fn counter(&self, resource: Resource) -> (&AtomicU64, u64) {
        match resource {
            Resource::Bytes => (&self.drawn.bytes, self.limits.bytes),
            Resource::Work => (&self.drawn.work, self.limits.work),
        }
    }

    /// Draws `amount` from this account alone, or says what it has left.
    fn draw_here(&self, resource: Resource, amount: u64) -> Result<(), u64> {
        let (counter, limit) = self.counter(resource);
        let mut current = counter.load(Ordering::SeqCst);
        loop {
            let next = match current.checked_add(amount) {
                Some(next) if next <= limit => next,
                _ => return Err(limit.saturating_sub(current)),
            };
            match counter.compare_exchange_weak(current, next, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Ok(()),
                Err(actual) => current = actual,
            }
        }
    }

    /// The reliefs of this account that are still alive, in the order named.
    fn reliefs(&self) -> Vec<Arc<dyn Relief>> {
        self.reliefs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter_map(Weak::upgrade)
            .collect()
    }

    /// Draws `amount` from this account; when it refuses bytes, asks each
    /// of its reliefs in turn for the shortfall and tries again after each.
    /// A refusal says what the account had left at its last try.
    fn draw_relieved(&self, resource: Resource, amount: u64) -> Result<(), u64> {
        let Err(mut available) = self.draw_here(resource, amount) else {
            return Ok(());
        };
        if resource == Resource::Bytes {
            for relief in self.reliefs() {
                relief.relieve(amount.saturating_sub(available));
                match self.draw_here(resource, amount) {
                    Ok(()) => return Ok(()),
                    Err(left) => available = left,
                }
            }
        }
        Err(available)
    }

    /// Draws `amount` from this account and every ancestor, or from none;
    /// bytes drawn raise each account's most held to what it holds then.
    fn draw(&self, resource: Resource, amount: u64) -> Result<(), Exhausted> {
        let mut account = Some(self);
        while let Some(current) = account {
            if let Err(available) = current.draw_relieved(resource, amount) {
                self.give_back_below(current, resource, amount);
                return Err(Exhausted {
                    resource,
                    asked: amount,
                    available,
                });
            }
            account = current.parent.as_deref();
        }
        if resource == Resource::Bytes {
            let mut account = Some(self);
            while let Some(current) = account {
                let held = current.drawn.bytes.load(Ordering::SeqCst);
                current.drawn.most_bytes.fetch_max(held, Ordering::SeqCst);
                account = current.parent.as_deref();
            }
        }
        Ok(())
    }

    fn give_back_here(&self, resource: Resource, amount: u64) {
        let (counter, _) = self.counter(resource);
        counter.fetch_sub(amount, Ordering::SeqCst);
    }

    /// Gives `amount` back to this account and every ancestor below
    /// `refusing`, the account on its chain that refused a draw.
    fn give_back_below(&self, refusing: &Self, resource: Resource, amount: u64) {
        let mut account = Some(self);
        while let Some(current) = account
            && !std::ptr::eq(current, refusing)
        {
            current.give_back_here(resource, amount);
            account = current.parent.as_deref();
        }
    }

    /// Gives `amount` back to this account and every ancestor.
    fn give_back(&self, resource: Resource, amount: u64) {
        let mut account = Some(self);
        while let Some(current) = account {
            current.give_back_here(resource, amount);
            account = current.parent.as_deref();
        }
    }

    /// Names `relief` on this account and every ancestor.
    fn name_relief(&self, relief: Weak<dyn Relief>) {
        let mut account = self.parent.as_deref();
        while let Some(current) = account {
            current.add_relief(Weak::clone(&relief));
            account = current.parent.as_deref();
        }
        self.add_relief(relief);
    }

    /// Adds `relief` to this account's reliefs, forgetting those that are
    /// gone.
    fn add_relief(&self, relief: Weak<dyn Relief>) {
        let mut reliefs = self.reliefs.lock().unwrap_or_else(PoisonError::into_inner);
        reliefs.retain(|named| named.strong_count() > 0);
        reliefs.push(relief);
    }
}

/// A handle on an account: the document's, or a child's of it.
///
/// Clones share the account. A budget may carry the [`Ticket`] of the
/// request its work is for; [`Budget::check`] and [`Budget::spend`] then
/// stop that work once the request is stale.
#[derive(Debug, Clone)]
pub struct Budget {
    account: Arc<Account>,
    ticket: Option<Ticket>,
}

impl Budget {
    /// A document's account with `limits`.
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            account: Arc::new(Account::new(limits, None)),
            ticket: None,
        }
    }

    /// A child account with `limits` of its own, which draws on this one
    /// and every ancestor as well, and carries this budget's ticket.
    #[must_use]
    pub fn child(&self, limits: Limits) -> Self {
        Self {
            account: Arc::new(Account::new(limits, Some(Arc::clone(&self.account)))),
            ticket: self.ticket.clone(),
        }
    }

    /// The same account, for the request `ticket` names.
    #[must_use]
    pub fn with_ticket(&self, ticket: Ticket) -> Self {
        Self {
            account: Arc::clone(&self.account),
            ticket: Some(ticket),
        }
    }

    /// The account's own limits.
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.account.limits
    }

    /// What the account's reservations hold, or what it has spent, now.
    #[must_use]
    pub fn drawn(&self, resource: Resource) -> u64 {
        self.account.counter(resource).0.load(Ordering::SeqCst)
    }

    /// The most bytes the account's reservations, its children's among
    /// them, have held at once since it was made: what a decode needed at
    /// its peak, against which the memory it took can be held.
    #[must_use]
    pub fn most_held(&self) -> u64 {
        self.account.drawn.most_bytes.load(Ordering::SeqCst)
    }

    /// The least that this account or any ancestor has left of `resource`:
    /// what a draw could take now, if nothing else draws first.
    #[must_use]
    pub fn available(&self, resource: Resource) -> u64 {
        self.account.available(resource)
    }

    /// Whether anything can ever stop work drawn from this budget: a
    /// request it carries, which may go stale, or a limit of work on this
    /// account or an ancestor. Where nothing can, a worker need not ask.
    #[must_use]
    pub fn may_stop(&self) -> bool {
        let mut account = Some(&self.account);
        while let Some(current) = account {
            if current.limits.work != u64::MAX {
                return true;
            }
            account = current.parent.as_ref();
        }
        self.ticket.is_some()
    }

    /// Holds `bytes` of this account and every ancestor until the
    /// reservation is dropped, or refuses and holds nothing.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when this account or an ancestor has fewer than
    /// `bytes` left, after asking each of its reliefs once.
    ///
    /// # Examples
    ///
    /// A stream's decode held to 64 bytes of a document of 100:
    ///
    /// ```
    /// use atomos_budget::{Budget, Exhausted, Limits, Resource};
    ///
    /// let document = Budget::new(Limits { bytes: 100, work: 1_000 });
    /// let decode = document.child(Limits { bytes: 64, work: u64::MAX });
    /// let held = decode.reserve(64)?;
    /// assert_eq!(document.drawn(Resource::Bytes), 64);
    /// assert_eq!(
    ///     decode.reserve(1).map(|more| more.bytes()),
    ///     Err(Exhausted { resource: Resource::Bytes, asked: 1, available: 0 }),
    /// );
    /// drop(held);
    /// assert_eq!(document.drawn(Resource::Bytes), 0);
    /// # Ok::<(), Exhausted>(())
    /// ```
    pub fn reserve(&self, bytes: u64) -> Result<Reservation, Exhausted> {
        self.account.draw(Resource::Bytes, bytes)?;
        Ok(Reservation {
            account: Arc::clone(&self.account),
            bytes,
        })
    }

    /// A reservation of no bytes, to grow later: never refused.
    pub fn nothing(&self) -> Reservation {
        Reservation {
            account: Arc::clone(&self.account),
            bytes: 0,
        }
    }

    /// Spends `units` of work from this account and every ancestor, after
    /// checking that the request is current.
    ///
    /// # Errors
    ///
    /// [`Stop::Cancelled`] when the ticket is stale; [`Stop::Exhausted`]
    /// when an account has fewer than `units` left.
    pub fn spend(&self, units: u64) -> Result<(), Stop> {
        self.check()?;
        self.account.draw(Resource::Work, units)?;
        Ok(())
    }

    /// Whether the work may go on: its request is current.
    ///
    /// # Errors
    ///
    /// [`Stop::Cancelled`] when the budget's ticket is stale.
    pub fn check(&self) -> Result<(), Stop> {
        match &self.ticket {
            Some(ticket) => Ok(ticket.check()?),
            None => Ok(()),
        }
    }

    /// Names `relief` as something that gives bytes back when this account
    /// or an ancestor runs short: its reservations of this account hold
    /// bytes of every ancestor too. A relief named before stays named; a
    /// refusing account asks its reliefs in the order they were named.
    /// A weak handle, so that the relief's own reservations of the account
    /// do not keep it alive; a relief that is gone is no longer asked.
    pub fn set_relief(&self, relief: Weak<dyn Relief>) {
        self.account.name_relief(relief);
    }
}

/// Bytes held of an account and its ancestors, given back when dropped.
#[derive(Debug)]
#[must_use = "a reservation gives its bytes back as soon as it is dropped"]
pub struct Reservation {
    account: Arc<Account>,
    bytes: u64,
}

impl Reservation {
    /// The bytes held.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The bytes the account it holds of, or any ancestor, has left: what
    /// a growth could take now, if nothing else draws first.
    #[must_use]
    pub fn available(&self) -> u64 {
        self.account.available(Resource::Bytes)
    }

    /// Holds `more` bytes as well, or refuses and holds what it held.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] as [`Budget::reserve`] refuses.
    pub fn grow(&mut self, more: u64) -> Result<(), Exhausted> {
        self.account.draw(Resource::Bytes, more)?;
        // The account held these bytes already and has just drawn `more`
        // within its limit, so the sum fits: a sum past `u64::MAX` is
        // refused by the draw, with what the account had left.
        self.bytes = self.bytes.saturating_add(more);
        Ok(())
    }

    /// Holds no more than `bytes`, giving the rest back; holds what it held
    /// when that is less.
    pub fn shrink_to(&mut self, bytes: u64) {
        if bytes < self.bytes {
            self.account.give_back(Resource::Bytes, self.bytes - bytes);
            self.bytes = bytes;
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.account.give_back(Resource::Bytes, self.bytes);
    }
}
