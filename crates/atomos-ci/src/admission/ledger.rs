// SPDX-License-Identifier: Apache-2.0

//! The ledger of a run's memory: what each running test is counted to hold,
//! the reservations of its machines, and the requests that wait for room.
//!
//! A test is admitted by its estimate -- the most it held or reserved at
//! once in its last runs, nothing where it was never measured, or what it
//! was measured at where the run stopped it for room ([`super::need`]),
//! never more than the room -- where that fits beside the others
//! ([`Ledger::admits`]). Before its first machine starts, it declares what
//! all its machines that run at once are given, each with its QEMU's own
//! ([`Ledger::declare`]): granted when that fits, as a request is, and
//! counted whole from then on -- the largest of its estimate, its
//! declaration and its reservations, never lent. Each machine it starts
//! asks for the whole memory it is given and QEMU's own beside it first
//! ([`Ledger::ask`]); the test is then counted at the larger of its
//! estimate and its machines' reservations together, so that what a test
//! declares is the least it is counted at, and its history only ever
//! raises that, never stands in for it; a machine that would take it past
//! its declaration is refused ([`Refusal::Past`]). A request is granted
//! when that count fits beside everything else counted within the room,
//! and the host has it free besides ([`Free`]), oldest request first
//! ([`Ledger::granted`]); until then the machine waits, and so does every
//! later request and every test not yet admitted, so that a large machine
//! is never starved by small ones. While a test waits for its declaration,
//! it is counted at the larger of its machines' reservations and what its
//! estimate keeps beyond the requests it waits with: the room its estimate
//! kept for the machines it asks for is what it waits for, and the rest --
//! its own programs, its image builds -- it still holds.
//!
//! What the host has free, and what every bounded group above the run has
//! left, is read at every decision, not once: another run's machines on the
//! same host take memory this run's room was counted with. A machine
//! granted is counted against it until it holds its memory -- what the run
//! reserved and its machines have not yet touched is free only on paper:
//! what a test reserved less what its machines' processes held as the host
//! was read, their QEMUs' and TPMs' resident memory, is what they have not
//! touched. What they held counts only against what the test had reserved
//! then (`Seen`): a reading shows nothing of a machine granted after it,
//! and what machines hold past their reservations -- a QEMU past its own,
//! one ending after its reservation was given back -- the host's free
//! memory already shows, so that it never stands for memory a later grant
//! has not touched. Everything else a test holds -- its programs, its
//! builds -- the host's free memory already shows, and is counted once,
//! there.
//!
//! The reading is of a test's machines together, not of each, and that
//! leaves a limit: from the next reading on, what one machine holds past
//! its reservation -- a QEMU past its own, or the whole of one still ending
//! after its reservation was given back -- counts against a sibling's
//! reservation granted before that reading and not yet touched, and a grant
//! beside it can pass what the host has free by that much, the ending one's
//! until it has ended (roadmap M0.650; its mend reads each machine by its
//! ticket).
//!
//! Three rules make the waiting end:
//!
//! - **A request larger than the room** is refused at once, saying the
//!   room ([`Refusal::Larger`]): it never fits, and waiting would only hold
//!   every request behind it.
//! - **Where every running test waits**, none will end to free room ahead
//!   of the oldest request: the oldest that fits is granted past it.
//! - **Where every running test waits and no request fits the room, or
//!   what the run's own groups have left**, nothing will ever free room:
//!   the requests of the test admitted last that holds a reservation or a
//!   declaration are taken away ([`Ledger::refused`]), and the run stops
//!   that test, which gives its machines' memory back, rather than every
//!   test waiting for ever. A test waits here only where what it holds may
//!   be held for what it asks: a request says what the test's other
//!   reservations do ([`Beside`]), and one whose test's reservations end
//!   without it -- each world of `atomos test`'s steps asks for its own
//!   boot's machines, beside the test's other worlds -- waits for them to
//!   end, and its test is not counted as waiting until it holds none. With
//!   every test's machines declared whole before the first starts, that
//!   happens only where an estimate was too low or the run's own groups
//!   are short; the run says the stopped run has no verdict and starts the
//!   test once more, admitted by what it was measured at
//!   ([`super::need::measured_after`]). A request that fits both and waits
//!   only for what the host has free, or what a group
//!   shared with other runs has left, is never refused: another run's
//!   machines end too. Such a wait is no longer the test's to be spared,
//!   though ([`Ledger::waits_on_others`]): the runner counts it against the
//!   tests' deadlines, so that it ends.
//!
//! A request that waits within its test's declaration for the test's other
//! reservations to end ([`Ledger::held_back`]) waits only where they may
//! end before it is up. Where those it would have to outlast were asked
//! beside it ([`Beside::Held`]), they stand until it is up, and nothing
//! ever moves: it is refused at once ([`Refusal::Within`]), saying what its
//! test declared, what the test's machines hold and what it asks. Where
//! enough of them were asked apart ([`Beside::Apart`]), they end without it
//! -- unless the worlds that hold them stand at once with it, which the
//! ledger cannot know --, and it waits, its wait bounded by the run
//! ([`Ledger::within_declarations`]), which then refuses it saying the same.

use std::collections::{BTreeMap, VecDeque};

/// A test's account: its order of admission in the run.
pub type Account = usize;

/// A request's ticket: its order among the run's requests.
pub type Ticket = u64;

/// What a running test is counted to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Held {
    /// Its estimate, in mebibytes.
    estimate: u64,
    /// Its machines' reservations granted, in mebibytes.
    reserved: u64,
    /// The most it had reserved at once.
    most: u64,
    /// What its machines are declared at, in mebibytes, once its
    /// declaration is granted ([`Ledger::declare`]): counted whole, never
    /// lent, and never asked past.
    declared: Option<u64>,
}

/// What the host has free for the run's machines as a decision is made:
/// read then, not when the run began.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Free {
    /// What may be given now, in mebibytes (`super::room::Reading::least`):
    /// the least of what the host's kernel can give and what every bounded
    /// group above the run has left.
    pub mebibytes: u64,
    /// What the run's own groups have left, in mebibytes, where one is
    /// bounded (`super::room::Reading::own`): nothing but the run's own
    /// machines' ends frees it while every test waits.
    pub own: Option<u64>,
    /// What each running test's machines hold now, in mebibytes: their
    /// QEMUs' and TPMs' resident memory (`super::room::Host::machines`). A
    /// test absent here holds none.
    pub resident: BTreeMap<Account, u64>,
}

/// What a grant read ([`Ledger::granted`]): what may be given and what the
/// run's own groups had left, and what each running test's machines held
/// of what it had reserved as the host was read -- their resident memory,
/// no more than that reservation. A grant of that reading, or a later one, is
/// untouched by this reading whatever the test's machines held past their
/// reservations then.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Seen {
    /// What may be given, in mebibytes ([`Free::mebibytes`]).
    free: u64,
    /// What the run's own groups had left, in mebibytes ([`Free::own`]).
    own: Option<u64>,
    /// What each test's machines held of its reservations, in mebibytes.
    touched: BTreeMap<Account, u64>,
}

/// Why a request is refused as it is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No test of its account runs.
    Unrun,
    /// It asks for more than the room, in mebibytes, which it can never
    /// fit.
    Larger {
        /// The room.
        room: u64,
    },
    /// A test declares its machines a second time.
    Redeclared,
    /// A machine of a test that has not declared its machines. The run
    /// refuses it so (the runner of [`super`]); [`Ledger::ask`] itself
    /// counts such a test by its estimate.
    Undeclared,
    /// A machine of a test that declared its machines asks past the
    /// declaration: its reservations and what they ask for together more
    /// than it -- or, a request asking apart ([`Beside::Apart`]), it alone.
    Past {
        /// What its test declared, in mebibytes.
        declared: u64,
        /// What its machines hold and ask for already, in mebibytes: none
        /// counted for a request asking apart.
        reserved: u64,
    },
    /// A machine's request waits within its test's declaration for the
    /// test's other reservations to end ([`Ledger::held_back`]), and those
    /// it would have to outlast were asked beside it ([`Beside::Held`]):
    /// they end only once it is up, and it never fits. Or, `ending`, enough
    /// of them were asked apart ([`Beside::Apart`]) for it to fit once they
    /// end, and it waited its bound for them all the same (the runner of
    /// [`super`]).
    Within {
        /// What its test declared, in mebibytes.
        declared: u64,
        /// What its test's machines hold, in mebibytes.
        held: u64,
        /// Whether what of that was asked apart leaves it room once ended.
        ending: bool,
    },
}

/// What a test's other reservations do while a request of it waits, as
/// the request says (`atomos_qemu::reservation::Beside`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Beside {
    /// They may be held until it is granted: a harness's test holds the
    /// machines it started while it asks for the next.
    Held,
    /// They end without it: each world of `atomos test`'s steps asks for
    /// its own boot's machines, and holds nothing while it waits.
    Apart,
}

/// A machine's request, or a test's declaration of its machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Request {
    ticket: Ticket,
    account: Account,
    mebibytes: u64,
    beside: Beside,
    /// Whether it is a declaration ([`Ledger::declare`]).
    declares: bool,
}

/// The memory a run of acceptance tests holds, against its room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    /// The room, in mebibytes.
    room: u64,
    /// The running tests.
    held: BTreeMap<Account, Held>,
    /// The granted reservations: their account, their mebibytes and what
    /// they were asked beside.
    granted: BTreeMap<Ticket, (Account, u64, Beside)>,
    /// The granted declarations: their account.
    declarations: BTreeMap<Ticket, Account>,
    /// The requests waiting, the oldest first.
    waiting: VecDeque<Request>,
    /// What the last grant read ([`Ledger::granted`]).
    seen: Option<Seen>,
}

impl Ledger {
    /// The ledger of `room` mebibytes, nothing held.
    #[must_use]
    pub fn new(room: u64) -> Self {
        Self {
            room,
            held: BTreeMap::new(),
            granted: BTreeMap::new(),
            declarations: BTreeMap::new(),
            waiting: VecDeque::new(),
            seen: None,
        }
    }

    /// The room, in mebibytes.
    #[must_use]
    pub fn room(&self) -> u64 {
        self.room
    }

    /// What `account`'s requests waiting ask for together, in mebibytes.
    fn asking(&self, account: Account) -> u64 {
        self.waiting
            .iter()
            .filter(|request| request.account == account)
            .map(|request| request.mebibytes)
            .fold(0, u64::saturating_add)
    }

    /// Whether `account` waits: a request of it waits that its other
    /// reservations may be held for ([`Beside::Held`]), or one of a test
    /// that holds none. A test whose requests each wait apart
    /// ([`Beside::Apart`]) while it holds reservations does not: those end
    /// without them, and free the room they wait for.
    fn waits(&self, account: Account) -> bool {
        let holds = self
            .held
            .get(&account)
            .is_some_and(|held| held.reserved > 0);
        self.waiting
            .iter()
            .any(|request| request.account == account && (request.beside == Beside::Held || !holds))
    }

    /// Whether every running test waits: then none will end to free room.
    fn all_wait(&self) -> bool {
        self.held.keys().all(|account| self.waits(*account))
    }

    /// What a test of `held` is counted at while it asks for `asking`: the
    /// largest of its estimate, its declaration and its reservations where
    /// its machines are declared -- whatever they ask for, within it --, and
    /// where they are not, the larger of its estimate and its reservations
    /// where it asks for nothing, of its reservations and what its estimate
    /// keeps beyond what it asks for where it waits.
    fn count(held: Held, asking: u64) -> u64 {
        match held.declared {
            Some(declared) => held.estimate.max(declared).max(held.reserved),
            None if asking == 0 => held.estimate.max(held.reserved),
            None => held.reserved.max(held.estimate.saturating_sub(asking)),
        }
    }

    /// What `account`'s machines are declared at, once its declaration is
    /// granted: none before, and none where it declared nothing.
    #[must_use]
    pub fn declared(&self, account: Account) -> Option<u64> {
        self.held.get(&account).and_then(|held| held.declared)
    }

    /// What `account` is counted at.
    pub(super) fn counted(&self, account: Account) -> u64 {
        self.held
            .get(&account)
            .map_or(0, |held| Self::count(*held, self.asking(account)))
    }

    /// What every running test is counted at together.
    pub(super) fn counted_all(&self) -> u64 {
        self.held
            .keys()
            .map(|account| self.counted(*account))
            .fold(0, u64::saturating_add)
    }

    /// Whether a test of `estimate` is admitted now: where no request
    /// waits, and it fits beside the running tests, an estimate above the
    /// room counted as the room -- so that one whose history says more
    /// than the room runs alone, and is never counted past it.
    #[must_use]
    pub fn admits(&self, estimate: u64) -> bool {
        self.waiting.is_empty()
            && self.counted_all().saturating_add(estimate.min(self.room)) <= self.room
    }

    /// A test admitted under `account` at `estimate`, no more than the
    /// room.
    pub fn admit(&mut self, account: Account, estimate: u64) {
        self.held.insert(
            account,
            Held {
                estimate: estimate.min(self.room),
                reserved: 0,
                most: 0,
                declared: None,
            },
        );
    }

    /// The test of `account` declares its machines at `mebibytes` under
    /// `ticket`, before any of them starts: what all it starts at once are
    /// given together, and their QEMUs' own. It waits, as a machine's
    /// request does, until [`Ledger::granted`] grants it, which is when the
    /// test, counted at the larger of its estimate and its declaration,
    /// fits beside the others within the room: the host's free memory is
    /// asked as each machine reserves its own. While it waits, the test is
    /// counted at what its estimate keeps beyond it. Refused at once, and
    /// nothing asked, where no test of `account` runs, it declares more
    /// than the room, or it declared already.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unrun`], [`Refusal::Larger`] and [`Refusal::Redeclared`].
    pub fn declare(
        &mut self,
        account: Account,
        ticket: Ticket,
        mebibytes: u64,
    ) -> Result<(), Refusal> {
        let Some(held) = self.held.get(&account) else {
            return Err(Refusal::Unrun);
        };
        if held.declared.is_some()
            || self
                .waiting
                .iter()
                .any(|request| request.account == account && request.declares)
        {
            return Err(Refusal::Redeclared);
        }
        if mebibytes > self.room {
            return Err(Refusal::Larger { room: self.room });
        }
        self.waiting.push_back(Request {
            ticket,
            account,
            mebibytes,
            beside: Beside::Held,
            declares: true,
        });
        Ok(())
    }

    /// A machine of `account` asks for `mebibytes` under `ticket`, its
    /// test's other reservations doing as `beside` says while it waits: it
    /// waits until [`Ledger::granted`] grants it. Refused at once, and
    /// nothing asked, where no test of `account` runs, it asks for more than
    /// the room, or its test declared its machines and it would take them
    /// past the declaration: beside what they hold and ask for already, or,
    /// asking apart, alone -- such a request waits within the declaration
    /// for its test's other reservations to end, as they do without it,
    /// and is refused where those it would have to outlast stand beside it
    /// ([`Refusal::Within`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::Unrun`], [`Refusal::Larger`], [`Refusal::Past`] and
    /// [`Refusal::Within`].
    pub fn ask(
        &mut self,
        account: Account,
        ticket: Ticket,
        (mebibytes, beside): (u64, Beside),
    ) -> Result<(), Refusal> {
        let Some(held) = self.held.get(&account) else {
            return Err(Refusal::Unrun);
        };
        if let Some(declared) = held.declared {
            let reserved = match beside {
                Beside::Held => held.reserved.saturating_add(self.asking(account)),
                Beside::Apart => 0,
            };
            if reserved.saturating_add(mebibytes) > declared {
                return Err(Refusal::Past { declared, reserved });
            }
        }
        if mebibytes > self.room {
            return Err(Refusal::Larger { room: self.room });
        }
        let request = Request {
            ticket,
            account,
            mebibytes,
            beside,
            declares: false,
        };
        if let Some(refusal @ Refusal::Within { ending: false, .. }) = self.within(request) {
            return Err(refusal);
        }
        self.waiting.push_back(request);
        Ok(())
    }

    /// What is seen of `free`: what each running test's machines hold of
    /// what it has reserved now, no more.
    fn seen_in(&self, free: &Free) -> Seen {
        Seen {
            free: free.mebibytes,
            own: free.own,
            touched: self
                .held
                .iter()
                .map(|(account, held)| {
                    let resident = free.resident.get(account).copied().unwrap_or(0);
                    (*account, resident.min(held.reserved))
                })
                .collect(),
        }
    }

    /// What the machines granted have not yet touched by `seen`'s
    /// reading: what each test reserved less what its machines held of its
    /// reservations then -- a grant since counted whole -- counted against
    /// what the host has free, which does not yet show it.
    fn untouched(&self, seen: &Seen) -> u64 {
        self.held
            .iter()
            .map(|(account, held)| {
                let touched = seen.touched.get(account).copied().unwrap_or(0);
                held.reserved.saturating_sub(touched)
            })
            .fold(0, u64::saturating_add)
    }

    /// Whether `request` fits now: within the room ([`Ledger::fits_room`])
    /// and, a machine's, in what the host has free by `seen`, beside what
    /// the machines granted have not yet touched. A declaration holds
    /// nothing of the host's yet: its machines ask the host as each
    /// reserves.
    fn fits(&self, request: Request, seen: &Seen) -> bool {
        self.fits_room(request)
            && (request.declares
                || self.untouched(seen).saturating_add(request.mebibytes) <= seen.free)
    }

    /// Whether `request` fits the room and, a machine's, what the run's own
    /// groups had left by `seen`, beside what the machines granted have not
    /// yet touched: what nothing but the run's own machines' ends can free.
    fn fits_own(&self, request: Request, seen: &Seen) -> bool {
        self.fits_room(request)
            && (request.declares
                || seen.own.is_none_or(|own| {
                    self.untouched(seen).saturating_add(request.mebibytes) <= own
                }))
    }

    /// Whether `request` fits the room: its test, counted as though it were
    /// granted, beside everything else counted -- and a machine's of a test
    /// that declared its machines, within that declaration beside what they
    /// hold: one asking apart waits there for its test's other
    /// reservations to end ([`Ledger::ask`]).
    fn fits_room(&self, request: Request) -> bool {
        if self.held_back(request) {
            return false;
        }
        // Every request waiting is of a test that runs ([`Ledger::ask`],
        // [`Ledger::end`]).
        let held = self.held.get(&request.account).copied().unwrap_or_default();
        let others = self
            .counted_all()
            .saturating_sub(self.counted(request.account));
        let granted = Self::granting(held, request);
        let asking = self
            .asking(request.account)
            .saturating_sub(request.mebibytes);
        others.saturating_add(Self::count(granted, asking)) <= self.room
    }

    /// Whether `request`, a machine's of a test that declared its machines,
    /// would take them past the declaration beside what they hold: it waits
    /// for its test's other reservations to end (a request asking apart,
    /// [`Ledger::ask`]), and holds no later request of another test back.
    fn held_back(&self, request: Request) -> bool {
        !request.declares
            && self.held.get(&request.account).is_some_and(|held| {
                held.declared.is_some_and(|declared| {
                    held.reserved.saturating_add(request.mebibytes) > declared
                })
            })
    }

    /// What `request` is refused for where it waits within its test's
    /// declaration ([`Ledger::held_back`]): what the test declared, what its
    /// machines hold, and whether what of that was asked apart
    /// ([`Beside::Apart`]) leaves it room once ended -- what was asked
    /// beside it stands until it is up. None where it is not held back.
    fn within(&self, request: Request) -> Option<Refusal> {
        let held = self.held.get(&request.account)?;
        let declared = held.declared.filter(|_| self.held_back(request))?;
        let standing = self
            .granted
            .values()
            .filter(|(account, _, beside)| *account == request.account && *beside == Beside::Held)
            .map(|(_, mebibytes, _)| *mebibytes)
            .fold(0, u64::saturating_add);
        Some(Refusal::Within {
            declared,
            held: held.reserved,
            ending: standing.saturating_add(request.mebibytes) <= declared,
        })
    }

    /// The requests waiting within their test's declaration
    /// ([`Ledger::held_back`]), the oldest first, each with its test's
    /// account, what it asks for, in mebibytes, and what it is refused for
    /// ([`Refusal::Within`]):
    /// the run refuses one that never fits at once, and one whose wait may
    /// end -- enough of what it waits for was asked apart -- once it has
    /// waited its bound, since the ledger cannot know whether the worlds
    /// that hold it end before it is up.
    #[must_use]
    pub fn within_declarations(&self) -> Vec<(Ticket, Account, u64, Refusal)> {
        self.waiting
            .iter()
            .filter_map(|request| {
                let refusal = self.within(*request)?;
                Some((request.ticket, request.account, request.mebibytes, refusal))
            })
            .collect()
    }

    /// What a test of `held` holds once `request` of it is granted: its
    /// declaration, or one more machine's reservation.
    fn granting(held: Held, request: Request) -> Held {
        if request.declares {
            Held {
                declared: Some(request.mebibytes),
                ..held
            }
        } else {
            let reserved = held.reserved.saturating_add(request.mebibytes);
            Held {
                reserved,
                most: held.most.max(reserved),
                ..held
            }
        }
    }

    /// The requests granted now, by what the host has `free`, the oldest
    /// first, as many as fit in order: the first that does not fit holds
    /// every later one, but where every running test waits, when the oldest
    /// that fits is granted -- and one that waits within its test's
    /// declaration for the test's other reservations to end
    /// ([`Ledger::held_back`]) holds none: their end is the test's own. Each granted is counted as untouched in `free`
    /// until a later reading says its machines hold it: what they held as
    /// `free` was read stands only for what they had reserved then.
    pub fn granted(&mut self, free: &Free) -> Vec<Ticket> {
        let seen = self.seen_in(free);
        let mut granted = Vec::new();
        loop {
            let oldest = self
                .waiting
                .iter()
                .position(|request| !self.held_back(*request));
            let next = match oldest {
                Some(oldest)
                    if self
                        .waiting
                        .get(oldest)
                        .is_some_and(|request| self.fits(*request, &seen)) =>
                {
                    Some(oldest)
                }
                Some(_) if self.all_wait() => self
                    .waiting
                    .iter()
                    .position(|request| self.fits(*request, &seen)),
                _ => None,
            };
            let Some(request) = next.and_then(|next| self.waiting.remove(next)) else {
                self.seen = Some(seen);
                return granted;
            };
            let held = self.held.get(&request.account).copied().unwrap_or_default();
            if request.declares {
                self.declarations.insert(request.ticket, request.account);
            } else {
                self.granted.insert(
                    request.ticket,
                    (request.account, request.mebibytes, request.beside),
                );
            }
            self.held
                .insert(request.account, Self::granting(held, request));
            granted.push(request.ticket);
        }
    }

    /// Whether the run is stuck: every running test waits, and no request
    /// fits the room, or what the run's own groups had left at the last
    /// grant -- nothing of the run's will ever free room. One that waits
    /// only for what the host has free is not: what holds it there may end.
    #[must_use]
    pub fn stuck(&self) -> bool {
        let seen = self.seen.clone().unwrap_or_default();
        !self.waiting.is_empty()
            && self.all_wait()
            && !self
                .waiting
                .iter()
                .any(|request| self.fits_own(*request, &seen))
    }

    /// Whether every running test waits, and only for what others hold:
    /// what the host has free, or what a group shared with other runs has
    /// left, as the last grant read it. Nothing of the run's will end to
    /// free that, and the run is not [stuck](Ledger::stuck): what holds it
    /// is others', which end -- but nothing bounds when.
    #[must_use]
    pub fn waits_on_others(&self) -> bool {
        let seen = self.seen.clone().unwrap_or_default();
        !self.waiting.is_empty()
            && self.all_wait()
            && !self.stuck()
            && !self
                .waiting
                .iter()
                .any(|request| self.fits(*request, &seen))
    }

    /// The requests waiting, the oldest first.
    #[must_use]
    pub fn waiting(&self) -> Vec<Ticket> {
        self.waiting.iter().map(|request| request.ticket).collect()
    }

    /// The requests taken from those waiting now, where the run is
    /// [stuck](Ledger::stuck): those of the test admitted last that holds a
    /// reservation or a declaration, which its end gives back -- the run
    /// stops it (the runner of [`super`]) --, the test counted at its reservations
    /// and its declaration from then on (`Ledger::forgone`). The most it
    /// asked for at once is kept as the most it held. None where the run is
    /// not stuck. (Where no test holds a reservation or a declaration, a
    /// request always fits: the tests were admitted within the room, nothing
    /// is admitted while a request waits, and a test that waits for its
    /// declaration is counted at what its estimate keeps beyond it.)
    pub fn refused(&mut self) -> Vec<Ticket> {
        let holding = self
            .held
            .iter()
            .rev()
            .find(|(_, held)| held.reserved > 0 || held.declared.is_some())
            .map(|(account, _)| *account);
        let Some(last) = holding.filter(|_| self.stuck()) else {
            return Vec::new();
        };
        let asked = self
            .waiting
            .iter()
            .filter(|request| request.account == last && !request.declares)
            .map(|request| request.mebibytes)
            .fold(0, u64::saturating_add);
        self.held
            .entry(last)
            .and_modify(|held| held.most = held.most.max(held.reserved.saturating_add(asked)));
        let (refused, kept): (VecDeque<Request>, VecDeque<Request>) = self
            .waiting
            .iter()
            .partition(|request| request.account == last);
        self.waiting = kept;
        self.forgone(last);
        refused.into_iter().map(|request| request.ticket).collect()
    }

    /// The test of `account` counted at its reservations from now on: a
    /// request of it was refused or given up while it waited. While the
    /// request waited, its test was counted without what it asked for, and
    /// the room it left may have been granted to another meanwhile; its
    /// estimate coming back would count the run past its room. So no event
    /// but a grant raises what a test is counted at, and every later
    /// request of it is held to the room as it asks.
    fn forgone(&mut self, account: Account) {
        // Every request is of a test that runs ([`Ledger::ask`]), and the
        // test refused is one held: the test is always there.
        self.held
            .entry(account)
            .and_modify(|held| held.estimate = 0);
    }

    /// The machine of `ticket` ended, or its request was given up before it
    /// was granted: its memory given back, or its request taken away, its
    /// test counted at its reservations from then on (`Ledger::forgone`).
    /// A declaration given back leaves its test's machines undeclared.
    pub fn release(&mut self, ticket: Ticket) {
        if let Some((account, mebibytes, _)) = self.granted.remove(&ticket)
            && let Some(held) = self.held.get_mut(&account)
        {
            held.reserved = held.reserved.saturating_sub(mebibytes);
        }
        if let Some(account) = self.declarations.remove(&ticket)
            && let Some(held) = self.held.get_mut(&account)
        {
            held.declared = None;
        }
        if let Some(position) = self
            .waiting
            .iter()
            .position(|request| request.ticket == ticket)
            && let Some(request) = self.waiting.remove(position)
        {
            self.forgone(request.account);
        }
    }

    /// The test of `account` ended: what it held given back, its requests
    /// taken away. The most it had reserved at once, in mebibytes.
    pub fn end(&mut self, account: Account) -> u64 {
        self.waiting.retain(|request| request.account != account);
        self.granted.retain(|_, (owner, _, _)| *owner != account);
        self.declarations.retain(|_, owner| *owner != account);
        self.held.remove(&account).map_or(0, |held| held.most)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::Beside::{self, Apart, Held};
    use super::{Free, Ledger, Refusal, Ticket};

    /// A gibibyte, in mebibytes.
    const GIB: u64 = 1024;

    /// No request.
    const NONE: Vec<Ticket> = Vec::new();

    /// A host with more free than any run asks for, whose tests run in no
    /// groups of their own: only the room decides.
    fn plenty() -> Free {
        Free {
            mebibytes: u64::MAX,
            own: None,
            resident: BTreeMap::new(),
        }
    }

    /// A host with `mebibytes` free, in no bounded group, its tests'
    /// machines holding what `resident` says, by account.
    fn host(mebibytes: u64, resident: &[(usize, u64)]) -> Free {
        Free {
            mebibytes,
            own: None,
            resident: resident.iter().copied().collect(),
        }
    }

    /// What `ledger`'s granted reservations hold together: the machines'
    /// memory.
    fn reserved(ledger: &Ledger) -> u64 {
        ledger
            .granted
            .values()
            .map(|(_, mebibytes, _)| mebibytes)
            .sum()
    }

    /// How many tests `ledger` counts as running.
    fn running(ledger: &Ledger) -> usize {
        ledger.held.len()
    }

    /// Verifies: REQ-CI-641. Technique: scenario (the fault of
    /// atomos-build17, 2026-12-24, 24 reds). Oracle: specification: what
    /// the machines are given never exceeds the room.
    #[test]
    fn the_fault_of_the_plane_floor_s_run_is_held_to_the_room_where_history_let_it_overflow() {
        // The run's numbers, the scenario's premise: 241.9 GiB of room,
        // every test of a plane machine admitted at ten gibibytes, never
        // measured since the floor grew -- twenty-one at once, as the run
        // started them -- each booting its plane machine in 16 GiB and a
        // prober in one and a half, which `atomos test` reserves in one
        // request: more than the room together.
        let room = 247_706;
        let boot = 16 * GIB + 1536;
        // Admitted by reservation, the same tests' machines are granted
        // only as far as the room holds them.
        let mut ledger = Ledger::new(room);
        for account in 0..21 {
            assert!(
                ledger.admits(10 * GIB),
                "test {account} is admitted as before"
            );
            ledger.admit(account, 10 * GIB);
        }
        for (account, ticket) in (0..21).zip(0..) {
            assert_eq!(ledger.ask(account, ticket, (boot, Held)), Ok(()));
        }
        let granted = ledger.granted(&plenty());
        assert!(reserved(&ledger) <= room, "{} of {room}", reserved(&ledger));
        assert_eq!(
            granted.len(),
            13,
            "as many boots as the room holds, and no more: 13 of 17.5 GiB"
        );
        assert!(ledger.counted_all() <= room);
        // Each test that ends lets the next start its machines.
        let mut ended = 0;
        while running(&ledger) > 0 {
            ledger.end(ended);
            ended += 1;
            ledger.granted(&plenty());
            assert!(reserved(&ledger) <= room);
        }
    }

    /// The run of atomos-build23 of 2026-12-26 replayed: twenty-one tests
    /// admitted at ten gibibytes each, never measured there, each booting a
    /// plane machine of 16 GiB and a prober of one and a half, whose
    /// kernels touch all of it as they start, in one request -- asked for at
    /// `asked` of what they are given with QEMU's own, while what the host
    /// holds of them is all of that. The most the host held of the run's
    /// machines at once, in mebibytes, and the room.
    fn the_build23_run(asked: impl Fn(u64) -> u64) -> (u64, u64) {
        use atomos_qemu::machine::{Display, mebibytes};
        use atomos_qemu::reservation::needed;
        // The room the run of build23 had: its slice's bound, 239.1 GiB.
        let room = 244_844;
        let given =
            needed(mebibytes(16 * GIB), Display::None) + needed(mebibytes(1536), Display::None);
        let mut ledger = Ledger::new(room);
        for account in 0..21 {
            if ledger.admits(10 * GIB) {
                ledger.admit(account, 10 * GIB);
            }
        }
        let tests = running(&ledger);
        for (account, ticket) in (0..tests).zip(0..) {
            assert_eq!(ledger.ask(account, ticket, (asked(given), Held)), Ok(()));
        }
        let (mut most, mut ended) = (0, 0);
        while running(&ledger) > 0 {
            ledger.granted(&plenty());
            most = most.max(u64::try_from(ledger.granted.len()).unwrap_or(u64::MAX) * given);
            ledger.end(ended);
            ended += 1;
        }
        (most, room)
    }

    /// Verifies: REQ-CI-641. Technique: scenario (the run of atomos-build23,
    /// 2026-12-26). Oracle: specification: machines asked for at all they
    /// are given and QEMU's own never hold more of the host than the room.
    #[test]
    fn the_build23_run_asked_by_what_its_machines_are_given_stays_within_the_room() {
        let (most, room) = the_build23_run(|given| given);
        assert!(most <= room, "{most} MiB held of {room}");
        assert!(
            most > room / 2,
            "and the room is used: {most} MiB held of {room}"
        );
    }

    /// Verifies: REQ-CI-641. Technique: breaker (the machines admitted by
    /// the measured peak of their tests' history again, in place of what
    /// they are given). Oracle: specification: the same run then holds more
    /// of the host than the room -- the check above bites on the old way.
    #[test]
    fn the_build23_run_asked_by_its_tests_measured_peak_overflows_the_room() {
        let (most, room) = the_build23_run(|_| 10 * GIB);
        assert!(most > room, "{most} MiB held of {room}");
    }

    /// Verifies: REQ-CI-641, REQ-CI-642. Technique: boundary (an estimate
    /// planted below what the machines are given). Oracle: specification:
    /// a history too low does not overbook, and the most reserved is kept.
    #[test]
    fn a_planted_history_that_is_too_low_does_not_overbook() {
        let mut ledger = Ledger::new(40 * GIB);
        for account in 0..4 {
            assert!(ledger.admits(GIB));
            ledger.admit(account, GIB);
        }
        for (account, ticket) in (0..4).zip(0..) {
            assert_eq!(ledger.ask(account, ticket, (16 * GIB, Held)), Ok(()));
        }
        assert_eq!(ledger.granted(&plenty()), vec![0, 1], "two fit in forty");
        assert_eq!(reserved(&ledger), 32 * GIB);
        assert!(
            !ledger.admits(GIB),
            "no test is admitted past a waiting machine"
        );
        assert_eq!(
            ledger.end(0),
            16 * GIB,
            "the most it reserved, for its history"
        );
        assert_eq!(ledger.granted(&plenty()), vec![2]);
        assert_eq!(reserved(&ledger), 32 * GIB);
    }

    /// Verifies: REQ-CI-641. Technique: boundary (a machine of the room
    /// and one a mebibyte above it). Oracle: specification: a machine that
    /// can never fit is refused at once, saying the room, and nothing waits
    /// behind it; one of exactly the room is granted once it is alone.
    #[test]
    fn a_machine_larger_than_the_room_is_refused_at_once_and_one_of_the_room_waits_its_turn() {
        let mut ledger = Ledger::new(8 * GIB);
        ledger.admit(0, 2 * GIB);
        ledger.admit(1, 2 * GIB);
        assert_eq!(
            ledger.ask(1, 10, (8 * GIB + 1, Held)),
            Err(Refusal::Larger { room: 8 * GIB })
        );
        assert!(ledger.waiting().is_empty(), "nothing waits for it");
        assert!(ledger.admits(4 * GIB), "and no test waits behind it");
        assert_eq!(ledger.ask(1, 11, (8 * GIB, Held)), Ok(()));
        assert_eq!(
            ledger.granted(&plenty()),
            NONE,
            "test 0 still holds its estimate"
        );
        assert_eq!(ledger.end(0), 0);
        assert_eq!(ledger.granted(&plenty()), vec![11], "alone, it fits");
        assert!(!ledger.admits(1), "nothing is admitted beside it");
        assert_eq!(ledger.end(1), 8 * GIB);
    }

    /// Verifies: REQ-CI-641. Technique: boundary (an estimate above the
    /// room). Oracle: specification: a test whose history says more than
    /// the room runs alone and is counted at the room, never past it.
    #[test]
    fn a_test_whose_history_says_more_than_the_room_runs_alone_counted_at_the_room() {
        let mut ledger = Ledger::new(8 * GIB);
        assert!(ledger.admits(64 * GIB), "a run of none admits any one");
        ledger.admit(0, 64 * GIB);
        assert_eq!(ledger.counted_all(), 8 * GIB);
        assert!(!ledger.admits(1), "nothing beside it");
        assert_eq!(ledger.ask(0, 1, (8 * GIB, Held)), Ok(()));
        assert_eq!(ledger.granted(&plenty()), vec![1]);
        assert_eq!(ledger.counted_all(), 8 * GIB);
        assert_eq!(ledger.ask(0, 2, (1, Held)), Ok(()));
        assert_eq!(ledger.granted(&plenty()), NONE, "the room is full");
        assert!(ledger.stuck(), "and only it could free it");
        assert_eq!(ledger.refused(), vec![2]);
    }

    /// Verifies: REQ-CI-641. Technique: state transition (the host's free
    /// memory read at each decision, a granted machine untouched, then
    /// touched). Oracle: specification: a machine is granted only where
    /// the host has it free beside what granted machines have not yet
    /// touched, and one that waits only for the host is never refused.
    #[test]
    fn a_machine_waits_for_the_host_s_free_memory_beside_what_granted_machines_have_not_touched() {
        let mut ledger = Ledger::new(100 * GIB);
        ledger.admit(0, GIB);
        ledger.admit(1, GIB);
        assert_eq!(ledger.ask(0, 1, (16 * GIB, Held)), Ok(()));
        // Another run's machines hold all but ten gibibytes.
        assert_eq!(ledger.granted(&host(10 * GIB, &[(0, 0), (1, 0)])), NONE);
        assert!(!ledger.stuck(), "the room holds it: only the host is short");
        assert_eq!(ledger.refused(), NONE);
        // They ended: granted.
        assert_eq!(ledger.granted(&host(40 * GIB, &[(0, 0), (1, 0)])), vec![1]);
        // Test 0's machine has touched none of its memory yet: the host's
        // thirty free do not show it, and twenty more do not fit beside it.
        assert_eq!(ledger.ask(1, 2, (20 * GIB, Held)), Ok(()));
        assert_eq!(
            ledger.granted(&host(30 * GIB, &[(0, 0), (1, 0)])),
            NONE,
            "sixteen untouched and twenty asked are more than thirty"
        );
        assert_eq!(
            ledger.granted(&host(36 * GIB - 1, &[(0, 0), (1, 0)])),
            NONE,
            "a mebibyte short is short"
        );
        // Once its machine holds it, the host's free memory says it.
        assert_eq!(
            ledger.granted(&host(24 * GIB, &[(0, 16 * GIB + 300)])),
            vec![2]
        );
        // A build beside a granted machine is no machine's: test 2's first
        // machine untouched, its build grown by eight gibibytes, which the
        // host's free memory shows -- its machine still counts whole.
        ledger.admit(2, GIB);
        let touched = [(0, 16 * GIB + 300), (1, 20 * GIB)];
        assert_eq!(ledger.ask(2, 3, (16 * GIB, Held)), Ok(()));
        assert_eq!(ledger.granted(&host(30 * GIB, &touched)), vec![3]);
        assert_eq!(ledger.ask(2, 4, (4 * GIB, Held)), Ok(()));
        assert_eq!(
            ledger.granted(&host(20 * GIB - 1, &touched)),
            NONE,
            "sixteen untouched beside four, whatever its build holds"
        );
        assert_eq!(ledger.granted(&host(20 * GIB, &touched)), vec![4]);
        // A machine that holds more than it reserved -- its QEMU past its
        // own -- leaves nothing untouched, and never less than nought.
        assert_eq!(ledger.ask(1, 5, (GIB, Held)), Ok(()));
        let past = [(0, 17 * GIB), (1, 21 * GIB), (2, 20 * GIB)];
        assert_eq!(ledger.granted(&host(GIB - 1, &past)), NONE);
        assert_eq!(ledger.granted(&host(GIB, &past)), vec![5]);
    }

    /// Verifies: REQ-CI-641. Technique: scenario (the review's double
    /// count: two tests in no groups of their own, each holding a touched
    /// machine of 16 GiB, each asking for two more on a host of 60 GiB).
    /// Oracle: specification: a machine that holds its memory is counted
    /// once, by the host's free memory, and the two are granted.
    #[test]
    fn touched_machines_of_tests_without_groups_are_counted_once_by_the_host_s_free_memory() {
        let mut ledger = Ledger::new(60 * GIB);
        ledger.admit(0, GIB);
        ledger.admit(1, GIB);
        assert_eq!(ledger.ask(0, 1, (16 * GIB, Held)), Ok(()));
        assert_eq!(ledger.ask(1, 2, (16 * GIB, Held)), Ok(()));
        assert_eq!(ledger.granted(&host(60 * GIB, &[])), vec![1, 2]);
        assert_eq!(ledger.ask(0, 3, (2 * GIB, Held)), Ok(()));
        assert_eq!(ledger.ask(1, 4, (2 * GIB, Held)), Ok(()));
        // Their machines hold all of it: 28 GiB free.
        let held = [(0, 16 * GIB), (1, 16 * GIB)];
        assert_eq!(ledger.granted(&host(28 * GIB, &held)), vec![3, 4]);
        assert!(!ledger.waits_on_others());
    }

    /// Verifies: REQ-CI-641. Technique: state transition (a request given
    /// up while it waits, after the room it left was granted to another).
    /// Oracle: specification: no test is counted past the room: its test is
    /// counted at its reservations from then on, its estimate gone with the
    /// request.
    #[test]
    fn a_request_given_up_while_it_waits_leaves_its_test_counted_at_its_reservations() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 7);
        ledger.admit(1, 1);
        ledger.admit(2, 11);
        ledger.admit(3, 45);
        assert_eq!(ledger.ask(1, 5, (38, Held)), Ok(()));
        assert_eq!(
            ledger.granted(&plenty()),
            NONE,
            "63 and 38 are more than 100"
        );
        // Test 0 waits for a mebibyte: counted at six, it leaves 38 free.
        assert_eq!(ledger.ask(0, 6, (1, Held)), Ok(()));
        assert_eq!(ledger.granted(&plenty()), vec![5]);
        assert_eq!(ledger.counted_all(), 100);
        ledger.release(6);
        assert_eq!(
            ledger.counted(0),
            0,
            "test 0 counted at its reservations, none"
        );
        assert_eq!(ledger.counted_all(), 94);
    }

    /// Verifies: REQ-CI-641. Technique: state transition (every test
    /// waits; the run's own groups short, then the host alone). Oracle:
    /// specification: where what the run's own groups have left cannot
    /// hold any request while every test waits, nothing of the run's will
    /// free it, and the run is stuck; where only the host is short, it is
    /// not.
    #[test]
    fn a_run_whose_own_groups_have_no_room_left_while_every_test_waits_is_stuck() {
        let mut ledger = Ledger::new(40 * GIB);
        ledger.admit(0, GIB);
        ledger.admit(1, GIB);
        assert_eq!(ledger.ask(0, 1, (16 * GIB, Held)), Ok(()));
        assert_eq!(ledger.ask(1, 2, (16 * GIB, Held)), Ok(()));
        let resident = [(0, 17 * GIB), (1, 17 * GIB)];
        assert_eq!(
            ledger.granted(&host(100 * GIB, &[(0, GIB), (1, GIB)])),
            vec![1, 2]
        );
        // Each holds its machine and a gibibyte of its own, and asks for
        // seven more: the room holds them, the slice's six left do not.
        assert_eq!(ledger.ask(0, 3, (7 * GIB, Held)), Ok(()));
        assert_eq!(ledger.ask(1, 4, (7 * GIB, Held)), Ok(()));
        let short = Free {
            mebibytes: 6 * GIB,
            own: Some(6 * GIB),
            resident: resident.into_iter().collect(),
        };
        assert_eq!(ledger.granted(&short), NONE);
        assert!(ledger.stuck(), "only the run's own machines could free it");
        assert_eq!(ledger.refused(), vec![4], "the test admitted last");
        // The same with the host short and the slice not.
        assert_eq!(ledger.ask(1, 5, (7 * GIB, Held)), Ok(()));
        let host_short = Free {
            own: Some(30 * GIB),
            ..short
        };
        assert_eq!(ledger.granted(&host_short), NONE);
        assert!(!ledger.stuck(), "another run's machines may end");
        assert!(ledger.waits_on_others(), "and only theirs");
        // Test 0 asks no more: not every test waits.
        ledger.release(3);
        assert_eq!(ledger.granted(&host_short), NONE);
        assert!(!ledger.waits_on_others(), "test 0 runs on, and may end");
    }

    /// Verifies: REQ-CI-641. Technique: state transition. Oracle:
    /// specification: waiting ends when room frees.
    #[test]
    fn waiting_ends_when_room_frees() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 10);
        ledger.admit(1, 10);
        ledger.ask(0, 1, (60, Held)).expect("asked");
        assert_eq!(ledger.granted(&plenty()), vec![1]);
        ledger.ask(1, 2, (60, Held)).expect("asked");
        assert_eq!(
            ledger.granted(&plenty()),
            NONE,
            "sixty beside sixty is more than the room"
        );
        assert_eq!(
            ledger.refused(),
            NONE,
            "test 0 runs, and will free its room"
        );
        ledger.release(1);
        assert_eq!(
            ledger.granted(&plenty()),
            vec![2],
            "the machine that ended made room"
        );
        assert_eq!(ledger.counted_all(), 70, "test 0 at its estimate again");
    }

    /// Verifies: REQ-CI-641, REQ-CI-642. Technique: state transition.
    /// Oracle: specification: where every test waits and nothing fits,
    /// the test admitted last that holds a reservation is refused, the
    /// most it asked for kept, and the others go on.
    #[test]
    fn where_every_test_waits_and_nothing_fits_the_last_admitted_is_refused() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 10);
        ledger.admit(1, 10);
        ledger.ask(0, 1, (50, Held)).expect("asked");
        ledger.ask(1, 2, (40, Held)).expect("asked");
        assert_eq!(ledger.granted(&plenty()), vec![1, 2]);
        ledger.ask(0, 3, (30, Held)).expect("asked");
        ledger.ask(1, 4, (30, Held)).expect("asked");
        assert_eq!(ledger.granted(&plenty()), NONE);
        assert!(ledger.stuck());
        assert_eq!(ledger.waiting(), vec![3, 4]);
        assert_eq!(ledger.refused(), vec![4]);
        assert_eq!(ledger.counted(1), 40, "test 1 counted at its reservations");
        assert!(ledger.counted_all() <= 100);
        assert_eq!(ledger.refused(), NONE, "test 1 no longer waits");
        assert_eq!(ledger.end(1), 70, "the most it asked for, for its history");
        assert_eq!(ledger.granted(&plenty()), vec![3]);
    }

    /// Verifies: REQ-CI-641. Technique: state transition. Oracle:
    /// specification: a test that waits still holds what its estimate
    /// keeps beyond its requests, and where every test waits, the oldest
    /// request that fits is granted past the one that does not.
    #[test]
    fn a_waiting_test_keeps_the_rest_of_its_estimate_and_the_first_that_fits_goes_on() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 10);
        ledger.admit(1, 50);
        ledger.ask(0, 1, (40, Held)).expect("asked");
        assert_eq!(ledger.granted(&plenty()), vec![1]);
        ledger.ask(0, 2, (20, Held)).expect("asked");
        assert_eq!(
            ledger.granted(&plenty()),
            NONE,
            "sixty beside fifty is more than the room"
        );
        ledger.ask(1, 3, (20, Held)).expect("asked");
        assert_eq!(
            ledger.counted_all(),
            70,
            "forty reserved, and thirty kept beyond twenty"
        );
        assert_eq!(
            ledger.granted(&plenty()),
            vec![2],
            "every test waits, and test 0's fits"
        );
        assert_eq!(
            ledger.granted(&plenty()),
            NONE,
            "test 0 runs, and will free its room"
        );
        assert!(!ledger.stuck());
    }

    /// Verifies: REQ-CI-641. Technique: scenario (the plane floor's
    /// tests, each asking for its plane machine and then its prober as it
    /// boots them). Oracle: specification: no test is refused, the room
    /// is never exceeded, and every machine is granted in the end.
    #[test]
    fn machines_asked_one_by_one_as_their_tests_boot_never_strand_the_run() {
        let room = 247_706;
        let mut ledger = Ledger::new(room);
        for account in 0..21 {
            assert!(ledger.admits(10 * GIB));
            ledger.admit(account, 10 * GIB);
        }
        let (mut planes, mut probers) = (BTreeMap::new(), BTreeMap::new());
        let mut fresh = Vec::new();
        for (account, ticket) in (0..21).zip(0..) {
            assert_eq!(ledger.ask(account, ticket, (16 * GIB, Held)), Ok(()));
            planes.insert(ticket, account);
            fresh.extend(ledger.granted(&plenty()));
        }
        let (mut next, mut ended) = (100, 0);
        while running(&ledger) > 0 {
            assert!(!ledger.stuck(), "{ledger:?}");
            assert_eq!(ledger.refused(), NONE);
            assert!(reserved(&ledger) <= room, "{} of {room}", reserved(&ledger));
            let ticket = fresh.pop().expect("a machine granted while tests run");
            if let Some(account) = planes.remove(&ticket) {
                assert_eq!(ledger.ask(account, next, (GIB, Held)), Ok(()));
                probers.insert(next, account);
                next += 1;
            } else {
                ledger.end(probers.remove(&ticket).expect("a prober"));
                ended += 1;
            }
            fresh.extend(ledger.granted(&plenty()));
        }
        assert_eq!(ended, 21);
    }

    /// A world of [`worlds_run`]: not yet asked, its request waiting, its
    /// machines granted, or ended -- by its ticket.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum World {
        Unasked,
        Waiting(Ticket),
        Granted(Ticket),
        Ended,
    }

    /// Every order in which the worlds of one test of steps, each asking
    /// apart for its machines of the mebibytes `worlds` says, can ask and
    /// end -- in a slice of `slice` mebibytes that is the run's room and
    /// its own group's bound, the test admitted at `estimate`, every
    /// machine granted holding what it reserved -- each order held to the
    /// run: the run never stuck, no request refused, nothing past the
    /// slice, and every world run in the end. How many orders there were.
    fn worlds_run(worlds: &[u64], slice: u64, estimate: u64) -> usize {
        let mut ledger = Ledger::new(slice);
        assert!(ledger.admits(estimate));
        ledger.admit(0, estimate);
        let state = vec![World::Unasked; worlds.len()];
        orders(worlds, (ledger, state, 0), slice)
    }

    /// The orders on from `ledger`, the worlds as `state` says, the next
    /// ticket `next` ([`worlds_run`]).
    fn orders(
        worlds: &[u64],
        (ledger, state, next): (Ledger, Vec<World>, Ticket),
        slice: u64,
    ) -> usize {
        let mut ran = 0;
        for (world, now) in state.iter().enumerate() {
            let (mut ledger, mut state) = (ledger.clone(), state.clone());
            match *now {
                World::Unasked => {
                    assert_eq!(ledger.ask(0, next, (worlds[world], Apart)), Ok(()));
                    state[world] = World::Waiting(next);
                }
                World::Granted(ticket) => {
                    ledger.release(ticket);
                    state[world] = World::Ended;
                }
                World::Waiting(_) | World::Ended => continue,
            }
            let holding = reserved(&ledger);
            let left = slice.saturating_sub(holding);
            let free = Free {
                mebibytes: left,
                own: Some(left),
                resident: [(0, holding)].into_iter().collect(),
            };
            for ticket in ledger.granted(&free) {
                let world = state
                    .iter()
                    .position(|world| *world == World::Waiting(ticket))
                    .expect("a world's request");
                state[world] = World::Granted(ticket);
            }
            assert!(reserved(&ledger) <= slice, "{state:?}");
            assert!(!ledger.stuck(), "stuck: {state:?} {ledger:?}");
            assert!(!ledger.waits_on_others(), "{state:?}");
            assert_eq!(ledger.refused(), NONE, "{state:?}");
            ran += orders(worlds, (ledger, state, next + 1), slice);
        }
        if ran == 0 {
            // Nothing more can happen: every world has run.
            assert!(
                state.iter().all(|world| *world == World::Ended),
                "worlds left that never ran: {state:?}"
            );
            assert_eq!(ledger.waiting(), NONE);
            return 1;
        }
        ran
    }

    /// Verifies: REQ-CI-641, REQ-TEST-876. Technique: model -- every order
    /// of the requests and ends of two to four worlds of one test, in
    /// slices that hold one fewer of them down to one, of worlds alike and
    /// unlike, the test admitted at a world and at the slice. Oracle:
    /// specification: worlds asking apart wait for each other's ends, and
    /// every one runs; none is refused, and the run is never stuck.
    #[test]
    fn every_order_of_worlds_asking_apart_in_a_slice_too_small_for_all_runs_every_world() {
        let world = 17 * GIB;
        // Two worlds one at a time: each asks first, and the other asks
        // while it runs or after it ended -- four orders, each walked.
        assert_eq!(worlds_run(&[world, world], world + GIB, world), 4);
        for worlds in 2..=4_u64 {
            let alike = vec![world; usize::try_from(worlds).expect("a few")];
            for held in 1..worlds {
                let slice = held * world + GIB;
                worlds_run(&alike, slice, world);
                worlds_run(&alike, slice, slice);
            }
        }
        // Worlds unlike: one the slice holds only alone, one beside a
        // small one.
        worlds_run(&[30 * GIB, 4 * GIB, 17 * GIB], 32 * GIB, 4 * GIB);
        worlds_run(&[4 * GIB, 30 * GIB, 4 * GIB, 26 * GIB], 32 * GIB, 32 * GIB);
    }

    /// Verifies: REQ-CI-641. Technique: state transition. Oracle:
    /// specification: a test that holds a machine and asks for another
    /// its own holds the room of, saying it holds it meanwhile, truly waits
    /// on itself and is refused; asking apart, it waits for its own end,
    /// and is granted then; holding nothing, a test asking apart waits as
    /// any does, and the one that holds is refused.
    #[test]
    fn a_test_that_truly_waits_on_itself_is_refused_and_one_asking_apart_waits_for_its_end() {
        let slice = 20 * GIB;
        let full = Free {
            mebibytes: 3 * GIB,
            own: Some(3 * GIB),
            resident: [(0, 17 * GIB)].into_iter().collect(),
        };
        let mut ledger = Ledger::new(slice);
        ledger.admit(0, GIB);
        assert_eq!(ledger.ask(0, 1, (17 * GIB, Apart)), Ok(()));
        assert_eq!(ledger.granted(&plenty()), vec![1]);
        // Held for: it waits on itself.
        let mut held = ledger.clone();
        assert_eq!(held.ask(0, 2, (17 * GIB, Held)), Ok(()));
        assert_eq!(held.granted(&full), NONE);
        assert!(held.stuck(), "nothing but its own end frees room");
        assert_eq!(held.refused(), vec![2]);
        // Apart: it waits for its other world, and is granted at its end.
        assert_eq!(ledger.ask(0, 2, (17 * GIB, Apart)), Ok(()));
        assert_eq!(ledger.granted(&full), NONE);
        assert!(!ledger.stuck(), "its other world ends without it");
        assert!(!ledger.waits_on_others());
        assert_eq!(ledger.refused(), NONE);
        ledger.release(1);
        assert_eq!(ledger.granted(&plenty()), vec![2]);
        // Two tests: one holds a machine and asks for another, held for;
        // the other holds nothing and asks apart. Both wait, nothing fits:
        // the one that holds is refused, the other granted after.
        let mut two = Ledger::new(slice);
        two.admit(0, GIB);
        two.admit(1, GIB);
        assert_eq!(two.ask(0, 1, (17 * GIB, Held)), Ok(()));
        assert_eq!(two.granted(&plenty()), vec![1]);
        assert_eq!(two.ask(0, 2, (17 * GIB, Held)), Ok(()));
        assert_eq!(two.ask(1, 3, (17 * GIB, Apart)), Ok(()));
        assert_eq!(two.granted(&full), NONE);
        assert!(two.stuck());
        assert_eq!(two.refused(), vec![2]);
        two.end(0);
        assert_eq!(two.granted(&plenty()), vec![3]);
    }

    /// Verifies: REQ-CI-641. Technique: state transition (a test that
    /// declares its machines, its declaration waiting, granted, then its
    /// machines asking within it and past it). Oracle: specification: a
    /// declared test is counted at its declaration whole -- while its
    /// machines wait too --, and a machine past it is refused saying what
    /// was declared and what its machines hold and ask for already.
    #[test]
    fn a_declared_test_is_counted_at_its_declaration_whole_and_a_machine_past_it_is_refused() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 10);
        assert_eq!(ledger.counted_all(), 10, "by its estimate first");
        assert_eq!(ledger.declare(0, 1, 50), Ok(()));
        assert_eq!(ledger.counted(0), 0, "its estimate lent while it waits");
        assert_eq!(ledger.declared(0), None, "not before it is granted");
        assert_eq!(ledger.granted(&plenty()), vec![1]);
        assert_eq!(ledger.declared(0), Some(50));
        assert_eq!(ledger.counted(0), 50);
        assert_eq!(reserved(&ledger), 0, "a declaration reserves no machine");
        assert_eq!(ledger.ask(0, 2, (30, Held)), Ok(()));
        assert_eq!(ledger.granted(&plenty()), vec![2]);
        assert_eq!(
            ledger.ask(0, 3, (21, Held)),
            Err(Refusal::Past {
                declared: 50,
                reserved: 30
            })
        );
        assert_eq!(ledger.ask(0, 3, (20, Held)), Ok(()));
        assert_eq!(
            ledger.ask(0, 4, (1, Held)),
            Err(Refusal::Past {
                declared: 50,
                reserved: 50
            }),
            "what its machines ask for counts as theirs"
        );
        assert_eq!(ledger.counted(0), 50, "never lent while a machine waits");
        // On a host short of it, the machine waits; the declaration does not
        // ask the host.
        assert_eq!(ledger.granted(&host(19, &[(0, 30)])), NONE);
        assert_eq!(ledger.granted(&host(20, &[(0, 30)])), vec![3]);
        assert_eq!(ledger.counted(0), 50);
        assert_eq!(ledger.end(0), 50, "the most its machines reserved");
    }

    /// Verifies: REQ-CI-641, REQ-TEST-876. Technique: state transition (a
    /// declared test's worlds asking apart: one granted, the next waiting
    /// within the declaration, another test's request behind it, the first
    /// world's end). Oracle: specification: a world asking apart is refused
    /// only where it alone is past its test's declaration; one that waits
    /// for its test's other worlds within it holds no other test's request
    /// back, never counts its test as waiting, and is granted at their end.
    #[test]
    fn worlds_asking_apart_wait_within_their_test_s_declaration_and_hold_no_other_test_back() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 10);
        ledger.admit(1, 10);
        assert_eq!(ledger.declare(0, 1, 40), Ok(()));
        assert_eq!(ledger.granted(&plenty()), vec![1]);
        assert_eq!(
            ledger.ask(0, 2, (41, Apart)),
            Err(Refusal::Past {
                declared: 40,
                reserved: 0
            }),
            "a world alone past the declaration"
        );
        assert_eq!(ledger.ask(0, 2, (30, Apart)), Ok(()));
        assert_eq!(ledger.ask(0, 3, (30, Apart)), Ok(()));
        assert_eq!(ledger.granted(&plenty()), vec![2]);
        // Another test's machine asks behind the waiting world: the room
        // holds it, and the world holds it back no longer.
        assert_eq!(ledger.ask(1, 4, (20, Held)), Ok(()));
        assert_eq!(ledger.granted(&plenty()), vec![4]);
        assert_eq!(ledger.waiting(), vec![3]);
        assert!(!ledger.stuck(), "its other world ends without it");
        assert_eq!(ledger.refused(), NONE);
        assert_eq!(ledger.counted(0), 40, "counted at its declaration");
        ledger.release(2);
        assert_eq!(ledger.granted(&plenty()), vec![3]);
        assert_eq!(ledger.counted_all(), 60);
    }

    /// Verifies: REQ-CI-641. Technique: partition (a declaration of the
    /// room and above it, a second one, one waiting for room, one given
    /// back). Oracle: specification: a declaration that can never fit is
    /// refused at once saying the room, a test declares once, and one that
    /// fits waits its turn.
    #[test]
    fn a_declaration_above_the_room_or_a_second_is_refused_and_one_that_fits_waits_its_turn() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 60);
        ledger.admit(1, 0);
        assert_eq!(ledger.declare(2, 0, 1), Err(Refusal::Unrun));
        assert_eq!(ledger.declare(0, 1, 60), Ok(()));
        assert_eq!(ledger.granted(&plenty()), vec![1]);
        assert_eq!(ledger.declare(0, 2, 10), Err(Refusal::Redeclared));
        assert_eq!(
            ledger.declare(1, 2, 101),
            Err(Refusal::Larger { room: 100 })
        );
        assert!(ledger.waiting().is_empty(), "nothing waits for it");
        assert_eq!(ledger.declare(1, 3, 50), Ok(()));
        assert_eq!(
            ledger.declare(1, 4, 50),
            Err(Refusal::Redeclared),
            "one waits already"
        );
        assert_eq!(
            ledger.granted(&plenty()),
            NONE,
            "sixty beside fifty is more than the room"
        );
        assert!(!ledger.stuck(), "test 0 runs, and will free its room");
        assert_eq!(ledger.end(0), 0);
        assert_eq!(ledger.granted(&plenty()), vec![3]);
        ledger.release(3);
        assert_eq!(
            ledger.declared(1),
            None,
            "given back, its machines undeclared"
        );
        assert_eq!(ledger.counted_all(), 0);
    }

    /// Verifies: REQ-CI-641, REQ-CI-642. Technique: state transition (two
    /// declared tests, each holding a machine and asking for its next
    /// within its declaration, while the run's own groups have no room
    /// left). Oracle: specification: the run is stuck, and the test
    /// admitted last that holds a declaration is the one whose requests are
    /// taken away -- the run stops it --, the most it asked for kept.
    #[test]
    fn a_run_stuck_on_its_own_groups_takes_away_the_requests_of_the_declared_test_admitted_last() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 0);
        ledger.admit(1, 0);
        assert_eq!(ledger.declare(0, 1, 60), Ok(()));
        assert_eq!(ledger.declare(1, 2, 40), Ok(()));
        assert_eq!(ledger.granted(&plenty()), vec![1, 2]);
        assert_eq!(ledger.ask(0, 3, (30, Held)), Ok(()));
        assert_eq!(ledger.ask(1, 4, (20, Held)), Ok(()));
        let short = Free {
            mebibytes: 10,
            own: Some(10),
            resident: BTreeMap::new(),
        };
        assert_eq!(ledger.granted(&short), NONE);
        assert!(ledger.stuck(), "only the run's own could free it");
        assert_eq!(ledger.refused(), vec![4], "the test admitted last");
        assert_eq!(
            ledger.counted(1),
            40,
            "its declaration counted until it ends"
        );
        assert_eq!(ledger.end(1), 20, "the most it asked for, for its next run");
        assert_eq!(ledger.granted(&plenty()), vec![3]);
    }

    /// Verifies: REQ-CI-641. Technique: state transition. Oracle:
    /// specification: a request given up waits no more, and one of a test
    /// that ended is never granted.
    #[test]
    fn a_request_given_up_or_of_a_test_that_ended_is_never_granted() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 90);
        ledger.admit(1, 10);
        ledger.ask(1, 1, (50, Held)).expect("asked");
        assert_eq!(ledger.granted(&plenty()), NONE);
        ledger.release(1);
        assert!(ledger.admits(0), "nothing waits");
        assert_eq!(ledger.ask(1, 2, (50, Held)), Ok(()));
        ledger.end(1);
        assert_eq!(ledger.granted(&plenty()), NONE);
        assert!(ledger.admits(10));
        assert_eq!(
            ledger.ask(7, 3, (5, Held)),
            Err(Refusal::Unrun),
            "no test of that account runs"
        );
        assert!(ledger.admits(10), "and nothing of it waits");
        assert_eq!(ledger.room(), 100);
    }

    /// One event of a run, as [`ran`] takes them.
    #[derive(Debug, Clone)]
    enum Step {
        Admit(u64),
        /// A test declares its machines ([`Ledger::declare`]).
        Declare(usize, u64),
        /// A machine of the test of the account asks, its other
        /// reservations held for it or ending without it.
        Ask(usize, u64, bool),
        /// A ticket's machine ended, or its request was given up: granted
        /// or waiting, or no ticket at all.
        Release(u64),
        /// The `n`th waiting request given up, its connection closed.
        GiveUp(usize),
        /// A look of the run: the requests of a stuck run refused.
        Look,
        End(usize),
        /// The host's free memory as the next decision reads it, and
        /// whether the tests' machines hold all they reserved (touched) or
        /// none of it (untouched).
        Host(u64, bool),
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            (0..128_u64).prop_map(Step::Admit),
            (0..8_usize, 0..128_u64)
                .prop_map(|(account, mebibytes)| Step::Declare(account, mebibytes)),
            (0..8_usize, 1..128_u64, any::<bool>())
                .prop_map(|(account, mebibytes, apart)| Step::Ask(account, mebibytes, apart)),
            (0..32_u64).prop_map(Step::Release),
            (0..8_usize).prop_map(Step::GiveUp),
            Just(Step::Look),
            (0..8_usize).prop_map(Step::End),
            (0..200_u64, any::<bool>()).prop_map(|(free, touched)| Step::Host(free, touched)),
        ]
    }

    /// What `ledger` is to answer a declaration of `mebibytes` by
    /// `account`: refused for a test not running, one that declared or
    /// waits for its declaration, and one larger than the room.
    fn a_declaration_s_answer(
        ledger: &Ledger,
        account: usize,
        mebibytes: u64,
    ) -> Result<(), Refusal> {
        let waits = ledger
            .waiting
            .iter()
            .any(|request| request.account == account && request.declares);
        match ledger.held.get(&account) {
            None => Err(Refusal::Unrun),
            Some(held) if held.declared.is_some() || waits => Err(Refusal::Redeclared),
            Some(_) if mebibytes > ledger.room => Err(Refusal::Larger { room: ledger.room }),
            Some(_) => Ok(()),
        }
    }

    /// What `ledger` is to answer a machine of `mebibytes` `account` asks
    /// for, its test's other reservations doing as `beside` says: refused
    /// for a test not running, past its declaration with what it reserved
    /// and asks already -- alone where it asks apart --, larger than the
    /// room, and waiting within its declaration for what stands beside it.
    fn an_ask_s_answer(
        ledger: &Ledger,
        account: usize,
        (mebibytes, beside): (u64, Beside),
    ) -> Result<(), Refusal> {
        let Some(held) = ledger.held.get(&account) else {
            return Err(Refusal::Unrun);
        };
        if let Some(declared) = held.declared {
            // One asking apart waits within the declaration for the rest.
            let reserved = match beside {
                Held => held.reserved + ledger.asking(account),
                Apart => 0,
            };
            if reserved + mebibytes > declared {
                return Err(Refusal::Past { declared, reserved });
            }
        }
        if mebibytes > ledger.room {
            return Err(Refusal::Larger { room: ledger.room });
        }
        // One that would wait within the declaration for what was asked
        // beside it -- which stands until it is up -- is refused at once.
        if let Some(declared) = held.declared {
            let standing: u64 = ledger
                .granted
                .values()
                .filter(|(owner, _, beside)| *owner == account && *beside == Held)
                .map(|(_, mebibytes, _)| mebibytes)
                .sum();
            if held.reserved + mebibytes > declared && standing + mebibytes > declared {
                return Err(Refusal::Within {
                    declared,
                    held: held.reserved,
                    ending: false,
                });
            }
        }
        Ok(())
    }

    /// A run of `steps` in a room of 100 mebibytes, each followed by the
    /// grants it lets through, held to the ledger's invariants: no event
    /// but an admission or a grant raises what the run is counted at, and
    /// neither past the room; a machine larger than the room is refused;
    /// every grant fits what the host had free beside what was untouched,
    /// and the oldest request waiting is one that does not fit the room or
    /// what the host had free beside what was untouched and granted -- one
    /// that fits is granted at that reading; a test is counted at least at
    /// what it reserved. What was untouched is the run's own model of its
    /// machines, not the ledger's: all a test reserved where its machines
    /// touched none of it, nothing where they touched all of it.
    fn ran(steps: Vec<Step>) -> Result<(), TestCaseError> {
        let room = 100;
        let mut ledger = Ledger::new(room);
        let (mut accounts, mut tickets) = (0, 0);
        let mut free = plenty();
        let mut touched = true;
        for step in steps {
            let counted = ledger.counted_all();
            let admitting = matches!(step, Step::Admit(_));
            match step {
                Step::Admit(estimate) => {
                    if ledger.admits(estimate) {
                        ledger.admit(accounts, estimate);
                        accounts += 1;
                    }
                }
                Step::Declare(account, mebibytes) => {
                    let expected = a_declaration_s_answer(&ledger, account, mebibytes);
                    prop_assert_eq!(ledger.declare(account, tickets, mebibytes), expected);
                    tickets += 1;
                }
                Step::Ask(account, mebibytes, apart) => {
                    let beside = if apart { Apart } else { Held };
                    let expected = an_ask_s_answer(&ledger, account, (mebibytes, beside));
                    prop_assert_eq!(ledger.ask(account, tickets, (mebibytes, beside)), expected);
                    tickets += 1;
                }
                Step::Release(ticket) => ledger.release(ticket),
                Step::GiveUp(nth) => {
                    let waiting = ledger.waiting();
                    if !waiting.is_empty() {
                        ledger.release(waiting[nth % waiting.len()]);
                    }
                }
                Step::Look => {
                    ledger.refused();
                }
                Step::End(account) => {
                    ledger.end(account);
                }
                Step::Host(mebibytes, all) => {
                    free.mebibytes = mebibytes;
                    free.own = all.then_some(mebibytes / 2);
                    touched = all;
                }
            }
            prop_assert!(
                admitting || ledger.counted_all() <= counted,
                "{:?} raised the count from {} to {}",
                step,
                counted,
                ledger.counted_all()
            );
            // Each test's machines hold, where they touched it, all they
            // reserved and a little of QEMU's own past it; or nothing, some
            // found by none of their processes.
            free.resident = ledger
                .held
                .iter()
                .filter(|(account, _)| touched || *account % 3 != 2)
                .map(|(account, held)| (*account, if touched { held.reserved + 1 } else { 0 }))
                .collect();
            let before = if touched { 0 } else { reserved(&ledger) };
            let granted: u64 = ledger
                .granted(&free)
                .iter()
                .map(|ticket| ledger.granted.get(ticket).map_or(0, |granted| granted.1))
                .sum();
            prop_assert!(
                granted == 0 || before + granted <= free.mebibytes,
                "{} untouched and {} granted in {} free",
                before,
                granted,
                free.mebibytes
            );
            if let Some(oldest) = ledger.waiting.front() {
                prop_assert!(
                    !ledger.fits_room(*oldest)
                        || before + granted + oldest.mebibytes > free.mebibytes,
                    "ticket {} of {} MiB fits the room and {} free beside {} untouched, and waits",
                    oldest.ticket,
                    oldest.mebibytes,
                    free.mebibytes,
                    before + granted
                );
            }
            prop_assert!(reserved(&ledger) <= room);
            prop_assert!(ledger.counted_all() <= room);
            for (account, held) in &ledger.held {
                prop_assert!(ledger.counted(*account) >= held.reserved);
            }
        }
        Ok(())
    }

    /// Verifies: REQ-CI-641. Technique: scenario (the property's shrunk
    /// case of 2026-12-27, cc 7f5bbbae: a test granted 38 while its request
    /// for one more waited, counted at its estimate less that one, which
    /// filled the room; the run stuck, and that request refused). Oracle:
    /// specification: a refused test is counted at its reservations, and
    /// the run never past its room.
    #[test]
    fn a_test_refused_while_a_grant_filled_its_estimate_is_counted_at_its_reservations() {
        use Step::{Admit, Ask, End, Look};
        let steps = vec![
            Admit(1),
            Admit(1),
            End(0),
            Admit(60),
            Admit(40),
            Ask(3, 1, false),
            Admit(40),
            Ask(1, 41, false),
            Ask(2, 38, false),
            Ask(2, 1, false),
            Ask(1, 1, false),
            Look,
            Admit(1),
            Look,
        ];
        ran(steps).expect("the run held to the ledger's invariants");
    }

    /// Verifies: REQ-CI-641. Technique: scenario (the property's shrunk
    /// case of 2026-12-29, cc 3e650be4, poolhardening's stage 2: a test
    /// that had reserved nothing, its machines read holding a mebibyte, two
    /// requests of 43 in 85 free -- the second was granted, the reading's
    /// mebibyte standing for the first's untouched memory). Oracle:
    /// specification: what one reading grants, beside what was untouched,
    /// never exceeds what the host has free.
    #[test]
    fn one_reading_grants_no_more_than_the_host_has_free_where_machines_hold_past_their_reservation()
     {
        use Step::{Admit, Ask, Host};
        let steps = vec![
            Admit(1),
            Host(0, false),
            Ask(0, 43, false),
            Ask(0, 43, false),
            Host(85, true),
        ];
        ran(steps).expect("the run held to the ledger's invariants");
    }

    /// Verifies: REQ-CI-641. Technique: state transition (a test's machines
    /// read holding past its reservations, two machines granted after the
    /// reading; then read again). Oracle: specification: what the machines
    /// held past their reservations touched none of a later grant, and the
    /// request held back by it is granted at the first reading whose host has
    /// it free -- it waits no longer than the host makes it.
    #[test]
    fn memory_held_past_a_reservation_touches_no_later_grant_and_its_request_waits_no_longer() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 1);
        assert_eq!(ledger.ask(0, 1, (16, Held)), Ok(()));
        assert_eq!(ledger.granted(&host(100, &[])), vec![1]);
        // Its machine holds its sixteen and one of QEMU's own past them; two
        // more machines ask for ten each, and the host has nineteen free.
        assert_eq!(ledger.ask(0, 2, (10, Held)), Ok(()));
        assert_eq!(ledger.ask(0, 3, (10, Held)), Ok(()));
        assert_eq!(
            ledger.granted(&host(19, &[(0, 17)])),
            vec![2],
            "ten and ten untouched are more than nineteen free"
        );
        assert!(ledger.waits_on_others(), "only the host is short");
        // The second machine holds its ten: nine free, short of the third.
        assert_eq!(ledger.granted(&host(9, &[(0, 27)])), NONE);
        // Another run gave back a mebibyte: ten free.
        assert_eq!(
            ledger.granted(&host(10, &[(0, 27)])),
            vec![3],
            "granted at the first reading that has it free"
        );
        assert_eq!(ledger.waiting(), NONE);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-641. Technique: property over arbitrary runs.
        /// Oracle: invariant: no event but an admission or a grant raises
        /// what the run is counted at, and the run is within its room
        /// always; a machine larger than the room is refused; every grant
        /// fits what the host had free beside what was untouched, and the
        /// oldest request that fits the room and what was free beside it is
        /// granted at that reading; a test is counted at least at what it
        /// reserved.
        #[test]
        fn a_run_never_counts_more_than_its_room(steps in prop::collection::vec(step(), 1..80)) {
            ran(steps)?;
        }
    }
}
