// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What a dispatch's processor time went to: each kind of message handled
//! -- a request by its interface and name, an object's destruction by its
//! interface, a global bound -- with how many there were and the
//! processor time their handlers used, kept in memory for the dispatch
//! and said where it held the compositor long ([`super::Held`]), and in
//! the line of a client ended for its time ([`super::Dropped`]).
//!
//! **Where it is counted.** The display's dispatch runs every handler
//! it calls -- a request, one that makes an object among them, an
//! object's destruction, a global's bind -- by the meter its caller gives
//! (`atomos_wayland_server::meter`), whatever interface the handler is
//! of: [`Clients`](super::Clients) gives `Accountant`, which counts on
//! the dispatching thread, in what `Accounting::begin` made for the call
//! under way; outside such a call -- a test's own dispatch -- it only
//! hands on. No protocol is written with a word of it, and none is served
//! unaccounted: the server's handlers are reached by its dispatch alone.
//!
//! **What it costs.** Nothing is read for a call that ends early: a
//! handler first asks the call's mark, which the deadline's thread sets
//! once the call has used [`crate::quota::ACCOUNTED_TIME`] of the
//! processor (`deadline::Mark`), a load of one word. From then on each
//! handler reads the thread's processor clock once, as it ends, and its
//! kind is charged the time since the handler before it ended -- the
//! backend's reading and parsing of its message with it, and the requests
//! of `wl_display` and the registry's globals announced before it, which
//! the backend answers itself -- or since the mark, or the release of the
//! clean-up; what follows the last handler is the account's rest. A
//! client whose window is watched ([`super::Clients`]) is counted from the
//! start of each dispatch, so that the line that ends it for its window
//! can name what its time went to. The read is a system call
//! (`CLOCK_THREAD_CPUTIME_ID` has no vDSO path): measured 2026-12-26 on a
//! build VM (`what_the_account_costs_a_handler`, 200,000 empty handlers),
//! 871 ns of processor time a handler kept in a release build and 901 ns
//! in a debug one, against 4 and 49 ns where the account is not kept; two
//! reads, as first built, cost 1,250 and 1,537 ns. It is the client's
//! time while it is watched: a full socket buffer of 7,480 requests, 1.6
//! ms of a release build, costs 6.5 ms more, which keeps the budget past
//! thirty times what a client not at fault uses
//! ([`crate::quota::DISPATCH_TIME`]).
//!
//! **The clean-up is the compositor's, not the client's.** A dispatch
//! reads the client's requests and runs their handlers, the destructors its
//! own destructor requests call among them; then, before it returns, it
//! runs the destructors queued since the last clean-up -- every object the
//! compositor destroyed outside a dispatch, a frame callback done at a frame
//! or a presentation's feedback, whatever client it is of -- and those of
//! the client dispatched where its dispatch ended it, by its hang-up or a
//! protocol error (`atomos_wayland_server::Display::dispatch_client`). The
//! display tells each handler's part (`meter::Part`): the first handler of
//! the clean-up ends what the dispatch is charged
//! (`deadline::Dispatch::release`), so the client dispatched pays for its
//! requests alone, and the clean-up after them is counted, said where it is
//! long, and charged to no one. A clean-up called on its own -- the objects
//! of clients ended between dispatches -- is counted as one from its start.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;
use std::time::Duration;

use atomos_wayland_server::ClientId;
use atomos_wayland_server::meter::{Handled, Handling, Meter, Part};
use atomos_wayland_server::protocol::Interface;

use super::deadline::Dispatch;

thread_local! {
    /// The call of the backend under way on this thread, where one is
    /// accounted.
    static UNDER_WAY: RefCell<Option<UnderWay>> = const { RefCell::new(None) };
}

/// The kinds of message the line of a dispatch names, the costliest
/// first; the rest are summed.
pub const NAMED_KINDS: usize = 5;

/// A kind of message a handler handles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind {
    /// The interface of the object it is for.
    pub interface: &'static str,
    /// What of that interface.
    pub message: Message,
}

/// What a handler handles of an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message {
    /// The request of this name.
    Request(&'static str),
    /// The object's destruction: a destructor request's, or its client's
    /// clean-up.
    Destruction,
    /// A global of the interface bound (`wl_registry.bind`).
    Bind,
}

impl Kind {
    /// The request `opcode` of `interface`; one the interface does not
    /// have -- the backend refuses those before any handler -- named as
    /// unknown.
    fn request(interface: &'static Interface, opcode: u16) -> Self {
        Self {
            interface: interface.name,
            message: Message::Request(
                interface
                    .requests
                    .get(usize::from(opcode))
                    .map_or("an unknown request", |request| request.name),
            ),
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let interface = self.interface;
        match self.message {
            Message::Request(name) => write!(formatter, "{interface}.{name}"),
            Message::Destruction => write!(formatter, "{interface} destroyed"),
            Message::Bind => write!(formatter, "wl_registry.bind of {interface}"),
        }
    }
}

/// What one kind of message cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    /// The kind.
    pub kind: Kind,
    /// How many were handled while the account was kept.
    pub count: u64,
    /// The processor time their handlers used.
    pub time: Duration,
}

impl fmt::Display for Cost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} x{} {} ms",
            self.kind,
            self.count,
            self.time.as_millis()
        )
    }
}

/// What a part of a call's processor time went to: of the client's
/// requests, or of the clean-up after clients gone, from where the account
/// began to the part's end.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Costs {
    /// Each kind handled, in the order first met.
    pub(crate) costs: Vec<Cost>,
    /// The processor time the account covers.
    pub(crate) covered: Duration,
}

impl Costs {
    /// Adds `time` of a handler of `kind`.
    fn charge(&mut self, kind: Kind, time: Duration) {
        match self.costs.iter_mut().find(|cost| cost.kind == kind) {
            Some(cost) => {
                cost.count = cost.count.saturating_add(1);
                cost.time = cost.time.saturating_add(time);
            }
            None => self.costs.push(Cost {
                kind,
                count: 1,
                time,
            }),
        }
    }

    /// Adds what `other` holds: the account of a later call.
    pub(crate) fn add(&mut self, other: &Self) {
        for cost in &other.costs {
            match self.costs.iter_mut().find(|own| own.kind == cost.kind) {
                Some(own) => {
                    own.count = own.count.saturating_add(cost.count);
                    own.time = own.time.saturating_add(cost.time);
                }
                None => self.costs.push(*cost),
            }
        }
        self.covered = self.covered.saturating_add(other.covered);
    }

    /// The processor time the account covers: what its handlers used and
    /// its rest.
    #[must_use]
    pub fn covered(&self) -> Duration {
        self.covered
    }

    /// Whether nothing was kept: the call ended before its account began.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.covered.is_zero()
    }

    /// Each kind handled, the costliest first.
    #[must_use]
    pub fn costs(&self) -> Vec<Cost> {
        let mut costs = self.costs.clone();
        costs.sort_by_key(|cost| std::cmp::Reverse(cost.time));
        costs
    }

    /// The kind whose handlers used the most, where any was handled: the
    /// first of [`Costs::costs`], of equals the first met.
    #[must_use]
    pub fn costliest(&self) -> Option<Cost> {
        self.costs().into_iter().next()
    }

    /// What of the time covered no handler used: the backend's own.
    #[must_use]
    pub fn rest(&self) -> Duration {
        let handled = self
            .costs
            .iter()
            .fold(Duration::ZERO, |sum, cost| sum.saturating_add(cost.time));
        self.covered.saturating_sub(handled)
    }
}

impl fmt::Display for Costs {
    /// The [`NAMED_KINDS`] costliest kinds, the others summed, and the
    /// rest.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let costs = self.costs();
        let (named, others) = costs.split_at(costs.len().min(NAMED_KINDS));
        for cost in named {
            write!(formatter, "{cost}, ")?;
        }
        if !others.is_empty() {
            let time = others
                .iter()
                .fold(Duration::ZERO, |sum, cost| sum.saturating_add(cost.time));
            let (count, time) = (others.len(), time.as_millis());
            write!(formatter, "{count} other kinds {time} ms, ")?;
        }
        write!(formatter, "{} ms in no handler", self.rest().as_millis())
    }
}

/// What a call's processor time went to: the part the client dispatched
/// is charged, its requests', and the clean-up after clients gone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Account {
    /// What the client's requests used.
    pub charged: Costs,
    /// What the clean-up after its requests used: destroying the objects
    /// of other clients and of clients gone.
    pub clean_up: Costs,
}

/// The call under way on this thread.
#[derive(Debug)]
struct UnderWay {
    /// The call the deadline watches: its mark, where its account begins,
    /// and what is released at the clean-up's start.
    dispatch: Rc<Dispatch>,
    /// Where the clean-up began, on the dispatch's clock: [`Duration::ZERO`] for a
    /// call that is one from its start.
    released: Option<Duration>,
    /// The handlers under way, one inside another: the outermost alone is
    /// counted, what it calls in its time.
    depth: u32,
    /// What the clock read at the end of the last handler counted, or at
    /// the release: where the next is counted from.
    read: Option<Duration>,
    /// The client whose object the clean-up destroyed last.
    last: Option<ClientId>,
    account: Account,
}

impl UnderWay {
    /// A handler begins, one more under way.
    fn open(&mut self) {
        self.depth = self.depth.saturating_add(1);
    }

    /// A handler of `kind` ended: where it is the outermost and the account
    /// is kept, counted in the part of the call it was in, from the end of
    /// the handler before it -- the backend's reading and parsing of its
    /// message with it -- or from where the account began or the clean-up
    /// was released, whichever is later. One read of the clock a handler.
    fn close(&mut self, kind: impl FnOnce() -> Kind) {
        self.depth = self.depth.saturating_sub(1);
        if self.depth != 0 {
            return;
        }
        let Some(mark) = self.dispatch.mark().get() else {
            return;
        };
        let from = self.read.map_or(mark, |read| read.max(mark));
        let now = self.dispatch.used().unwrap_or(from);
        self.read = Some(now);
        let part = if self.released.is_some() {
            &mut self.account.clean_up
        } else {
            &mut self.account.charged
        };
        part.charge(kind(), now.saturating_sub(from));
    }

    /// The account, the call ended at `now` on its clock: each part
    /// covering its time from where the account began.
    fn ended(self, now: Duration) -> (Account, Option<ClientId>) {
        let Self {
            dispatch,
            released,
            last,
            mut account,
            ..
        } = self;
        if let Some(since) = dispatch.mark().get() {
            let charged_until = released.unwrap_or(now).max(since);
            account.charged.covered = charged_until.saturating_sub(since);
            if let Some(released) = released {
                account.clean_up.covered = now.saturating_sub(released.max(since));
            }
        }
        (account, last)
    }
}

/// A call of the backend accounted on this thread: made by
/// [`Accounting::begin`], its account taken by [`Accounting::end`] or
/// dropped with it.
#[derive(Debug)]
#[must_use = "the account is kept only while this lives"]
pub(crate) struct Accounting(());

impl Accounting {
    /// Begins to account the call of the display that `dispatch` watches,
    /// on the calling thread, its dispatching one: from `part` on -- a
    /// client's dispatch, its requests first, or a clean-up from its start.
    pub(crate) fn begin(dispatch: &Rc<Dispatch>, part: Part) -> Self {
        UNDER_WAY.with_borrow_mut(|under_way| {
            *under_way = Some(UnderWay {
                dispatch: Rc::clone(dispatch),
                released: (part == Part::CleanUp).then_some(Duration::ZERO),
                depth: 0,
                read: None,
                last: None,
                account: Account::default(),
            });
        });
        Self(())
    }

    /// The account of the call, which ended, and the client whose object
    /// its clean-up destroyed last, where it destroyed any: whose failure
    /// a panic in the clean-up is.
    pub(crate) fn end(self) -> (Account, Option<ClientId>) {
        let under_way = UNDER_WAY.with_borrow_mut(Option::take);
        // Taken: nothing is left for its drop to forget.
        drop(self);
        under_way.map_or_default(|under_way| {
            let now = under_way.dispatch.used().unwrap_or(Duration::ZERO);
            under_way.ended(now)
        })
    }
}

impl Drop for Accounting {
    /// The call ended without its account taken: forgotten.
    fn drop(&mut self) {
        UNDER_WAY.with_borrow_mut(|under_way| *under_way = None);
    }
}

/// The meter of the calls accounted on the dispatching thread: what
/// [`Clients`](super::Clients) gives the display's dispatch, which runs
/// every handler by it.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Accountant;

impl Meter for Accountant {
    fn run<R>(&self, what: &Handled<'_>, handler: impl FnOnce() -> R) -> R {
        match what.handling {
            Handling::Request(opcode) => request(what.interface, opcode, handler),
            Handling::Destruction => destroyed(what.interface, what.client, what.part, handler),
            Handling::Bind => bound(what.interface, handler),
        }
    }
}

/// The handler of a request, `opcode` of `interface`, run as `handler`
/// and counted where the call is accounted.
fn request<R>(interface: &'static Interface, opcode: u16, handler: impl FnOnce() -> R) -> R {
    counted(|| Kind::request(interface, opcode), handler)
}

/// The handler of the destruction of an object of `interface`, of the
/// client `client`, in `part` of the call, run as `handler` and counted
/// where the call is accounted. The first handler of the clean-up ends
/// what the dispatch is charged; from there on, the client whose object
/// was destroyed last is kept, whose failure a panic in the clean-up is.
fn destroyed<R>(
    interface: &'static Interface,
    client: &ClientId,
    part: Part,
    handler: impl FnOnce() -> R,
) -> R {
    UNDER_WAY.with_borrow_mut(|under_way| {
        let Some(under_way) = under_way else {
            return;
        };
        if part == Part::CleanUp && under_way.released.is_none() {
            let released = under_way.dispatch.release();
            under_way.released = Some(released);
            under_way.read = Some(released);
        }
        if under_way.released.is_some() {
            under_way.last = Some(client.clone());
        }
    });
    counted(
        || Kind {
            interface: interface.name,
            message: Message::Destruction,
        },
        handler,
    )
}

/// The handler of a bind of a global of `interface`, run as `handler` and
/// counted where the call is accounted.
fn bound<R>(interface: &'static Interface, handler: impl FnOnce() -> R) -> R {
    counted(
        || Kind {
            interface: interface.name,
            message: Message::Bind,
        },
        handler,
    )
}

/// Runs `handler`, counted as `kind` says where the call is accounted.
fn counted<R>(kind: impl FnOnce() -> Kind, handler: impl FnOnce() -> R) -> R {
    let opened = UNDER_WAY.with_borrow_mut(|under_way| under_way.as_mut().map(UnderWay::open));
    let answer = handler();
    if opened.is_some() {
        UNDER_WAY.with_borrow_mut(|under_way| {
            if let Some(under_way) = under_way {
                under_way.close(kind);
            }
        });
    }
    answer
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;
    use atomos_wayland_protocols::wayland::server::wl_region::WlRegion;
    use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
    use atomos_wayland_server::meter::{Handled, Handling, Meter as _, Part};
    use atomos_wayland_server::{ClientId, Display, Resource as _};

    use super::{
        Accountant, Accounting, Cost, Costs, Kind, Message, UNDER_WAY, bound, destroyed, request,
    };
    use crate::clients::deadline::{self, Charged, Deadline, Dispatch};
    use crate::clients::machine::Machine;

    /// A deadline no call of the test comes near, on a machine that takes
    /// nothing.
    fn deadline() -> Deadline {
        let none = std::path::Path::new("/nonexistent/atomos-wayland-test");
        let budget = Timeout::Answer.duration();
        Deadline::new(
            budget,
            budget / 4,
            budget / 4,
            Arc::new(Machine::at(none.join("stat"), none.join("task"), None)),
        )
        .expect("the thread")
    }

    /// Keeps the calling thread busy for `time` of its processor.
    fn busy(time: Duration) {
        let clock = atomos_syscall::time::ClockId::ThreadCpuTime(
            atomos_syscall::thread::gettid().expect("own"),
        );
        let began = deadline::used(clock).expect("read");
        while deadline::used(clock).expect("read").saturating_sub(began) < time {
            std::hint::spin_loop();
        }
    }

    /// `N` clients of one display of the test's, told apart: their ids,
    /// which outlive it. Two displays number their clients alike.
    fn clients<const N: usize>() -> [ClientId; N] {
        let display = Display::<()>::new().expect("a display");
        let mut handle = display.handle();
        std::array::from_fn(|_| {
            let (theirs, _ours) = UnixStream::pair().expect("a pair");
            handle
                .insert_client(theirs, Arc::new(()))
                .expect("inserted")
                .id()
        })
    }

    /// A client of a display of the test's: its id.
    fn client() -> ClientId {
        let [client] = clients();
        client
    }

    /// The account of `dispatch` begins now, as the deadline's thread has
    /// it once the call used its part.
    fn kept_from_now(dispatch: &Dispatch) {
        dispatch
            .mark()
            .set(deadline::used(dispatch.clock()).expect("read"));
    }

    fn kind(interface: &'static str, message: Message) -> Kind {
        Kind { interface, message }
    }

    #[test]
    fn each_kind_is_said_by_its_interface_and_message() {
        let region = WlRegion::interface();
        assert_eq!(Kind::request(region, 1).to_string(), "wl_region.add");
        assert_eq!(Kind::request(region, 0).to_string(), "wl_region.destroy");
        // An opcode the interface lacks, which no handler is ever given.
        assert_eq!(
            Kind::request(region, 9).to_string(),
            "wl_region.an unknown request"
        );
        assert_eq!(
            kind("wl_surface", Message::Destruction).to_string(),
            "wl_surface destroyed"
        );
        assert_eq!(
            kind("wl_output", Message::Bind).to_string(),
            "wl_registry.bind of wl_output"
        );
    }

    #[test]
    fn costs_count_each_kind_once_and_add_up() {
        let add = kind("wl_region", Message::Request("add"));
        let gone = kind("wl_surface", Message::Destruction);
        let mut costs = Costs::default();
        assert!(costs.is_empty());
        assert_eq!(costs.costliest(), None);
        costs.charge(add, Duration::from_millis(1));
        costs.charge(gone, Duration::from_millis(5));
        costs.charge(add, Duration::from_millis(2));
        costs.covered = Duration::from_millis(10);
        assert_eq!(
            costs.costs(),
            [
                Cost {
                    kind: gone,
                    count: 1,
                    time: Duration::from_millis(5),
                },
                Cost {
                    kind: add,
                    count: 2,
                    time: Duration::from_millis(3),
                },
            ]
        );
        assert_eq!(costs.costliest().map(|cost| cost.kind), Some(gone));
        assert_eq!(costs.rest(), Duration::from_millis(2));
        // A later call's added: its kinds and the time it covers.
        let mut later = Costs::default();
        later.charge(add, Duration::from_millis(4));
        later.covered = Duration::from_millis(4);
        costs.add(&later);
        assert_eq!(costs.covered(), Duration::from_millis(14));
        assert_eq!(costs.costliest().map(|cost| cost.kind), Some(add));
        assert_eq!(
            costs.to_string(),
            "wl_region.add x3 7 ms, wl_surface destroyed x1 5 ms, 2 ms in no handler"
        );
    }

    #[test]
    fn a_handler_outside_an_accounted_call_is_only_handed_on() {
        assert_eq!(request(WlRegion::interface(), 1, || 7), 7);
        assert_eq!(bound(WlRegion::interface(), || 8), 8);
        assert_eq!(
            destroyed(WlRegion::interface(), &client(), Part::CleanUp, || 9),
            9
        );
    }

    #[test]
    fn a_call_is_counted_only_once_its_account_is_kept_and_each_handler_by_its_kind() {
        let deadline = deadline();
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let dispatch = Rc::new(
            deadline
                .arm(Charged::public(Arc::new(ours)), false)
                .expect("armed"),
        );
        let own = client();
        let accounting = Accounting::begin(&dispatch, Part::Requests);
        // Not yet kept: nothing read, nothing counted.
        request(WlRegion::interface(), 1, || busy(Duration::from_millis(2)));
        kept_from_now(&dispatch);
        request(WlRegion::interface(), 1, || busy(Duration::from_millis(2)));
        bound(WlSurface::interface(), || {
            // A handler inside a handler is its: counted once.
            request(WlRegion::interface(), 1, || busy(Duration::from_millis(1)));
        });
        // A destruction among its requests -- its own destructor request's:
        // charged to it.
        destroyed(WlRegion::interface(), &own, Part::Requests, || {});
        let (account, gone) = accounting.end();
        let _disarmed = deadline.disarm(&dispatch);
        assert_eq!(gone, None);
        let costs = account.charged.costs();
        let counts: Vec<(String, u64)> = costs
            .iter()
            .map(|cost| (cost.kind.to_string(), cost.count))
            .collect();
        assert_eq!(
            counts,
            [
                ("wl_region.add".to_owned(), 1),
                ("wl_registry.bind of wl_surface".to_owned(), 1),
                ("wl_region destroyed".to_owned(), 1),
            ]
        );
        assert!(costs[0].time >= Duration::from_millis(2), "{costs:?}");
        assert!(costs[1].time >= Duration::from_millis(1), "{costs:?}");
        assert!(account.charged.covered() >= Duration::from_millis(3));
        assert!(account.clean_up.is_empty());
        // Ended: no call is under way, and a handler is handed on.
        assert!(UNDER_WAY.with_borrow(Option::is_none));
        assert_eq!(request(WlRegion::interface(), 1, || 7), 7);
    }

    #[test]
    fn an_account_taken_inside_a_handler_leaves_that_handler_in_none() {
        let deadline = deadline();
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let dispatch = Rc::new(
            deadline
                .arm(Charged::public(Arc::new(ours)), true)
                .expect("armed"),
        );
        let accounting = Accounting::begin(&dispatch, Part::Requests);
        // Taken before the handler closed: what it would be counted in is
        // gone, and the handler is handed on all the same.
        let (account, gone) = request(WlRegion::interface(), 1, || accounting.end());
        let _disarmed = deadline.disarm(&dispatch);
        assert_eq!(account.charged.costs(), []);
        assert_eq!(gone, None);
        assert!(UNDER_WAY.with_borrow(Option::is_none));
    }

    #[test]
    fn a_handler_under_way_as_the_account_begins_is_counted_from_there() {
        let deadline = deadline();
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let dispatch = Rc::new(
            deadline
                .arm(Charged::public(Arc::new(ours)), false)
                .expect("armed"),
        );
        let accounting = Accounting::begin(&dispatch, Part::Requests);
        // The one handler of the call, the deadline's thread keeping its
        // account from midway: counted from there, not from its start.
        let mark = request(WlRegion::interface(), 1, || {
            busy(Duration::from_millis(20));
            kept_from_now(&dispatch);
            let mark = dispatch.mark().get();
            busy(Duration::from_millis(2));
            mark
        });
        let (account, _gone) = accounting.end();
        let disarmed = deadline.disarm(&dispatch);
        let costs = account.charged.costs();
        let [cost] = costs.as_slice() else {
            panic!("{costs:?}");
        };
        assert_eq!(cost.kind.to_string(), "wl_region.add");
        assert!(
            cost.time >= Duration::from_millis(2) && cost.time < Duration::from_millis(20),
            "{cost:?}"
        );
        assert!(cost.time <= account.charged.covered(), "{account:?}");
        assert!(mark.is_some());
        assert!(account.charged.covered() < disarmed.whole, "{disarmed:?}");
    }

    #[test]
    fn the_first_handler_of_the_clean_up_releases_the_dispatch_and_counts_the_rest_as_its_clean_up()
    {
        let deadline = deadline();
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let dispatch = Rc::new(
            deadline
                .arm(Charged::public(Arc::new(ours)), true)
                .expect("armed"),
        );
        let [own, other, gone] = clients();
        assert!(own != other && other != gone);
        let accounting = Accounting::begin(&dispatch, Part::Requests);
        request(WlRegion::interface(), 1, || busy(Duration::from_millis(1)));
        // Its own object its destructor request ended, among its requests:
        // its own, charged.
        destroyed(WlRegion::interface(), &own, Part::Requests, || {});
        // Another's, live -- a callback the compositor was done with at a
        // frame, destroyed in the clean-up after the requests: the
        // clean-up's, whatever its client.
        destroyed(WlSurface::interface(), &other, Part::CleanUp, || {
            busy(Duration::from_millis(3));
        });
        // And a client's gone.
        destroyed(WlRegion::interface(), &gone, Part::CleanUp, || {
            busy(Duration::from_millis(1));
        });
        let (account, last) = accounting.end();
        let disarmed = deadline.disarm(&dispatch);
        // The client whose object was destroyed last.
        assert_eq!(last, Some(gone));
        let charged: Vec<String> = account
            .charged
            .costs()
            .iter()
            .map(|cost| cost.kind.to_string())
            .collect();
        assert_eq!(charged, ["wl_region.add", "wl_region destroyed"]);
        let clean_up: Vec<String> = account
            .clean_up
            .costs()
            .iter()
            .map(|cost| cost.kind.to_string())
            .collect();
        assert_eq!(clean_up, ["wl_surface destroyed", "wl_region destroyed"]);
        assert!(account.clean_up.covered() >= Duration::from_millis(4));
        // Charged up to the release: its request, not the clean-up.
        assert!(
            disarmed.used >= Duration::from_millis(1) && disarmed.used < disarmed.whole,
            "{disarmed:?}"
        );
        assert!(
            disarmed.whole.saturating_sub(disarmed.used) >= Duration::from_millis(4),
            "{disarmed:?}"
        );
    }

    #[test]
    fn its_own_objects_destroyed_in_the_clean_up_once_it_is_gone_release_the_dispatch() {
        let deadline = deadline();
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let dispatch = Rc::new(
            deadline
                .arm(Charged::public(Arc::new(ours)), true)
                .expect("armed"),
        );
        let own = client();
        let accounting = Accounting::begin(&dispatch, Part::Requests);
        request(WlRegion::interface(), 1, || busy(Duration::from_millis(1)));
        // It hung up: its objects are the clean-up's.
        destroyed(WlSurface::interface(), &own, Part::CleanUp, || {
            busy(Duration::from_millis(3));
        });
        let (account, last) = accounting.end();
        let disarmed = deadline.disarm(&dispatch);
        assert_eq!(last, Some(own));
        assert_eq!(account.charged.costs().len(), 1);
        assert_eq!(account.clean_up.costs().len(), 1);
        assert!(
            disarmed.whole.saturating_sub(disarmed.used) >= Duration::from_millis(3),
            "{disarmed:?}"
        );
    }

    /// Verifies: R22.33 (one dispatch path: every handler the display runs
    /// is counted by the meter it is given). Technique: partition -- a
    /// request, a bind, a destruction among the requests and one in the
    /// clean-up, each handed to the accountant as the display hands it.
    /// Oracle: the kinds the account names, in the part each was told.
    #[test]
    fn the_accountant_counts_each_handler_the_display_hands_it_by_its_kind_and_part() {
        let deadline = deadline();
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let dispatch = Rc::new(
            deadline
                .arm(Charged::public(Arc::new(ours)), true)
                .expect("armed"),
        );
        let [own, other] = clients();
        let handled = |interface, handling, client, part| Handled {
            interface,
            handling,
            client,
            part,
        };
        // Outside an accounted call: handed on, nothing counted.
        let request_of = handled(
            WlRegion::interface(),
            Handling::Request(1),
            &own,
            Part::Requests,
        );
        assert_eq!(Accountant.run(&request_of, || 5), 5);
        kept_from_now(&dispatch);
        let accounting = Accounting::begin(&dispatch, Part::Requests);
        assert_eq!(Accountant.run(&request_of, || 6), 6);
        let bind = handled(WlSurface::interface(), Handling::Bind, &own, Part::Requests);
        Accountant.run(&bind, || {});
        let own_end = handled(
            WlRegion::interface(),
            Handling::Destruction,
            &own,
            Part::Requests,
        );
        Accountant.run(&own_end, || {});
        let cleaned = handled(
            WlSurface::interface(),
            Handling::Destruction,
            &other,
            Part::CleanUp,
        );
        Accountant.run(&cleaned, || {});
        let (account, last) = accounting.end();
        let _disarmed = deadline.disarm(&dispatch);
        let names = |costs: &Costs| -> Vec<String> {
            costs
                .costs
                .iter()
                .map(|cost| cost.kind.to_string())
                .collect()
        };
        assert_eq!(
            names(&account.charged),
            [
                "wl_region.add",
                "wl_registry.bind of wl_surface",
                "wl_region destroyed"
            ]
        );
        assert_eq!(names(&account.clean_up), ["wl_surface destroyed"]);
        assert_eq!(last, Some(other));
    }

    #[test]
    fn a_clean_up_alone_is_counted_as_one_from_its_start() {
        let deadline = deadline();
        let watched = Rc::new(deadline.watch().expect("watched"));
        kept_from_now(&watched);
        let accounting = Accounting::begin(&watched, Part::CleanUp);
        let gone = client();
        destroyed(WlRegion::interface(), &gone, Part::CleanUp, || {
            busy(Duration::from_millis(1));
        });
        let (account, last) = accounting.end();
        assert_eq!(last, Some(gone));
        assert!(account.charged.is_empty());
        assert_eq!(account.clean_up.costs().len(), 1);
        assert!(
            account.clean_up.covered() >= Duration::from_millis(1)
                && account.clean_up.covered() < Duration::from_secs(1),
            "{account:?}"
        );
        assert_eq!(deadline.disarm(&watched).used, Duration::ZERO);
    }

    /// Verifies: R22.33. Technique: measurement. Oracle: none but the
    /// count -- what the account costs a handler, the client's own time:
    /// the processor time of `HANDLERS` empty handlers of a call accounted
    /// from its start and of one whose account is not kept, said per
    /// handler.
    #[test]
    #[ignore = "a measurement: run it with --ignored when what the account costs a handler is measured again (quota::ACCOUNTED_TIME, F-14), in a debug and a release build, its figures said with --nocapture"]
    fn what_the_account_costs_a_handler() {
        const HANDLERS: u32 = 200_000;
        let deadline = deadline();
        let mut said = Vec::new();
        for kept in [false, true] {
            let (ours, _theirs) = UnixStream::pair().expect("a pair");
            let dispatch = Rc::new(
                deadline
                    .arm(Charged::public(Arc::new(ours)), kept)
                    .expect("armed"),
            );
            let accounting = Accounting::begin(&dispatch, Part::Requests);
            let began = deadline::used(dispatch.clock()).expect("read");
            for _ in 0..HANDLERS {
                request(WlRegion::interface(), 1, || std::hint::black_box(()));
            }
            let used = deadline::used(dispatch.clock())
                .expect("read")
                .saturating_sub(began);
            let (account, _last) = accounting.end();
            let _disarmed = deadline.disarm(&dispatch);
            let counted = account.charged.costs().first().map_or(0, |cost| cost.count);
            assert_eq!(counted, if kept { u64::from(HANDLERS) } else { 0 });
            said.push((kept, used.as_nanos() / u128::from(HANDLERS)));
        }
        for (kept, nanoseconds) in said {
            let how = if kept { "kept" } else { "not kept" };
            println!("the account {how}: {nanoseconds} ns of processor time a handler");
        }
    }

    #[test]
    fn an_accounting_dropped_leaves_no_call_under_way() {
        let deadline = deadline();
        let watched = Rc::new(deadline.watch().expect("watched"));
        kept_from_now(&watched);
        let accounting = Accounting::begin(&watched, Part::CleanUp);
        assert!(UNDER_WAY.with_borrow(Option::is_some));
        drop(accounting);
        assert!(UNDER_WAY.with_borrow(Option::is_none));
        // Nothing to count it in, and none taken.
        assert_eq!(
            destroyed(WlRegion::interface(), &client(), Part::CleanUp, || 3),
            3
        );
        let _disarmed = deadline.disarm(&watched);
    }
}
